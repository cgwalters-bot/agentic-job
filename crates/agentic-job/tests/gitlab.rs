//! Real GitLab API, fork push and caller fetch coverage. CI's `gitlab` job
//! supplies a fresh container and a pinned gitlab-runner; ordinary cargo
//! test skips these tests. No gitlab.com access.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "support/forge.rs"]
mod support;
use support::{PROXY_VARS, assert_success, checked, checked_items};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");
/// GitLab's first reconfigure/migration is much slower than Forgejo's boot.
const STARTUP: Duration = Duration::from_secs(600);
const READY: Duration = Duration::from_secs(120);
/// `docker inspect` format of the container's state, for a startup failure.
const STATE: &str = "running {{.State.Running}}, exit {{.State.ExitCode}}, \
    OOMKilled {{.State.OOMKilled}}, error \"{{.State.Error}}\", finished {{.State.FinishedAt}}";
const TARGET: &str = "root/target";
const FORK: &str = "fixture-bot/target";
const RUN_URL: &str = "https://ci.example/runs/1";
/// `api` includes git-over-HTTP read/write as well as note/MR writes.
/// `write_repository` alone cannot publish notes or merge requests.
const SCOPES: &[&str] = &["api"];
/// The caller fetch reads pipelines, jobs and the archive, and writes nothing.
const READ_SCOPES: &[&str] = &["read_api"];
/// The non-admin user of the caller fetch's read token. Root's token
/// would pass even where the documented roles could not read.
const READER: &str = "fixture-reader";
/// GitLab's Reporter and Maintainer access levels.
const REPORTER: u64 = 20;
const MAINTAINER: u64 = 40;

struct GitLab {
    server: String,
    http: ureq::Agent,
}

impl GitLab {
    fn call(&self, token: &str, method: &str, path: &str, body: Option<&Value>) -> Value {
        self.try_call(token, method, path, body)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Like [`Self::call`], with a failure as a message safe to print.
    fn try_call(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let url = format!("{}/api/v4{path}", self.server);
        let response = match (method, body) {
            ("GET", None) => self
                .http
                .get(&url)
                .header("authorization", &format!("Bearer {token}"))
                .call(),
            ("POST", Some(body)) => self
                .http
                .post(&url)
                .header("authorization", &format!("Bearer {token}"))
                .header("content-type", "application/json")
                .send(body.to_string().as_bytes()),
            ("PUT", Some(body)) => self
                .http
                .put(&url)
                .header("authorization", &format!("Bearer {token}"))
                .header("content-type", "application/json")
                .send(body.to_string().as_bytes()),
            ("DELETE", None) => self
                .http
                .delete(&url)
                .header("authorization", &format!("Bearer {token}"))
                .call(),
            _ => panic!("unsupported fixture request"),
        };
        // Never print API bodies or transport errors: they could echo a token.
        let mut response = response.map_err(|_| format!("{method} {path}: transport failure"))?;
        if !response.status().is_success() {
            return Err(format!("{method} {path}: {}", response.status()));
        }
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|_| format!("{method} {path}: unreadable body"))?;
        // A deletion answers 204 with no body.
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|_| format!("{method} {path}: invalid JSON"))
    }

    fn get(&self, token: &str, path: &str) -> Value {
        self.call(token, "GET", path, None)
    }

    fn post(&self, token: &str, path: &str, body: Value) -> Value {
        self.call(token, "POST", path, Some(&body))
    }

    fn put(&self, token: &str, path: &str, body: Value) -> Value {
        self.call(token, "PUT", path, Some(&body))
    }

    fn delete(&self, token: &str, path: &str) {
        self.call(token, "DELETE", path, None);
    }
}

/// The disposable instance's credentials, made once for every test.
struct Tokens {
    /// root's `api` token.
    admin: String,
    /// fixture-bot's `api` token: apply's publisher.
    bot: String,
    /// [`READER`]'s `read_api` token: the caller fetch's `GITLAB_READ_TOKEN`.
    reader: String,
}

static TOKENS: std::sync::OnceLock<Tokens> = std::sync::OnceLock::new();

fn bootstrap() -> (GitLab, &'static Tokens) {
    let server = std::env::var("AGENTIC_JOB_TEST_GITLAB").expect("set AGENTIC_JOB_TEST_GITLAB");
    let forge = GitLab {
        server,
        http: ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into(),
    };
    let tokens = TOKENS.get_or_init(|| seed(&forge));
    (forge, tokens)
}

fn seed(forge: &GitLab) -> Tokens {
    let container = std::env::var("AGENTIC_JOB_TEST_GITLAB_CONTAINER")
        .expect("set AGENTIC_JOB_TEST_GITLAB_CONTAINER");
    // The port is published unchanged, so the server URL also reaches nginx
    // from inside the container.
    let readiness = format!("{}/-/readiness?all=1", forge.server.trim_end_matches('/'));
    let start = Instant::now();
    loop {
        // Monitoring endpoints admit container loopback, not the Docker
        // bridge address seen on a host-published port. Do not widen that
        // allowlist just to probe readiness.
        let ready = Command::new("docker")
            .args([
                "exec",
                &container,
                "curl",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
                "--output",
                "/dev/null",
                &readiness,
            ])
            .output()
            .unwrap();
        if ready.status.success() {
            break;
        }
        // A failed reconfigure stops the container; waiting out STARTUP
        // would only hide why. CI's diagnostics steps print its log tail.
        let state = Command::new("docker")
            .args(["inspect", "--format", STATE, &container])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&state.stdout);
        assert!(
            stdout.starts_with("running true,"),
            "GitLab container stopped after {:.0}s: {} (inspect {}: {})",
            start.elapsed().as_secs_f64(),
            stdout.trim(),
            state.status,
            String::from_utf8_lossy(&state.stderr).trim()
        );
        assert!(
            start.elapsed() < STARTUP,
            "GitLab did not become ready within {STARTUP:?}: curl status {}, {}",
            ready.status,
            String::from_utf8_lossy(&ready.stderr)
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    eprintln!(
        "GitLab readiness wait: {:.1}s (container started before compilation)",
        start.elapsed().as_secs_f64()
    );
    // Rails generates throwaway credentials at runtime. Only this captured
    // stdout receives tokens; neither docker nor apply inherits a forge secret.
    let script = format!(
        r#"
require 'securerandom'
require 'json'
bot, reader = [['fixture-bot', 'bot@example.org'], [{reader:?}, 'reader@example.org']].map do |username, email|
  user = User.new(username: username, name: username, email: email, password: SecureRandom.hex(24), confirmed_at: Time.now)
  user.skip_confirmation!
  user.assign_personal_namespace(Organizations::Organization.default_organization)
  user.save!
  user
end
root = User.find_by_username!('root')
tokens = [[root, {scopes}], [bot, {scopes}], [reader, {read}]].map do |user, scopes|
  token = user.personal_access_tokens.create!(name: 'apply-fixture', scopes: scopes, expires_at: Date.today + 1)
  raw = SecureRandom.hex(24)
  token.set_token(raw)
  token.save!
  raw
end
puts JSON.generate(tokens)
"#,
        scopes = serde_json::to_string(SCOPES).unwrap(),
        read = serde_json::to_string(READ_SCOPES).unwrap(),
        reader = READER,
    );
    let mut child = Command::new("docker")
        .args(["exec", "-i", &container, "gitlab-rails", "runner", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "GitLab Rails bootstrap failed (output withheld to protect fixture tokens)"
    );
    let [admin, bot, reader]: [String; 3] =
        serde_json::from_slice(&output.stdout).expect("Rails must return tokens as JSON");
    Tokens { admin, bot, reader }
}

fn policy(forge: &GitLab, dir: &Path, name: &str, outputs: &str) -> PathBuf {
    let authority = forge.server.strip_prefix("http://").unwrap();
    let allow = dir.join(format!("{name}.toml"));
    std::fs::write(
        &allow,
        format!(
            r#"
hosts = ["{authority}"]
allow_http = ["{authority}"]
repos = ["{TARGET}"]
bases = ["main"]
max_outputs = 2
max_patch_bytes = 65536
max_patch_files = 10
[gitlab]
push_repo = "{FORK}"
[gitlab.outputs]
{outputs}
"#
        ),
    )
    .unwrap();
    let types: Vec<_> = outputs
        .lines()
        .filter_map(|line| line.split_once(" = ").map(|(name, _)| name))
        .collect();
    let output = Command::new(BIN)
        .args(["policy", "--allow"])
        .arg(allow)
        .args([
            "--repo",
            TARGET,
            "--clone-url",
            &format!("{}/{TARGET}", forge.server),
            "--base",
            "main",
            "--kind",
            "branch",
            "--outputs",
            &types.join(","),
            "--max-outputs",
            "max",
        ])
        .output()
        .unwrap();
    assert_success("policy", &output);
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, output.stdout).unwrap();
    path
}

fn apply(
    forge: &GitLab,
    policy: &Path,
    checked: &Path,
    token: &str,
    number: u64,
    kind: &str,
) -> Output {
    let mut command = Command::new(BIN);
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    command
        .args([
            "apply",
            "--forge",
            "gitlab",
            "--server",
            &forge.server,
            "--repo",
            TARGET,
        ])
        .arg("--policy")
        .arg(policy)
        .arg("--checked")
        .arg(checked)
        .args([
            "--comment-target",
            &number.to_string(),
            "--comment-target-kind",
            kind,
            "--run-url",
            RUN_URL,
            "--push-repo",
            FORK,
        ])
        .env("GITLAB_TOKEN", token)
        .output()
        .unwrap()
}

fn wait_for(forge: &GitLab, token: &str, path: &str, ready: impl Fn(&Value) -> bool) -> Value {
    wait_within(forge, token, path, READY, ready)
}

fn wait_within(
    forge: &GitLab,
    token: &str,
    path: &str,
    bound: Duration,
    ready: impl Fn(&Value) -> bool,
) -> Value {
    let start = Instant::now();
    loop {
        let value = forge.get(token, path);
        if ready(&value) {
            return value;
        }
        assert!(
            start.elapsed() < bound,
            "GitLab fixture did not settle: {path}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

// Keep project identity and duplicates: matching only a count or deduplicated
// iids could hide an extra closing target or a reference to the wrong project.
fn closing_targets(issues: &Value) -> Vec<(u64, u64)> {
    let mut targets: Vec<_> = issues
        .as_array()
        .unwrap()
        .iter()
        .map(|issue| {
            (
                issue["project_id"].as_u64().unwrap(),
                issue["iid"].as_u64().unwrap(),
            )
        })
        .collect();
    targets.sort_unstable();
    targets
}

fn wait_for_closing_targets(
    forge: &GitLab,
    token: &str,
    path: &str,
    expected: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    // GitLab 18.5's NewMergeRequestWorker populates cached_closes_issues
    // asynchronously, after MR creation returns. diff_refs readiness does not
    // imply that this cache is ready. Keep the exact target check and READY bound.
    closing_targets(&wait_for(forge, token, path, |issues| {
        closing_targets(issues) == expected
    }))
}

#[test]
fn closing_targets_are_polled_until_exact_cache_contents_arrive() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let forge = GitLab {
        server: format!("http://{}", listener.local_addr().unwrap()),
        http: ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into(),
    };
    let path = "/projects/2/merge_requests/1/closes_issues?per_page=100";
    let server = std::thread::spawn(move || {
        for issues in [
            json!([]),
            json!([{"project_id":2,"iid":1}]),
            json!([{"project_id":3,"iid":1},{"project_id":2,"iid":2}]),
            json!([{"project_id":2,"iid":1},{"project_id":2,"iid":1}]),
            json!([{"project_id":2,"iid":2},{"project_id":2,"iid":1}]),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = BufReader::new(&mut stream);
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            assert_eq!(line, format!("GET /api/v4{path} HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert_ne!(request.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let body = issues.to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    let expected = [(2, 1), (2, 2)];
    assert_eq!(
        wait_for_closing_targets(&forge, "unused", path, &expected),
        expected
    );
    server.join().unwrap();
}

#[test]
fn closing_target_comparison_preserves_identity_and_duplicates() {
    let expected = vec![(2, 1), (2, 2)];
    for (issues, matches) in [
        (
            json!([{"project_id":2,"iid":2},{"project_id":2,"iid":1}]),
            true,
        ),
        (
            json!([{"project_id":3,"iid":1},{"project_id":2,"iid":2}]),
            false,
        ),
        (
            json!([{"project_id":2,"iid":1},{"project_id":2,"iid":1}]),
            false,
        ),
        (json!([{"project_id":2,"iid":1}]), false),
        (json!([]), false),
    ] {
        assert_eq!(closing_targets(&issues) == expected, matches, "{issues}");
    }
}

#[test]
fn cached_branch_list_is_polled_until_push_appears() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let forge = GitLab {
        server: format!("http://{}", listener.local_addr().unwrap()),
        http: ureq::Agent::config_builder().proxy(None).build().into(),
    };
    let server = std::thread::spawn(move || {
        for names in [vec!["main"], vec!["agent-run", "main"]] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = BufReader::new(&mut stream);
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /api/v4/projects/2/repository/branches "));
            loop {
                line.clear();
                assert_ne!(request.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let body = json!(
                names
                    .iter()
                    .map(|name| json!({"name": name}))
                    .collect::<Vec<_>>()
            )
            .to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    let branches = wait_for(&forge, "unused", "/projects/2/repository/branches", |v| {
        v.as_array().unwrap().len() == 2
    });
    assert_eq!(branches[0]["name"], "agent-run");
    assert_eq!(branches[1]["name"], "main");
    server.join().unwrap();
}

#[test]
fn protected_patch_is_refused_offline() {
    let forge = GitLab {
        server: "http://127.0.0.1:1".into(),
        http: ureq::Agent::new_with_defaults(),
    };
    let dir = tempfile::tempdir().unwrap();
    let publishing = policy(
        &forge,
        dir.path(),
        "publishing",
        "create_pull_request = { max = 1 }\nadd_comment = { max = 1 }",
    );
    let protected = dir.path().join("protected");
    checked(
        &protected,
        &"1".repeat(40),
        "agent-protected",
        ".gitlab-ci.yml",
        "@all\n/close\n",
    );
    let output = apply(&forge, &publishing, &protected, "unused", 1, "issue");
    assert_protected_refusal(&output, "unused");
}

fn assert_protected_refusal(output: &Output, token: &str) {
    // Apply's diagnostics should already redact the credential. Redact again
    // before displaying a bounded excerpt if the refusal changes in CI.
    let stderr: String = String::from_utf8_lossy(&output.stderr)
        .replace(token, "[REDACTED]")
        .chars()
        .take(4096)
        .collect();
    assert_eq!(output.status.code(), Some(1));
    // .gitlab-ci.yml is structurally protected by its .git prefix, before
    // the configurable protected-files check is reached.
    assert!(
        stderr.contains("\".gitlab-ci.yml\": protected path"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
#[ignore = "needs a GitLab CE container; CI's gitlab job runs it"]
fn apply_publishes_to_gitlab() {
    let (forge, tokens) = bootstrap();
    let (admin, token) = (tokens.admin.clone(), tokens.bot.clone());
    let target = forge.post(&admin, "/projects", json!({"name": "target", "visibility": "public", "initialize_with_readme": true, "default_branch": "main"}));
    let id = target["id"].as_u64().unwrap();
    let project = format!("/projects/{id}");
    forge.post(&admin, &format!("{project}/repository/files/inline.txt"), json!({"branch": "main", "content": "before\ncontext\n", "commit_message": "Seed inline fixture"}));
    let issue = forge.post(
        &admin,
        &format!("{project}/issues"),
        json!({"title": "Something to fix"}),
    );
    let iid = issue["iid"].as_u64().unwrap();
    let fork = forge.post(
        &token,
        &format!("{project}/fork"),
        json!({"namespace": "fixture-bot"}),
    );
    let fork_id = fork["id"].as_u64().unwrap();
    wait_for(&forge, &token, &format!("/projects/{fork_id}"), |v| {
        v["import_status"] == "finished"
    });
    let main = forge.get(&token, &format!("{project}/repository/branches/main"));
    let base = main["commit"]["id"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let publishing = policy(
        &forge,
        dir.path(),
        "publishing",
        "create_pull_request = { max = 1 }\nadd_comment = { max = 1 }",
    );
    let mention = "@all\n/close\n";
    let footer = format!("\n\n> Generated by [agentic-job]({RUN_URL})");
    let neutralized = "@\u{200b}all\n\u{200b}/close\n";

    let protected = dir.path().join("protected");
    checked(
        &protected,
        base,
        "agent-protected",
        ".gitlab-ci.yml",
        mention,
    );
    let output = apply(&forge, &publishing, &protected, &token, iid, "issue");
    assert_protected_refusal(&output, &token);
    for path in [
        format!("{project}/issues/{iid}/notes"),
        format!("{project}/merge_requests"),
    ] {
        assert!(forge.get(&token, &path).as_array().unwrap().is_empty());
    }
    for path in [project.clone(), format!("/projects/{fork_id}")] {
        let branches = forge.get(&token, &format!("{path}/repository/branches"));
        let branches = branches.as_array().unwrap();
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0]["name"], "main");
    }

    let accepted = dir.path().join("accepted");
    checked(&accepted, base, "agent-run", "src/x", mention);
    let output = apply(&forge, &publishing, &accepted, &token, iid, "issue");
    assert_success("apply GitLab", &output);
    let urls = String::from_utf8(output.stdout).unwrap();
    assert_eq!(urls.lines().count(), 2);
    let notes = forge.get(&token, &format!("{project}/issues/{iid}/notes"));
    let [note] = notes.as_array().unwrap().as_slice() else {
        panic!("expected one issue note")
    };
    assert_eq!(note["author"]["username"], "fixture-bot");
    assert_eq!(note["body"], format!("Done, {neutralized}.{footer}"));
    assert_eq!(
        forge.get(&token, &format!("{project}/issues/{iid}"))["state"],
        "opened"
    );
    let pulls = forge.get(&token, &format!("{project}/merge_requests"));
    let [pull] = pulls.as_array().unwrap().as_slice() else {
        panic!("expected one MR")
    };
    assert_eq!(pull["source_project_id"], fork_id);
    assert_eq!(pull["target_project_id"], id);
    assert_eq!(pull["author"]["username"], "fixture-bot");
    assert_eq!(pull["source_branch"], "agent-run");
    assert_eq!(pull["target_branch"], "main");
    assert_eq!(pull["title"], "Draft: Fix it");
    assert_eq!(pull["description"], format!("Why, {neutralized}.{footer}"));
    assert!(urls.lines().any(|url| pull["web_url"] == url));
    let branches = forge.get(&token, &format!("{project}/repository/branches"));
    assert_eq!(branches.as_array().unwrap().len(), 1);
    // The refusal check above primes GitLab's 30-second branch-list response
    // cache. A successful push does not invalidate that API cache immediately.
    let branches = wait_for(
        &forge,
        &token,
        &format!("/projects/{fork_id}/repository/branches"),
        |v| v.as_array().unwrap().len() == 2,
    );
    assert_eq!(branches.as_array().unwrap().len(), 2);
    assert_eq!(branches[0]["name"], "agent-run");
    assert_eq!(branches[1]["name"], "main");
    assert_eq!(branches[1]["commit"]["id"], base);
    let diffs = forge.get(
        &token,
        &format!("{project}/merge_requests/{}/diffs", pull["iid"]),
    );
    assert_eq!(diffs.as_array().unwrap().len(), 1);
    assert_eq!(diffs[0]["new_path"], "src/x");

    // Use the same minimum-scope bot PAT for fixture pushes and apply.
    support::git(
        dir.path(),
        "oauth2",
        &token,
        &["clone", &format!("{}/{FORK}.git", forge.server), "checkout"],
    );
    let checkout = dir.path().join("checkout");
    support::git(
        &checkout,
        "oauth2",
        &token,
        &["checkout", "-b", "inline-review", "origin/main"],
    );
    std::fs::write(checkout.join("inline.txt"), "after\ncontext\n").unwrap();
    support::git(
        &checkout,
        "oauth2",
        &token,
        &["commit", "-am", "Change inline fixture"],
    );
    support::git(
        &checkout,
        "oauth2",
        &token,
        &["push", "origin", "inline-review"],
    );
    // Eleven distinct issues make the cap observable in GitLab's own parser:
    // repeating one iid would collapse to one target even with no filtering.
    let mut closing_issues = Vec::new();
    let mut closing_body = String::new();
    for index in 0..11 {
        let issue = forge.post(
            &admin,
            &format!("{project}/issues"),
            json!({"title": format!("Closing cap fixture {index}")}),
        );
        let number = issue["iid"].as_u64().unwrap();
        closing_issues.push((id, number));
        closing_body.push_str(&format!("Closes {TARGET}#{number}\n"));
    }
    closing_issues.sort_unstable();
    // Positive control: the unfiltered description must resolve every issue.
    // This prevents a permission or syntax failure from masquerading as safety.
    let inline = forge.post(&token, &format!("/projects/{fork_id}/merge_requests"), json!({"source_branch": "inline-review", "target_branch": "main", "target_project_id": id, "title": "Inline fixture", "description": closing_body}));
    let number = inline["iid"].as_u64().unwrap();
    let path = format!("{project}/merge_requests/{number}");
    let targets = wait_for_closing_targets(
        &forge,
        &admin,
        &format!("{path}/closes_issues?per_page=100"),
        &closing_issues,
    );
    assert_eq!(targets, closing_issues);
    let inline = wait_for(&forge, &token, &path, |v| {
        v["diff_refs"]["head_sha"].is_string()
    });
    let head = inline["diff_refs"]["head_sha"].as_str().unwrap();
    let publishing = policy(
        &forge,
        dir.path(),
        "inline",
        "create_pull_request_review_comment = { max = 1 }",
    );
    for side in ["RIGHT", "LEFT"] {
        let checked = dir.path().join(side);
        checked_items(
            &checked,
            &[
                json!({"type": "create_pull_request_review_comment", "repo": TARGET,
            "pull_request_number": number, "path": "inline.txt", "line": 1, "side": side, "body": "@all\n/close"}),
            ],
        );
        let report_path = checked.join("report.json");
        let mut report: Value =
            serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        report["inline_target"] = json!({"repo": TARGET, "number": number, "head": head});
        std::fs::write(report_path, report.to_string()).unwrap();
        let output = apply(
            &forge,
            &publishing,
            &checked,
            &token,
            number,
            "pull-request",
        );
        assert_success("apply GitLab inline", &output);
    }
    let discussions = forge.get(&token, &format!("{path}/discussions"));
    let notes: Vec<_> = discussions
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|d| d["notes"].as_array().unwrap())
        .filter(|note| note["position"].is_object())
        .collect();
    assert_eq!(notes.len(), 2);
    for (side, key, absent) in [
        ("RIGHT", "new_line", "old_line"),
        ("LEFT", "old_line", "new_line"),
    ] {
        let note = notes
            .iter()
            .find(|note| note["position"][key] == 1)
            .unwrap_or_else(|| panic!("missing {side} comment"));
        assert!(note["position"][absent].is_null());
        assert_eq!(note["position"]["new_path"], "inline.txt");
        assert_eq!(note["position"]["old_path"], "inline.txt");
        assert_eq!(note["position"]["head_sha"], head);
        assert_eq!(note["author"]["username"], "fixture-bot");
        assert_eq!(note["body"], format!("{}{footer}", neutralized.trim_end()));
    }
    assert_eq!(forge.get(&token, &path)["state"], "opened");

    // Standalone check/apply uses the same GitLab planner and publisher,
    // without Actions metadata, an agent run or ambient forge credentials.
    let standalone = dir.path().join("standalone");
    checked(
        &standalone,
        base,
        "standalone-run",
        "src/standalone",
        mention,
    );
    std::fs::write(
        standalone.join("base.json"),
        json!({"repo":TARGET,"ref":"main","commit":base}).to_string(),
    )
    .unwrap();
    let standalone_policy: Value = serde_json::from_slice(
        &std::fs::read(policy(
            &forge,
            dir.path(),
            "standalone-policy",
            "create_pull_request = { max = 1 }\nadd_comment = { max = 1 }",
        ))
        .unwrap(),
    )
    .unwrap();
    let context = json!({"policy": standalone_policy, "server": forge.server, "item": iid,
        "item_kind": "issue", "run_url": RUN_URL});
    std::fs::write(standalone.join("context.json"), context.to_string()).unwrap();
    let report: Value =
        serde_json::from_slice(&std::fs::read(standalone.join("report.json")).unwrap()).unwrap();
    let input = report["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(standalone.join("outputs.jsonl"), input).unwrap();
    let binary = Path::new(BIN).parent().unwrap().join("safe-outputs");
    for subcommand in ["check", "apply"] {
        let mut command = Command::new(&binary);
        command.current_dir(&standalone).env_clear();
        // git needs PATH on the credentialed apply side, not CI metadata.
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        if subcommand == "apply" {
            command.env("SAFE_OUTPUTS_TOKEN", &token);
        }
        let output = command
            .args([
                subcommand,
                "--forge",
                "gitlab",
                "--context",
                "context.json",
                "--input",
                "outputs.jsonl",
                "--checked",
                "receipt.json",
            ])
            .output()
            .unwrap();
        assert_success(&format!("standalone {subcommand}"), &output);
    }
    let pulls = forge.get(&token, &format!("{project}/merge_requests"));
    let pull = pulls
        .as_array()
        .unwrap()
        .iter()
        .find(|mr| mr["source_branch"] == "standalone-run")
        .expect("standalone Draft MR");
    assert_eq!(pull["source_project_id"], fork_id);
    assert_eq!(pull["target_project_id"], id);
    assert_eq!(pull["title"], "Draft: Fix it");
    assert_eq!(
        pull["description"],
        format!("Why, {neutralized}.\n\n> Generated by [safe-outputs]({RUN_URL})")
    );
    let notes = forge.get(&token, &format!("{project}/issues/{iid}/notes"));
    assert!(notes.as_array().unwrap().iter().any(|note| note["body"]
        == format!("Done, {neutralized}.\n\n> Generated by [safe-outputs]({RUN_URL})")));

    let publishing = policy(
        &forge,
        dir.path(),
        "closing-policy",
        "create_pull_request = { max = 1 }\nadd_comment = { max = 1 }",
    );
    let closing = dir.path().join("closing");
    checked(&closing, base, "closing-run", "src/closing", &closing_body);
    let output = apply(&forge, &publishing, &closing, &token, iid, "issue");
    assert_success("apply GitLab closing cap", &output);
    let pulls = forge.get(&token, &format!("{project}/merge_requests"));
    let pull = pulls
        .as_array()
        .unwrap()
        .iter()
        .find(|mr| mr["source_branch"] == "closing-run")
        .expect("closing-cap Draft MR");
    let targets = wait_for_closing_targets(
        &forge,
        &admin,
        &format!(
            "{project}/merge_requests/{}/closes_issues?per_page=100",
            pull["iid"]
        ),
        &closing_issues[..10],
    );
    assert_eq!(targets, closing_issues[..10]);
    // Read the merge consequence without merging or closing any fixture issue.
    for (_, number) in closing_issues {
        assert_eq!(
            forge.get(&admin, &format!("{project}/issues/{number}"))["state"],
            "opened"
        );
    }
}

/// The tag of the runner the caller test registers: it takes only the
/// jobs of that test's projects.
const RUNNER_TAG: &str = "agentic-job-fixture";
/// The runner's pickup and three shell jobs.
const PIPELINE: Duration = Duration::from_secs(300);
const CALLER: &str = "root/caller";
const PRODUCER: &str = "root/producer";
const TERMINAL: &[&str] = &["success", "failed", "canceled", "skipped"];
/// The deterministic producer's patch, on the commit its job substitutes.
const PRODUCER_PATCH: &str = "From 2222222222222222222222222222222222222222 Mon Sep 17 00:00:00 2001\n\
     X-GH-AW-Base-Commit: BASE_COMMIT\n\
     From: agent <agent@localhost>\n\
     Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
     Subject: [PATCH] Change things\n\
     \n\
     ---\n \
     src/x | 1 +\n\
     \n\
     diff --git a/src/x b/src/x\nnew file mode 100644\nindex 0000000..587be6b\n\
     --- /dev/null\n+++ b/src/x\n@@ -0,0 +1 @@\n+x\n";

/// A shell runner registered on the disposable instance alone, stopped
/// with the test. Its configuration, builds and home are in the test's
/// temporary directory, and its jobs get no variable of the test's
/// environment but PATH.
struct Runner(std::process::Child);

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn runner(forge: &GitLab, admin: &str, dir: &Path) -> Runner {
    let binary = PathBuf::from(
        std::env::var("AGENTIC_JOB_TEST_GITLAB_RUNNER")
            .expect("set AGENTIC_JOB_TEST_GITLAB_RUNNER"),
    );
    let created = forge.post(
        admin,
        "/user/runners",
        json!({"runner_type": "instance_type", "tag_list": [RUNNER_TAG], "run_untagged": false}),
    );
    let token = created["token"].as_str().unwrap();
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    // Shell jobs upload their artifacts with the runner's own binary.
    let path = std::env::join_paths(std::iter::once(binary.parent().unwrap().to_owned()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    let command = |subcommand: &str| {
        let mut command = Command::new(&binary);
        command
            .env_clear()
            .env("PATH", &path)
            .env("HOME", &home)
            .current_dir(dir)
            .args([subcommand, "--config"])
            .arg(dir.join("config.toml"));
        command
    };
    let output = command("register")
        .args([
            "--non-interactive",
            "--url",
            &forge.server,
            "--token",
            token,
            "--executor",
            "shell",
            "--name",
            "fixture",
        ])
        .arg("--builds-dir")
        .arg(dir.join("builds"))
        .arg("--cache-dir")
        .arg(dir.join("cache"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "gitlab-runner register: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr).replace(token, "[REDACTED]")
    );
    let child = command("run")
        .arg("--working-directory")
        .arg(dir)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    Runner(child)
}

/// An HTTPS front on loopback for the plain-HTTP disposable instance, as a
/// caller's record names an HTTPS server, and the path of its authority's
/// certificate, the caller's `AGENTIC_JOB_GITLAB_CA_FILE`.
fn tls_front(server: &str, dir: &Path) -> (String, PathBuf) {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use tokio_rustls::rustls::{ServerConnection, StreamOwned};

    std::fs::create_dir(dir).unwrap();
    let authority = secure_host::proxy::tls::Authority::load_or_create(dir).unwrap();
    let config = authority.server_config("127.0.0.1").unwrap();
    let upstream = server.strip_prefix("http://").unwrap().to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let front = format!("https://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let (config, upstream) = (config.clone(), upstream.clone());
            std::thread::spawn(move || {
                let mut client = StreamOwned::new(ServerConnection::new(config).unwrap(), client);
                // One request a connection, without a body: fetch only reads.
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") {
                    if !matches!(client.read(&mut byte), Ok(1)) {
                        return;
                    }
                    head.push(byte[0]);
                }
                let mut request: String = String::from_utf8_lossy(&head)
                    .lines()
                    .filter(|line| {
                        !line.is_empty() && !line.to_ascii_lowercase().starts_with("connection:")
                    })
                    .map(|line| format!("{line}\r\n"))
                    .collect();
                request.push_str("Connection: close\r\n\r\n");
                let mut response = Vec::new();
                let Ok(mut backend) = TcpStream::connect(&upstream) else {
                    return;
                };
                if backend
                    .write_all(request.as_bytes())
                    .and_then(|()| backend.read_to_end(&mut response))
                    .is_ok()
                {
                    let _ = client.write_all(&response);
                    client.conn.send_close_notify();
                    let _ = client.flush();
                }
            });
        }
    });
    (front, dir.join(secure_host::proxy::tls::CA_CERT))
}

/// A new project NAME of root's with CI and FILES on main, committed
/// without a pipeline. Its maintainers may set pipeline variables, as the
/// caller's dispatch credential must.
fn project(forge: &GitLab, admin: &str, name: &str, ci: &Value, files: &[(&str, &str)]) -> u64 {
    let created = forge.post(
        admin,
        "/projects",
        json!({"name": name, "initialize_with_readme": true, "default_branch": "main"}),
    );
    let id = created["id"].as_u64().unwrap();
    forge.put(
        admin,
        &format!("/projects/{id}"),
        json!({"ci_pipeline_variables_minimum_override_role": "maintainer"}),
    );
    let ci = ci.to_string();
    let actions: Vec<_> = std::iter::once((".gitlab-ci.yml", ci.as_str()))
        .chain(files.iter().copied())
        .map(|(path, content)| json!({"action": "create", "file_path": path, "content": content}))
        .collect();
    forge.post(
        admin,
        &format!("/projects/{id}/repository/commits"),
        json!({"branch": "main", "commit_message": "Add fixture CI [ci skip]", "actions": actions}),
    );
    id
}

/// The documented caller path on a real pipeline: a deterministic producer
/// job's archive, fetched by `external-fetch --forge gitlab` with a
/// read-only token and checked under the receipt's policy; then refused
/// once that archive is gone. No detection, release or publication.
#[test]
#[ignore = "needs a GitLab CE container and gitlab-runner; CI's gitlab job runs it"]
fn caller_fetches_and_checks_a_producer_artifact() {
    let (forge, tokens) = bootstrap();
    let admin = tokens.admin.as_str();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::create_dir(dir.join("runner")).unwrap();
    let _runner = runner(&forge, admin, &dir.join("runner"));
    let (front, ca) = tls_front(&forge.server, &dir.join("authority"));
    let job = |script: &[&str], needs: &[&str]| json!({"tags": [RUNNER_TAG], "needs": needs, "script": script});
    let caller = project(
        &forge,
        admin,
        "caller",
        &json!({"dispatch": job(&["true"], &[])}),
        &[],
    );
    // The guide's deterministic producer: its branch and patch are named
    // for its own pipeline, and its archive holds flat hand-back files.
    let mut agent = job(
        &[
            r#"sed "s/BASE_COMMIT/$CI_COMMIT_SHA/" fixture.patch > "aw-agent-run-$CI_PIPELINE_ID.patch""#,
            r#"printf '{"type":"create_pull_request","title":"Change","body":"Why.","branch":"agent-run-%s"}\n' "$CI_PIPELINE_ID" > outputs.jsonl"#,
            r#"printf '{"repo":"%s","ref":"%s","commit":"%s"}\n' "$CI_PROJECT_PATH" "$CI_COMMIT_REF_NAME" "$CI_COMMIT_SHA" > base.json"#,
        ],
        &[],
    );
    agent["artifacts"] = json!({"paths": ["outputs.jsonl", "base.json", "aw-agent-run-*.patch"]});
    let producer = project(
        &forge,
        admin,
        "producer",
        &json!({"agent": agent, "check": job(&["true"], &["agent"]), "detect": job(&["true"], &["check"])}),
        &[("fixture.patch", PRODUCER_PATCH)],
    );
    let user = forge.get(admin, "/user")["id"].as_u64().unwrap();
    // Root sets up and deletes; the reader holds only the roles the guide
    // names, so a permission they lack fails the fetch below.
    let reader = forge.get(admin, &format!("/users?username={READER}"))[0]["id"]
        .as_u64()
        .unwrap();
    for (project, access_level) in [(caller, REPORTER), (producer, MAINTAINER)] {
        forge.post(
            admin,
            &format!("/projects/{project}/members"),
            json!({"user_id": reader, "access_level": access_level}),
        );
    }

    // The caller pipeline's dispatch job, whose record the test writes.
    let created = forge.post(
        admin,
        &format!("/projects/{caller}/pipeline"),
        json!({"ref": "main"}),
    );
    let caller_pipeline = created["id"].as_u64().unwrap();
    let jobs = wait_for(
        &forge,
        admin,
        &format!("/projects/{caller}/pipelines/{caller_pipeline}/jobs"),
        |jobs| !jobs.as_array().unwrap().is_empty(),
    );
    let dispatch = jobs[0]["id"].as_u64().unwrap();
    // The producer runs no agentic-job; the pins are the record's alone.
    let variables = json!({"AGENTIC_JOB_RELEASE": "v0.6.13", "AGENTIC_JOB_SHA256": "4".repeat(64)});
    let dispatched_at = chrono::Utc::now();
    let created = forge.post(
        admin,
        &format!("/projects/{producer}/pipeline"),
        json!({"ref": "main", "variables": variables.as_object().unwrap().iter()
            .map(|(key, value)| json!({"key": key, "value": value})).collect::<Vec<_>>()}),
    );
    let pipeline = created["id"].as_u64().unwrap();
    let commit = created["sha"].as_str().unwrap().to_owned();
    let path = format!("/projects/{producer}/pipelines/{pipeline}");
    let done = wait_within(&forge, admin, &path, PIPELINE, |pipeline| {
        TERMINAL.contains(&pipeline["status"].as_str().unwrap())
    });
    if done["status"] != "success" {
        // The instance is deleted with the job: name what failed first,
        // and the jobs if they can still be read.
        let jobs = forge
            .try_call(
                admin,
                "GET",
                &format!("{path}/jobs?include_retried=true"),
                None,
            )
            .and_then(|jobs| {
                let jobs = jobs.as_array().ok_or("jobs: not a list")?;
                Ok(jobs
                    .iter()
                    .map(|job| {
                        format!(
                            "{} {} {}",
                            job["name"], job["status"], job["failure_reason"]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "))
            })
            .unwrap_or_else(|error| format!("jobs unavailable ({error})"));
        panic!("producer pipeline {pipeline} {}: {jobs}", done["status"]);
    }
    let record = json!({
        "forge": "gitlab", "server": front,
        "caller_project": CALLER, "caller_project_id": caller,
        "caller_pipeline_id": caller_pipeline, "caller_job_id": dispatch,
        "profile_commit": "1".repeat(40), "kind": "implement", "target_repository": PRODUCER,
        "target_branch": "main", "base_commit": commit, "item": 1,
        "project": PRODUCER, "project_id": producer, "reference": "main", "commit": commit,
        "ci_config_path": "", "pipeline_id": pipeline, "user_id": user, "variables": variables,
        "agentic_job": "5".repeat(40), "agent_job": "agent", "check_job": "check", "detect_job": "detect",
        "dispatched_at": dispatched_at, "deadline": dispatched_at + chrono::Duration::minutes(30)
    });
    std::fs::write(dir.join("record.json"), record.to_string()).unwrap();

    // A later job of the caller pipeline, on its own instance's HTTPS.
    let in_caller = || {
        let mut command = Command::new(BIN);
        for name in PROXY_VARS {
            command.env_remove(name);
        }
        command
            .current_dir(dir)
            .env_remove("GITHUB_REPOSITORY")
            .env_remove("GITHUB_RUN_ID")
            .env_remove("GITHUB_RUN_ATTEMPT")
            .env_remove("GITLAB_TOKEN")
            .env_remove("GITLAB_READ_TOKEN")
            .env("CI_SERVER_URL", &front)
            .env("CI_PROJECT_ID", caller.to_string())
            .env("CI_PIPELINE_ID", caller_pipeline.to_string())
            .env("AGENTIC_JOB_GITLAB_CA_FILE", &ca);
        command
    };
    let fetch = |name: &str| {
        in_caller()
            .env("GITLAB_READ_TOKEN", &tokens.reader)
            .args([
                "external-fetch",
                "--forge",
                "gitlab",
                "--record",
                "record.json",
            ])
            .args(["--archive", &format!("{name}.zip"), "--outputs", name])
            .args(["--receipt", &format!("{name}.json")])
            .output()
            .unwrap()
    };
    let output = fetch("raw");
    assert_success("external-fetch", &output);
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(dir.join("raw.json")).unwrap()).unwrap();
    let jobs = forge.get(admin, &format!("{path}/jobs"));
    let agent = jobs
        .as_array()
        .unwrap()
        .iter()
        .find(|job| job["name"] == "agent")
        .unwrap();
    let agent_id = agent["id"].as_u64().unwrap();
    assert_eq!(receipt["agent_job_id"], agent_id);
    assert_eq!(receipt["raw"]["size"], agent["artifacts_file"]["size"]);
    let patch = format!("aw-agent-run-{pipeline}.patch");
    let files: Vec<_> = receipt["files"].as_object().unwrap().keys().collect();
    assert_eq!(files, [&patch, "base.json", "outputs.jsonl"]);
    assert_eq!(
        std::fs::read_to_string(dir.join("raw").join(&patch)).unwrap(),
        PRODUCER_PATCH.replace("BASE_COMMIT", &commit)
    );

    // Check what was fetched under the receipt's policy, as the guide's
    // check job does.
    let authority = front.strip_prefix("https://").unwrap();
    std::fs::write(
        dir.join("bounds.toml"),
        format!(
            "hosts = [\"{authority}\"]\nrepos = [\"{PRODUCER}\"]\nbases = [\"main\"]\n\
             max_outputs = 1\nmax_patch_bytes = 65536\nmax_patch_files = 10\n\
             [gitlab]\npush_repo = \"fixture-bot/producer\"\n\
             [gitlab.outputs]\ncreate_pull_request = {{ max = 1 }}\n"
        ),
    )
    .unwrap();
    let output = in_caller()
        .args(["policy", "--allow", "bounds.toml", "--repo", PRODUCER])
        .args(["--clone-url", &format!("{front}/{PRODUCER}")])
        .args(["--base", "main", "--kind", "branch"])
        .args(["--outputs", "create_pull_request", "--max-outputs", "1"])
        .args(["--external-receipt", "raw.json", "--output-repo", PRODUCER])
        .output()
        .unwrap();
    assert_success("policy", &output);
    std::fs::write(dir.join("policy.json"), &output.stdout).unwrap();
    let output = in_caller()
        .args(["collect", "--policy", "policy.json", "--outputs", "raw"])
        .args(["--collected", "collected.json"])
        .output()
        .unwrap();
    assert_success("collect", &output);
    std::fs::create_dir(dir.join("checked")).unwrap();
    let output = in_caller()
        .args(["check", "--policy", "policy.json", "--outputs", "raw"])
        .args([
            "--collected",
            "collected.json",
            "--report",
            "checked/report.json",
        ])
        .args(["--stage", "checked"])
        .output()
        .unwrap();
    assert_success("check", &output);
    let report: Value =
        serde_json::from_slice(&std::fs::read(dir.join("checked/report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        report["items"][0]["branch"],
        format!("agent-run-{pipeline}")
    );
    assert_eq!(
        std::fs::read(dir.join("checked").join(&patch)).unwrap(),
        std::fs::read(dir.join("raw").join(&patch)).unwrap()
    );

    // Once the archive is gone, fetch refuses and writes no receipt.
    let job = format!("/projects/{producer}/jobs/{agent_id}");
    forge.delete(admin, &format!("{job}/artifacts"));
    wait_for(&forge, admin, &job, |job| job["artifacts_file"].is_null());
    let output = fetch("gone");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("agent job has no archive"), "{stderr}");
    assert!(!dir.join("gone.json").exists());
}
