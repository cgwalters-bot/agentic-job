//! The bounds' `[provenance] footer` from end to end: bounds compiled by
//! `policy`, requests held by `collect` and `check`, and what a loopback
//! forge receives from `publish` on GitHub and `apply` on Forgejo. With
//! the key set, every published body ends with it or check refuses the
//! request; without it, the default line.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

#[path = "support/loopback.rs"]
mod loopback;

use loopback::{Forge, PROXY_VARS, publish, publish_command, publish_command_at};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

const REPO: &str = "example/repo";

/// The footer as a caller's bounds spell it.
const FOOTER: &str =
    "> Written by an LLM operated by Example Org on [this run]({run_url}); not yet reviewed.";

fn assert_success(what: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{what}: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A run's scratch: bounds with FOOTER, if any, for FORGE at SERVER,
/// compiled into its policy.
struct Run {
    dir: tempfile::TempDir,
    workflow: &'static str,
}

impl Run {
    fn new(forge: &str, server: &str, footer: Option<&str>) -> Self {
        Self::with_drafts(forge, server, footer, false)
    }

    fn with_drafts(forge: &str, server: &str, footer: Option<&str>, drafts: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let authority = server.split_once("://").unwrap().1;
        let allow_http = if server.starts_with("http://") {
            format!("allow_http = ['{authority}']\n")
        } else {
            String::new()
        };
        let native = if drafts {
            "native_handlers = ['add_comment', 'close_pull_request', 'create_pull_request']\n"
        } else if forge == "github" {
            "native_handlers = ['add_comment', 'close_pull_request']\n"
        } else {
            ""
        };
        let check_run = if forge == "github" {
            "create_check_run = { max = 1, name = 'verdict' }\nclose_pull_request = { max = 1 }\n"
        } else {
            ""
        };
        let provenance = footer
            .map(|footer| format!("[provenance]\nfooter = {}\n", toml::Value::from(footer)))
            .unwrap_or_default();
        let draft_bounds = if drafts {
            "create_pull_request = { max = 1 }\n[github.test_evidence]\n"
        } else {
            ""
        };
        let bounds = format!(
            "hosts = ['{authority}']\n{allow_http}repos = ['{REPO}']\nbases = ['main']\n\
             max_outputs = 2\nmax_patch_bytes = 4096\nmax_patch_files = 2\n{native}\
             {provenance}[{forge}.outputs]\nadd_comment = {{ max = 1 }}\n{check_run}{draft_bounds}"
        );
        let run = Self {
            dir,
            workflow: "agentic-job",
        };
        std::fs::write(run.path("bounds.toml"), bounds).unwrap();
        let output = Command::new(BIN)
            .args(["policy", "--allow"])
            .arg(run.path("bounds.toml"))
            .args(["--repo", REPO])
            .args(["--clone-url", &format!("{server}/{REPO}")])
            .args([
                "--base",
                "main",
                "--kind",
                if drafts { "branch" } else { "analysis" },
            ])
            .args([
                "--outputs",
                if drafts { "create_pull_request" } else { "all" },
                "--max-outputs",
                "max",
            ])
            .output()
            .unwrap();
        assert_success("agentic-job policy", &output);
        std::fs::write(run.path("policy.json"), output.stdout).unwrap();
        run
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Collects and checks ITEMS as the check job does, leaving check's
    /// upload in `checked`, and returns its report.
    fn check(&self, items: &[Value]) -> Value {
        self.check_with_state(items, false)
    }

    fn check_with_state(&self, items: &[Value], stopped: bool) -> Value {
        self.check_with_files(items, stopped, &[], &[])
    }

    fn check_with_files(
        &self,
        items: &[Value],
        stopped: bool,
        files: &[(&str, &str)],
        args: &[&str],
    ) -> Value {
        let out = self.path("out");
        let checked = self.path("checked");
        for dir in [&out, &checked] {
            let _ = std::fs::remove_dir_all(dir);
            std::fs::create_dir(dir).unwrap();
        }
        let lines: Vec<String> = items.iter().map(Value::to_string).collect();
        std::fs::write(out.join("outputs.jsonl"), lines.join("\n")).unwrap();
        for (name, contents) in files {
            std::fs::write(out.join(name), contents).unwrap();
        }
        let output = Command::new(BIN)
            .args(["collect", "--policy"])
            .arg(self.path("policy.json"))
            .arg("--outputs")
            .arg(&out)
            .arg("--collected")
            .arg(self.path("collected.json"))
            .output()
            .unwrap();
        assert_success("agentic-job collect", &output);
        let report = checked.join("report.json");
        let output = Command::new(BIN)
            .args(["check", "--policy"])
            .arg(self.path("policy.json"))
            .arg("--outputs")
            .arg(&out)
            .arg("--collected")
            .arg(self.path("collected.json"))
            .arg("--report")
            .arg(&report)
            .args(stopped.then_some("--stopped"))
            .arg("--stage")
            .arg(&checked)
            .args(args)
            .env("GITHUB_WORKFLOW", self.workflow)
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
        assert_eq!(
            output.status.success(),
            report["ok"] == true,
            "{output:?} {report}"
        );
        report
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.org",
        ])
        .args(args)
        .output()
        .unwrap();
    assert_success("git fixture", &output);
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn native_pull_request_reserves_the_checked_draft_additions() {
    let run = Run::with_drafts("github", "https://github.com", Some(FOOTER), true);
    let source = run.path("source");
    std::fs::create_dir(&source).unwrap();
    git(&source, &["init", "-b", "main"]);
    git(&source, &["commit", "--allow-empty", "-m", "Base"]);
    let base = git(&source, &["rev-parse", "HEAD"]);
    let base = base.trim();
    std::fs::write(source.join("new.txt"), "new\n").unwrap();
    git(&source, &["add", "new.txt"]);
    let tree = git(&source, &["write-tree"]);
    let tree = tree.trim();
    git(&source, &["commit", "-m", "Add a file"]);
    let patch = git(&source, &["format-patch", "-1", "--stdout"]);
    let (first, rest) = patch.split_once('\n').unwrap();
    let patch = format!("{first}\nX-GH-AW-Base-Commit: {base}\n{rest}");
    let metadata = json!({"repo": REPO, "ref": "main", "commit": base}).to_string();
    let remote = run.path("example/repo.git");
    std::fs::create_dir(run.path("example")).unwrap();
    git(&source, &["clone", "--bare", ".", remote.to_str().unwrap()]);
    git(&remote, &["update-ref", "refs/heads/main", base]);
    let git_server = format!("file://{}", run.dir.path().display());

    let log = "test-evidence-1.log";
    let manifest = json!({
        "schema": "agentic-job/test-evidence/v1", "base": base, "head": base, "tree": tree,
        "image": "example/image", "test": "unit", "command": "cargo test", "profile": "small",
        "resources": {"cpus": 2, "memory_mib": 4096, "disk_gib": 10}, "planned_attempts": 1,
        "attempts": [{"attempt": 1, "outcome": "pass", "duration_s": 1, "log": log}]
    })
    .to_string();
    // Match the generic provenance reserve so that the remaining boundary
    // is determined only by these drafts' additions.
    let repo = format!("{}o/{}", "o-".repeat(19), "-".repeat(100));
    let id = "9".repeat(20);
    let url = format!("https://github.com/{repo}/actions/runs/{id}");
    let handlers = json!({"create_pull_request": {"max": 1, "target-repo": REPO,
        "head-repo": REPO, "allowed_repos": [REPO], "base_branch": "main", "draft": true,
        "signed_commits": false, "fallback_as_issue": false, "preserve_branch_name": true,
        "auto_close_issue": false, "protected_files_policy": "blocked"}});

    for (has_evidence, issue_repo, existing) in [
        (false, None, ""),
        (true, Some("example/tracker"), ""),
        (false, Some(REPO), "\n\nCloses #17"),
    ] {
        let mut files = vec![
            ("base.json", metadata.as_str()),
            ("aw-agent-run-7.patch", patch.as_str()),
        ];
        if has_evidence {
            files.extend([("test-evidence.json", manifest.as_str()), (log, "ok\n")]);
        }
        let mut args = vec!["--draft-run-url", &url];
        if let Some(repo) = issue_repo {
            args.extend([
                "--draft-issue",
                "17",
                "--draft-issue-repo",
                repo,
                "--draft-output-repo",
                REPO,
            ]);
        }
        let original = "🦀".repeat(if has_evidence { 30_500 } else { 31_250 });
        let check = |body: &str| {
            let item = json!({"type": "create_pull_request", "title": "Add a file",
                "branch": "agent-run-7", "body": format!("{body}{existing}")});
            run.check_with_files(&[item], false, &files, &args)
        };
        let send = |report: &Value| {
            assert_eq!(report["errors"], json!([]), "{}", report["errors"]);
            assert_eq!(report["test_evidence"].is_object(), has_evidence);
            assert_eq!(report["test_evidence_missing"] == true, !has_evidence);
            let accepted = run.path("accepted.json");
            std::fs::write(&accepted, json!({"items": report["items"]}).to_string()).unwrap();
            if let Some(repo) = issue_repo {
                let output = Command::new(BIN)
                    .args(["link-issue", "--file"])
                    .arg(&accepted)
                    .args(["--item-repo", repo, "--output-repo", REPO, "--issue", "17"])
                    .output()
                    .unwrap();
                assert_success("link-issue", &output);
            }
            let output = Command::new(BIN)
                .args(["test-evidence", "--file"])
                .arg(&accepted)
                .arg("--report")
                .arg(run.path("checked/report.json"))
                .args(["--tree", tree, "--run-url", &url])
                .output()
                .unwrap();
            assert_success("test-evidence", &output);
            let accepted: Value =
                serde_json::from_slice(&std::fs::read(accepted).unwrap()).unwrap();
            let mut items = accepted["items"].as_array().unwrap().clone();
            assert_eq!(
                items[0]["body"].as_str().unwrap().matches("#17").count(),
                usize::from(issue_repo.is_some())
            );
            items[0]["body"] = json!(format!(
                "{}\n\nagentic-job-applied: {id}/0/0123456789abcdef",
                items[0]["body"].as_str().unwrap()
            ));
            let forge = Forge::new(github_answer);
            git(&remote, &["update-ref", "-d", "refs/heads/agent-run-7"]);
            let output = publish_command_at(
                BIN,
                run.dir.path(),
                REPO,
                &forge,
                &items,
                &handlers,
                &git_server,
            )
            .env("GITHUB_REPOSITORY", &repo)
            .env("GITHUB_REPOSITORY_ID", &id)
            .env("GITHUB_RUN_ID", &id)
            .env("GITHUB_RUN_ATTEMPT", &id)
            .env("GH_AW_JOB_CHECK_RUN_ID", &id)
            .env("GH_AW_WORKFLOW_NAME", "w".repeat(100))
            .output()
            .unwrap();
            assert_success("publish draft", &output);
            let seen = forge.seen.lock().unwrap();
            let draft = seen
                .iter()
                .find(|r| r.method == "POST" && r.path == "/repos/example/repo/pulls")
                .unwrap();
            assert_eq!(draft.body["draft"], true);
            draft.body["body"].as_str().unwrap().to_owned()
        };
        let sent = send(&check(&original));
        assert!(sent.starts_with(&original));
        let exact = original + &"é".repeat(65_536 - sent.encode_utf16().count());
        let sent = send(&check(&exact));
        assert!(sent.starts_with(&exact));
        assert_eq!(sent.encode_utf16().count(), 65_536);
        let refused = check(&(exact + "é"));
        assert_eq!(refused["ok"], false);
        assert!(
            refused["errors"]
                .to_string()
                .contains("after draft preparation"),
            "{}",
            refused["errors"]
        );
    }
}

/// GitHub's API as `publish` needs it for a comment on issue 7.
fn github_answer(method: &str, path: &str) -> (u16, Value) {
    match (method, path) {
        ("GET", "/repos/example/repo/pulls/7") => (200, json!({"number": 7, "state": "open"})),
        ("PATCH", "/repos/example/repo/pulls/7") => (200, json!({"number": 7, "state": "closed"})),
        ("GET", "/repos/example/repo/issues/7") => (
            200,
            json!({"number": 7, "user": {"login": "someone", "type": "User"}}),
        ),
        ("POST", "/repos/example/repo/issues/7/comments") => (
            201,
            json!({"id": 1, "node_id": "IC_1",
                "html_url": "https://github.com/example/repo/issues/7#issuecomment-1"}),
        ),
        ("POST", "/repos/example/repo/pulls") => (
            201,
            json!({"id": 7, "number": 7, "node_id": "PR_7", "html_url": "https://github.com/example/repo/pull/7"}),
        ),
        ("GET", _) => (200, json!([])),
        _ => (404, json!({"message": "Not Found"})),
    }
}

/// What check makes of requests with the footer configured on GitHub:
/// text gh-aw's handler would publish is refused naming the output; a
/// comment routed here passes, as does one within the applicable reserve.
#[test]
fn check_refuses_what_could_not_carry_the_footer() {
    let check_run = json!({"type": "create_check_run", "name": "verdict", "conclusion": "neutral",
        "title": "Verdict", "summary": "Looked.", "pull_request_number": 7});
    let run = Run::new("github", "https://github.com", Some(FOOTER));
    let report = run.check(std::slice::from_ref(&check_run));
    let want = "a create_check_run with a summary, which native_handlers leaves to gh-aw's handler";
    let errors = report["errors"].as_array().unwrap();
    assert!(
        errors
            .iter()
            .any(|error| error.as_str().unwrap().contains(want)),
        "{report}"
    );

    let short = json!({"type": "add_comment", "body": "Done."});
    let long = json!({"type": "add_comment", "body": "x".repeat(63_000)});
    for footer in [Some(FOOTER), None] {
        let run = Run::new("github", "https://github.com", footer);
        for comment in [&short, &long] {
            let report = run.check(std::slice::from_ref(comment));
            assert_eq!(report["errors"], json!([]), "{footer:?}: {report}");
        }
    }
}

#[test]
fn native_footer_fits_on_long_published_comments_and_closures() {
    let run = Run::new("github", "https://github.com", Some(FOOTER));
    // Maximize the run URL and its JSON escapes independently of the check's reserve.
    let repo = format!("{}o/{}", "o-".repeat(19), "-".repeat(100));
    let id = "9".repeat(20);
    let url = format!("https://github.com/{repo}/actions/runs/{id}");
    for (kind, units) in [("close_pull_request", 64_700), ("add_comment", 63_000)] {
        let body = "🦀".repeat(units / 2);
        let mut item = json!({"type": kind, "body": body});
        if kind == "close_pull_request" {
            item["pull_request_number"] = json!(7);
            item["repo"] = json!(REPO);
        }
        let stopped = run.check_with_state(std::slice::from_ref(&item), true);
        assert_eq!(
            stopped["ok"],
            kind == "close_pull_request",
            "{kind}: {}",
            stopped["errors"]
        );
        let report = run.check(std::slice::from_ref(&item));
        assert_eq!(report["errors"], json!([]), "{kind}: {}", report["errors"]);
        let target = if kind == "close_pull_request" {
            "*"
        } else {
            "7"
        };
        let handlers = json!({kind: {"max": 1, "target-repo": REPO, "target": target}});
        let send = |report: &Value| {
            let mut accepted = report["items"].as_array().unwrap().clone();
            let forge = Forge::new(github_answer);
            // Apply's guard stamps the accepted request before publish.
            accepted[0]["body"] = json!(format!(
                "{}\n\nagentic-job-applied: {id}/0/0123456789abcdef",
                accepted[0]["body"].as_str().unwrap()
            ));
            let output = publish_command(BIN, run.dir.path(), REPO, &forge, &accepted, &handlers)
                .env("GITHUB_REPOSITORY", &repo)
                .env("GITHUB_REPOSITORY_ID", &id)
                .env("GITHUB_RUN_ID", &id)
                .env("GITHUB_RUN_ATTEMPT", &id)
                .env("GH_AW_JOB_CHECK_RUN_ID", &id)
                .env("GH_AW_WORKFLOW_NAME", "w".repeat(100))
                .output()
                .unwrap();
            assert_success("agentic-job publish", &output);
            if kind == "close_pull_request" {
                assert!(forge.seen.lock().unwrap().iter().any(|request| {
                    request.method == "PATCH" && request.body["state"] == "closed"
                }));
            }
            let comments = forge.comments();
            let [sent] = comments.as_slice() else {
                panic!("{kind}: {:?}", forge.seen.lock().unwrap());
            };
            sent.clone()
        };
        let sent = send(&report);
        assert!(sent.starts_with(&body), "{kind}: body was truncated");
        assert!(sent.contains(&FOOTER.replace("{run_url}", &url)));
        assert!(sent.contains("<!-- agentic-job-applied: "));
        let sent_units = sent.encode_utf16().count();
        assert!(
            sent_units <= 65_536,
            "{kind}: sent {sent_units} UTF-16 units"
        );
        // Use the actual trailer on the wire, not the budget under test.
        let exact = format!("{body}{}", "é".repeat(65_536 - sent_units));
        for (tail, ok) in [("", true), ("é", false)] {
            item["body"] = json!(format!("{exact}{tail}"));
            let report = run.check(std::slice::from_ref(&item));
            assert_eq!(report["ok"], ok, "{kind}: {}", report["errors"]);
            if ok {
                assert_eq!(send(&report).encode_utf16().count(), 65_536);
            }
        }
        if kind == "add_comment" {
            let units = exact.encode_utf16().count();
            // Publish wraps the mention and escapes the delimiter again.
            // Collection has already added one backslash to the delimiter.
            for (tail, collection_growth) in [(" @someone", 0), (" <%= example", 1)] {
                item["body"] = json!(format!(
                    "{}{tail}",
                    "é".repeat(units - tail.len() - collection_growth)
                ));
                let report = run.check(std::slice::from_ref(&item));
                assert_eq!(report["ok"], false, "{tail}: {}", report["errors"]);
                assert!(
                    report["errors"]
                        .to_string()
                        .contains("configured provenance footer")
                );
            }
            let tail = " <%= example";
            item["body"] = json!(format!("{}{tail}", "é".repeat(units - tail.len() - 2)));
            let report = run.check(&[item]);
            assert_eq!(report["ok"], true, "{}", report["errors"]);
            let sent = send(&report);
            assert!(sent.contains(r"\\<%= example"));
            assert_eq!(sent.encode_utf16().count(), 65_536);
        }
    }
}

#[test]
fn check_counts_links_in_the_configured_footer_and_markers() {
    let template = format!("> {}", "{run_url} ".repeat(42).trim_end());
    let mut run = Run::new("github", "https://github.com", Some(&template));
    run.workflow = "Review https://github.com/example/repo";
    for (links, ok) in [(5, true), (6, false), (10, false)] {
        let body = "https://github.com/example/repo\n".repeat(links);
        let report = run.check(&[json!({"type": "add_comment", "body": body})]);
        assert_eq!(report["ok"], ok, "{}", report["errors"]);
        if ok {
            let forge = Forge::new(github_answer);
            let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
            let output = publish_command(
                BIN,
                run.dir.path(),
                REPO,
                &forge,
                report["items"].as_array().unwrap(),
                &handlers,
            )
            .env("GH_AW_WORKFLOW_NAME", run.workflow)
            .output()
            .unwrap();
            assert_success("agentic-job publish", &output);
            assert_eq!(forge.comments()[0].matches("https://").count(), 50);
        } else {
            assert!(report["errors"].to_string().contains("E008"));
        }
    }
}

/// What GitHub receives from `publish`: the comment ends with the footer,
/// the run's link in it, and gh-aw's marker after; without the key,
/// gh-aw's line.
#[test]
fn github_comments_end_with_the_footer() {
    let run_url = "https://github.com/example/repo/actions/runs/4242";
    let comment = json!({"type": "add_comment", "body": "Done."});
    for footer in [Some(FOOTER), None] {
        let run = Run::new("github", "https://github.com", footer);
        let report = run.check(std::slice::from_ref(&comment));
        assert_eq!(report["errors"], json!([]), "{report}");
        let forge = Forge::new(github_answer);
        let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
        let output = publish(
            BIN,
            run.dir.path(),
            REPO,
            &forge,
            std::slice::from_ref(&comment),
            &handlers,
        );
        assert_success("agentic-job publish", &output);
        let comments = forge.comments();
        let [body] = &comments[..] else {
            panic!("{:?}", forge.seen.lock().unwrap())
        };
        let visible = body.split("\n\n<!--").next().unwrap();
        match footer {
            Some(footer) => {
                let line = footer.replace("{run_url}", run_url);
                assert_eq!(visible, format!("Done.\n\n{line}"), "{body}");
            }
            None => assert!(
                visible.starts_with(&format!("Done.\n\n> Generated by [agentic-job]({run_url})")),
                "{body}"
            ),
        }
        assert!(body.contains("<!-- gh-aw-agentic-workflow: "), "{body}");
    }
}

/// Forgejo's API as `apply` needs it for a comment on issue 1.
fn forgejo_answer(method: &str, path: &str) -> (u16, Value) {
    match (method, path) {
        ("POST", "/api/v1/repos/example/repo/issues/1/comments") => (
            201,
            json!({"id": 1, "html_url": "http://forge.invalid/example/repo/issues/1#issuecomment-1"}),
        ),
        ("GET", "/api/v1/repos/example/repo/issues/1") => (
            200,
            json!({"number": 1, "state": "open", "user": {"login": "someone"}}),
        ),
        ("GET", _) => (200, json!([])),
        _ => (404, json!({"message": "Not Found"})),
    }
}

/// What Forgejo receives from `apply`: the comment ends with the footer
/// before apply's marker; without the key, the default line.
#[test]
fn forgejo_comments_end_with_the_footer() {
    const RUN_URL: &str = "https://ci.example.org/runs/7";
    let comment = json!({"type": "add_comment", "body": "Done."});
    for footer in [Some(FOOTER), None] {
        let forge = Forge::new(forgejo_answer);
        let run = Run::new("forgejo", &forge.url, footer);
        let report = run.check(std::slice::from_ref(&comment));
        assert_eq!(report["errors"], json!([]), "{report}");
        let mut command = Command::new(BIN);
        for name in PROXY_VARS {
            command.env_remove(name);
        }
        let output = command
            .args(["apply", "--forge", "forgejo", "--server", &forge.url])
            .args(["--repo", REPO])
            .arg("--policy")
            .arg(run.path("policy.json"))
            .arg("--checked")
            .arg(run.path("checked"))
            .args(["--comment-target", "1", "--run-url", RUN_URL])
            .env("FORGEJO_TOKEN", "not-a-token")
            .output()
            .unwrap();
        assert_success("agentic-job apply", &output);
        let comments = forge.comments();
        let [body] = &comments[..] else {
            panic!("{:?}", forge.seen.lock().unwrap())
        };
        let line = footer.map_or_else(
            || format!("> Generated by [agentic-job]({RUN_URL})"),
            |footer| footer.replace("{run_url}", RUN_URL),
        );
        assert!(body.starts_with(&format!("Done.\n\n{line}")), "{body}");
    }
}
