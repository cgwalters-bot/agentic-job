//! The bounds' `[provenance] footer` from end to end: bounds compiled by
//! `policy`, requests held by `collect` and `check`, and what a loopback
//! forge receives from `publish` on GitHub and `apply` on Forgejo. With
//! the key set, every published body ends with it or check refuses the
//! request; without it, the default line.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

const REPO: &str = "example/repo";

/// The footer as a caller's bounds spell it.
const FOOTER: &str =
    "> Written by an LLM operated by Example Org on [this run]({run_url}); not yet reviewed.";

/// The variables proxying requests to the loopback forge elsewhere.
const PROXY_VARS: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

/// One request as the loopback forge saw it.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: Value,
}

/// A forge on loopback that answers each request with ANSWER's status
/// and JSON, and records it.
struct Forge {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Forge {
    fn new(answer: fn(&str, &str) -> (u16, Value)) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let path = parts.next().unwrap_or_default().to_owned();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let route = path.split('?').next().unwrap();
                let (status, answer) = answer(&method, route);
                record.lock().unwrap().push(Seen { method, path, body });
                let answer = answer.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        Self { url, seen }
    }

    /// The bodies of the comments posted, in order.
    fn comments(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.method == "POST" && seen.path.ends_with("/comments"))
            .map(|seen| seen.body["body"].as_str().unwrap().to_owned())
            .collect()
    }
}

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
}

impl Run {
    fn new(forge: &str, server: &str, footer: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let authority = server.split_once("://").unwrap().1;
        let allow_http = if server.starts_with("http://") {
            format!("allow_http = ['{authority}']\n")
        } else {
            String::new()
        };
        let native = if forge == "github" {
            "native_handlers = ['add_comment']\n"
        } else {
            ""
        };
        let check_run = if forge == "github" {
            "create_check_run = { max = 1, name = 'verdict' }\n"
        } else {
            ""
        };
        let provenance = footer
            .map(|footer| format!("[provenance]\nfooter = {}\n", toml::Value::from(footer)))
            .unwrap_or_default();
        let bounds = format!(
            "hosts = ['{authority}']\n{allow_http}repos = ['{REPO}']\nbases = ['main']\n\
             max_outputs = 2\nmax_patch_bytes = 4096\nmax_patch_files = 2\n{native}\
             {provenance}[{forge}.outputs]\nadd_comment = {{ max = 1 }}\n{check_run}"
        );
        let run = Self { dir };
        std::fs::write(run.path("bounds.toml"), bounds).unwrap();
        let output = Command::new(BIN)
            .args(["policy", "--allow"])
            .arg(run.path("bounds.toml"))
            .args(["--repo", REPO])
            .args(["--clone-url", &format!("{server}/{REPO}")])
            .args(["--base", "main", "--kind", "analysis"])
            .args(["--outputs", "all", "--max-outputs", "max"])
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
        let out = self.path("out");
        let checked = self.path("checked");
        for dir in [&out, &checked] {
            let _ = std::fs::remove_dir_all(dir);
            std::fs::create_dir(dir).unwrap();
        }
        let lines: Vec<String> = items.iter().map(Value::to_string).collect();
        std::fs::write(out.join("outputs.jsonl"), lines.join("\n")).unwrap();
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

/// GitHub's API as `publish` needs it for a comment on issue 7.
fn github_answer(method: &str, path: &str) -> (u16, Value) {
    match (method, path) {
        ("GET", "/repos/example/repo/issues/7") => (
            200,
            json!({"number": 7, "user": {"login": "someone", "type": "User"}}),
        ),
        ("POST", "/repos/example/repo/issues/7/comments") => (
            201,
            json!({"id": 1, "node_id": "IC_1",
                "html_url": "https://github.com/example/repo/issues/7#issuecomment-1"}),
        ),
        ("GET", _) => (200, json!([])),
        _ => (404, json!({"message": "Not Found"})),
    }
}

/// Runs `publish` on RUN's checked ITEMS against FORGE, as apply.yml's
/// step does.
fn publish(run: &Run, forge: &Forge, items: &[Value]) -> Output {
    let outputs = run.path("agent_output.json");
    std::fs::write(&outputs, json!({"items": items}).to_string()).unwrap();
    let handlers = run.path("handler-config.json");
    let config = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
    std::fs::write(&handlers, config.to_string()).unwrap();
    let mut command = Command::new(BIN);
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    command
        .arg("publish")
        .arg("--policy")
        .arg(run.path("policy.json"))
        .arg("--outputs")
        .arg(&outputs)
        .arg("--handlers")
        .arg(&handlers)
        .arg("--checked")
        .arg(run.path("checked"))
        .args(["--server", "https://github.com"])
        .arg("--remainder")
        .arg(run.path("remainder.json"))
        .arg("--made")
        .arg(run.path("made.jsonl"))
        .arg("--errors")
        .arg(run.path("errors.json"))
        .env("GITHUB_SERVER_URL", "https://github.com")
        .env("GITHUB_API_URL", &forge.url)
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_REPOSITORY_ID", "77")
        .env("GITHUB_RUN_ID", "4242")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_JOB", "apply")
        .env("GITHUB_EVENT_NAME", "workflow_dispatch")
        .env("GH_AW_JOB_CHECK_RUN_ID", "9001")
        .env("GH_AW_WORKFLOW_ID", "agentic-job")
        .env("GH_AW_WORKFLOW_NAME", "agentic-job")
        .env("GH_AW_SAFE_OUTPUTS_URLS", "allowed-or-code-region")
        .env("GH_AW_ALLOWED_DOMAINS", "github.com")
        .env("GH_TOKEN", "not-a-token")
        .env_remove("GITHUB_OUTPUT")
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .unwrap()
}

/// What check makes of requests with the footer configured on GitHub:
/// text gh-aw's handler would publish is refused naming the output; a
/// comment routed here passes, as does one within gh-aw's reserve, with
/// or without the key.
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
        let output = publish(&run, &forge, std::slice::from_ref(&comment));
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
