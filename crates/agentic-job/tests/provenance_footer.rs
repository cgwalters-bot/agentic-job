//! The bounds' `[provenance] footer` from end to end: bounds compiled by
//! `policy`, requests held by `collect` and `check`, and what a loopback
//! forge receives from `publish` on GitHub and `apply` on Forgejo. With
//! the key set, every published body ends with it or check refuses the
//! request; without it, the default line.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};

#[path = "support/loopback.rs"]
mod loopback;

use loopback::{Forge, PROXY_VARS, publish};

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
            "native_handlers = ['add_comment', 'close_pull_request']\n"
        } else {
            ""
        };
        let check_run = if forge == "github" {
            "close_pull_request = { max = 1 }\ncreate_check_run = { max = 1, name = 'verdict' }\n"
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
            .args([
                "--run-id",
                "4242",
                "--comment-repo",
                REPO,
                "--comment-target",
                "7",
            ])
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_WORKFLOW", "agentic-job")
            .env("GH_AW_WORKFLOW_NAME", "")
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

#[test]
fn closing_comment_fits_after_rendering_the_applied_marker_and_footer() {
    let template = format!("界 {}", "{run_url} ".repeat(40).trim_end());
    let run = Run::new("github", "https://github.com", Some(&template));
    let handlers = json!({"close_pull_request": {"max":1,"target-repo":REPO,"target":"*"}});
    let request = |body: &str| json!({"type":"close_pull_request","repo":REPO,"pull_request_number":7,"body":body});
    let post = |body: &str| {
        let report = run.check(&[request(body)]);
        assert_eq!(report["errors"], json!([]), "{report}");
        let forge = Forge::new(|method, path| match (method, path) {
            ("GET" | "PATCH", "/repos/example/repo/pulls/7") => (
                200,
                json!({"state":"open","number":7,"html_url":"https://github.com/example/repo/pull/7"}),
            ),
            _ => github_answer(method, path),
        });
        let file = run.path("agent_output.json");
        std::fs::write(&file, json!({"items":report["items"]}).to_string()).unwrap();
        let mut guard = Command::new(BIN);
        for name in PROXY_VARS {
            guard.env_remove(name);
        }
        let output = guard
            .args(["applied", "--dir"])
            .arg(run.dir.path())
            .arg("--report")
            .arg(run.path("checked/report.json"))
            .args([
                "--repo",
                REPO,
                "--item-repo",
                REPO,
                "--output-repo",
                REPO,
                "--token-is-pat",
                "false",
            ])
            .env("GITHUB_RUN_ID", "4242")
            .env("GITHUB_API_URL", &forge.url)
            .env("GH_TOKEN", "not-a-token")
            .env_remove("GITHUB_OUTPUT")
            .output()
            .unwrap();
        assert_success("applied closure", &output);
        let guarded: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let output = loopback::publish_as(
            BIN,
            run.dir.path(),
            REPO,
            &forge,
            guarded["items"].as_array().unwrap(),
            &handlers,
            "",
        );
        assert_success("publish closure", &output);
        forge.comments()[0].encode_utf16().count()
    };
    let body = format!("界{}", "a".repeat(65536 - post("界")));
    assert_eq!(post(&body), 65536);
    let report = run.check(&[request(&format!("{body}x"))]);
    assert_eq!(report["ok"], false);
    assert!(report["errors"].to_string().contains("65536"));

    // The session runs outside the publisher's Actions environment. Its
    // run file, not its ambient workflow name or repo, sets the reserve.
    let checkout = run.path("checkout");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&checkout)
            .args(args)
            .output()
            .unwrap();
        assert_success("git", &output);
        String::from_utf8(output.stdout).unwrap()
    };
    std::fs::create_dir(&checkout).unwrap();
    git(&["init", "-q"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.org",
        "commit",
        "--allow-empty",
        "-qm",
        "Base",
    ]);
    let policy: Value =
        serde_json::from_slice(&std::fs::read(run.path("policy.json")).unwrap()).unwrap();
    let path = run.path(agentic_job::handback::RUN_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, json!({"checkout":checkout,"base":git(&["rev-parse","HEAD"]).trim(),"policy":policy,"commit":agentic_job::config::Commit::default(),"run_id":"4242","publication":{"repository":REPO,"workflow":""}}).to_string()).unwrap();
    std::fs::write(run.path("out/outcome.json"), r#"{"summary":"Done."}"#).unwrap();
    for (suffix, expected) in [("", 0), ("x", 1)] {
        std::fs::write(
            run.path("out/safe-outputs.jsonl"),
            request(&format!("{body}{suffix}")).to_string(),
        )
        .unwrap();
        let result = Command::new(BIN)
            .args(["handback", "check"])
            .env("HOME", run.dir.path())
            .env("GITHUB_REPOSITORY", "other-org/another-repository")
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(expected), "{result:?}");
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
