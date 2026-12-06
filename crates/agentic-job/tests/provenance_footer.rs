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
            "native_handlers = ['add_comment', 'create_issue']\n"
        } else {
            ""
        };
        let check_run = if forge == "github" {
            "create_check_run = { max = 1, name = 'verdict' }\ncreate_issue = { max = 1 }\n"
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
        self.check_with_args(items, &[])
    }

    fn check_with_args(&self, items: &[Value], extra: &[&str]) -> Value {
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
            .args(extra)
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_REPOSITORY_ID", "77")
            .env("GITHUB_RUN_ID", "4242")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_WORKFLOW", "agentic-job")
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

    fn guarded_comment(&self) -> [Value; 1] {
        let collected: Value =
            serde_json::from_slice(&std::fs::read(self.path("collected.json")).unwrap()).unwrap();
        let mut item = collected["items"][0].clone();
        let body = item["body"].as_str().unwrap();
        item["body"] = json!(format!(
            "{body}\n\nagentic-job-applied: 4242/0/0123456789abcdef"
        ));
        [item]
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
fn repeated_title_does_not_consume_the_native_issue_body_budget() {
    const LIMIT: usize = 65_536;
    let footer = "{run_url} ".repeat(40);
    let run = Run::new("github", "https://github.com", Some(footer.trim_end()));
    let forge = Forge::new(|method, path| match (method, path) {
        ("POST", "/repos/example/repo/issues") => (
            201,
            json!({"number": 7, "node_id": "I_7", "html_url": "https://github.com/example/repo/issues/7"}),
        ),
        _ => github_answer(method, path),
    });
    let title = "Title ".repeat(12);
    let title = title.trim_end();
    let handlers = json!({"create_issue": {"max": 1, "target-repo": REPO}});
    let post = |units: usize| {
        let item = json!({"type": "create_issue", "title": title,
            "body": format!("# {title}\n\n{}", "界".repeat(units))});
        let report = run.check(&[item]);
        assert_eq!(report["errors"], json!([]), "{}", report["errors"]);
        let result = publish(
            BIN,
            run.dir.path(),
            REPO,
            &forge,
            &run.guarded_comment(),
            &handlers,
        );
        assert_success("publish native issue", &result);
        let seen = forge.seen.lock().unwrap();
        let posted = seen
            .iter()
            .rev()
            .find(|request| {
                request.method == "POST" && request.path == "/repos/example/repo/issues"
            })
            .unwrap();
        let body = posted.body["body"].as_str().unwrap();
        assert!(
            body.starts_with('界'),
            "unexpected start of published body: {}",
            body.chars().take(100).collect::<String>()
        );
        body.encode_utf16().count()
    };
    let overhead = post(50) - 50;
    // Check reserves the not-yet-known apply check-run ID. The raw heading
    // is longer than that reserve, but it does not reach the forge.
    let headroom = 32;
    assert_eq!(post(LIMIT - overhead - headroom), LIMIT - headroom);
}

#[test]
fn successful_native_comment_fits_with_a_literal_footer() {
    let footer = format!("> {}", "x".repeat(150));
    let run = Run::new("github", "https://github.com", Some(&footer));
    let items = [json!({"type": "add_comment", "body": "界".repeat(64_800)})];
    let report = run.check(&items);
    let guarded = run.guarded_comment();
    let forge = Forge::new(github_answer);
    let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
    let output = publish(BIN, run.dir.path(), REPO, &forge, &guarded, &handlers);
    assert_success("agentic-job publish", &output);
    let comments = forge.comments();
    let [body] = &comments[..] else {
        panic!("expected one publication: {output:?}");
    };
    let units = body.encode_utf16().count();
    assert!(
        (65_350..=65_536).contains(&units),
        "published {units} units"
    );
    assert!(body.contains("<!-- agentic-job-applied: 4242/0/0123456789abcdef -->"));
    assert!(!body.starts_with("**Partial work.**"));
    assert_eq!(report["ok"], true, "{}", report["errors"]);
    let stopped = run.check_with_args(&items, &["--stopped"]);
    assert_eq!(stopped["ok"], false, "the partial note needs more room");
    assert!(
        stopped["errors"][0]
            .as_str()
            .unwrap()
            .contains("configured provenance footer")
    );
}

#[test]
fn footer_links_and_mentions_count_against_the_native_comment_limits() {
    let links = "{run_url} ".repeat(42);
    let mentions = (0..11)
        .map(|i| format!("@example-{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
    for (footer, count, author_mentions, error) in [
        (links.trim_end(), 4, 0, None),
        (links.trim_end(), 10, 0, Some("E008")),
        (mentions.as_str(), 1, 0, Some("E007")),
        ("Thanks, @operator.", 0, 9, None),
        ("Thanks, @operator.", 0, 10, Some("E007")),
    ] {
        let accepted = error.is_none();
        let run = Run::new("github", "https://github.com", Some(footer));
        let body = (0..count)
            .map(|index| format!("https://github.com/example/issue-{index}"))
            .chain((0..author_mentions).map(|_| "@someone".to_owned()))
            .collect::<Vec<_>>()
            .join(" ");
        let report = run.check(&[json!({"type": "add_comment", "body": body})]);
        let forge = Forge::new(github_answer);
        let output = publish(
            BIN,
            run.dir.path(),
            REPO,
            &forge,
            &run.guarded_comment(),
            &handlers,
        );
        assert_eq!(report["ok"], accepted, "{}", report["errors"]);
        assert_eq!(forge.comments().len(), usize::from(accepted));
        if let Some(error) = error {
            assert!(report["errors"][0].as_str().unwrap().contains(error));
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(error)
                    || String::from_utf8_lossy(&output.stdout).contains(error),
                "{output:?}"
            );
        } else {
            assert_success("agentic-job publish", &output);
        }
    }
}

#[test]
fn check_refuses_a_native_body_that_publish_cannot_fit() {
    let footer = format!("🦀 {}", "{run_url} ".repeat(42).trim_end());
    let run = Run::new("github", "https://github.com", Some(&footer));
    let forge = Forge::new(github_answer);
    let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": "7"}});
    for (units, accepted) in [(61_000, true), (63_500, false)] {
        let items =
            [json!({"type":"add_comment", "body":format!("@unknown {}", "界".repeat(units))})];
        let report = run.check(&items);
        assert_eq!(report["ok"], accepted, "{}", report["errors"]);
        let output = publish(
            BIN,
            run.dir.path(),
            REPO,
            &forge,
            &run.guarded_comment(),
            &handlers,
        );
        if accepted {
            assert_success("agentic-job publish", &output);
            let [body] = &forge.comments()[..] else {
                panic!("expected a comment")
            };
            assert!(body.starts_with("`@unknown`"));
            let published = body.encode_utf16().count();
            assert!(published <= 65_536);
            // Check reserves 20 digits for apply's unknown check run ID;
            // this mock's ID has four. The mention uses two extra units.
            let boundary = "界".repeat(units + (65_536 - published) - (20 - 4) + 2);
            for (prefix, ok) in [("+unknown", true), ("@unknown", false)] {
                let report = run
                    .check(&[json!({"type":"add_comment", "body":format!("{prefix} {boundary}")})]);
                assert_eq!(report["ok"], ok, "{}", report["errors"]);
            }
        } else {
            assert!(
                report["errors"][0]
                    .as_str()
                    .unwrap()
                    .contains("configured provenance footer")
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("E006")
                    || String::from_utf8_lossy(&output.stderr).contains("E006"),
                "{output:?}"
            );
            assert_eq!(forge.comments().len(), 1);
        }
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
