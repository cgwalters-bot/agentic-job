//! fullsend's retro harness in `RETRO_MODE=summary_only`, published as a
//! proposals-mode caller would publish it (docs/related-projects.md#fullsend):
//! a validated `agent-result.json` becomes one `add_comment` with no
//! destination fields, which `collect`, `check` with a fixed comment target
//! and `publish` take to a loopback GitHub that records what it receives.
//! The handlers' configuration given to `publish` stands in for apply.yml's
//! step, which takes its target from the call's `comment-target`.
//!
//! The fixture follows fullsend's retro result schema, and [`render`] its
//! post-script's summary comment, both at fullsend-ai/agents
//! ed00185f7a579b0dd2baba9c2804ae291bd9b9b2: `schemas/retro-result.schema.json`
//! and `scripts/post-retro.src.sh`, lines 480-485 and 692-740. They are
//! copied, not run, so a change to fullsend's rendering goes unnoticed here.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

#[path = "support/loopback.rs"]
mod loopback;

use loopback::{Forge, publish};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

const REPO: &str = "example-org/example";

/// The originating item, the caller's `comment-target`.
const ITEM: &str = "7";

/// fullsend's GitHub comment limit, and the suffix it ends a cut comment
/// with.
const FULLSEND_LIMIT: usize = 65_000;
const FULLSEND_SUFFIX: &str = "\n\n...(truncated)";

/// gh-aw's handler limits, which `handback check` holds a session's
/// requests to and `publish` holds every request to.
const HANDLER_LIMITS: &str = include_str!("../../safe-outputs/src/check/handler-limits.json");

/// The bounds the pilot's caller keeps: one repository, one comment or noop.
const BOUNDS: &str = "hosts = ['github.com']\nrepos = ['example-org/example']\n\
    bases = ['main']\nmax_outputs = 1\nnative_handlers = ['add_comment']\n\
    [github.outputs]\nadd_comment = { max = 1 }\nnoop = { max = 1 }\n";

fn fixture() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/fullsend/retro-agent-result.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The UTF-16 units of a comment's body that are left for the export once
/// apply's marker and footer are added.
fn comment_budget() -> usize {
    let limits: Value = serde_json::from_str(HANDLER_LIMITS).unwrap();
    let limit = limits
        .as_array()
        .unwrap()
        .iter()
        .find(|limit| limit["type"] == "add_comment" && limit["measure"] == "length")
        .unwrap();
    usize::try_from(limit["max"].as_u64().unwrap() - limit["footer"].as_u64().unwrap()).unwrap()
}

/// The summary comment post-retro makes of RESULT in `summary_only` mode,
/// where each proposal is listed instead of filed, before its cut. Its
/// title filters do not apply to the fixture and are left out. Bash's
/// `$(...)` drops trailing newlines, hence the trims.
fn render(result: &Value) -> String {
    let summary = result["summary"].as_str().unwrap().trim_end_matches('\n');
    let proposals: String = result["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|proposal| {
            let first = proposal["what_happened"].as_str().unwrap().lines().next();
            format!(
                "\n- **{}** (`{}`): {}",
                proposal["title"].as_str().unwrap(),
                proposal["target_repo"].as_str().unwrap(),
                first.unwrap_or_default()
            )
        })
        .collect();
    if proposals.is_empty() {
        return summary.to_owned();
    }
    format!("{summary}\n\n### Proposals (issue creation disabled)\n{proposals}")
}

/// COMMENT cut as post-retro cuts it, with LIMIT counted in UTF-16 units
/// as GitHub and agentic-job count them; post-retro counts characters in
/// its locale.
fn cut(comment: &str, limit: usize) -> String {
    if comment.encode_utf16().count() <= limit {
        return comment.to_owned();
    }
    let room = limit - FULLSEND_SUFFIX.len();
    let mut used = 0;
    let kept: String = comment
        .chars()
        .take_while(|c| {
            used += c.len_utf16();
            used <= room
        })
        .collect();
    format!("{kept}{FULLSEND_SUFFIX}")
}

/// GitHub's API as `publish` needs it for a comment on the item.
fn github_answer(method: &str, path: &str) -> (u16, Value) {
    match (method, path) {
        ("GET", "/repos/example-org/example/issues/7") => (
            200,
            json!({"number": 7, "user": {"login": "someone", "type": "User"}}),
        ),
        ("POST", "/repos/example-org/example/issues/7/comments") => (
            201,
            json!({"id": 1, "node_id": "IC_1",
                "html_url": "https://github.com/example-org/example/issues/7#issuecomment-1"}),
        ),
        ("GET", _) => (200, json!([])),
        _ => (404, json!({"message": "Not Found"})),
    }
}

fn run(args: &[&str], paths: &[(&str, PathBuf)]) {
    let mut command = Command::new(BIN);
    command.args(args);
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "agentic-job {args:?}: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Takes BODY through the pilot's export, then policy, collect, check and
/// publish, and returns the comment the item received, or publish's
/// output where it posted none.
fn publish_body(body: &str) -> Result<String, String> {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let path = |name: &str| dir.join(name);
    std::fs::write(path("bounds.toml"), BOUNDS).unwrap();
    let output = Command::new(BIN)
        .args(["policy", "--allow"])
        .arg(path("bounds.toml"))
        .args(["--repo", REPO])
        .args(["--clone-url", &format!("https://github.com/{REPO}")])
        .args(["--base", "main", "--kind", "analysis"])
        .args(["--outputs", "add_comment,noop", "--max-outputs", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "agentic-job policy: {output:?}");
    std::fs::write(path("policy.json"), output.stdout).unwrap();

    // The export step: one line, no destination fields.
    std::fs::create_dir(path("out")).unwrap();
    let request = json!({"type": "add_comment", "body": body});
    std::fs::write(path("out/outputs.jsonl"), format!("{request}\n")).unwrap();

    let files = [
        ("--policy", path("policy.json")),
        ("--outputs", path("out")),
        ("--collected", path("collected.json")),
    ];
    run(&["collect"], &files);
    std::fs::create_dir(path("checked")).unwrap();
    let mut checked = files.to_vec();
    checked.push(("--report", path("checked/report.json")));
    run(
        &["check", "--comment-repo", REPO, "--comment-target", ITEM],
        &checked,
    );
    let report: Value =
        serde_json::from_slice(&std::fs::read(path("checked/report.json")).unwrap()).unwrap();
    let items = report["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{report}");

    let forge = Forge::new(github_answer);
    let handlers = json!({"add_comment": {"max": 1, "target-repo": REPO, "target": ITEM}});
    let output = publish(BIN, dir, REPO, &forge, items, &handlers);
    let seen = forge.seen.lock().unwrap().clone();
    let writes: Vec<_> = seen.iter().filter(|seen| seen.method != "GET").collect();
    if !output.status.success() {
        assert!(writes.is_empty(), "{writes:?}");
        return Err(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let [write] = &writes[..] else {
        panic!("not one write: {seen:?}")
    };
    assert_eq!(
        (write.method.as_str(), write.path.as_str()),
        ("POST", "/repos/example-org/example/issues/7/comments")
    );
    Ok(forge.comments().remove(0))
}

/// The fixture is posted as rendered, followed by publish's footer.
#[test]
fn a_retro_summary_becomes_one_comment_on_its_item() {
    let rendered = render(&fixture());
    assert!(
        rendered.ends_with(
            "### Proposals (issue creation disabled)\n\n- **Make the triage label write \
             idempotent** (`example-org/example`): Triage wrote the label, then timed out \
             before recording it."
        ),
        "{rendered}"
    );
    let body = publish_body(&cut(&rendered, comment_budget())).unwrap();
    assert!(body.starts_with(&format!("{rendered}\n\n")), "{body}");
}

/// A comment cut at fullsend's limit leaves no room for apply's marker and
/// footer: check admits it, as it holds only a session's requests to the
/// handler's limit, and publish refuses it whole. Cut to the handler's
/// budget instead, it is posted whole, outside the BMP too, where a
/// `summary` within the schema's limit counts twice the units. Within the
/// BMP the schema keeps `summary` below either limit, so that case's
/// summary is deliberately past it.
#[test]
fn the_export_cuts_to_the_handlers_budget() {
    let ascii = "a".repeat(FULLSEND_LIMIT + 1);
    let wide = "😀".repeat(32_768);
    let budget = comment_budget();
    for summary in [&ascii, &wide] {
        let mut result = fixture();
        result["summary"] = json!(summary);
        let rendered = render(&result);
        let at_budget = cut(&rendered, budget);
        assert!(at_budget.ends_with(FULLSEND_SUFFIX));
        // A surrogate pair is never split, so a cut may stop a unit short.
        let units = at_budget.encode_utf16().count();
        assert!((budget - 1..=budget).contains(&units), "{units}");
        let body = publish_body(&at_budget).unwrap();
        assert!(body.starts_with(&format!("{at_budget}\n\n")), "{body:.200}");
    }
    let refused = publish_body(&cut(&ascii, FULLSEND_LIMIT)).unwrap_err();
    assert!(refused.contains("E006: Comment body exceeds"), "{refused}");
}
