use std::path::Path;
use std::process::Command;

use serde_json::json;

#[allow(clippy::unwrap_used)]
fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn ambient_git_overrides_cannot_mutate_the_checkout_or_add_trailers() {
    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.org"]);
    std::fs::write(repo.join("file"), "base\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "Base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    for (text, subject) in [("one\n", "First"), ("two\n", "Second")] {
        std::fs::write(repo.join("file"), text).unwrap();
        git(&repo, &["commit", "-qam", subject]);
    }
    let expected: Vec<_> = ["HEAD~1", "HEAD"]
        .iter()
        .map(|id| {
            git(
                &repo,
                &[
                    "format-patch",
                    "--stdout",
                    "--no-signature",
                    "--no-renames",
                    "-1",
                    id,
                ],
            )
        })
        .collect();
    git(&repo, &["config", "format.signoff", "true"]);
    git(
        &repo,
        &["config", "format.from", "Other <other@example.org>"],
    );
    git(&repo, &["config", "format.subjectPrefix", "OTHER"]);
    git(&repo, &["config", "format.thread", "deep"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let branch = git(&repo, &["symbolic-ref", "HEAD"]);
    let run = |base: &str, range: &str| {
        Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .current_dir(&repo)
            .env("HOME", home.path())
            .env("GIT_DIR", repo.join(".git"))
            .env("GIT_WORK_TREE", &repo)
            .env("GIT_INDEX_FILE", repo.join(".git/index"))
            .args(["handback", "replace", "--base", base, range])
            .output()
            .unwrap()
    };
    let output = run(base.trim(), "HEAD~2..HEAD");
    assert!(output.status.success(), "{:?}", output);
    let path = home.path().join("out/replacement.json");
    let bytes = std::fs::read(&path).unwrap();
    let series: agentic_job::check::replacement::Replacement =
        serde_json::from_slice(&bytes).unwrap();
    assert_eq!(series.commits, expected);
    assert!(!run("HEAD", "HEAD~2..HEAD").status.success());
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), head);
    assert_eq!(git(&repo, &["symbolic-ref", "HEAD"]), branch);
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    assert!(!repo.join(".git/rebase-apply").exists());
}

#[test]
fn default_github_comments_keep_the_handback_reserves() {
    use agentic_job::handback::{RUN_FILE, run_file};
    use agentic_job::run::clone::Checkout;

    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("repo");
    let out = home.path().join("out");
    std::fs::create_dir(&repo).unwrap();
    std::fs::create_dir(&out).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.org"]);
    git(&repo, &["commit", "--allow-empty", "-qm", "Base"]);
    let policy = serde_json::from_value(json!({
        "repo": "example-org/example", "clone_url": "https://github.com/example-org/example",
        "base": "main", "kind": "analysis", "max_outputs": 1,
        "safe_outputs": {"add_comment": {"max": 1}}
    }))
    .unwrap();
    let checkout = Checkout {
        dir: repo.clone(),
        base_commit: git(&repo, &["rev-parse", "HEAD"]).trim().to_owned(),
        secondary: None,
    };
    let path = home.path().join(RUN_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        path,
        run_file(&policy, &checkout, "1", &Default::default()).unwrap(),
    )
    .unwrap();
    std::fs::write(out.join("outcome.json"), r#"{"summary":"Checked."}"#).unwrap();

    let links = |n| {
        (0..n)
            .map(|i| format!("https://github.com/example-org/example/issues/{i}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for (body, error) in [
        ("x".repeat(65_536 - 1842), None),
        ("x".repeat(65_536 - 1842 + 1), Some("E006")),
        (links(46), None),
        (links(47), Some("E008")),
    ] {
        let item = json!({"type": "add_comment", "item_number": 7, "body": body});
        std::fs::write(out.join("safe-outputs.jsonl"), format!("{item}\n")).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .current_dir(&repo)
            .env("HOME", home.path())
            .args(["handback", "check"])
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(i32::from(error.is_some())),
            "{result:?}"
        );
        if let Some(error) = error {
            assert!(String::from_utf8(result.stdout).unwrap().contains(error));
        }
    }
}

/// A review's verdict comment with a field the check job's `review
/// verdict` refuses fails `handback check`, which names the field and not
/// its value, and its guide lists only the fields the verdict may have.
#[test]
fn a_review_is_held_to_the_verdict_rule_in_the_session() {
    use agentic_job::handback::{RUN_FILE, run_file};
    use agentic_job::run::clone::Checkout;

    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("repo");
    std::fs::create_dir_all(home.path().join("out")).unwrap();
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.org"]);
    git(&repo, &["commit", "--allow-empty", "-qm", "Base"]);
    let policy = serde_json::from_value(json!({
        "repo": "example-org/example", "clone_url": "", "base": "main",
        "kind": "analysis", "max_outputs": 2,
        "safe_outputs": {"add_comment": {"max": 1}, "noop": {"max": 1},
                         "add_labels": {"max": 1, "allowed": ["escalate"]}},
        "private": false, "allowed_domains": []
    }))
    .unwrap();
    let checkout = Checkout {
        dir: repo.clone(),
        base_commit: git(&repo, &["rev-parse", "HEAD"]).trim().to_owned(),
        secondary: None,
    };
    let mut file: serde_json::Value =
        serde_json::from_str(&run_file(&policy, &checkout, "1", &Default::default()).unwrap())
            .unwrap();
    file["review"] = json!({"target": 147});
    let path = home.path().join(RUN_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, file.to_string()).unwrap();
    std::fs::write(
        home.path().join("out/outcome.json"),
        "{\"summary\":\"Reviewed.\"}\n",
    )
    .unwrap();
    let handback = |command: &str| {
        Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .current_dir(&repo)
            .env("HOME", home.path())
            .args(["handback", command])
            .output()
            .unwrap()
    };
    let outputs = home.path().join("out/safe-outputs.jsonl");
    let verdict = json!({"type": "add_comment", "body": "VERDICT: CHANGES\nOne blocker."});
    let mut extra = verdict.clone();
    extra["temporary_id"] = "aw_verdict1".into();

    std::fs::write(&outputs, format!("{extra}\n")).unwrap();
    let output = handback("check");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("remove \"temporary_id\""), "{stdout}");
    assert!(!stdout.contains("aw_verdict1"), "{stdout}");

    std::fs::write(&outputs, format!("{verdict}\n")).unwrap();
    let output = handback("check");
    assert!(output.status.success(), "{output:?}");

    let guide = String::from_utf8(handback("guide").stdout).unwrap();
    let line = guide
        .lines()
        .find(|line| line.starts_with("  - `add_comment`:"))
        .unwrap();
    assert!(
        line.contains("`body`") && line.contains("`item_number`"),
        "{line}"
    );
    assert!(!line.contains("`temporary_id`"), "{line}");

    let noop = json!({"type": "noop", "message": "No review."});
    let label = json!({"type": "add_labels", "repo": "example-org/example",
                       "item_number": 147, "labels": ["escalate"]});
    std::fs::write(&outputs, format!("{noop}\n{label}\n")).unwrap();
    let output = handback("check");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("labels need a verdict comment"), "{stdout}");

    std::fs::write(&outputs, format!("{verdict}\n{label}\n")).unwrap();
    let output = handback("check");
    assert!(output.status.success(), "{output:?}");

    // Draft classifier reviews have no local target, but still validate fields.
    file["review"] = json!({});
    std::fs::write(&path, file.to_string()).unwrap();
    let fields = json!({"schema": "agent-board/draft-review/v1",
        "repository": "example-org/example", "pr": 147, "reviewed_head": "a".repeat(40),
        "title": "docs: Correct spelling", "description": "", "semantic_diff": "pass",
        "description_assessment": "matches", "change_category": "docs", "risk": "none",
        "evidence": "Inspected the README diff", "reason": "Spelling only"});
    let body = format!("VERDICT: APPROVE\n\n```agent-board-draft-review\n{fields}\n```\n");
    let classifier = json!({"type": "add_comment", "body": body, "item_number": 147});
    let mut extra = classifier.clone();
    extra["temporary_id"] = "aw_verdict1".into();
    std::fs::write(&outputs, format!("{extra}\n")).unwrap();
    let output = handback("check");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("remove \"temporary_id\""), "{stdout}");

    // An ordinary review run may also omit --review-target. Do not assume
    // that its comment has to carry a classifier result.
    for item in [classifier, verdict, noop] {
        std::fs::write(&outputs, format!("{item}\n")).unwrap();
        let output = handback("check");
        assert!(output.status.success(), "{output:?}");
    }
}

/// `handback check --stop-hook`, as Claude Code's managed Stop hook runs
/// it: exit 2, which keeps the agent working, only for a first stop whose
/// hand-back has problems; a check that cannot run exits 1, which Claude
/// Code does not block on.
#[test]
fn the_stop_hook_sends_back_only_a_first_stop_without_a_hand_back() {
    use agentic_job::handback::{RUN_FILE, run_file};
    use agentic_job::run::clone::Checkout;
    use std::io::Write;
    use std::process::Stdio;

    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("repo");
    std::fs::create_dir_all(home.path().join("out")).unwrap();
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.org"]);
    git(&repo, &["commit", "--allow-empty", "-qm", "Base"]);
    let policy = serde_json::from_value(serde_json::json!({
        "repo": "example-org/example", "clone_url": "", "base": "main",
        "kind": "analysis", "max_outputs": 1,
        "safe_outputs": {"noop": {"max": 1}},
        "private": false, "allowed_domains": []
    }))
    .unwrap();
    let checkout = Checkout {
        dir: repo.clone(),
        base_commit: git(&repo, &["rev-parse", "HEAD"]).trim().to_owned(),
        secondary: None,
    };
    let path = home.path().join(RUN_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        run_file(&policy, &checkout, "1", &Default::default()).unwrap(),
    )
    .unwrap();
    let hook_with = |home: Option<&Path>, input: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentic-job"));
        command
            .env_clear()
            .args(["handback", "check", "--stop-hook"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(home) = home {
            command.env("HOME", home).current_dir(home);
        }
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let hook = |home: Option<&Path>, active: bool| {
        let input = serde_json::json!({"hook_event_name": "Stop", "stop_hook_active": active});
        hook_with(home, &input.to_string())
    };

    // Nothing handed back yet: sent back once, with the check's problems.
    let (code, said) = hook(Some(home.path()), false);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("handback check"), "{said}");
    assert_eq!(hook(Some(home.path()), true).0, Some(0));
    // Nor where it cannot tell whether a Stop hook caused the stop.
    for input in [r#"{"hook_event_name": "Stop"}"#, "not json", ""] {
        assert_eq!(hook_with(Some(home.path()), input).0, Some(0), "{input}");
    }

    std::fs::write(
        home.path().join("out/outcome.json"),
        "{\"summary\":\"Done.\",\"tests\":[],\"stopped_early\":null}\n",
    )
    .unwrap();
    std::fs::write(
        home.path().join("out/safe-outputs.jsonl"),
        "{\"type\":\"noop\",\"message\":\"Nothing to do.\"}\n",
    )
    .unwrap();
    for active in [false, true] {
        let (code, said) = hook(Some(home.path()), active);
        assert_eq!(code, Some(0), "{said}");
    }

    // No run to check: never a block.
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(hook(Some(empty.path()), false).0, Some(1));
    assert_eq!(hook(None, false).0, Some(1));
}

/// A token of GitHub's shape, put together here so that this file holds
/// none itself: the way the brief tells an agent to write one.
fn fake_token() -> String {
    format!("gh{}_{}", "p", "a1B2".repeat(10))
}

#[test]
fn scan_names_where_a_secret_shaped_string_is_and_passes_one_built_from_parts() {
    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("repo");
    std::fs::create_dir_all(home.path().join("out")).unwrap();
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.org"]);
    std::fs::write(repo.join("README"), "base\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "Base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let base = base.trim();
    // One in a commit of the agent's own, one in a file it never added,
    // one in its requests.
    std::fs::write(
        repo.join("committed.rs"),
        format!("fn a() {{}}\nconst KEY: &str = \"{}\";\n", fake_token()),
    )
    .unwrap();
    git(&repo, &["add", "committed.rs"]);
    git(&repo, &["commit", "-qm", "Fixture"]);
    std::fs::write(repo.join("new.txt"), format!("{}\n", fake_token())).unwrap();
    // A name of that shape, which may not be shown either.
    let named = format!("{}.txt", fake_token());
    std::fs::write(repo.join(&named), "clean\n").unwrap();
    let outputs = home.path().join("out/safe-outputs.jsonl");
    std::fs::write(
        &outputs,
        format!(
            "{{\"type\":\"noop\"}}\n{{\"type\":\"noop\",\"message\":\"{}\"}}\n",
            fake_token()
        ),
    )
    .unwrap();
    // Escaped in JSON, which `run` decodes before its gate sees it.
    let outcome = home.path().join("out/outcome.json");
    let escaped = fake_token().replacen('g', "\\u0067", 1);
    std::fs::write(&outcome, format!("{{\"summary\":\"{escaped}\"}}\n")).unwrap();
    let scan = || {
        Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .current_dir(&repo)
            .env("HOME", home.path())
            .args(["handback", "scan", "--base", base])
            .output()
            .unwrap()
    };

    // Shapes other than a private key are warnings: listed, and no failure.
    let output = scan();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    for want in [
        "committed.rs:2: matches `gh[posur]_",
        "new.txt:1: matches `gh[posur]_",
        &format!("{}:2: matches `gh[posur]_", outputs.display()),
        &format!("{}:1: matches `gh[posur]_", outcome.display()),
        "a file whose name is secret-shaped (a diff header): matches `gh[posur]_",
    ] {
        assert!(stdout.contains(want), "{want}\n{stdout}");
    }
    // The name is on both the `diff --git` and the `+++` line.
    assert_eq!(stdout.lines().count(), 6, "{stdout}");
    // The location, never the string.
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains(&fake_token()) && !stderr.contains(&fake_token()));
    // The checkout's own index is left as it was.
    assert_eq!(
        git(&repo, &["status", "--porcelain"]),
        format!("?? {named}\n?? new.txt\n")
    );

    // A private key, which the run refuses, fails the scan.
    let key = format!("-----BEGIN {}-----", "PRIVATE KEY");
    std::fs::write(repo.join("key.pem"), format!("{key}\n")).unwrap();
    let output = scan();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("key.pem:1: matches `-----BEGIN"),
        "{stdout}"
    );
    assert!(!stdout.contains(&key), "{stdout}");
    std::fs::remove_file(repo.join("key.pem")).unwrap();

    // The same values built from parts at run time pass.
    std::fs::write(
        repo.join("committed.rs"),
        "fn a() {}\nfn key() -> String { format!(\"gh{}_{}\", \"p\", \"a1B2\".repeat(10)) }\n",
    )
    .unwrap();
    std::fs::write(repo.join("new.txt"), "built at run time\n").unwrap();
    std::fs::remove_file(repo.join(&named)).unwrap();
    std::fs::write(&outputs, "{\"type\":\"noop\"}\n").unwrap();
    std::fs::write(&outcome, "{\"summary\":\"done\"}\n").unwrap();
    let output = scan();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}
