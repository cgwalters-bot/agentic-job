//! The check through the library's own entry point, without a run: a
//! hand-back given as bytes, the policy as `policy` writes it
//! ([`super::fixtures`]), and publishers and a lifecycle of the test's
//! own. agentic-job's tests hold the same rules through its `check`
//! command, reading a directory.

use std::cell::RefCell;

use anyhow::anyhow;
use serde_json::json;

use super::fixtures::{policy, push_policy};
use super::*;
use crate::contract::OutputLimit;

const REPO: &str = "bootc-dev/bootc";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const BRANCH: &str = "agent-run-7";
const PATCH: &str = "aw-agent-run-7.patch";
const PUSH_BRANCH: &str = "agent-run-12";
const PUSH_PATCH: &str = "aw-agent-run-12.patch";

#[test]
fn advisory_check_refuses_raw_fields_even_when_collection_drops_them() {
    let policy = crate::advisory::tests::policy();
    let advisory = policy.advisory.as_ref().unwrap();
    let comment = json!({"type":"add_comment","repo":advisory.repo,"item_number":7,"body":"Prose, no verdict."});
    for (key, value, pass) in [
        ("body", json!("Prose, no verdict."), true),
        ("head", json!(HEAD), false),
        ("mode", json!("advisory"), false),
        ("repo", json!("other/repo"), false),
        ("item_number", json!(8), false),
        (
            "body",
            json!("x".repeat(crate::advisory::MAX_PROSE_BYTES + 1)),
            false,
        ),
    ] {
        let mut raw = comment.clone();
        raw[key] = value;
        let raw = raw.to_string();
        let collected = Collected {
            items: vec![comment.as_object().unwrap().clone()],
            errors: vec![],
        };
        let result = check(
            &Handback {
                outputs: Some(raw.as_bytes()),
                ..Default::default()
            },
            collected,
            &policy,
            Trusted {
                continuation: None,
                comment: Some((&advisory.repo, 7)),
                ..Default::default()
            },
            &Fake::default(),
            |_| vec![],
        );
        assert_eq!(result.errors.is_empty(), pass, "{key}: {:?}", result.errors);
    }
}

/// Publishers that refuse only what a test tells them to.
#[derive(Default)]
struct Fake {
    inline: Option<&'static str>,
    native: Vec<String>,
}

impl Publishers for Fake {
    fn inline_comment(&self, _: &Map<String, Value>, _: Forge) -> Result<()> {
        self.inline.map_or(Ok(()), |error| Err(anyhow!(error)))
    }

    fn native_refusals(&self, _: &[Value], _: &[String]) -> Vec<String> {
        self.native.clone()
    }
}

/// One commit's `git format-patch` mail changing PATH, without the
/// header naming its base.
fn mail(path: &str) -> String {
    format!(
        "From {HEAD} Mon Sep 17 00:00:00 2001\n\
         From: agent <agent@localhost>\n\
         Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
         Subject: [PATCH] Change things\n\
         \n\
         Why it changes.\n\
         ---\n \
         {path} | 2 +-\n \
         1 file changed, 1 insertion(+), 1 deletion(-)\n\
         \n\
         diff --git a/{path} b/{path}\nindex f328e4d..a83147c 100644\n\
         --- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-fn main() {{}}\n+fn main() {{ 1 }}\n"
    )
}

/// The same against BASE_COMMIT, as `run` hands it back.
fn patch(path: &str, base_commit: &str) -> String {
    mail(path).replacen(
        "\nFrom: ",
        &format!("\n{BASE_COMMIT_HEADER}: {base_commit}\nFrom: "),
        1,
    )
}

fn base(repo: &str, r#ref: &str, commit: &str) -> String {
    json!({"repo": repo, "ref": r#ref, "commit": commit}).to_string()
}

fn pull_request() -> Value {
    json!({"type": CREATE_PULL_REQUEST, "title": "t", "body": "b", "branch": BRANCH})
}

fn push() -> Value {
    json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "m", "branch": PUSH_BRANCH})
}

/// A hand-back's files, owned, and the requests the collector accepted.
#[derive(Clone)]
struct Case {
    items: Vec<Value>,
    outputs: bool,
    base: Option<String>,
    replacement: Option<String>,
    patches: Vec<(String, String)>,
    commit_trailers: Vec<String>,
}

impl Case {
    /// A pull request with its patch changing PATH.
    fn pull_request(path: &str) -> Self {
        Self {
            items: vec![pull_request()],
            outputs: true,
            base: Some(base(REPO, "main", BASE)),
            replacement: None,
            patches: vec![(PATCH.into(), patch(path, BASE))],
            commit_trailers: Vec::new(),
        }
    }

    /// A push to pull request 42's branch, on the head it was asked at.
    fn push(path: &str) -> Self {
        Self {
            items: vec![push()],
            base: Some(base(REPO, PUSH_BRANCH, HEAD)),
            patches: vec![(PUSH_PATCH.into(), patch(path, HEAD))],
            ..Self::pull_request(path)
        }
    }

    fn check_with(
        &self,
        policy: &Policy,
        publishers: &dyn Publishers,
        lifecycle: impl FnMut(Option<&Map<String, Value>>) -> Vec<String>,
    ) -> Checked {
        let lines: String = self.items.iter().map(|item| format!("{item}\n")).collect();
        let handback = Handback {
            outputs: self.outputs.then_some(lines.as_bytes()),
            base: self.base.as_deref().map(str::as_bytes),
            secondary_base: None,
            replacement: self.replacement.as_deref().map(str::as_bytes),
            patches: self
                .patches
                .iter()
                .map(|(name, text)| (name.as_str(), text.as_bytes()))
                .collect(),
        };
        let collected = Collected {
            items: self
                .items
                .iter()
                .map(|item| item.as_object().unwrap().clone())
                .collect(),
            errors: Vec::new(),
        };
        let trusted = Trusted {
            continuation: None,
            comment: Some((REPO, 7)),
            run_id: Some("7"),
            commit_trailers: Some(&self.commit_trailers),
        };
        check(&handback, collected, policy, trusted, publishers, lifecycle)
    }

    fn check(&self, policy: &Policy) -> Checked {
        self.check_with(policy, &Fake::default(), |_| Vec::new())
    }
}

#[test]
fn nested_gitlab_base_is_checked_against_the_full_path() {
    let mut policy = policy();
    policy.forge = Forge::Gitlab;
    policy.repo = "example/team/project".into();
    let mut case = Case::pull_request("src/lib.rs");
    for (repo, ok) in [
        ("example/team/project", true),
        ("example/other/project", false),
    ] {
        case.base = Some(base(repo, "main", BASE));
        let result = case.check(&policy);
        assert_eq!(result.errors.is_empty(), ok, "{repo}: {:?}", result.errors);
    }
}

#[test]
fn a_pull_request_with_its_patch_is_accepted() {
    let checked = Case::pull_request("src/lib.rs").check(&policy());
    assert_eq!(checked.errors, Vec::<String>::new());
    let patch = checked.patch.unwrap();
    assert_eq!(
        (patch.file.as_str(), patch.base_commit.as_str()),
        (PATCH, BASE)
    );
    assert_eq!(patch.files, ["src/lib.rs"]);
    assert_eq!(checked.items.len(), 1);
}

#[test]
fn commit_body_is_checked_in_the_mail_not_the_change() {
    for (pr, body, problem) in [
        (
            "Description.",
            "Description.",
            Some("equals the pull request body"),
        ),
        (
            "# A change\n\nDescription.\n\nSee https://example.com/run.",
            "Description.\n\nSee https://example.com/run.\n\nRefs: example",
            Some("equals the pull request body"),
        ),
        (
            "Description.",
            "Description.\n\nRefs: example",
            Some("equals the pull request body"),
        ),
        (
            "Description.",
            "Description.\n\nRationale: More context.",
            None,
        ),
        (
            "Description.",
            "Description.\n\nHere's why: this is additional prose.",
            None,
        ),
        (
            "Description.",
            "Why.\n\n  ## Verification",
            Some("contains a Markdown heading"),
        ),
        (
            "Description.",
            "Verification\n============",
            Some("contains a Markdown heading"),
        ),
        (
            "Description.",
            "<https://example.com> results\n====",
            Some("contains a Markdown heading"),
        ),
        (
            "Description.",
            "> ## A nested heading",
            Some("contains a Markdown heading"),
        ),
        (
            "Description.",
            "Why.\n\n```sh\n# Example comment\n```",
            None,
        ),
        ("Description.", "", None),
        ("Description.", "Why.\n\nFixes #11", None),
        (
            "Description.",
            "Why.\n\nFixes #11\nFixes #12\nFixes #13\nFixes #14\nFixes #15\nFixes #16\n\
             Fixes #17\nFixes #18\nFixes #19\nFixes #20\nFixes #21",
            Some("closes more issues"),
        ),
        ("Refs: example", "Refs: example", None),
        (
            "Refs: example",
            "Refs: example\n\nRefs: example",
            Some("equals the pull request body"),
        ),
    ] {
        let mut case = Case::pull_request("src/lib.rs");
        case.items[0]["title"] = json!("A change");
        case.items[0]["body"] = json!(pr);
        case.commit_trailers = vec!["Refs: example".into()];
        case.patches[0].1 = case.patches[0]
            .1
            .replace("Why it changes.", body)
            .replace("+fn main() { 1 }", "+## A heading in the changed file");
        let checked = case.check(&policy());
        match problem {
            Some(problem) => assert!(
                checked.errors.iter().any(|e| e.contains(problem)),
                "{checked:?}"
            ),
            None => assert!(checked.errors.is_empty(), "{checked:?}"),
        }
    }
}

#[test]
fn stack_base_pins_the_patch_even_when_handback_and_mail_agree() {
    let case = Case::pull_request("src/lib.rs");
    let mut policy = policy();
    policy.stack_base = Some(crate::contract::StackBase {
        repo: "example-bot/fork".into(),
        commit: BASE.into(),
    });
    assert!(case.check(&policy).errors.is_empty());
    policy.stack_base.as_mut().unwrap().commit = HEAD.into();
    let checked = case.check(&policy);
    assert!(
        checked
            .errors
            .iter()
            .any(|e| e.contains("the pull request's head")),
        "{:?}",
        checked.errors
    );
}

#[test]
fn document_check_bounds_and_mixed_writes() {
    let mut policy = fixtures::policy();
    policy.safe_outputs.create_pull_request = None;
    policy.safe_outputs.others.insert(
        "document".into(),
        crate::contract::OutputLimit {
            max: 1,
            document: Some(crate::document::Settings {
                gist_ids: vec!["abc123".into()],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    policy.native_handlers = vec!["document".into()];
    let item = json!({"type": "document", "title": "Findings", "files": {"findings.md": "Evidence."}, "summary": ["First.", "Second.", "Third."]});
    let mut case = Case {
        items: vec![item],
        outputs: true,
        base: None,
        replacement: None,
        patches: Vec::new(),
        commit_trailers: Vec::new(),
    };
    assert!(case.check(&policy).errors.is_empty());
    case.items[0]["gist_id"] = json!("abc123");
    assert!(case.check(&policy).errors.is_empty());
    case.items[0]["gist_id"] = json!("def456");
    assert!(!case.check(&policy).errors.is_empty());
    case.items[0]["gist_id"] = json!("abc123");
    case.items
        .push(json!({"type": "add_comment", "body": "Extra comment"}));
    let checked = case.check(&policy);
    assert!(
        checked
            .errors
            .iter()
            .any(|error| error.contains("no other writing outputs"))
    );
    let errors = redirections_to(
        case.items[0].as_object().unwrap(),
        &policy,
        None,
        &Fake::default(),
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("fixed issue comment target"))
    );
}

#[test]
fn refusals() {
    let ok = Case::pull_request("src/lib.rs");
    let with = |change: &dyn Fn(&mut Case)| {
        let mut case = ok.clone();
        change(&mut case);
        case
    };
    let mut globbed = policy();
    globbed
        .safe_outputs
        .create_pull_request
        .as_mut()
        .unwrap()
        .protected_paths = vec!["raw/**".into()];
    let mut small = policy();
    small.max_patch_bytes = Some(64);
    let noop = json!({"type": "noop", "message": "nothing"});
    // The name, the hand-back, the policy, and a part of a refusal.
    let cases: Vec<(&str, Case, Policy, &str)> = vec![
        (
            "a protected file",
            Case::pull_request("package.json"),
            policy(),
            "package.json",
        ),
        (
            "a protected dot-folder",
            Case::pull_request(".github/workflows/ci.yml"),
            policy(),
            ".github/workflows/ci.yml",
        ),
        (
            "a path the bounds protect",
            Case::pull_request("raw/notes.md"),
            globbed,
            "protected by the bounds' glob \"raw/**\"",
        ),
        (
            "a patch over its budget",
            ok.clone(),
            small,
            "bytes, over 64",
        ),
        (
            "a patch against another commit than base.json's",
            with(&|case| case.patches = vec![(PATCH.into(), patch("src/lib.rs", HEAD))]),
            policy(),
            PATCH,
        ),
        (
            "a base in another repository",
            with(&|case| case.base = Some(base("other/repo", "main", BASE))),
            policy(),
            "base.json is not {repo: bootc-dev/bootc, ref: main, commit: SHA}",
        ),
        (
            "a base on another branch",
            with(&|case| case.base = Some(base(REPO, "next", BASE))),
            policy(),
            "base.json is not",
        ),
        (
            "a base that is not a commit",
            with(&|case| case.base = Some(base(REPO, "main", "main"))),
            policy(),
            "base.json is not",
        ),
        (
            "a malformed base",
            with(&|case| case.base = Some("{\"repo\":".into())),
            policy(),
            "base.json is not",
        ),
        (
            "no patch",
            with(&|case| case.patches.clear()),
            policy(),
            "create_pull_request needs exactly one patch, aw-agent-run-7.patch; there is none",
        ),
        (
            "a second patch",
            with(&|case| {
                case.patches
                    .push(("aw-other.patch".into(), patch("src/a.rs", BASE)))
            }),
            policy(),
            "needs exactly one patch",
        ),
        (
            "a patch named as no patch is",
            with(&|case| case.patches.push(("patch.diff".into(), String::new()))),
            policy(),
            "unexpected file \"patch.diff\"",
        ),
        (
            "a pull request to another repository",
            with(&|case| case.items[0]["repo"] = json!("other/repo")),
            policy(),
            "a create_pull_request with repo \"other/repo\", which is not the policy's",
        ),
        (
            "a pull request to another base",
            with(&|case| case.items[0]["base"] = json!("next")),
            policy(),
            "a create_pull_request with base \"next\", which is not the policy's",
        ),
        (
            "a pull request that is not a draft",
            with(&|case| case.items[0]["draft"] = json!(false)),
            policy(),
            "a create_pull_request that is not a draft",
        ),
        (
            "a type the policy does not allow",
            with(&|case| case.items.push(json!({"type": "add_comment", "body": "b"}))),
            policy(),
            "an output of type \"add_comment\", which the policy does not allow",
        ),
        (
            "more of a type than its max",
            with(&|case| case.items.extend([noop.clone(), noop.clone()])),
            policy(),
            "2 outputs of type \"noop\", over 1",
        ),
        (
            "more outputs than max_outputs",
            with(&|case| {
                case.items
                    .extend([noop.clone(), noop.clone(), noop.clone()])
            }),
            policy(),
            "4 outputs, over max_outputs 3",
        ),
        (
            "apply's marker",
            with(&|case| case.items[0]["body"] = json!("x agentic-job-applied y")),
            policy(),
            "a create_pull_request holding agentic-job-applied, which apply writes",
        ),
        (
            "requests without outputs.jsonl",
            with(&|case| case.outputs = false),
            policy(),
            "the collector's result holds outputs, and there is no outputs.jsonl",
        ),
        (
            "a patch without its request",
            with(&|case| case.items = vec![noop.clone()]),
            policy(),
            "a patch without a create_pull_request",
        ),
        (
            "a replacement for a pull request",
            with(&|case| case.replacement = Some("{}".into())),
            policy(),
            "a replacement without a push request",
        ),
    ];
    for (name, case, policy, want) in cases {
        let errors = case.check(&policy).errors;
        assert!(
            errors.iter().any(|error| error.contains(want)),
            "{name}: {errors:?}"
        );
    }
}

#[test]
fn a_push_keeps_a_heading_in_its_own_message() {
    let mut case = Case::push("src/lib.rs");
    case.patches[0].1 = case.patches[0]
        .1
        .replace("Why it changes.", "## Compatibility\n\nWhy it changes.");
    assert_eq!(case.check(&push_policy()).errors, Vec::<String>::new());
}

#[test]
fn a_push_is_held_to_the_head_it_was_asked_at() {
    let policy = push_policy();
    let checked = Case::push("src/lib.rs").check(&policy);
    assert_eq!(checked.errors, Vec::<String>::new());
    assert_eq!(checked.patch.unwrap().base_commit, HEAD);
    // The branch moved since: another's work, which the push would be
    // on top of.
    let moved = Case {
        base: Some(base(REPO, PUSH_BRANCH, BASE)),
        patches: vec![(PUSH_PATCH.into(), patch("src/lib.rs", BASE))],
        ..Case::push("src/lib.rs")
    };
    assert_eq!(
        moved.check(&policy).errors,
        [format!(
            "base.json is not {{repo: {REPO}, ref: {PUSH_BRANCH}, commit: {HEAD}}}: the pull \
             request's head the run was asked for"
        )]
    );
    let elsewhere = Case {
        items: vec![
            json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "m", "branch": "main", "pull_request_number": 43}),
        ],
        ..Case::push("src/lib.rs")
    };
    let errors = elsewhere.check(&policy).errors;
    for want in [
        "a push_to_pull_request_branch with branch \"main\", which is not the policy's",
        "a push_to_pull_request_branch with pull_request_number 43, which is not the policy's pull request",
    ] {
        assert!(errors.iter().any(|error| error == want), "{errors:?}");
    }
}

#[test]
fn replacement_series_are_checked_commit_by_commit() {
    let mut policy = push_policy();
    let push = policy
        .safe_outputs
        .push_to_pull_request_branch
        .as_mut()
        .unwrap();
    push.replacement_max_commits = 2;
    push.replacement_base = Some(BASE.into());
    let series = |commits: &[&str]| {
        let commits: Vec<String> = commits.iter().map(|path| mail(path)).collect();
        Case {
            base: None,
            patches: Vec::new(),
            replacement: Some(json!({"base_commit": BASE, "commits": commits}).to_string()),
            ..Case::push("src/lib.rs")
        }
    };
    let checked = series(&["src/a.rs", "src/b.rs"]).check(&policy);
    assert_eq!(checked.errors, Vec::<String>::new());
    let patch = checked.patch.unwrap();
    assert_eq!(patch.file, replacement::REPLACEMENT_FILE);
    assert_eq!(
        patch.commit_files.unwrap(),
        [vec!["src/a.rs".to_owned()], vec!["src/b.rs".to_owned()]]
    );
    let alongside = Case {
        base: Some(base(REPO, PUSH_BRANCH, HEAD)),
        ..series(&["src/a.rs"])
    };
    let malformed = Case {
        replacement: Some("{\"base_commit\":".into()),
        ..series(&["src/a.rs"])
    };
    for (name, case, want) in [
        (
            "a protected file in an earlier commit",
            series(&["package.json", "src/a.rs"]),
            "replacement: replacement mail:",
        ),
        (
            "more commits than the bounds",
            series(&["src/a.rs", "src/b.rs", "src/c.rs"]),
            "replacement: replacement commit count is outside bounds",
        ),
        (
            "beside base.json",
            alongside,
            "a replacement alongside a patch or base.json",
        ),
        ("malformed", malformed, "replacement: "),
    ] {
        let errors = case.check(&policy).errors;
        assert!(
            errors.iter().any(|error| error.starts_with(want)),
            "{name}: {errors:?}"
        );
    }

    // A pull request that grew past `max_patch_files` over several
    // pushes, rebased: refused in all unless `replacement_max_files`
    // allows it, while each commit still keeps to `max_patch_files`.
    let total = |max_patch_files, replacement_max_files| {
        let mut policy = policy.clone();
        let push = policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        push.max_patch_files = max_patch_files;
        push.replacement_max_files = replacement_max_files;
        series(&["src/a.rs", "src/b.rs"]).check(&policy).errors
    };
    for (max_patch_files, replacement_max_files, want) in [
        (None, 0, None),
        (
            None,
            1,
            Some("replacement: replacement exceeds the total file limit"),
        ),
        (
            Some(1),
            0,
            Some("replacement: replacement exceeds the total file limit"),
        ),
        (
            Some(1),
            1,
            Some("replacement: replacement exceeds the total file limit"),
        ),
        (Some(1), 2, None),
        (Some(2), 0, None),
        (
            Some(2),
            1,
            Some("replacement: replacement exceeds the total file limit"),
        ),
    ] {
        let errors = total(max_patch_files, replacement_max_files);
        assert_eq!(
            errors.first().map(String::as_str),
            want,
            "{max_patch_files:?} {replacement_max_files}: {errors:?}"
        );
    }

    // One commit can exceed even the former native handler default, but
    // only when the per-patch bound is absent. The series cap is independent.
    let mut wide = mail("src/a.rs");
    for index in 0..100 {
        let extra = mail(&format!("src/file-{index}.rs"));
        wide.push_str(&extra[extra.find("diff --git").unwrap()..]);
    }
    let wide = Case {
        replacement: Some(json!({"base_commit": BASE, "commits": [wide]}).to_string()),
        ..series(&["src/a.rs"])
    };
    policy.max_patch_bytes = None;
    for limit in [None, Some(100)] {
        let push = policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        push.max_patch_files = limit;
        push.replacement_max_files = 200;
        let checked = wide.check(&policy);
        if limit.is_none() {
            assert!(checked.errors.is_empty(), "{:?}", checked.errors);
            assert_eq!(checked.patch.unwrap().commit_files.unwrap()[0].len(), 101);
        } else {
            assert!(checked.errors[0].contains("the patch touches 101 files, over 100"));
        }
    }
    policy.max_patch_bytes = Some(1024);
    assert!(wide.check(&policy).errors[0].contains("replacement exceeds the patch byte limit"));
}

#[test]
fn the_caller_decides_what_it_publishes_and_its_lifecycle() {
    let mut policy = policy();
    policy.native_handlers = vec!["noop".into()];
    let mut case = Case::pull_request("src/lib.rs");
    case.base = Some(base("other/repo", "main", BASE));
    let publishers = Fake {
        native: vec!["refused by the caller's handler".into()],
        ..Fake::default()
    };
    let carriers = RefCell::new(Vec::new());
    let checked = case.check_with(&policy, &publishers, |carrier| {
        carriers
            .borrow_mut()
            .push(carrier.map(|item| item_type(item).to_owned()));
        vec!["refused by the caller's lifecycle".into()]
    });
    // Once, with the request that carries the patch, and its refusals
    // where agentic-job's checkpoint and memory always fell: after the
    // requests', before the patch's.
    assert_eq!(*carriers.borrow(), [Some(CREATE_PULL_REQUEST.to_owned())]);
    let at = |want: &str| checked.errors.iter().position(|error| error.contains(want));
    assert!(at("caller's handler") < at("caller's lifecycle"));
    assert!(at("caller's lifecycle") < at("base.json is not"));
    assert!(at("base.json is not").is_some());

    // A neutral inline comment is the caller's publisher's to refuse.
    let mut forgejo = super::fixtures::policy();
    forgejo.forge = Forge::Forgejo;
    forgejo.safe_outputs.others.insert(
        CREATE_REVIEW_COMMENT.into(),
        OutputLimit {
            max: 1,
            ..OutputLimit::default()
        },
    );
    let inline = Case {
        items: vec![
            json!({"type": CREATE_REVIEW_COMMENT, "path": "src/lib.rs", "line": 1, "body": "b"}),
        ],
        base: None,
        patches: Vec::new(),
        ..Case::pull_request("src/lib.rs")
    };
    let publishers = Fake {
        inline: Some("no neutral inline comment here"),
        ..Fake::default()
    };
    let errors = inline
        .check_with(&forgejo, &publishers, |_| Vec::new())
        .errors;
    assert_eq!(errors, ["no neutral inline comment here"]);
}

/// A pull request's labels are held to the bounds' `allowed` list where
/// there is one, as plain labels; without one check leaves them to gh-aw.
#[test]
fn pull_request_labels_are_held_to_the_allowed_list() {
    let errors = |allowed: Option<&[&str]>, labels: Value| {
        let mut policy = policy();
        policy
            .safe_outputs
            .create_pull_request
            .as_mut()
            .unwrap()
            .allowed = allowed.map(|names| names.iter().map(|name| (*name).to_owned()).collect());
        let mut item = pull_request();
        item["labels"] = labels;
        redirections_to(item.as_object().unwrap(), &policy, None, &Fake::default())
    };
    let allowed: &[&str] = &["agent-implement", "documentation"];
    assert!(errors(Some(allowed), json!(["Agent-Implement", "documentation"])).is_empty());
    assert!(errors(Some(allowed), json!([])).is_empty());
    assert!(errors(None, json!(["anything"])).is_empty());
    for (allowed, labels) in [
        (Some(allowed), json!(["automerge"])),
        (Some(allowed), json!(["agent-implement", "automerge"])),
        (Some(allowed), json!([" agent-implement"])),
        (Some(&[][..]), json!(["agent-implement"])),
    ] {
        let errors = errors(allowed, labels.clone());
        assert!(
            errors
                .iter()
                .any(|error| error.contains("outside the policy's label limits")),
            "{labels}: {errors:?}"
        );
    }
}

#[test]
fn comments_go_to_the_trusted_target_only() {
    let policy = policy();
    let comment = |extra: Value| {
        let mut item = json!({"type": "add_comment", "body": "b"});
        item.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        redirections_to(
            item.as_object().unwrap(),
            &policy,
            Some((REPO, 7)),
            &Fake::default(),
        )
    };
    assert!(comment(json!({})).is_empty());
    // Every supplied alias must agree, not merely the first one a publisher
    // happens to prefer. Keep this list independent of the implementation.
    for key in [
        "item_number",
        "pr",
        "pr_number",
        "issue_number",
        "pull_request_number",
        "pull_number",
        "pr-number",
    ] {
        for value in [json!(7), json!("7")] {
            assert!(comment(json!({key: value})).is_empty(), "{key}");
        }
        for value in [
            json!(8),
            json!("8"),
            json!(0),
            json!(-1),
            json!(7.5),
            json!("not-a-number"),
            json!("18446744073709551616"),
            Value::Null,
            json!(true),
            json!([7]),
            json!({"number": 7}),
        ] {
            let extra = json!({key: value});
            assert_eq!(
                comment(extra.clone()),
                [format!(
                    "an add_comment with {key} outside the caller's fixed item"
                )],
                "{extra}"
            );
        }
    }
    for key in [
        "comment_id",
        "commentId",
        "comment-id",
        "reply_to_id",
        "target",
    ] {
        // Even null or an ID equal to the issue number is not an authorized
        // existing comment/discussion destination.
        for value in [json!(7), json!("7"), Value::Null] {
            let extra = json!({"item_number": 7, key: value});
            assert_eq!(
                comment(extra.clone()),
                [format!(
                    "an add_comment with {key}, outside the caller's fixed destination"
                )],
                "{extra}"
            );
        }
    }
    assert!(comment(json!({"repo": "Bootc-Dev/Bootc"})).is_empty());
    for (extra, want) in [
        (
            json!({"item_number": 8}),
            "an add_comment with item_number outside the caller's fixed item",
        ),
        (
            json!({"comment_id": 1}),
            "an add_comment with comment_id, outside the caller's fixed destination",
        ),
        (
            json!({"repo": "other/repo"}),
            // As check has always worded it.
            "a add_comment with repo \"other/repo\", which is not the policy's",
        ),
    ] {
        assert_eq!(comment(extra.clone()), [want], "{extra}");
    }
}

/// A run admitted only by `own_author` comments on the pull request it
/// pushes to and nowhere else; a run `repos` admits keeps any target.
#[test]
fn own_author_comments_only_on_its_pull_request() {
    let mut own = push_policy();
    own.safe_outputs
        .push_to_pull_request_branch
        .as_mut()
        .unwrap()
        .author = Some("example-bot".into());
    let item = json!({"type": "add_comment", "body": "Disputed."});
    let refused = "an add_comment in a run admitted for its own_author's pull request goes only \
                   to that pull request, #42";
    let upper = REPO.to_uppercase();
    for (target, allowed) in [
        (Some((REPO, 42)), true),
        (Some((upper.as_str(), 42)), true),
        (Some((REPO, 7)), false),
        (Some(("other/repo", 42)), false),
        (None, false),
    ] {
        let errors = redirections_to(item.as_object().unwrap(), &own, target, &Fake::default());
        assert_eq!(errors.is_empty(), allowed, "{target:?}: {errors:?}");
        assert_eq!(
            errors.iter().any(|e| e == refused),
            !allowed,
            "{target:?}: {errors:?}"
        );
    }
    let listed = push_policy();
    assert!(
        redirections_to(
            item.as_object().unwrap(),
            &listed,
            Some((REPO, 7)),
            &Fake::default()
        )
        .is_empty()
    );

    // Through the whole check, whose trusted comment target is #7: only
    // beside a push, and only where that push goes to #7.
    own.safe_outputs.others.insert(
        "add_comment".into(),
        OutputLimit {
            max: 1,
            ..OutputLimit::default()
        },
    );
    let with = |items: Vec<Value>| Case {
        items,
        ..Case::push("src/lib.rs")
    };
    let unpushed = format!(
        "an add_comment without a {PUSH_TO_PULL_REQUEST_BRANCH}, in a run admitted for its \
         own_author's pull request"
    );
    let routed = "an add_comment in a run admitted for its own_author's pull request, where \
                  native_handlers does not route both add_comment and push_to_pull_request_branch \
                  to agentic-job publish";
    let mut to_seven = own.clone();
    to_seven
        .safe_outputs
        .push_to_pull_request_branch
        .as_mut()
        .unwrap()
        .target = "7".into();
    to_seven.native_handlers = vec!["add_comment".into(), PUSH_TO_PULL_REQUEST_BRANCH.into()];
    own.native_handlers = to_seven.native_handlers.clone();
    let mut gh_aw = to_seven.clone();
    gh_aw.native_handlers = Vec::new();
    let mut split = to_seven.clone();
    split.native_handlers = vec!["add_comment".into()];
    for (name, policy, items, want) in [
        (
            "beside the push",
            &to_seven,
            vec![push(), item.clone()],
            None,
        ),
        (
            "on another pull request",
            &own,
            vec![push(), item.clone()],
            Some(refused),
        ),
        (
            "without a push",
            &to_seven,
            vec![item.clone()],
            Some(unpushed.as_str()),
        ),
        (
            "before the push, which is published first",
            &to_seven,
            vec![item.clone(), push()],
            None,
        ),
        (
            "routed to gh-aw's handlers",
            &gh_aw,
            vec![push(), item.clone()],
            Some(routed),
        ),
        (
            "routed apart from its push",
            &split,
            vec![push(), item.clone()],
            Some(routed),
        ),
    ] {
        let errors = with(items).check(policy).errors;
        match want {
            None => assert_eq!(errors, Vec::<String>::new(), "{name}"),
            Some(want) => assert!(errors.iter().any(|e| e == want), "{name}: {errors:?}"),
        }
    }
    // Reserve the native publisher's SHA note in addition to the generated footer budget.
    let budget = 65_536 - 1842 - verified_push_note(&"a".repeat(40)).len();
    for extra in [0, 1] {
        let mut comment = item.clone();
        comment["body"] = json!("é".repeat(budget + extra));
        let report = with(vec![push(), comment]).check(&to_seven);
        assert_eq!(report.errors.is_empty(), extra == 0, "{:?}", report.errors);
        if extra != 0 {
            assert!(report.errors.iter().any(|error| error.starts_with("E006:")));
        }
    }
}

/// The bounds' `[provenance] footer` is the caller's attribution policy,
/// which apply writes under every body it publishes. On GitHub, a body
/// that gh-aw's handler would publish, without it, is refused; a request
/// without a body and every other forge are left to the other rules,
/// whatever they say of it. A routed type, and a check run's summary, are
/// `tests/provenance_footer.rs`'s.
#[test]
fn a_configured_provenance_footer_refuses_unfootered_bodies() {
    let refused = |output: &str| {
        format!(
            "a {output} with a body, which native_handlers leaves to gh-aw's handler: it does \
             not write the policy's provenance footer"
        )
    };
    for (name, forge, native, item, refuse) in [
        (
            "a comment gh-aw's handler posts",
            Forge::Github,
            &[] as &[&str],
            json!({"type": "add_comment", "body": "Why."}),
            true,
        ),
        (
            "an update's body",
            Forge::Github,
            &[],
            json!({"type": "update_issue", "repo": REPO, "issue_number": 7, "body": "Why."}),
            true,
        ),
        (
            "an update without a body",
            Forge::Github,
            &[],
            json!({"type": "update_issue", "repo": REPO, "issue_number": 7, "title": "New"}),
            false,
        ),
        (
            "an empty body",
            Forge::Github,
            &[],
            json!({"type": "add_comment", "body": ""}),
            false,
        ),
        (
            "labels",
            Forge::Github,
            &[],
            json!({"type": "add_labels", "labels": ["bug"]}),
            false,
        ),
        (
            "off GitHub, where apply writes every body",
            Forge::Gitlab,
            &[],
            json!({"type": "add_comment", "body": "Why."}),
            false,
        ),
    ] {
        let mut without = policy();
        without.forge = forge;
        without.native_handlers = native.iter().map(|&output| output.to_owned()).collect();
        let mut with = without.clone();
        with.provenance_footer = Some("> Example footer, [run]({run_url})".to_owned());
        let item = item.as_object().unwrap();
        let mut want = redirections_to(item, &without, Some((REPO, 7)), &Fake::default());
        if refuse {
            want.push(refused(item_type(item)));
        }
        let mut got = redirections_to(item, &with, Some((REPO, 7)), &Fake::default());
        want.sort();
        got.sort();
        assert_eq!(got, want, "{name}");
    }
}
