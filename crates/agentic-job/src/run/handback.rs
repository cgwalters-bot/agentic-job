//! What a run hands back, as gh-aw's safe outputs: the requests the agent
//! wrote (JSON Lines, [`AGENT_OUTPUTS`] in its home), and for a pull
//! request a patch of its working tree. The patch is made here and not
//! taken from the agent, the way gh-aw's own server makes one from the
//! git state: `git format-patch` of one commit against the commit the run
//! started from, with gh-aw's base-commit header.
//!
//! Everything here is the agent's: its lines, its files, its checkout and
//! that checkout's git configuration. So every file is read and every git
//! command run through a [`Runner`], which in a run is the sandbox user: a
//! link the agent planted then reaches only what the agent could read
//! anyway. Nothing is trusted for being written here either; `check`
//! reads all of it again on another machine.
//!
//! One thing differs from the old tree's `handback.mjs` on purpose. There
//! the commit's message was the pull request's title alone, and a worker
//! on the operator's machine wrote the real one when it applied the
//! change. Nobody does that for a change applied by a job, so the message
//! is the pull request's title with the configured trailers; only a
//! push's own `message`, which the agent writes as a commit message,
//! gives it a body, and a push's open checkpoint goes on its commit. A
//! pull request's body is written for reviewers and stays out of history.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result};
use safe_outputs::apply::COMMIT_RE;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::clone::{self, Checkout};
use super::enter::Runner;
use crate::check::checkpoint::{self, Checkpoint};
use crate::check::memory::{self, MemoryFiles};
use crate::check::test_evidence;
use crate::check::{
    BASE_COMMIT_HEADER, BASE_FILE, OUTPUTS_FILE, SECONDARY_BASE_FILE, patch_file_name,
    patch_file_name_in,
};
use crate::config;
use crate::policy::{CREATE_PULL_REQUEST, Kind, PUSH_TO_PULL_REQUEST_BRANCH, Policy};
use crate::redact::Redactor;
use crate::session::{Outcome, RunResult};

/// Under the sandbox user's home: the agent's requests, and its own
/// account of the run.
pub const AGENT_OUTPUTS: &str = "out/safe-outputs.jsonl";
pub const AGENT_OUTCOME: &str = "out/outcome.json";
/// Under the sandbox user's home: a whole series of commits that replaces
/// a pull request's branch.
pub(crate) const REPLACEMENT_PATH: &str = "out/replacement.json";
/// Under the sandbox user's home: the agent's notes across runs (#119),
/// handed back as `memory.json` where the policy has `[memory]`.
pub(crate) const MEMORY_DIR: &str = "memory";
/// Under the sandbox user's home: where the agent leaves repeated-test
/// evidence and its logs, handed back by the same names where the policy
/// has `[test_evidence]`.
pub(crate) const AGENT_EVIDENCE_DIR: &str = "out";
/// The most one entry of the memory directory's listing takes: its type,
/// a space, the longest name `check` takes, and the NUL that ends it.
const MEMORY_ENTRY_BYTES: usize = 2 + 64 + 1;
/// The largest of each that is taken. `check` refuses a bigger requests
/// file as well.
pub const MAX_OUTPUTS_BYTES: usize = 1 << 20;
pub const MAX_OUTCOME_BYTES: usize = 64 << 10;
/// The most nonblank lines allowed in the requests file.
pub const MAX_LINES: usize = 1000;
/// The file of the run's results that holds the agent's outcome.
pub const OUTCOME_FILE: &str = "outcome.json";
/// Where the outcome names the untracked binary files left out of the patch.
pub const OMITTED_BINARY_FILES: &str = "omitted_untracked_binary_files";
/// Who the commit is by, unless `[commit] author` says.
pub const DEFAULT_AUTHOR: (&str, &str) = ("agent", "agent@localhost");

const MAX_TITLE_CHARS: usize = 100;
const MAX_REASON_CHARS: usize = 200;
/// The key of the agent's outcome that holds its own checkpoint, kept
/// current as it works (`brief::asks_for_checkpoint`): open, the work is
/// not done, until `complete` is `true`.
pub const OUTCOME_CHECKPOINT: &str = "checkpoint";
const CHECKPOINT_COMPLETE: &str = "complete";
/// The most characters taken of each of its `done`, `left` and `next`:
/// three of them, even with every character escaped as JSON (six bytes),
/// stay well within the checkpoint `check` takes (`checkpoint::MAX_BYTES`).
const MAX_CHECKPOINT_CHARS: usize = 400;
/// The most characters of the task the agent is reminded of after a
/// compaction: enough to recognize it, not to restate the whole brief.
const MAX_TASK_EXCERPT_CHARS: usize = 500;
/// What a pull request made up for an agent that wrote no summary says.
const NO_SUMMARY: &str = "Partial change: the agent did not say what it did or that it was done.";
/// A subject longer than this is cut: it is one line of a mail header.
const MAX_SUBJECT_CHARS: usize = 200;
/// The most keys `[commit] drop-trailers` may name: a few attribution
/// keys, not a filter of the agent's prose.
const MAX_DROP_TRAILERS: usize = 16;
/// What `git status` may write: the names of the changed files.
const MAX_STATUS_BYTES: usize = 8 << 20;
const MAX_GIT_OUTPUT: usize = 4096;
/// How long one git command, or the reading of one file, may take.
const GIT_TIMEOUT_S: &str = "120";
const READ_TIMEOUT_S: &str = "30";
/// Put before a line of the message that git or `check` would take for
/// the start of a patch or of a mail.
const QUOTE: &str = "    ";
/// Git on the agent's checkout: none of its hooks or its file monitor,
/// and no signing. The rest of the checkout's configuration, and of the
/// sandbox user's own, stays in force: git runs as the agent, so it
/// gives the agent nothing it did not have. What of it would change
/// the commit or the mail made of it is overridden where they are made:
/// the identity by [`AUTHOR_VARS`] and [`COMMITTER_VARS`], the mail by
/// [`FORMAT_PATCH`].
pub(crate) const GIT_SETTINGS: &[&str] = &[
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "commit.gpgsign=false",
];
/// Who a commit is by, as git takes it from its environment: over
/// anything the checkout's configuration says (`author.name`, for one,
/// which `-c user.name=` would not override).
const AUTHOR_VARS: [&str; 2] = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL"];
const COMMITTER_VARS: [&str; 2] = ["GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"];
/// The patch, as `format-patch` writes one with no configuration. Each
/// option after the first four takes back a setting of the checkout's
/// that would change the mail: headers of the agent's own (a second
/// `From:` or `Date:`, which `git am` takes over the first), a sign-off
/// in the configured author's name, another sender, recipients, an
/// attachment, a numbered or renamed subject, threading, a base.
pub(crate) const FORMAT_PATCH: &[&str] = &[
    "format-patch",
    "--stdout",
    "--no-renames",
    "--no-signature",
    "--no-add-header",
    "--no-to",
    "--no-cc",
    "--no-from",
    "--no-signoff",
    "--no-attach",
    "--no-thread",
    "--no-numbered",
    "--no-cover-letter",
    "--no-base",
    "--subject-prefix=PATCH",
    "-1",
    "HEAD",
];
/// What starts a line that git reads as a subject in the body of a mail.
const IN_BODY_SUBJECT: &str = "[PATCH";
/// The headers of a mail that git reads from the start of its body as
/// well, and takes over the mail's own: who the commit is by, when, and
/// its subject.
const IN_BODY_HEADERS: [&str; 3] = ["from", "subject", "date"];
/// A line of the agent's that would read as somebody's sign-off of the
/// commit. Nobody signed off what an agent wrote.
const SIGN_OFF: &str = "signed-off-by:";
/// Reads the regular file `$1`, at most `$2` bytes of it. A link is not
/// followed, though as the sandbox user it could only name what the
/// agent can read: what is handed back is a file the agent wrote. A path
/// with nothing at it, not even a dangling link, exits [`ABSENT_STATUS`],
/// which nothing else in the script exits with: a file the agent left
/// but that is not taken is told from one it did not leave.
const READ_SCRIPT: &str = concat!(
    r#"test -L "$1" || test -e "$1" || exit 3; "#,
    r#"test ! -L "$1" && test -f "$1" && exec head -c "$2" -- "$1""#
);
/// The `exit 3` of [`READ_SCRIPT`].
const ABSENT_STATUS: i32 = 3;
/// Runs the command it is given and passes on at most `$1` bytes of what
/// it writes, so that too much output is cut and not an error. The
/// command's own status is the only line of standard error: a pipe's is
/// that of `head`. The command's own messages are dropped, which nothing
/// reads, so that they cannot push the status past what the runner keeps.
const LIMIT_SCRIPT: &str =
    r#"limit=$1; shift; { "$@" 2>/dev/null; echo "$?" >&2; } | head -c "$limit""#;
/// Probe only ancestors of staged additions, without reading marker contents.
/// Git reports a tree at a directory that was already tracked at the base.
const CACHE_DIRS_SCRIPT: &str = r#"
source=$1; shift
while IFS= read -r -d '' dir; do
    path=$source/$dir
    tag=$path/CACHEDIR.TAG manifest=${path%/*}/Cargo.toml
    if [[ ( -f $tag && ! -L $tag ) || ( ${dir##*/} == target && -f $manifest && ! -L $manifest ) ]]; then
        entry=$("$@" -- "$dir") || exit 1
        if [[ $entry != '040000 tree '* ]]; then printf '%s\0' "$dir"; fi
    fi
done
"#;
/// Formats the Rust of the checkout `$1` ([`config::Commit::format`]):
/// nothing without a Cargo.toml, `just fmt` where the checkout's own
/// Justfile (not one `just` finds above it) has that recipe, else `cargo fmt --all`, which exits [`NO_RUSTFMT_STATUS`]
/// without rustfmt. All it writes goes to standard error, which is not
/// logged: rustfmt's errors quote the agent's source.
const FORMAT_SCRIPT: &str = concat!(
    r#"cd -- "$1" || exit; test -f Cargo.toml || exit 0; "#,
    r#"if test -f Justfile && command -v just >/dev/null 2>&1 && just --show fmt >/dev/null 2>&1; "#,
    r#"then exec just fmt >&2; fi; "#,
    r#"cargo fmt --version >/dev/null 2>&1 || exit 3; exec cargo fmt --all >&2"#
);
/// The `exit 3` of [`FORMAT_SCRIPT`].
const NO_RUSTFMT_STATUS: i32 = 3;
/// How long formatting may take.
const FORMAT_TIMEOUT_S: &str = "300";
/// Formatting needs no network. Cargo is kept offline, and rustup must not
/// install a toolchain that a `rust-toolchain.toml` in the agent's
/// checkout names, which would download it after the session has ended.
const FORMAT_ENV: [&str; 2] = ["CARGO_NET_OFFLINE=true", "RUSTUP_AUTO_INSTALL=0"];

/// The branch a run's pull request is on, which also names its patch.
pub fn run_branch(run_id: &str) -> String {
    format!("agent-run-{run_id}")
}

/// TEXT with every run of whitespace as one space.
fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cut(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Squeezed TEXT cut to MAX_CHARS at the last space within them, so that
/// no word is cut in two; a first word longer than that is cut anyway.
fn cut_words(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let kept = cut(text, max_chars + 1);
    match kept.rfind(' ') {
        Some(space) if space > 0 => kept[..space].to_owned(),
        _ => cut(text, max_chars),
    }
}

/// A JSON object with its keys in the order they were written. The
/// agent's own request is passed on with one field changed, and should
/// otherwise read as the agent wrote it. Objects inside it are not kept
/// in order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Object(Vec<(String, Value)>);

impl Object {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0
            .iter()
            .find_map(|(name, value)| (name == key).then_some(value))
    }

    /// Sets KEY where it is, or adds it at the end.
    pub fn set(&mut self, key: &str, value: Value) {
        match self.0.iter_mut().find(|(name, _)| name == key) {
            Some(entry) => entry.1 = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }

    pub fn to_value(&self) -> Value {
        Value::Object(self.0.iter().cloned().collect())
    }

    fn text(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }
}

impl Serialize for Object {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Object;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Object, A::Error> {
                let mut object = Object::default();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    // As a JSON parser has it: the last of two wins.
                    object.set(&key, value);
                }
                Ok(object)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// OUTCOME, the agent's `outcome.json`, with `stopped_early` set when
/// the session was stopped at a limit and the agent did not say so
/// itself: a run cancelled in the middle of a turn wrote none, and its
/// working tree is collected all the same.
pub fn mark_stopped_early(mut outcome: Object, harness: Option<&RunResult>) -> Object {
    let Some(harness) = harness else {
        return outcome;
    };
    if harness.result == Outcome::NoRequests {
        let why = harness
            .message
            .as_deref()
            .unwrap_or("the agent made no model request");
        outcome.set("summary", json!(why));
        outcome.set("stopped_early", json!(why));
        return outcome;
    }
    let stopped = matches!(harness.result, Outcome::Timeout | Outcome::Budget);
    let said = outcome.get("stopped_early").is_some_and(truthy);
    if stopped && !said {
        let why = harness
            .message
            .as_deref()
            .filter(|message| !message.is_empty())
            .unwrap_or(harness.result.as_str());
        // A run its provider stopped says so itself, and was at no limit.
        let at = if harness.provider_stopped() {
            ""
        } else {
            "the run was stopped at a limit: "
        };
        outcome.set(
            "stopped_early",
            json!(format!("{at}{}", cut(&squeeze(why), MAX_REASON_CHARS))),
        );
    }
    outcome
}

/// Whether the agent set VALUE to something: what JavaScript, which the
/// old tree read it with, takes for true.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The request for a pull request, in the order gh-aw's examples give
/// its fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PullRequest {
    pub r#type: &'static str,
    pub title: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// The request for a change the agent did not ask to have proposed, from
/// its outcome. One of a run that stopped early says so: the change is a
/// partial one, to be continued.
pub fn default_pull_request(outcome: &Object, run_id: &str) -> PullRequest {
    let summary = outcome.text("summary").unwrap_or_default().trim();
    let first = summary.lines().next().unwrap_or_default();
    let title = cut_words(&squeeze(first), MAX_TITLE_CHARS);
    let partial = match outcome.get("stopped_early") {
        Some(early) if truthy(early) => {
            let why = early
                .as_str()
                .filter(|why| !why.trim().is_empty())
                .map(|why| format!(" ({})", cut(&squeeze(why), MAX_REASON_CHARS)))
                .unwrap_or_default();
            format!("\n\nPartial change: the run stopped early{why}.")
        }
        // An agent that wrote no summary may have been cut off before it
        // could (as by a provider's refusal it took for the end of its
        // turn): its change is not passed off as finished.
        _ if summary.is_empty() => format!("\n\n{NO_SUMMARY}"),
        _ => String::new(),
    };
    let body = if summary.is_empty() {
        format!("Changes from agent run {run_id}.")
    } else {
        summary.to_owned()
    };
    PullRequest {
        r#type: CREATE_PULL_REQUEST,
        title: if title.is_empty() {
            format!("Agent run {run_id}")
        } else {
            title
        },
        body: format!("{body}{partial}"),
        branch: None,
    }
}

/// The checkpoint OUTCOME holds that says the work is not done. One the
/// agent wrote early and never marked complete is unfinished work, as is
/// one it marked in any other way than `"complete": true`, so that what
/// cannot be read is never taken for done; what it says is cut to fit.
fn open_checkpoint(outcome: &Object) -> Option<Checkpoint> {
    let checkpoint = outcome.get(OUTCOME_CHECKPOINT).filter(|c| !c.is_null())?;
    if checkpoint[CHECKPOINT_COMPLETE] == Value::Bool(true) {
        return None;
    }
    let said = |key: &str, default: &str| {
        let text = checkpoint[key].as_str().map(squeeze).unwrap_or_default();
        if text.is_empty() {
            default.to_owned()
        } else {
            cut(&text, MAX_CHECKPOINT_CHARS)
        }
    };
    Some(Checkpoint {
        reason: "incomplete".to_owned(),
        done: said("done", "unknown: the checkpoint does not say"),
        left: said("left", "unknown: the checkpoint does not say"),
        next: said(
            "next",
            "read this change and its description, then continue the task",
        ),
    })
}

/// The checkpoint of work that OUTCOME says is not done: the agent's own
/// open checkpoint, or else, when the run stopped early (as
/// [`mark_stopped_early`] says even after the agent marked its checkpoint
/// complete), one that says why. Under `ready_when_complete` that work
/// would otherwise open ready for review, whoever wrote the request.
fn partial_checkpoint(outcome: &Object) -> Option<Checkpoint> {
    open_checkpoint(outcome).or_else(|| {
        let early = outcome.get("stopped_early").filter(|early| truthy(early))?;
        let left = early
            .as_str()
            .map(|why| cut(&squeeze(why), MAX_REASON_CHARS))
            .filter(|why| !why.is_empty())
            .unwrap_or_else(|| "the run stopped early".to_owned());
        Some(stopped_checkpoint(outcome, left))
    })
}

/// The checkpoint of a pull request made up from OUTCOME, for work that
/// [`default_pull_request`] calls partial: [`partial_checkpoint`], or
/// one for an agent that wrote no summary.
fn fallback_checkpoint(outcome: &Object) -> Option<Checkpoint> {
    partial_checkpoint(outcome).or_else(|| {
        let summary = outcome.text("summary").unwrap_or_default().trim();
        summary
            .is_empty()
            .then(|| stopped_checkpoint(outcome, NO_SUMMARY.to_owned()))
    })
}

/// A checkpoint for work OUTCOME does not say is done, with LEFT.
fn stopped_checkpoint(outcome: &Object, left: String) -> Checkpoint {
    let summary = outcome.text("summary").unwrap_or_default().trim();
    Checkpoint {
        reason: "incomplete".to_owned(),
        done: if summary.is_empty() {
            "unknown: the agent wrote no summary".to_owned()
        } else {
            "what the description above says".to_owned()
        },
        left,
        next: "read this change and its description, then continue the task".to_owned(),
    }
}

/// The `outputs.jsonl` to hand back, and what goes with it.
#[derive(Debug, PartialEq, Eq)]
pub struct Outputs {
    pub text: String,
    /// Whether a patch is to go with it.
    pub wants_patch: bool,
    /// The subject and body of the commit: the pull request's title, the
    /// agent's own or the one made up, and no body. A pull request's body
    /// is written for reviewers (run links, verification, review notes)
    /// and stays out of history; only a push's own `message`, which the
    /// agent writes as a commit message, and the checkpoint of its
    /// request give the commit a body.
    pub message: Option<(String, String)>,
    /// Those of the agent's request for the policy's secondary pull
    /// request, which is never made up: the agent names its `repo`.
    pub secondary: Option<(String, String)>,
}

/// The type of request that carries a run's change, and the branch it
/// goes to: a pull request from the run's own branch, or, for a run that
/// fixes a pull request, a push to that pull request's branch, the
/// policy's base.
pub fn carrier(policy: &Policy, run_id: &str) -> (&'static str, String) {
    if policy.safe_outputs.push_to_pull_request_branch.is_some() {
        (PUSH_TO_PULL_REQUEST_BRANCH, policy.base.clone())
    } else {
        (CREATE_PULL_REQUEST, run_branch(run_id))
    }
}

/// The name of the patch that carries a run's own change.
pub fn patch_name(policy: &Policy, run_id: &str) -> String {
    patch_file_name(&carrier(policy, run_id).1)
}

/// The name of the patch that carries a run's change to TARGET.
pub fn secondary_patch_name(target: &crate::policy::Secondary, run_id: &str) -> String {
    patch_file_name_in(&target.repo, &target.branch(&run_branch(run_id)))
}

/// A push's `message` as the title and body of its commit.
fn split_message(message: &str) -> (String, String) {
    let message = message.trim();
    let (title, body) = message.split_once('\n').unwrap_or((message, ""));
    (
        title.trim().to_owned(),
        body.trim_start_matches('\n').to_owned(),
    )
}

/// The agent's lines, its request for the change given the change's
/// branch, and a request made from its outcome when it changed files
/// without asking for one. A line that is not a JSON object stays as it
/// is, for the check to refuse.
/// Capture has already refused files with more than [`MAX_LINES`] nonblank lines.
pub fn build_outputs(
    agent_text: &str,
    policy: &Policy,
    has_changes: bool,
    outcome: &Object,
    run_id: &str,
) -> Outputs {
    let (kind, branch) = carrier(policy, run_id);
    let push = kind == PUSH_TO_PULL_REQUEST_BRANCH;
    let mut fallback = default_pull_request(outcome, run_id);
    if policy.safe_outputs.ready_when_complete()
        && let Some(checkpoint) = fallback_checkpoint(outcome)
    {
        fallback.body = format!("{}\n\n{}", fallback.body, checkpoint.markdown());
    }
    let mut message = None;
    let mut secondary = None;
    let mut lines: Vec<String> = request_lines(agent_text)
        .map(|line| {
            let Ok(mut item) = serde_json::from_str::<Object>(line) else {
                return line.to_owned();
            };
            // gh-aw takes a type with dashes as well.
            let own_kind = item.text("type").map(|kind| kind.replace('-', "_"));
            // A pull request in the secondary repository: on the run's
            // branch there, and named as the policy names the repository,
            // which gh-aw's handler compares as written. Of several, which
            // the check refuses, the first is the commit's message.
            if own_kind.as_deref() == Some(CREATE_PULL_REQUEST)
                && let Some(target) = &policy.secondary_pull_request
                && item.text("repo").is_some_and(|repo| target.names(repo))
            {
                let text = |key: &str, default: &str| {
                    item.text(key)
                        .filter(|text| !text.trim().is_empty())
                        .unwrap_or(default)
                        .to_owned()
                };
                secondary.get_or_insert_with(|| (text("title", &fallback.title), String::new()));
                item.set("repo", json!(target.repo));
                item.set("branch", json!(target.branch(&run_branch(run_id))));
                return serde_json::to_string(&item).unwrap_or_else(|_| line.to_owned());
            }
            if own_kind.as_deref() != Some(kind) {
                return line.to_owned();
            }
            // A push's own message, as the agent wrote it, before the
            // outcome or a checkpoint is put in it.
            let own_message = item
                .text("message")
                .filter(|text| push && !text.trim().is_empty())
                .map(split_message);
            // gh-aw's handler requires a message, which carries the outcome
            // and any checkpoint; apply commits the patch's own message.
            // Explicit invalid values stay for gh-aw's collector to refuse.
            if push && item.get("message").is_none() {
                item.set(
                    "message",
                    json!(format!("{}\n\n{}", fallback.title, fallback.body)),
                );
            }
            // The agent's own words without a checkpoint, while its outcome
            // says the work is not done or the run stopped early, would
            // open it ready: the outcome's goes with them. One they hold
            // already, or a malformed one, is left for the check to read.
            let field = if push { "message" } else { "body" };
            if policy.safe_outputs.ready_when_complete()
                && let Some(open) = partial_checkpoint(outcome)
                && let Some(words) = item.text(field)
                && matches!(checkpoint::find(words), Ok(None))
            {
                let words = format!("{}\n\n{}", words.trim_end(), open.markdown());
                item.set(field, json!(words));
            }
            let text = |key: &str, default: &str| {
                item.text(key)
                    .filter(|text| !text.trim().is_empty())
                    .unwrap_or(default)
                    .to_owned()
            };
            // Of several, which the check refuses, the first.
            message.get_or_insert_with(|| match own_message {
                Some((title, body)) => (title, with_request_checkpoint(body, item.text(field))),
                None if push => (
                    fallback.title.clone(),
                    with_request_checkpoint(String::new(), item.text(field)),
                ),
                None => (text("title", &fallback.title), String::new()),
            });
            item.set("branch", json!(branch));
            serde_json::to_string(&item).unwrap_or_else(|_| line.to_owned())
        })
        .collect();
    let allowed = push || policy.safe_outputs.create_pull_request.is_some();
    if has_changes && message.is_none() && allowed {
        let request = if push {
            let PullRequest { title, body, .. } = &fallback;
            json!({"type": kind, "message": format!("{title}\n\n{body}"), "branch": branch})
        } else {
            json!(PullRequest {
                branch: Some(branch),
                ..fallback.clone()
            })
        };
        if let Ok(line) = serde_json::to_string(&request) {
            lines.push(line);
            let body = if push {
                with_request_checkpoint(String::new(), Some(&fallback.body))
            } else {
                String::new()
            };
            message = Some((fallback.title, body));
        }
    }
    Outputs {
        text: lines.iter().map(|line| format!("{line}\n")).collect(),
        wants_patch: message.is_some() && has_changes,
        message,
        secondary,
    }
}

/// BODY of a push's commit with the checkpoint its REQUEST's message
/// carries, when BODY holds none, valid or not: apply commits the patch's message, so
/// a checkpoint only in the request would leave the pushed head looking
/// finished. The rest of the outcome stays out of history.
fn with_request_checkpoint(body: String, request: Option<&str>) -> String {
    let Some(Ok(Some(open))) = request.map(checkpoint::find) else {
        return body;
    };
    if !matches!(checkpoint::find(&body), Ok(None)) {
        return body;
    }
    if body.trim().is_empty() {
        open.markdown()
    } else {
        format!("{}\n\n{}", body.trim_end(), open.markdown())
    }
}

fn request_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty())
}

/// Whether LINE of the agent's text may not stand in a commit's message
/// as it is, because of what git makes of it when it reads the patch as
/// a mail (`git am`):
///
/// - the end of the message, the start of a change or the start of
///   another mail. `check` refuses most of these; a line of dashes it
///   cannot tell from the one `format-patch` ends the message with, and
///   git would drop the rest of the message there;
/// - a header in the body, or a `[PATCH]` line, which git takes over the
///   mail's own: the agent's text would choose the commit's author and
///   date, and a subject other than the title;
/// - a scissors line, above which git drops everything when told to
///   look for one;
/// - a sign-off.
fn needs_quoting(line: &str) -> bool {
    let starts_patch = ["---", "@@ -", "Index: ", "diff -"]
        .iter()
        .any(|start| line.starts_with(start));
    // What starts a mail: `From `, and further on a time.
    let starts_mail = line.starts_with("From ")
        && line
            .as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_digit() && w[1] == b':' && w[2].is_ascii_digit());
    let lower = line.trim_start_matches('>').trim_start().to_lowercase();
    let header = IN_BODY_HEADERS.iter().any(|name| {
        lower
            .strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
    });
    let scissors = (line.contains(">8") || line.contains("8<"))
        && line.chars().all(|c| "-<>8 \u{2702}".contains(c));
    starts_patch
        || starts_mail
        || header
        || scissors
        || lower.starts_with(SIGN_OFF)
        || line.trim_start().starts_with(IN_BODY_SUBJECT)
}

fn is_trailer_key(key: &str) -> bool {
    key.starts_with(|c: char| c.is_ascii_alphanumeric())
        && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// Confirm the last paragraph with Git before mail quoting, which can
/// turn plain text into an indented fold. Compare Git's unfolded output
/// to the original spans, but never use it as commit text. Keep mixed
/// paragraphs and any paragraph that needs mail quoting: even a
/// trailer-shaped line there may be part of an example.
fn trailer_removals(
    git: &Git<'_>,
    subject: &str,
    body: &[(String, bool)],
    drop: &[String],
) -> Option<(usize, Vec<bool>)> {
    let end = body.iter().rposition(|(line, _)| !line.is_empty())? + 1;
    let start = body[..end]
        .iter()
        .rposition(|(line, _)| line.is_empty())
        .map_or(0, |i| i + 1);
    if body[start..end].iter().any(|(_, quoted)| *quoted) {
        return None;
    }
    let mut expected = String::new();
    let mut remove = Vec::new();
    for span in body[start..end].chunk_by(|_, (next, _)| next.starts_with(' ')) {
        let ((line, _), folds) = span.split_first()?;
        let (key, value) = line.split_once(':')?;
        let key = key.trim_ascii_end();
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return None;
        }
        expected.push_str(key);
        expected.push_str(": ");
        let value = value.trim_ascii();
        expected.push_str(value);
        let mut has_value = !value.is_empty();
        for (fold, _) in folds {
            if has_value {
                expected.push(' ');
            }
            expected.push_str(fold.trim_ascii());
            has_value = true;
        }
        expected.push('\n');
        remove.resize(
            remove.len() + span.len(),
            drop.iter().any(|d| d.eq_ignore_ascii_case(key)),
        );
    }
    if !remove.contains(&true) {
        return None;
    }
    let mut message = format!("{subject}\n\n");
    for (line, _) in &body[..end] {
        message.push_str(line);
        message.push('\n');
    }
    git.confirms_trailers(&message, &expected)
        .then_some((start, remove))
}

/// The mail-safe title and body followed by the caller's trailers.
pub fn commit_message(title: &str, body: &str, trailers: &[String], run_id: &str) -> String {
    format_commit_message(title, body, trailers, run_id, None)
}

fn format_commit_message(
    title: &str,
    body: &str,
    trailers: &[String],
    run_id: &str,
    filter: Option<(&Git<'_>, &[String])>,
) -> String {
    let plain = |text: &str| -> String {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    let subject = cut(&squeeze(&plain(title)), MAX_SUBJECT_CHARS);
    let subject = if subject.is_empty() {
        format!("Agent run {run_id}")
    } else {
        subject
    };
    let body: Vec<(String, bool)> = body
        .lines()
        .map(|line| plain(&line.replace('\t', "    ")).trim_end().to_owned())
        .map(|line| {
            let quoted = needs_quoting(&line);
            (line, quoted)
        })
        .collect();
    // A body made from the same summary as the title starts by saying
    // the subject again.
    let repeats = body
        .iter()
        .position(|(line, _)| !line.is_empty())
        .filter(|&first| !body[first].1 && body[first].0 == subject);
    let body = &body[repeats.map_or(0, |first| first + 1)..];
    let removals = filter
        .filter(|(_, drop)| !drop.is_empty())
        .and_then(|(git, drop)| trailer_removals(git, &subject, body, drop));
    let body = body
        .iter()
        .enumerate()
        .filter(|(i, _)| {
            !removals
                .as_ref()
                .is_some_and(|(start, remove)| *i >= *start && remove.get(i - start) == Some(&true))
        })
        .map(|(_, (line, quoted))| {
            if *quoted {
                std::borrow::Cow::Owned(format!("{QUOTE}{line}"))
            } else {
                std::borrow::Cow::Borrowed(line.as_str())
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut message = subject;
    for part in [body.trim_matches('\n'), &trailers.join("\n")] {
        if !part.is_empty() {
            message.push_str("\n\n");
            message.push_str(part);
        }
    }
    message.push('\n');
    message
}

/// The author of the commit: `[commit] author`, as `Name <address>`.
pub fn author(commit: &config::Commit) -> Result<(String, String)> {
    match commit.author.as_deref() {
        Some(author) => parse_author(author),
        None => Ok((DEFAULT_AUTHOR.0.to_owned(), DEFAULT_AUTHOR.1.to_owned())),
    }
}

/// The hand-back identity, and whether it also overrides the agent's environment.
pub(super) struct RunAuthor {
    identity: (String, String),
    explicit: bool,
}

impl RunAuthor {
    pub fn launch_env(&self) -> impl Iterator<Item = String> {
        // Leave committer resolution to Git in each checkout. It can
        // determine the signing key, and a session-wide override would win
        // even in checkouts the agent enters after launch.
        self.explicit
            .then(|| identity_env(AUTHOR_VARS, &self.identity))
            .into_iter()
            .flatten()
    }
}

/// A bounds pin is the only author `check` takes; otherwise use [`author`].
pub(super) fn run_author(policy: &Policy, commit: &config::Commit) -> Result<RunAuthor> {
    let identity = match &policy.commit_author {
        Some(pinned) => parse_author(pinned),
        None => author(commit),
    }?;
    Ok(RunAuthor {
        identity,
        explicit: policy.commit_author.is_some() || commit.author.is_some(),
    })
}

/// Assign a Git role without changing any Git configuration.
fn identity_env([name, email]: [&str; 2], author: &(String, String)) -> [String; 2] {
    [
        format!("{name}={}", author.0),
        format!("{email}={}", author.1),
    ]
}

/// `Name <address>` as the name and the address.
fn parse_author(author: &str) -> Result<(String, String)> {
    let parsed = author
        .strip_suffix('>')
        .and_then(|rest| rest.split_once('<'))
        .map(|(name, address)| (name.trim(), address))
        .filter(|(name, address)| {
            !name.is_empty()
                && address.contains('@')
                && !author.contains(|c: char| c.is_control())
                && !address.contains(['<', '>', ' '])
                && !name.contains(['<', '>'])
        });
    let (name, address) =
        parsed.with_context(|| format!("commit.author: {author:?} is not `Name <address>`"))?;
    Ok((name.to_owned(), address.to_owned()))
}

/// Whether every trailer of `[commit] trailers` is one line of `Key:
/// value`, as git reads one, and `[commit] drop-trailers` at most
/// [`MAX_DROP_TRAILERS`] such keys, named only beside trailers of the
/// caller's own: dropping the agent's attribution for none would leave
/// the commit without one.
pub fn check_trailers(commit: &config::Commit) -> Result<()> {
    let is_key =
        |key: &str| !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    for trailer in &commit.trailers {
        let ok = trailer
            .split_once(": ")
            .is_some_and(|(key, value)| is_key(key) && !value.trim().is_empty())
            && !trailer.contains(|c: char| c.is_control());
        anyhow::ensure!(
            ok,
            "commit.trailers: {trailer:?} is not one line of `Key: value`"
        );
    }
    anyhow::ensure!(
        commit.drop_trailers.len() <= MAX_DROP_TRAILERS,
        "commit.drop-trailers: more than {MAX_DROP_TRAILERS} keys"
    );
    anyhow::ensure!(
        commit.drop_trailers.is_empty() || !commit.trailers.is_empty(),
        "commit.drop-trailers: needs commit.trailers to put an attribution in their place"
    );
    for key in &commit.drop_trailers {
        anyhow::ensure!(
            is_trailer_key(key),
            "commit.drop-trailers: {key:?} is not a trailer key such as `Generated-by`"
        );
    }
    Ok(())
}

/// What the run found of the agent's change.
#[derive(Debug, Default)]
pub struct Change {
    /// The paths that differ from the commit the run started from.
    pub files: Vec<String>,
    /// What `summary.json` says of the patch: `{base, bytes}`, or `{base,
    /// error}` for a change that could not be handed back, or null.
    pub patch: Value,
    /// Why a change was not handed back.
    pub dropped: Option<String>,
    /// Why the memory directory was not handed back. Apart from the
    /// change: either goes without the other.
    pub memory_dropped: Option<String>,
    /// Why the test evidence was not handed back, which leaves the change
    /// without it, and its draft saying none was.
    pub test_evidence_dropped: Option<String>,
    /// Why the agent's requests file was not handed back, which takes
    /// the change with it ([`requests_refused`]).
    pub requests_dropped: Option<String>,
    /// As `patch`, for the secondary pull request's repository.
    pub secondary_patch: Value,
    /// Why a change to that repository was not handed back while the
    /// rest was: no request named it.
    pub secondary_dropped: Option<String>,
}

impl Change {
    /// Whether a patch was handed back, for the run's repository or the
    /// secondary one.
    pub fn handed_back_patch(&self) -> bool {
        [&self.patch, &self.secondary_patch]
            .iter()
            .any(|patch| patch["bytes"].is_u64())
    }

    fn drop_patch(&mut self, base: &str, why: String) {
        self.patch = json!({"base": base, "error": why});
        self.dropped = Some(why);
    }

    /// Replaces the run's secrets in the reasons, in place. A reason can
    /// quote what the agent wrote: the value of a malformed
    /// `replacement.json`, a line of its commit message. That can be the
    /// run token, which the agent can read. The reasons go to the job's
    /// log and into the summary, after the staged files are redacted.
    pub fn redact(&mut self, redactor: &mut Redactor) {
        for why in [
            &mut self.dropped,
            &mut self.memory_dropped,
            &mut self.test_evidence_dropped,
            &mut self.requests_dropped,
            &mut self.secondary_dropped,
        ]
        .into_iter()
        .flatten()
        {
            *why = redactor.redact(why).into_owned();
        }
        for patch in [&mut self.patch, &mut self.secondary_patch] {
            if let Some(error) = patch.get("error").and_then(Value::as_str) {
                patch["error"] = json!(redactor.redact(error).into_owned());
            }
        }
    }
}

/// What [`collect`] is given.
pub struct Request<'a> {
    pub runner: &'a dyn Runner,
    /// The agent's home, where its outcome and its requests are.
    pub home: &'a Path,
    pub checkout: &'a Checkout,
    pub policy: &'a Policy,
    pub commit: &'a config::Commit,
    pub run_id: &'a str,
    /// How the session ended; none if it did not say.
    pub harness: Option<&'a RunResult>,
    /// Where `outcome.json` goes.
    pub run_dir: &'a Path,
    /// Where the hand-back goes: nothing is written there if nothing is
    /// handed back.
    pub safe_outputs: &'a Path,
}

/// What became of a file of the agent's that was read.
#[derive(Debug, PartialEq)]
enum AgentFile {
    /// Nothing is at its path: the agent left none.
    Absent,
    /// The agent left something there that is not taken: a link or
    /// another thing than a regular file, one over its limit, or one
    /// that could not be read. Told apart from [`AgentFile::Absent`] so
    /// that what the agent did leave is not quietly made nothing of
    /// (#1463).
    Refused,
    Taken(Vec<u8>),
}

impl AgentFile {
    /// The content, for a reader to which a refused file is as good as
    /// none.
    fn taken(self) -> Option<Vec<u8>> {
        match self {
            Self::Taken(bytes) => Some(bytes),
            Self::Absent | Self::Refused => None,
        }
    }
}

/// The regular file PATH as RUNNER reads it, taken if it is at most MAX
/// bytes.
fn read_agent_file(runner: &dyn Runner, path: &Path, max: usize) -> AgentFile {
    let limit = (max + 1).to_string();
    let Some(path) = path.to_str() else {
        return AgentFile::Refused;
    };
    let argv = [
        "timeout",
        READ_TIMEOUT_S,
        "sh",
        "-c",
        READ_SCRIPT,
        "sh",
        path,
        &limit,
    ];
    let Ok(out) = runner.run(&argv, b"", max + 1) else {
        return AgentFile::Refused;
    };
    if out.status.code() == Some(ABSENT_STATUS) {
        AgentFile::Absent
    } else if out.success() && out.stdout.len() <= max {
        AgentFile::Taken(out.stdout)
    } else {
        AgentFile::Refused
    }
}

/// Why the agent's requests file is not taken, and nothing with it: the
/// requests are the hand-back, and a change goes only with one of them
/// that carries it. A request made up here in their place would hand
/// back the change under words the agent did not write, and open it
/// ready for review although the agent's own request may have said the
/// work was not done (#1463).
fn requests_refused() -> String {
    format!(
        "~/{AGENT_OUTPUTS} is not a regular file of at most {} KiB, or could not be read: \
         none of its requests is taken, nor a change without them",
        MAX_OUTPUTS_BYTES >> 10
    )
}

/// Why REQUESTS, as read, are not taken at all: a file that is refused,
/// or one over [`MAX_LINES`] nonblank lines. Refused whole rather than
/// cut short, so that no prefix of them is published (#2750).
fn requests_not_taken(requests: &AgentFile) -> Option<String> {
    match requests {
        AgentFile::Refused => Some(requests_refused()),
        // The byte cap bounds this read; only seek the first excess line.
        AgentFile::Taken(bytes)
            if request_lines(&String::from_utf8_lossy(bytes))
                .nth(MAX_LINES)
                .is_some() =>
        {
            Some(format!(
                "~/{AGENT_OUTPUTS} exceeds {MAX_LINES} nonblank lines: \
                 none of its requests is taken, nor a change without them"
            ))
        }
        _ => None,
    }
}

/// Why nothing is taken from a session that ended with subagent sessions
/// of the agent's still running (`RunResult::open_children`): what they
/// left in the working tree is half done, and nothing the agent wrote
/// accounts for it.
fn unfinished_subagents(harness: Option<&RunResult>) -> Option<String> {
    let open = harness?.open_children;
    (open > 0).then(|| {
        format!(
            "{open} subagent session(s) were still running when the session ended: \
             none of its requests is taken, nor a change"
        )
    })
}

struct Git<'a> {
    runner: &'a dyn Runner,
    dir: &'a str,
    /// Who its commits are by, as `NAME=value` for its environment.
    identity: Vec<String>,
}

impl<'a> Git<'a> {
    fn new(runner: &'a dyn Runner, dir: &'a str, author: &(String, String)) -> Self {
        Self {
            runner,
            dir,
            identity: identity_env(AUTHOR_VARS, author)
                .into_iter()
                .chain(identity_env(COMMITTER_VARS, author))
                .collect(),
        }
    }
}

impl Git<'_> {
    fn confirms_trailers(&self, message: &str, expected: &str) -> bool {
        // Use Git's default grammar, not the producer checkout's trailer
        // aliases, separators or comment settings.
        let argv = [
            "timeout",
            GIT_TIMEOUT_S,
            "sh",
            "-c",
            "exec env -i PATH=\"$PATH\" \"$@\"",
            "sh",
            "GIT_DIR=/dev/null",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_CONFIG_NOSYSTEM=1",
            "git",
            "interpret-trailers",
            "--parse",
            "--no-divider",
        ];
        self.runner
            .run(&argv, message.as_bytes(), expected.len() + 1)
            .is_ok_and(|out| out.success() && out.stdout == expected.as_bytes())
    }

    fn argv<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let mut argv = vec!["timeout", GIT_TIMEOUT_S, "env"];
        argv.extend(self.identity.iter().map(String::as_str));
        argv.push("git");
        argv.extend(GIT_SETTINGS.iter().flat_map(|&setting| ["-c", setting]));
        argv.extend(["-C", self.dir]);
        argv.extend(args);
        argv
    }

    /// Whether the command ran and succeeded, and what it wrote.
    fn run(&self, args: &[&str], input: &[u8]) -> Option<(i32, Vec<u8>)> {
        let out = self
            .runner
            .run(&self.argv(args), input, MAX_GIT_OUTPUT)
            .ok()?;
        Some((out.status.code()?, out.stdout))
    }

    fn ok(&self, args: &[&str]) -> bool {
        matches!(self.run(args, b""), Some((0, _)))
    }

    /// What the command wrote, cut at LIMIT bytes, if it succeeded or
    /// was cut.
    fn limited(&self, args: &[&str], limit: usize) -> Option<Vec<u8>> {
        let limit_text = limit.to_string();
        let mut argv = vec!["sh", "-c", LIMIT_SCRIPT, "sh", &limit_text];
        argv.extend(self.argv(args));
        let out = self.runner.run(&argv, b"", limit).ok()?;
        // A command whose output was cut was stopped by that.
        let succeeded = String::from_utf8_lossy(&out.stderr).lines().last() == Some("0");
        (out.success() && (succeeded || out.stdout.len() >= limit)).then_some(out.stdout)
    }
}

/// Inspect only the history already fetched, using the policy's exact tips.
/// This is early feedback from the producer checkout, never proof for apply.
pub(crate) struct ReplacementBases<'a> {
    runner: &'a dyn Runner,
    dir: &'a str,
    pinned: &'a str,
    head: &'a str,
}

impl<'a> ReplacementBases<'a> {
    pub(crate) fn new(runner: &'a dyn Runner, dir: &'a Path, policy: &'a Policy) -> Option<Self> {
        let push = policy.safe_outputs.push_to_pull_request_branch.as_ref()?;
        let pinned = push.replacement_base.as_deref()?;
        let head = &push.head;
        (push.replacement_max_commits > 0 && COMMIT_RE.is_match(pinned) && COMMIT_RE.is_match(head))
            .then_some(Self {
                runner,
                dir: dir.to_str()?,
                pinned,
                head,
            })
    }

    fn git(&self, args: &[&str]) -> Option<String> {
        let keys = std::env::vars_os()
            .filter_map(|(key, _)| key.into_string().ok())
            .filter(|key| key.starts_with("GIT_"))
            .collect::<Vec<_>>();
        let mut argv = vec!["timeout", "5s", "env"];
        argv.extend(keys.iter().flat_map(|key| ["-u", key.as_str()]));
        argv.extend([
            "GIT_NO_LAZY_FETCH=1",
            "git",
            "--no-replace-objects",
            "-C",
            self.dir,
        ]);
        argv.extend(args);
        let result = self.runner.run(&argv, b"", MAX_GIT_OUTPUT).ok()?;
        result.success().then(|| result.text())
    }

    fn merge_base(&self) -> Option<String> {
        let base = self.git(&["merge-base", "--all", self.pinned, self.head])?;
        if !COMMIT_RE.is_match(&base) {
            return None;
        }
        if self
            .git(&["rev-parse", "--is-shallow-repository"])?
            .as_str()
            == "false"
        {
            return Some(base);
        }
        // A shallow boundary appears as a root. If any root is visible
        // outside the base's ancestors, incomplete history could hide
        // another merge base. Do not give a definitive answer then.
        let roots = self.git(&[
            "rev-list",
            "--max-count=1",
            "--max-parents=0",
            self.pinned,
            self.head,
            &format!("^{base}"),
            "--",
        ])?;
        roots.is_empty().then_some(base)
    }

    pub(crate) fn guidance(&self) -> String {
        let choice = self.merge_base().map_or_else(
            || format!("No unique merge base was proved in the checkout. To keep the PR's base, verify that `git merge-base --all {} {}` returns exactly one commit with complete history; do not rely on one result from a shallow clone.", self.head, self.pinned),
            |base| format!("To keep the PR's base, rebuild the full series on its unique merge base `{base}`."),
        );
        format!(
            "Replacement series bases: {choice} To rebase, rebuild the full series on the policy's target snapshot `{}`. A newer target snapshot still needs apply to verify it. Do not pick an older target tip or a fork's main in place of the PR's merge base. Pass the base you actually built on to `agentic-job handback replace --base`.\n\n",
            self.pinned,
        )
    }

    /// Apply can admit even an older target commit if the forge has rewound
    /// the branch to it. The checkout cannot attest to that, so warn here.
    pub(crate) fn warning(&self, base: &str) -> Option<String> {
        if base != self.pinned
            && COMMIT_RE.is_match(base)
            && self
                .git(&["merge-base", "--is-ancestor", base, self.pinned])
                .is_some()
            && let Some(merge_base) = self.merge_base()
            && base != merge_base
        {
            return Some(format!(
                "replacement base {base} precedes the policy target snapshot {} and is not the PR's merge base. Apply will refuse it unless it is now the exact target tip. Rebuild the full series on {merge_base} to keep the PR's base, or rebase onto {}.",
                self.pinned, self.pinned,
            ));
        }
        None
    }
}

/// The working tree as one commit on top of BASE, formatted as gh-aw's
/// patch. `Ok(None)` when nothing differs; `Err` is why it cannot be
/// handed back.
fn build_patch(
    git: &Git<'_>,
    base: &str,
    message: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let failed = |what: &str| format!("git {what} failed");
    // Exit status 1: there are differences.
    match git.run(&["diff", "--cached", "--quiet"], b"") {
        Some((0, _)) => return Ok(None),
        Some((1, _)) => {}
        _ => return Err(failed("diff")),
    }
    // The message as it is given: no line of it is a comment.
    let commit = [
        "commit",
        "-q",
        "--no-verify",
        "--cleanup=whitespace",
        "-F",
        "-",
    ];
    if !matches!(git.run(&commit, message.as_bytes()), Some((0, _))) {
        return Err(failed("commit"));
    }
    let formatted = git
        .limited(FORMAT_PATCH, max_bytes + 1)
        .ok_or_else(|| failed("format-patch"))?;
    if formatted.len() > max_bytes {
        return Err(format!("the change is over {max_bytes} bytes"));
    }
    let first = formatted
        .iter()
        .position(|&b| b == b'\n')
        .ok_or("git format-patch gave no patch")?;
    let mut patch = formatted[..=first].to_vec();
    patch.extend_from_slice(format!("{BASE_COMMIT_HEADER}: {base}\n").as_bytes());
    patch.extend_from_slice(&formatted[first + 1..]);
    Ok(Some(patch))
}

/// Stage the working tree, but leave untracked binary build litter out.
/// Already staged or tracked binaries still reach `check`, which refuses them.
fn stage_patch(
    git: &Git<'_>,
    base: &str,
    status: &[u8],
    cache_source: Option<&Path>,
) -> Result<Vec<String>, String> {
    if !git.ok(&["reset", "-q", "--soft", base]) {
        return Err("git reset failed".into());
    }
    if !git.ok(&["add", "--all"]) {
        return Err("git add failed".into());
    }
    let stats = git
        .limited(
            &["diff", "--cached", "--no-renames", "--numstat", "-z"],
            MAX_STATUS_BYTES + 1,
        )
        .filter(|bytes| bytes.len() <= MAX_STATUS_BYTES)
        .ok_or("git diff numstat failed or was too large")?;
    let untracked: HashSet<&[u8]> = status
        .split(|&b| b == 0)
        .filter_map(|entry| entry.strip_prefix(b"?? "))
        .collect();
    let mut paths = Vec::new();
    let mut omitted = Vec::new();
    for entry in stats.split(|&b| b == 0) {
        if let Some(path) = entry.strip_prefix(b"-\t-\t")
            && untracked.contains(&path)
        {
            // Literal, NUL-delimited pathspecs also handle tabs, newlines and
            // names that would otherwise be interpreted as pathspec magic.
            paths.extend_from_slice(b":(literal)");
            paths.extend_from_slice(path);
            paths.push(0);
            omitted.push(String::from_utf8_lossy(path).into_owned());
        }
    }
    if !paths.is_empty()
        && !matches!(
            git.run(
                &[
                    "reset",
                    "-q",
                    base,
                    "--pathspec-from-file=-",
                    "--pathspec-file-nul"
                ],
                &paths
            ),
            Some((0, _))
        )
    {
        return Err("git reset of untracked binary files failed".into());
    }
    if let Some(source) = cache_source {
        refuse_build_caches(git, base, source)?;
    }
    omitted.sort();
    Ok(omitted)
}

/// Stop a working-tree handback from picking up local build output alongside
/// the intended change. This is not an admission rule for standalone patches.
/// Only subdirectories are candidates: the checkout itself is the repository,
/// not a new cache directory inside it.
fn refuse_build_caches(git: &Git<'_>, base: &str, source: &Path) -> Result<(), String> {
    let failed = || "cannot check for build caches within the Git limits".to_owned();
    let added = git
        .limited(
            &[
                "diff",
                "--cached",
                "--name-only",
                "--diff-filter=A",
                "--no-renames",
                "-z",
                base,
            ],
            MAX_STATUS_BYTES + 1,
        )
        .filter(|out| out.len() <= MAX_STATUS_BYTES && (out.is_empty() || out.ends_with(&[0])))
        .ok_or_else(failed)?;
    let paths = || added.split(|&b| b == 0).filter(|path| !path.is_empty());
    let parents = |path| std::iter::successors(parent_dir(path), |dir| parent_dir(dir));
    let mut seen = HashSet::new();
    let mut input = Vec::new();
    for path in paths() {
        for dir in parents(path).take_while(|dir| seen.insert(*dir)) {
            if input.len() + dir.len() + 1 > MAX_STATUS_BYTES {
                return Err(failed());
            }
            input.extend_from_slice(dir);
            input.push(0);
        }
    }
    if input.is_empty() {
        return Ok(());
    }

    let source = source.to_str().ok_or_else(failed)?;
    let mut argv = vec![
        "timeout",
        GIT_TIMEOUT_S,
        "bash",
        "-c",
        CACHE_DIRS_SCRIPT,
        "bash",
        source,
    ];
    argv.extend(git.argv(&["--literal-pathspecs", "ls-tree", "--full-tree", base]));
    let out = git
        .runner
        .run(&argv, &input, input.len())
        .map_err(|_| failed())?;
    if !out.success() {
        return Err(failed());
    }
    let caches: HashSet<_> = out.stdout.split(|&b| b == 0).collect();
    let mut refused = paths().filter(|path| parents(path).any(|dir| caches.contains(dir)));
    const MAX_SHOWN: usize = 16;
    let names: Vec<_> = refused
        .by_ref()
        .take(MAX_SHOWN)
        .map(|path| format!("{:?}", OsStr::from_bytes(path)))
        .collect();
    if names.is_empty() {
        return Ok(());
    }
    let more = if refused.next().is_some() {
        " (and more)"
    } else {
        ""
    };
    Err(format!(
        "build cache paths refused: {}{more}; ignore the cache directories in .gitignore and unstage any already-staged cache files",
        names.join(", ")
    ))
}

fn parent_dir(path: &[u8]) -> Option<&[u8]> {
    let slash = path.iter().rposition(|&b| b == b'/')?;
    Some(&path[..slash])
}

/// Whether the change has Rust in it: a new or changed `.rs` file in
/// STATUS, or one the agent's own commits changed since BASE.
fn touches_rust(git: &Git<'_>, base: &str, status: &[u8]) -> bool {
    let diff = git.run(&["diff", "--quiet", base, "--", "*.rs"], b"");
    let committed = matches!(diff, Some((1, _)));
    committed
        || changed_files(status)
            .iter()
            .any(|file| file.ends_with(".rs"))
}

/// Formats the Rust of the checkout DIR with [`FORMAT_SCRIPT`], as RUNNER,
/// the sandbox user with the agent's confinement. A formatter that is
/// absent or fails is a warning: the change is then taken as it is.
fn format_rust(runner: &dyn Runner, dir: &str) -> bool {
    let mut argv = vec!["env"];
    argv.extend(FORMAT_ENV);
    argv.extend([
        "timeout",
        FORMAT_TIMEOUT_S,
        "sh",
        "-c",
        FORMAT_SCRIPT,
        "sh",
        dir,
    ]);
    match runner.run(&argv, b"", MAX_GIT_OUTPUT) {
        Ok(out) if out.success() => return true,
        Ok(out) if out.status.code() == Some(NO_RUSTFMT_STATUS) => {
            eprintln!("warning: the change is taken unformatted: rustfmt is not installed");
        }
        Ok(out) => eprintln!(
            "warning: the change is taken unformatted: the formatter failed ({})",
            out.status
        ),
        Err(err) => eprintln!("warning: the change is taken unformatted: {err:#}"),
    }
    false
}

/// A workspace formatter may rewrite pre-existing, untouched files (or a
/// repository recipe may create litter). Snapshot the agent's tree first so
/// those changes cannot widen its proposal. All reads and restores stay in
/// the sandbox; `check` still admits the resulting patch independently.
fn format_changed_rust(git: &Git<'_>, base: &str) -> Result<(), String> {
    let names = |args: &[&str]| {
        git.limited(args, MAX_STATUS_BYTES + 1)
            .filter(|out| out.len() <= MAX_STATUS_BYTES && (out.is_empty() || out.ends_with(&[0])))
            .ok_or_else(|| "cannot list files for formatting within the size limit".to_owned())
    };
    if !git.ok(&["add", "--all"]) {
        return Err("cannot snapshot the agent's tree before formatting".into());
    }
    let tree = git
        .run(&["write-tree"], b"")
        .filter(|(status, _)| *status == 0)
        .map(|(_, out)| String::from_utf8_lossy(&out).trim().to_owned())
        .ok_or("cannot snapshot the agent's tree before formatting")?;
    let original = names(&["diff", "--name-only", "--no-renames", "-z", base, &tree])?;
    let allowed: HashSet<&[u8]> = original.split(|&b| b == 0).collect();
    let succeeded = format_rust(git.runner, git.dir);
    if !git.ok(&["add", "--all"]) {
        return Err("cannot stage the formatter's result".into());
    }
    let formatted = names(&[
        "diff",
        "--cached",
        "--name-only",
        "--no-renames",
        "-z",
        &tree,
    ])?;
    let mut restore = Vec::new();
    for path in formatted.split(|&b| b == 0).filter(|path| !path.is_empty()) {
        if !succeeded || !allowed.contains(path) {
            restore.extend_from_slice(b":(literal)");
            restore.extend_from_slice(path);
            restore.push(0);
        }
    }
    if !restore.is_empty()
        && !matches!(
            git.run(
                &[
                    "restore",
                    "--source",
                    &tree,
                    "--staged",
                    "--worktree",
                    "--pathspec-from-file=-",
                    "--pathspec-file-nul",
                ],
                &restore,
            ),
            Some((0, _))
        )
    {
        return Err("cannot restore files outside the formatter's scope".into());
    }
    Ok(())
}

/// The paths `git status --porcelain=v1 -z` lists.
fn changed_files(status: &[u8]) -> Vec<String> {
    let mut files: Vec<String> = status
        .split(|&b| b == 0)
        .filter(|entry| entry.len() > 3)
        .map(|entry| String::from_utf8_lossy(&entry[3..]).into_owned())
        .collect();
    files.sort();
    files
}

#[derive(Serialize)]
struct Base<'a> {
    repo: &'a str,
    r#ref: &'a str,
    commit: &'a str,
}

fn write(path: &Path, content: &[u8]) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("writing {}", path.display()))
}

/// Whether a run of POLICY must leave an output: one that allows any.
/// A turn that ends without one is then not done (the session's
/// `OutputCheck`).
pub fn requires_output(policy: &Policy) -> bool {
    policy.safe_outputs.types().next().is_some()
}

/// Whether the agent left something to hand back: a request, a
/// replacement, or for a branch run that may carry one, a change of its
/// checkout. Asked while the agent still runs, only to decide whether to
/// remind it of its output: [`collect`] decides what is handed back. So a
/// checkout git cannot read counts as changed, and a requests file that
/// is not taken as left: [`missing`] names what is wrong with it.
pub fn has_output(runner: &dyn Runner, home: &Path, checkout: &Checkout, policy: &Policy) -> bool {
    let requests = match read_agent_file(runner, &home.join(AGENT_OUTPUTS), MAX_OUTPUTS_BYTES) {
        AgentFile::Refused => return true,
        requests => requests.taken(),
    };
    if requests.is_some_and(|bytes| {
        if policy.safe_outputs.push_to_pull_request_branch.is_none() {
            return !bytes.trim_ascii().is_empty();
        }
        bytes.split(|b| *b == b'\n').any(|line| {
            let Ok(item) = serde_json::from_slice::<serde_json::Value>(line) else {
                return false;
            };
            let field = match item["type"].as_str() {
                Some("noop") => "message",
                Some("missing_data") => "reason",
                // A push request alone cannot carry a change.
                _ => return false,
            };
            item[field].as_str().is_some_and(|s| !s.trim().is_empty())
        })
    }) {
        return true;
    }
    let replacement = home.join(REPLACEMENT_PATH);
    let Ok(replacement) = clone::utf8(&replacement) else {
        return true;
    };
    if ["-e", "-L"].iter().any(|test| {
        runner
            .run(&["test", test, replacement], b"", MAX_GIT_OUTPUT)
            .is_ok_and(|output| output.success())
    }) {
        return true;
    }
    if policy.kind != Kind::Branch || policy.safe_outputs.patch_carrier().is_none() {
        return false;
    }
    let Ok(dir) = clone::utf8(&checkout.dir) else {
        return true;
    };
    let author = (DEFAULT_AUTHOR.0.to_owned(), DEFAULT_AUTHOR.1.to_owned());
    let git = Git::new(runner, dir, &author);
    // A byte of it is enough to know that something changed.
    let status = git.limited(
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        1,
    );
    let head = git
        .run(&["rev-parse", "--verify", "HEAD"], b"")
        .filter(|(status, _)| *status == 0)
        .map(|(_, out)| String::from_utf8_lossy(&out).trim().to_owned());
    match (status, head) {
        (Some(status), Some(head)) => !status.is_empty() || head != checkout.base_commit,
        _ => true,
    }
}

/// The agent's outcome as it stands, while it still runs.
fn read_outcome(runner: &dyn Runner, home: &Path) -> Option<Object> {
    read_agent_file(runner, &home.join(AGENT_OUTCOME), MAX_OUTCOME_BYTES)
        .taken()
        .and_then(|bytes| serde_json::from_slice::<Object>(&bytes).ok())
}

/// What the agent's open checkpoint says is left and how to go on, as a
/// sentence of the session's to the agent; empty without one.
fn checkpoint_left(runner: &dyn Runner, home: &Path) -> String {
    match read_outcome(runner, home)
        .as_ref()
        .and_then(open_checkpoint)
    {
        Some(open) => format!(
            " Your checkpoint in `{}` says this is left: {} Next: {}",
            home.join(AGENT_OUTCOME).display(),
            open.left,
            open.next
        ),
        None => String::new(),
    }
}

/// Why the agent has not left the output its run requires, for its
/// reminder (`session::OutputCheck`), with what its own checkpoint says
/// is left: agents that forgot their hand-back after a compaction went
/// on from what was left, not from being told to hand back (#813).
pub fn output_missing(
    runner: &dyn Runner,
    home: &Path,
    checkout: &Checkout,
    policy: &Policy,
) -> Option<String> {
    let why = missing(runner, home, checkout, policy)?;
    Some(format!("{why}{}", checkpoint_left(runner, home)))
}

/// What the agent is told after a compaction of its context
/// (`session::Restate`): its TASK, cut, where it hands back, and what its
/// checkpoint says is left, as the agent wrote it. A compacted agent has
/// ended its turn with no hand-back; restating the path and what was left
/// brought one back where a bare reminder did not (#813).
pub fn restatement(runner: &dyn Runner, home: &Path, task: &str) -> String {
    let left = checkpoint_left(runner, home);
    let left = if left.is_empty() {
        format!(
            " There is no open checkpoint in `{}`: if the work is not complete, write one now \
             that says what is done, what is left and how to continue.",
            home.join(AGENT_OUTCOME).display()
        )
    } else {
        left
    };
    format!(
        "Your context was just compacted. Go on with the task this session started with, which \
         begins: \"{}\". Hand back as the brief at its start says: your report and checkpoint \
         in `{}`, your requests in `{}`.{left}",
        cut_words(&squeeze(task), MAX_TASK_EXCERPT_CHARS),
        home.join(AGENT_OUTCOME).display(),
        home.join(AGENT_OUTPUTS).display(),
    )
}

/// A fix must not silently succeed with work stranded in a rebase or an
/// unmerged index, even if it also wrote a request. This is a completion
/// check, not output admission: `check` still validates every proposal.
fn missing(
    runner: &dyn Runner,
    home: &Path,
    checkout: &Checkout,
    policy: &Policy,
) -> Option<String> {
    if policy.safe_outputs.push_to_pull_request_branch.is_some() {
        let unreadable = || Some("The fix checkout could not be inspected.".to_owned());
        let Ok(dir) = clone::utf8(&checkout.dir) else {
            return unreadable();
        };
        let author = (DEFAULT_AUTHOR.0.to_owned(), DEFAULT_AUTHOR.1.to_owned());
        let git = Git::new(runner, dir, &author);
        for name in ["rebase-merge", "rebase-apply"] {
            let Some(path) = git.run(&["rev-parse", "--git-path", name], b"") else {
                return unreadable();
            };
            if path.0 != 0 {
                return unreadable();
            }
            let path = String::from_utf8_lossy(&path.1);
            let path = checkout.dir.join(path.trim());
            let Ok(path) = clone::utf8(&path) else {
                return unreadable();
            };
            if runner
                .run(&["test", "-e", path], b"", MAX_GIT_OUTPUT)
                .is_ok_and(|out| out.success())
            {
                return Some(
                    "A rebase is still in progress. Finish or abort it before handing back.".into(),
                );
            }
        }
        match git.limited(&["ls-files", "--unmerged", "-z"], 1) {
            Some(out) if out.is_empty() => {}
            Some(_) => {
                return Some(
                    "The working tree has unresolved conflicts. Resolve them before handing back."
                        .into(),
                );
            }
            None => return unreadable(),
        }
    }
    // Before what counts as left: a requests file that is not taken is
    // left, and would otherwise pass as the hand-back of a change that
    // `collect` then drops with it, with nobody having told the agent.
    let requests = read_agent_file(runner, &home.join(AGENT_OUTPUTS), MAX_OUTPUTS_BYTES);
    if let Some(why) = requests_not_taken(&requests) {
        return Some(format!(
            "{why}. Rewrite it as one regular file within those limits before handing back."
        ));
    }
    (!has_output(runner, home, checkout, policy)).then(|| "No hand-back was left.".to_owned())
}

/// Collects what the agent left: its outcome into the run's results, and
/// its requests, its change and its memory into the hand-back.
///
/// An error is this machine's (a directory that cannot be written).
/// Whatever is wrong with what the agent left is not: a file that is
/// missing, too big or not what it should be counts as not written, and
/// a change or a memory that cannot be handed back is dropped, with the
/// reason in the result.
pub fn collect(request: &Request<'_>) -> Result<Change> {
    collect_snapshot(request, request.checkout)
}

/// In a preview, the snapshot excludes ignored files. Probe cache markers
/// in the original checkout so ignoring just the tag cannot hide its cache.
pub(crate) fn collect_snapshot(request: &Request<'_>, source: &Checkout) -> Result<Change> {
    let mut change = collect_change(request, source)?;
    // Collected whatever became of the change, of an analysis run too.
    if let Some(rules) = &request.policy.memory {
        match pack_memory(request.runner, &request.home.join(MEMORY_DIR), rules) {
            Ok(None) => {}
            Ok(Some(json)) => {
                create_dir(request.safe_outputs)?;
                write(&request.safe_outputs.join(memory::MEMORY_FILE), &json)?;
            }
            Err(why) => change.memory_dropped = Some(why),
        }
    }
    if let Some(rules) = &request.policy.test_evidence {
        match pack_test_evidence(request, rules, &change) {
            Ok(files) => {
                for (name, content) in files {
                    create_dir(request.safe_outputs)?;
                    write(&request.safe_outputs.join(name), &content)?;
                }
            }
            Err(why) => change.test_evidence_dropped = Some(why),
        }
    }
    Ok(change)
}

/// The agent's `~/out/test-evidence.json` and the logs of its attempts,
/// by their names in the hand-back, read by the request's runner as the
/// agent's change is; none where there is no manifest. `Err` is why they
/// are not handed back: `check` would refuse them, and the change with
/// them. Their tree is apply's to bind; the rest is held to `check`'s
/// rules here, against the base of the patch CHANGE handed back.
fn pack_test_evidence(
    request: &Request<'_>,
    rules: &crate::policy::TestEvidence,
    change: &Change,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let out = request.home.join(AGENT_EVIDENCE_DIR);
    let shown = |name: &str| format!("~/{AGENT_EVIDENCE_DIR}/{name}");
    let manifest_name = test_evidence::TEST_EVIDENCE_FILE;
    let max = test_evidence::MAX_MANIFEST_BYTES as usize;
    let manifest = match read_agent_file(request.runner, &out.join(manifest_name), max) {
        AgentFile::Absent => return Ok(Vec::new()),
        AgentFile::Refused => {
            return Err(format!(
                "{} is not a regular file of at most {} KiB",
                shown(manifest_name),
                max >> 10
            ));
        }
        AgentFile::Taken(bytes) => bytes,
    };
    if request
        .policy
        .safe_outputs
        .push_to_pull_request_branch
        .is_some()
    {
        return Err("test evidence goes only beside a pull request's patch".to_owned());
    }
    let base = change.patch["base"]
        .as_str()
        .filter(|_| change.patch["bytes"].is_u64())
        .ok_or_else(|| "no patch was handed back to bind the test evidence to".to_owned())?;
    let max = usize::try_from(rules.max_log_bytes).unwrap_or(usize::MAX - 1);
    let mut files = vec![(manifest_name.to_owned(), manifest)];
    for attempt in 1..=rules.max_attempts {
        let name = test_evidence::log_name(attempt);
        match read_agent_file(request.runner, &out.join(&name), max) {
            AgentFile::Absent => {}
            AgentFile::Refused => {
                return Err(format!(
                    "{} is not a regular file of at most {max} bytes",
                    shown(&name)
                ));
            }
            AgentFile::Taken(bytes) => files.push((name, bytes)),
        }
    }
    let logs: std::collections::BTreeSet<&str> =
        files[1..].iter().map(|(name, _)| name.as_str()).collect();
    test_evidence::check(&files[0].1, &logs, rules, base).map_err(|err| format!("{err:#}"))?;
    // The upload gate and `check` would refuse the whole hand-back for it,
    // change and all: the evidence alone goes.
    if let Some((name, _)) = files
        .iter()
        .find(|(_, content)| crate::redact::is_secret_shaped(content))
    {
        return Err(format!("a secret-shaped string in {}", shown(name)));
    }
    Ok(files)
}

/// The memory directory DIR as `memory.json`, read by RUNNER as the
/// agent's change is; `Ok(None)` where there is none, which leaves the
/// memory as it was, where an empty directory empties it. `Err` is why
/// it is not handed back: anything but flat regular files `check` takes.
fn pack_memory(
    runner: &dyn Runner,
    dir: &Path,
    rules: &crate::policy::Memory,
) -> Result<Option<Vec<u8>>, String> {
    let shown = format!("~/{MEMORY_DIR}");
    let text = dir
        .to_str()
        .ok_or_else(|| format!("{shown} is not UTF-8"))?;
    let test = |flag: &str| {
        runner
            .run(&["test", flag, text], b"", MAX_GIT_OUTPUT)
            .map(|out| out.success())
            .map_err(|_| format!("{shown} could not be inspected"))
    };
    if test("-L")? {
        return Err(format!("{shown} is a symbolic link"));
    }
    if !test("-e")? {
        return Ok(None);
    }
    if !test("-d")? {
        return Err(format!("{shown} is not a directory"));
    }
    // Listed, not followed: a link is an entry like any other, and refused.
    // Cut at the limit, as `Git::limited` cuts, so that too much is said
    // to be so and not taken for a listing that failed.
    let limit = (rules.max_files as usize + 1) * MEMORY_ENTRY_BYTES;
    let cut_at = (limit + 1).to_string();
    let argv = [
        "sh",
        "-c",
        LIMIT_SCRIPT,
        "sh",
        &cut_at,
        "timeout",
        READ_TIMEOUT_S,
        "find",
        text,
        "-mindepth",
        "1",
        "-maxdepth",
        "1",
        "-printf",
        "%y %f\\0",
    ];
    let out = runner
        .run(&argv, b"", limit + 1)
        .map_err(|_| format!("{shown} could not be listed"))?;
    if out.stdout.len() > limit {
        return Err(format!(
            "{shown} has more than {} entries, or names too long",
            rules.max_files
        ));
    }
    let listed = String::from_utf8_lossy(&out.stderr).lines().last() == Some("0");
    if !out.success() || !listed {
        return Err(format!("{shown} could not be listed"));
    }
    let listing = out.stdout;
    let mut files = MemoryFiles::default();
    for entry in listing.split(|&b| b == 0).filter(|entry| !entry.is_empty()) {
        let entry = String::from_utf8_lossy(entry);
        let (kind, name) = entry.split_at_checked(2).unwrap_or(("", &entry));
        // Every rejection below may quote the name, even when no file is read.
        if crate::redact::is_secret_shaped(name.as_bytes()) {
            return Err(format!("a secret-shaped string in {shown}"));
        }
        if kind != "f " {
            return Err(format!("{shown}/{name:?} is not a regular file"));
        }
        memory::check_name(name, rules).map_err(|err| format!("{err:#}"))?;
        let max = usize::try_from(rules.max_file_bytes).unwrap_or(usize::MAX - 1);
        let content = read_agent_file(runner, &dir.join(name), max)
            .taken()
            .ok_or_else(|| {
                format!("{shown}/{name:?} is not a regular file of at most {max} bytes")
            })?;
        let content =
            String::from_utf8(content).map_err(|_| format!("{shown}/{name:?} is not UTF-8"))?;
        files.files.insert(name.to_owned(), content);
    }
    let json = serde_json::to_vec(&files).map_err(|err| err.to_string())?;
    // `check` takes it again on another machine; this names the reason
    // in the agent job, not after.
    memory::check(&json, rules).map_err(|err| format!("{err:#}"))?;
    if json.len() as u64 > memory::max_json_bytes(rules) {
        return Err(format!("{} is too big", memory::MEMORY_FILE));
    }
    // The upload gate and `check` would refuse the whole hand-back for it,
    // change and all: the notes alone go.
    if crate::redact::is_secret_shaped(&json) {
        return Err(format!("a secret-shaped string in {shown}"));
    }
    Ok(Some(json))
}

fn collect_change(request: &Request<'_>, source: &Checkout) -> Result<Change> {
    let Request {
        runner,
        checkout,
        policy,
        run_id,
        ..
    } = *request;
    let base = checkout.base_commit.as_str();
    // The request carries the policy's caller-bound attempt, not an identity
    // reconstructed from outcome.json or inference registration. These local
    // consistency checks do not prove an uploaded artifact's producer attempt.
    if let Some(identity) = &policy.continuation {
        identity.validate(policy)?;
        anyhow::ensure!(
            identity.run_id.to_string() == run_id,
            "continuation request differs from admitted run"
        );
        anyhow::ensure!(
            identity.head == base,
            "continuation checkout differs from admitted head"
        );
    }
    let author = run_author(policy, request.commit)?.identity;
    let dir = clone::utf8(&checkout.dir)?;
    let git = Git::new(runner, dir, &author);
    let read_status = || {
        git.limited(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
            ],
            MAX_STATUS_BYTES,
        )
    };
    let status = read_status();
    let files = changed_files(status.as_deref().unwrap_or_default());
    // Commits of its own count as a change too, though it was asked to
    // make none.
    let head = git
        .run(&["rev-parse", "--verify", "HEAD"], b"")
        .filter(|(status, _)| *status == 0)
        .map(|(_, out)| String::from_utf8_lossy(&out).trim().to_owned());
    // A checkout git can no longer read is not one without changes.
    let unreadable = status.is_none() || head.is_none();
    let changed = !files.is_empty() || head.as_deref().is_some_and(|head| head != base);

    let outcome = read_agent_file(runner, &request.home.join(AGENT_OUTCOME), MAX_OUTCOME_BYTES)
        .taken()
        .and_then(|bytes| serde_json::from_slice::<Object>(&bytes).ok())
        .unwrap_or_default();
    let mut outcome = mark_stopped_early(outcome, request.harness);
    // Read once, for every path below. One the agent left that is not
    // taken ends the hand-back here, with the reason in the result: the
    // outcome is still the agent's report, and is saved.
    let requests = read_agent_file(runner, &request.home.join(AGENT_OUTPUTS), MAX_OUTPUTS_BYTES);
    // Refused before making any fallback carrier, a replacement's included.
    if let Some(why) =
        requests_not_taken(&requests).or_else(|| unfinished_subagents(request.harness))
    {
        let mut text = serde_json::to_string(&outcome).context("writing the outcome")?;
        text.push('\n');
        write(&request.run_dir.join(OUTCOME_FILE), text.as_bytes())?;
        let mut change = Change {
            files,
            requests_dropped: Some(why.clone()),
            ..Change::default()
        };
        if policy.kind == Kind::Branch && (changed || unreadable) {
            change.drop_patch(base, format!("changes dropped: {why}"));
        } else if changed && !unreadable {
            change.drop_patch(
                base,
                "changes dropped: an analysis run hands back no change".to_owned(),
            );
        }
        return Ok(change);
    }
    let agent_text = requests
        .taken()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    // An explicit replacement is the complete series, not a working-tree
    // fixup. Never reset/squash the producer's checkout on this path.
    let replacement_path = request.home.join(REPLACEMENT_PATH);
    let replacement_path_text = clone::utf8(&replacement_path)?;
    let has_replacement = ["-e", "-L"].iter().any(|test| {
        runner
            .run(&["test", test, replacement_path_text], b"", MAX_GIT_OUTPUT)
            .is_ok_and(|output| output.success())
    });
    if has_replacement {
        let text = serde_json::to_vec(&outcome)?;
        write(&request.run_dir.join(OUTCOME_FILE), &text)?;
        let mut change = Change {
            files,
            ..Change::default()
        };
        let max = usize::try_from(policy.replacement_read_limit()).unwrap_or(usize::MAX - 1);
        let content = read_agent_file(runner, &replacement_path, max).taken();
        let outputs = build_outputs(&agent_text, policy, true, &outcome, run_id);
        if policy.safe_outputs.push_to_pull_request_branch.is_none()
            || !outputs.wants_patch
            || content.is_none()
        {
            change.drop_patch(
                base,
                "replacement requires a push request and a bounded regular replacement.json".into(),
            );
            return Ok(change);
        }
        if let Some(content) = content {
            // Shell command substitution removes final newlines. Repair only
            // that transport loss; the unchanged strict checker still parses
            // every mail and bounds the normalized JSON before accepting it.
            let mut content = content;
            if let Ok(mut series) =
                serde_json::from_slice::<crate::check::replacement::Replacement>(&content)
            {
                let mut repaired = false;
                for mail in &mut series.commits {
                    if !mail.ends_with('\n') {
                        mail.push('\n');
                        repaired = true;
                    }
                }
                if repaired {
                    eprintln!("warning: restored missing final newline in replacement mail");
                    content = serde_json::to_vec(&series)?;
                }
            }
            // Check refuses it again on another machine; this only names a
            // malformed series in the agent job, not after check.
            if let Some(push) = &policy.safe_outputs.push_to_pull_request_branch
                && let Err(error) = crate::check::replacement::check(
                    &content,
                    push,
                    policy.replacement_read_limit(),
                )
            {
                change.drop_patch(base, format!("replacement.json: {error:#}"));
                return Ok(change);
            }
            create_dir(request.safe_outputs)?;
            write(
                &request
                    .safe_outputs
                    .join(crate::check::replacement::REPLACEMENT_FILE),
                &content,
            )?;
            write(
                &request.safe_outputs.join(OUTPUTS_FILE),
                outputs.text.as_bytes(),
            )?;
            change.patch = json!({"base": base, "bytes": content.len()});
        }
        return Ok(change);
    }
    let staged = if policy.kind == Kind::Branch && changed && !unreadable {
        let formatting = if request.commit.format
            && touches_rust(&git, base, status.as_deref().unwrap_or_default())
        {
            format_changed_rust(&git, base)
        } else {
            Ok(())
        };
        formatting.and_then(|()| {
            stage_patch(
                &git,
                base,
                status.as_deref().unwrap_or_default(),
                request
                    .commit
                    .refuse_build_caches
                    .then_some(source.dir.as_path()),
            )
        })
    } else {
        Ok(Vec::new())
    };
    if let Ok(omitted) = &staged
        && !omitted.is_empty()
    {
        // Only added to what the agent said: a summary that is this note
        // alone would become the title of the pull request.
        if let Some(summary) = outcome
            .text("summary")
            .filter(|summary| !summary.trim().is_empty())
        {
            let summary = format!(
                "{summary}\nHand-back omitted {} untracked binary file(s); see {OMITTED_BINARY_FILES}.",
                omitted.len()
            );
            outcome.set("summary", json!(summary));
        }
        outcome.set(OMITTED_BINARY_FILES, json!(omitted));
    }
    let mut text = serde_json::to_string(&outcome).context("writing the outcome")?;
    text.push('\n');
    write(&request.run_dir.join(OUTCOME_FILE), text.as_bytes())?;

    // An analysis run's change is not handed back.
    let only_litter = staged
        .as_ref()
        .is_ok_and(|omitted| !omitted.is_empty() && git.ok(&["diff", "--cached", "--quiet"]));
    let has_changes = changed && !only_litter && policy.kind == Kind::Branch;
    let mut change = Change {
        files,
        ..Change::default()
    };
    // Said, as the old tree did, so that work the brief did not ask for is
    // not lost without a word.
    if policy.kind != Kind::Branch && changed && !unreadable {
        change.drop_patch(
            base,
            "changes dropped: an analysis run hands back no change".to_owned(),
        );
    }
    if policy.kind != Kind::Branch && agent_text.is_empty() {
        return Ok(change);
    }
    if unreadable && policy.kind == Kind::Branch {
        change.drop_patch(base, "git cannot read the checkout any more".to_owned());
    }

    let outputs = build_outputs(&agent_text, policy, has_changes, &outcome, run_id);
    // Explicit opt-in only. A raw outcome or noop never creates this candidate.
    // These are producer declarations; the independent checker repeats the
    // structural checks and obtains verification from the read-only Actions API.
    if policy
        .continuation
        .as_ref()
        .is_some_and(|identity| identity.verification.is_some())
    {
        let candidate = read_agent_file(
            runner,
            &request.home.join("out").join(crate::check::unchanged::FILE),
            crate::check::unchanged::MAX_BYTES as usize,
        );
        anyhow::ensure!(
            candidate != AgentFile::Refused,
            "unchanged candidate is not a bounded readable regular file"
        );
        if let Some(bytes) = candidate.taken() {
            let parsed: crate::check::unchanged::Candidate =
                serde_json::from_slice(&bytes).context("unchanged candidate")?;
            parsed.validate(
                policy
                    .continuation
                    .as_ref()
                    .context("missing continuation")?,
            )?;
            anyhow::ensure!(
                !changed && !unreadable && !has_changes,
                "changed or unreadable checkout claimed unchanged"
            );
            anyhow::ensure!(
                outcome.get("stopped_early") == Some(&Value::Null)
                    && outcome.get(OUTCOME_CHECKPOINT)
                        == Some(&serde_json::to_value(&parsed.checkpoint)?),
                "unchanged candidate differs from explicit complete, non-stopped outcome"
            );
            create_dir(request.safe_outputs)?;
            write(
                &request.safe_outputs.join(crate::check::unchanged::FILE),
                &bytes,
            )?;
        }
    }
    // Made before anything is written: a hand-back either holds every
    // patch its requests need, or, as in the old tree, none of its files.
    let mut patches = Vec::new();
    if let (true, Some((title, body))) = (outputs.wants_patch, &outputs.message) {
        let commit = &request.commit;
        let message = format_commit_message(
            title,
            body,
            &commit.trailers,
            run_id,
            Some((&git, &commit.drop_trailers)),
        );
        let max = usize::try_from(policy.patch_read_limit()).unwrap_or(usize::MAX - 1);
        match staged.and_then(|_| build_patch(&git, base, &message, max)) {
            Err(why) => {
                // As in the old tree, the requests go with the change.
                change.drop_patch(base, why);
                return Ok(change);
            }
            // Commits of its own that leave the tree as it was: a request
            // for a patch without one, which `check` would refuse whole.
            Ok(None) => {
                change.drop_patch(
                    base,
                    "the run's commits leave the tree as it was at the base, so there is no change to hand back".to_owned(),
                );
                return Ok(change);
            }
            Ok(Some(patch)) => {
                change.patch = json!({"base": base, "bytes": patch.len()});
                let base_file = Base {
                    repo: &policy.repo,
                    r#ref: &policy.base,
                    commit: base,
                };
                patches.push((
                    patch_name(policy, run_id),
                    patch,
                    BASE_FILE,
                    serde_json::to_string(&base_file).context("writing the base")?,
                ));
            }
        }
    }
    if let (Some(target), Some(tree), Kind::Branch) = (
        &policy.secondary_pull_request,
        &checkout.secondary,
        policy.kind,
    ) {
        let tree_base = tree.base_commit.as_str();
        let cache_source = source
            .secondary
            .as_deref()
            .filter(|_| request.commit.refuse_build_caches);
        match secondary_patch(
            request,
            tree,
            &author,
            outputs.secondary.as_ref(),
            cache_source,
        ) {
            Err(why) => {
                let why = format!("the change to {}, for its pull request: {why}", target.repo);
                change.secondary_patch = json!({"base": tree_base, "error": why});
                change.drop_patch(base, why);
                return Ok(change);
            }
            Ok(SecondaryChange::Unchanged) => {}
            Ok(SecondaryChange::Unasked) => {
                let why = format!(
                    "changes to {} dropped: no create_pull_request names it as its `repo`",
                    target.repo
                );
                change.secondary_patch = json!({"base": tree_base, "error": why});
                change.secondary_dropped = Some(why);
            }
            Ok(SecondaryChange::Patch(patch, omitted)) => {
                change.secondary_patch = json!({"base": tree_base, "bytes": patch.len()});
                // Said, as for the run's own, in the summary.
                if !omitted.is_empty() {
                    change.secondary_patch[OMITTED_BINARY_FILES] = json!(omitted);
                }
                let base_file = Base {
                    repo: &target.repo,
                    r#ref: &target.base,
                    commit: tree_base,
                };
                patches.push((
                    secondary_patch_name(target, run_id),
                    patch,
                    SECONDARY_BASE_FILE,
                    serde_json::to_string(&base_file).context("writing the base")?,
                ));
            }
        }
    }
    for (name, patch, base_name, mut base_text) in patches {
        create_dir(request.safe_outputs)?;
        write(&request.safe_outputs.join(name), &patch)?;
        base_text.push('\n');
        write(&request.safe_outputs.join(base_name), base_text.as_bytes())?;
    }
    if !outputs.text.is_empty() {
        create_dir(request.safe_outputs)?;
        write(
            &request.safe_outputs.join(OUTPUTS_FILE),
            outputs.text.as_bytes(),
        )?;
    }
    if has_changes && !outputs.wants_patch {
        change.drop_patch(
            base,
            format!(
                "changes dropped: {} is not an allowed output",
                carrier(policy, run_id).0
            ),
        );
    }
    Ok(change)
}

/// What became of the clone of the secondary pull request's repository.
enum SecondaryChange {
    Unchanged,
    /// Changed, without a request that names the repository.
    Unasked,
    /// The patch, and the untracked binary files left out of it.
    Patch(Vec<u8>, Vec<String>),
}

/// The change of TREE, the clone of the secondary pull request's
/// repository, as a patch of its own, made as the run's own is, by AUTHOR,
/// with the title of the agent's request for it (MESSAGE) and
/// within the secondary's own byte budget. `Err` is why it cannot be
/// handed back.
fn secondary_patch(
    request: &Request<'_>,
    tree: &Checkout,
    author: &(String, String),
    message: Option<&(String, String)>,
    cache_source: Option<&Checkout>,
) -> Result<SecondaryChange, String> {
    let Some(target) = &request.policy.secondary_pull_request else {
        return Ok(SecondaryChange::Unchanged);
    };
    let unreadable = || "git cannot read the checkout any more".to_owned();
    let dir = clone::utf8(&tree.dir).map_err(|_| unreadable())?;
    let git = Git::new(request.runner, dir, author);
    let base = tree.base_commit.as_str();
    let status = git
        .limited(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
            ],
            MAX_STATUS_BYTES,
        )
        .ok_or_else(unreadable)?;
    let head = git
        .run(&["rev-parse", "--verify", "HEAD"], b"")
        .filter(|(status, _)| *status == 0)
        .map(|(_, out)| String::from_utf8_lossy(&out).trim().to_owned())
        .ok_or_else(unreadable)?;
    if status.is_empty() && head == base {
        return Ok(SecondaryChange::Unchanged);
    }
    let omitted = stage_patch(
        &git,
        base,
        &status,
        cache_source.map(|tree| tree.dir.as_path()),
    )?;
    // Untracked binary litter alone, or commits that leave the tree as it
    // was: nothing to propose.
    if git.ok(&["diff", "--cached", "--quiet"]) {
        return Ok(SecondaryChange::Unchanged);
    }
    let Some((title, body)) = message else {
        return Ok(SecondaryChange::Unasked);
    };
    let commit = &request.commit;
    let message = commit_message(title, body, &commit.trailers, request.run_id);
    let max = usize::try_from(target.max_patch_bytes).unwrap_or(usize::MAX - 1);
    Ok(match build_patch(&git, base, &message, max)? {
        Some(patch) => SecondaryChange::Patch(patch, omitted),
        None => SecondaryChange::Unchanged,
    })
}

fn create_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use super::*;
    use crate::check;
    use crate::policy::SafeOutputs;
    use crate::run::enter::Unconfined;
    use crate::session::Limits;

    const RUN_ID: &str = "42";

    fn policy(kind: Kind, outputs: Value) -> Policy {
        Policy {
            external: None,
            continuation: None,
            stack_base: None,
            advisory: None,
            context: Vec::new(),
            repo: "o/r".into(),
            clone_url: "https://example.invalid/o/r".into(),
            base: "main".into(),
            kind,
            max_outputs: 3,
            max_patch_bytes: Some(1 << 20),
            safe_outputs: serde_json::from_value::<SafeOutputs>(outputs).unwrap(),
            commit_author: None,
            push_repo: None,
            private: false,
            allowed_domains: Vec::new(),
            allow_http: Vec::new(),
            memory: None,
            test_evidence: None,
            forge: Default::default(),
            contract: crate::policy::CONTRACT,
            secondary_pull_request: None,
            native_handlers: Vec::new(),
            provenance_footer: None,
        }
    }

    fn pull_requests() -> Value {
        json!({
            "create_pull_request": {
                "max": 1, "protected_files": ["CODEOWNERS"], "protect_top_level_dot_folders": true,
                "protected_files_policy": "blocked", "draft": true, "max_patch_size": 1024,
                "max_patch_files": 100,
            },
            "noop": {"max": 1},
        })
    }

    fn object(value: Value) -> Object {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn no_requests_overrides_a_success_claim() {
        let why = "the agent made no model request within the first five minutes";
        let got = mark_stopped_early(
            object(json!({"summary": "success", "stopped_early": null})),
            Some(&harness(Outcome::NoRequests, Some(why))),
        );
        assert_eq!(got.text("summary"), Some(why));
        assert_eq!(got.text("stopped_early"), Some(why));
    }

    fn harness(result: Outcome, message: Option<&str>) -> RunResult {
        RunResult {
            schema: crate::session::RESULT_SCHEMA.into(),
            agent: "fake".into(),
            command: Vec::new(),
            result,
            stop_reason: None,
            count_loss: None,
            message: message.map(str::to_owned),
            started_at: String::new(),
            finished_at: String::new(),
            duration_s: 0,
            limits: Limits {
                timeout_s: 60,
                budget_aic: None,
                max_requests: None,
                max_tasks: None,
                max_repeats: None,
                ..Limits::default()
            },
            handed_back: false,
            reminded: false,
            no_handback: false,
            open_children: 0,
            item_watch_failed: false,
            stalls: 0,
            stall_retries: 0,
            provider_error: None,
            resends: 0,
            resend_wait_s: 0,
            fallback_model: None,
            session: None,
        }
    }

    /// The old tree's cases, from `handback.test.mjs`.
    #[test]
    fn outputs() {
        let outcome = object(json!({"summary": "Fix the parser.\nIt dropped the last line."}));
        let branch = run_branch(RUN_ID);
        let made_up = format!(
            "{{\"type\":\"create_pull_request\",\"title\":\"Fix the parser.\",\
             \"body\":\"Fix the parser.\\nIt dropped the last line.\",\"branch\":\"{branch}\"}}\n"
        );
        let own = |kind: &str| {
            format!(
                "{{\"type\":\"{kind}\",\"title\":\"T\",\"body\":\"B\",\"branch\":\"{branch}\"}}\n"
            )
        };
        // (the case, the agent's text, whether it changed files, the text, a patch)
        let cases: &[(&str, &str, bool, String, bool)] = &[
            ("nothing", "", false, String::new(), false),
            (
                "a change the agent did not request",
                "",
                true,
                made_up,
                true,
            ),
            (
                "the agent's own request gets the run's branch",
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"B\",\"branch\":\"evil/../x\"}\n",
                true,
                own("create_pull_request"),
                true,
            ),
            (
                "dashes in the type",
                "{\"type\":\"create-pull-request\",\"title\":\"T\",\"body\":\"B\"}",
                true,
                own("create-pull-request"),
                true,
            ),
            (
                "a noop without changes",
                "{\"type\":\"noop\",\"message\":\"m\"}",
                false,
                "{\"type\":\"noop\",\"message\":\"m\"}\n".into(),
                false,
            ),
            (
                "a request without changes has no patch",
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"B\"}",
                false,
                own("create_pull_request"),
                false,
            ),
            (
                "a line that is not JSON stays for the check",
                "oops\n",
                false,
                "oops\n".into(),
                false,
            ),
            (
                "neither does an array",
                "  [1]  \n\n",
                false,
                "[1]\n".into(),
                false,
            ),
        ];
        let policy = policy(Kind::Branch, pull_requests());
        for (name, agent_text, has_changes, text, wants_patch) in cases {
            let got = build_outputs(agent_text, &policy, *has_changes, &outcome, RUN_ID);
            assert_eq!(got.text, *text, "{name}");
            assert_eq!(got.wants_patch, *wants_patch, "{name}");
        }
        // The commit's subject is the request's own title, and the
        // outcome's where it has none; neither body is the commit's.
        let cases = [
            (
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":7}",
                "T",
            ),
            (
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"## Summary\\nB\"}",
                "T",
            ),
            (
                "{\"type\":\"create_pull_request\",\"title\":\" \",\"body\":\"B\"}",
                "Fix the parser.",
            ),
            ("", "Fix the parser."),
        ];
        for (agent_text, subject) in cases {
            let got = build_outputs(agent_text, &policy, true, &outcome, RUN_ID);
            assert_eq!(
                got.message,
                Some((subject.into(), String::new())),
                "{agent_text}"
            );
        }
        // Not allowed: no pull request is made up for the change.
        let noop_only = self::policy(Kind::Branch, json!({"noop": {"max": 1}}));
        let got = build_outputs("", &noop_only, true, &outcome, RUN_ID);
        assert_eq!((got.text.as_str(), got.wants_patch), ("", false));
    }

    /// Under `ready_when_complete`, a pull request made up for work the
    /// fallback calls partial carries a checkpoint, so that apply keeps
    /// it a draft; complete work, or a policy without it, carries none.
    #[test]
    fn made_up_partial_work_is_a_checkpoint_where_complete_work_opens_ready() {
        let mut ready = pull_requests();
        ready["create_pull_request"]["ready_when_complete"] = json!(true);
        let ready = policy(Kind::Branch, ready);
        let off = policy(Kind::Branch, pull_requests());
        let cases = [
            (json!({"summary": "Fixed it."}), &ready, None),
            (
                json!({"summary": "Half of it.", "stopped_early": "out of time"}),
                &ready,
                Some("out of time"),
            ),
            (json!({}), &ready, Some(NO_SUMMARY)),
            (json!({"stopped_early": "out of time"}), &off, None),
            // The agent's own checkpoint, kept in its outcome: open until
            // it says, exactly, that the work is complete.
            (
                json!({"summary": "Half.", "checkpoint": {"complete": false, "done": "the parser",
                    "left": "its  tests", "next": "add them"}}),
                &ready,
                Some("its tests"),
            ),
            (
                json!({"summary": "Done.", "checkpoint": {"complete": true, "left": "nothing"}}),
                &ready,
                None,
            ),
            (
                json!({"summary": "Done.", "checkpoint": {"complete": "yes", "left": "x"}}),
                &ready,
                Some("x"),
            ),
            (
                json!({"summary": "Half.", "checkpoint": "wip"}),
                &ready,
                Some("unknown: the checkpoint does not say"),
            ),
            (
                json!({"summary": "Done.", "checkpoint": null}),
                &ready,
                None,
            ),
            (
                json!({"summary": "Half.", "checkpoint": {"complete": false, "left": "x"}}),
                &off,
                None,
            ),
        ];
        for (outcome, policy, left) in cases {
            let got = build_outputs("", policy, true, &object(outcome.clone()), RUN_ID);
            assert_eq!(got.message.unwrap().1, "", "{outcome}");
            let request: Value = serde_json::from_str(got.text.trim()).unwrap();
            let body = request["body"].as_str().unwrap();
            let found = crate::check::checkpoint::find(body).unwrap();
            assert_eq!(found.as_ref().map(|c| c.left.as_str()), left, "{outcome}");
            assert!(found.is_none_or(|c| c.reason == "incomplete"));
        }
        // However long, and however escaped, it fits what the check reads.
        let long = "\u{1}".repeat(MAX_OUTCOME_BYTES);
        let outcome = object(json!({"summary": "Half.", "checkpoint": {
            "complete": false, "done": long, "left": long, "next": long}}));
        let got = build_outputs("", &ready, true, &outcome, RUN_ID);
        let request: Value = serde_json::from_str(got.text.trim()).unwrap();
        let body = request["body"].as_str().unwrap();
        let found = crate::check::checkpoint::find(body).unwrap().unwrap();
        assert_eq!(found.left.chars().count(), MAX_CHECKPOINT_CHARS);
    }

    /// The agent's own request, while its outcome's checkpoint is open or
    /// the run stopped early, carries that checkpoint unless it holds one:
    /// its words alone would open unfinished work ready for review.
    #[test]
    fn an_open_checkpoint_keeps_the_agents_own_request_a_draft() {
        let mut ready = pull_requests();
        ready["create_pull_request"]["ready_when_complete"] = json!(true);
        let ready = policy(Kind::Branch, ready);
        let off = policy(Kind::Branch, pull_requests());
        let mut push = crate::policy::tests::push_policy();
        push.safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap()
            .ready_when_complete = true;
        let open = object(json!({"summary": "Half.",
            "checkpoint": {"complete": false, "done": "a", "left": "the tests", "next": "b"}}));
        let done = object(json!({"summary": "All.", "checkpoint": {"complete": true}}));
        let stopped = object(json!({"summary": "All.", "stopped_early": "lost",
            "checkpoint": {"complete": true}}));
        let own = Checkpoint {
            reason: "budget".into(),
            done: "d".into(),
            left: "mine".into(),
            next: "n".into(),
        };
        let pr = |body: &str| json!({"type": "create_pull_request", "title": "T", "body": body});
        let with_own = format!("B\n\n{}", own.markdown());
        // (the case, the request, the policy, the outcome, the field, what
        // its checkpoint says is left)
        let cases = [
            ("open", pr("B"), &ready, &open, "body", Some("the tests")),
            (
                "its own",
                pr(&with_own),
                &ready,
                &open,
                "body",
                Some("mine"),
            ),
            ("complete", pr("B"), &ready, &done, "body", None),
            // Stopped after the agent called its work complete.
            ("stopped", pr("B"), &ready, &stopped, "body", Some("lost")),
            ("off", pr("B"), &off, &open, "body", None),
            (
                "a push",
                json!({"type": "push_to_pull_request_branch", "message": "T\n\nB"}),
                &push,
                &open,
                "message",
                Some("the tests"),
            ),
        ];
        for (case, request, policy, outcome, field, left) in cases {
            let got = build_outputs(&request.to_string(), policy, true, outcome, RUN_ID);
            let item: Value = serde_json::from_str(got.text.trim()).unwrap();
            let words = item[field].as_str().unwrap();
            let found = crate::check::checkpoint::find(words).unwrap();
            assert_eq!(found.map(|c| c.left), left.map(str::to_owned), "{case}");
            assert!(
                words.starts_with(if field == "body" { "B" } else { "T\n\nB" }),
                "{case}"
            );
            let (_, body) = got.message.unwrap();
            // The commit has a push's own body with its checkpoint, and
            // no pull request's.
            let push_body = words.strip_prefix("T\n\n").unwrap_or_default();
            assert_eq!(body, if field == "body" { "" } else { push_body }, "{case}");
        }
    }

    /// An ordinary push's commit carries the open checkpoint its request
    /// does, as in v0.6.18: apply commits the patch's message, and a
    /// poller reads the pushed head. The outcome's summary stays out.
    #[test]
    fn an_ordinary_push_keeps_its_open_checkpoint_on_the_commit() {
        let mut push = crate::policy::tests::push_policy();
        push.safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap()
            .ready_when_complete = true;
        let open = object(json!({"summary": "Half.",
            "checkpoint": {"complete": false, "done": "a", "left": "the tests", "next": "b"}}));
        let done = object(json!({"summary": "All.", "checkpoint": {"complete": true}}));
        let own = Checkpoint {
            reason: "budget".into(),
            done: "d".into(),
            left: "mine".into(),
            next: "n".into(),
        };
        let with_own = json!({"type": "push_to_pull_request_branch",
            "message": format!("T\n\nB\n\n{}", own.markdown())})
        .to_string();
        let stopped = object(json!({"summary": "Half.", "stopped_early": "lost",
            "checkpoint": {"complete": true}}));
        let message =
            json!({"type": "push_to_pull_request_branch", "message": "T\n\nB"}).to_string();
        let missing = json!({"type": "push_to_pull_request_branch"}).to_string();
        // (the case, the agent's text, the outcome, the commit's body
        // before its checkpoint, what that checkpoint says is left)
        let cases = [
            (
                "own message",
                message.clone(),
                &open,
                "B",
                Some("the tests"),
            ),
            ("own checkpoint", with_own, &open, "B", Some("mine")),
            ("no message", missing, &open, "", Some("the tests")),
            ("no request", String::new(), &open, "", Some("the tests")),
            ("stopped", message.clone(), &stopped, "B", Some("lost")),
            ("complete", message, &done, "B", None),
        ];
        for (case, agent_text, outcome, words, left) in cases {
            let got = build_outputs(&agent_text, &push, true, outcome, RUN_ID);
            let (_, body) = got.message.unwrap();
            let found = checkpoint::find(&body).unwrap();
            assert_eq!(found.map(|c| c.left), left.map(str::to_owned), "{case}");
            assert!(body.starts_with(words), "{case}: {body}");
            assert!(!body.contains("Half."), "{case}: {body}");
            let item: Value = serde_json::from_str(got.text.trim()).unwrap();
            let request = checkpoint::find(item["message"].as_str().unwrap()).unwrap();
            assert_eq!(request, checkpoint::find(&body).unwrap(), "{case}");
        }
    }

    /// The reminder and the restatement after a compaction say what the
    /// agent's open checkpoint says is left, and where it hands back.
    #[test]
    fn the_reminder_and_the_restatement_quote_what_is_left() {
        let policy = policy(Kind::Branch, pull_requests());
        let home = Home::new();
        let outcome = home.path(AGENT_OUTCOME);
        let task = format!("Fix the parser. {}", "More words. ".repeat(100));
        let restated = restatement(&Unconfined, home.dir.path(), &task);
        for want in [
            "Your context was just compacted.",
            "begins: \"Fix the parser. More words.",
            &format!("in `{}`", outcome.display()),
            &format!("in `{}`", home.path(AGENT_OUTPUTS).display()),
            "There is no open checkpoint",
        ] {
            assert!(restated.contains(want), "{want}\n{restated}");
        }
        assert!(restated.len() < task.len(), "{restated}");
        let reminder = output_missing(&Unconfined, home.dir.path(), &home.checkout, &policy);
        assert_eq!(reminder.as_deref(), Some("No hand-back was left."));

        std::fs::write(
            &outcome,
            r#"{"summary": "Half.", "checkpoint": {"complete": false, "done": "the parser",
                "left": "the tests for empty input.", "next": "add them to parser.rs."}}"#,
        )
        .unwrap();
        let left = format!(
            "Your checkpoint in `{}` says this is left: the tests for empty input. Next: add \
             them to parser.rs.",
            outcome.display()
        );
        let reminder = output_missing(&Unconfined, home.dir.path(), &home.checkout, &policy);
        assert_eq!(reminder, Some(format!("No hand-back was left. {left}")));
        let restated = restatement(&Unconfined, home.dir.path(), &task);
        assert!(restated.ends_with(&left), "{restated}");
        // Output that is there earns no reminder, whatever is left.
        sh(&home.checkout.dir, "echo two >> a.txt");
        assert_eq!(
            output_missing(&Unconfined, home.dir.path(), &home.checkout, &policy),
            None
        );
    }

    /// A run that fixes a pull request asks for a push to its branch,
    /// the policy's base, whatever branch the agent named.
    #[test]
    fn a_push_goes_to_the_pull_requests_branch() {
        let outcome = object(json!({"summary": "Fix the parser.\nIt dropped the last line."}));
        let policy = crate::policy::tests::push_policy();
        // (the case, the agent's text, the text, the message)
        let cases: &[(&str, &str, &str, (&str, &str))] = &[
            (
                "made up from the outcome",
                "",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\"Fix the parser.\\n\\nFix the parser.\\nIt dropped the last line.\",\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
            (
                "the agent's own, with the branch put right",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\"T\\n\\nB\\nC\",\"branch\":\"main\"}",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\"T\\n\\nB\\nC\",\"branch\":\"agent-run-12\"}\n",
                ("T", "B\nC"),
            ),
            (
                "a missing message is the outcome's, and only its subject the commit's",
                "{\"type\":\"push_to_pull_request_branch\"}",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\"Fix the parser.\\n\\nFix the parser.\\nIt dropped the last line.\",\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
            (
                "an explicit null stays for the collector to refuse",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":null}",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":null,\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
            (
                "an explicit number stays for the collector to refuse",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":7}",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":7,\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
            (
                "an empty message is the outcome's",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\" \"}",
                "{\"type\":\"push_to_pull_request_branch\",\"message\":\" \",\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
            (
                "a pull request is left for the check to refuse",
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"B\"}",
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"B\"}\n{\"type\":\"push_to_pull_request_branch\",\"message\":\"Fix the parser.\\n\\nFix the parser.\\nIt dropped the last line.\",\"branch\":\"agent-run-12\"}\n",
                ("Fix the parser.", ""),
            ),
        ];
        for (name, agent_text, text, (title, body)) in cases {
            let got = build_outputs(agent_text, &policy, true, &outcome, RUN_ID);
            assert_eq!(got.text, *text, "{name}");
            assert!(got.wants_patch, "{name}");
            assert_eq!(
                got.message,
                Some(((*title).to_owned(), (*body).to_owned())),
                "{name}"
            );
        }
    }

    #[test]
    fn made_up_pull_requests() {
        let long = "x".repeat(300);
        // (the outcome, the title, the body)
        let cases = [
            (
                json!({}),
                "Agent run 9",
                "Changes from agent run 9.\n\nPartial change: the agent did not say what it did or that it was done.",
            ),
            (
                json!({"summary": " \n "}),
                "Agent run 9",
                "Changes from agent run 9.\n\nPartial change: the agent did not say what it did or that it was done.",
            ),
            (json!({"summary": "  one\n\ntwo  "}), "one", "one\n\ntwo"),
            (
                json!({"summary": "one", "stopped_early": "out of\ntime"}),
                "one",
                "one\n\nPartial change: the run stopped early (out of time).",
            ),
            (
                json!({"stopped_early": true}),
                "Agent run 9",
                "Changes from agent run 9.\n\nPartial change: the run stopped early.",
            ),
            (
                json!({"summary": "one", "stopped_early": null}),
                "one",
                "one",
            ),
            (
                json!({"summary": 5}),
                "Agent run 9",
                "Changes from agent run 9.\n\nPartial change: the agent did not say what it did or that it was done.",
            ),
        ];
        for (outcome, title, body) in cases {
            let got = default_pull_request(&object(outcome.clone()), "9");
            assert_eq!(
                (got.title.as_str(), got.body.as_str()),
                (title, body),
                "{outcome}"
            );
        }
        let got = default_pull_request(&object(json!({"summary": long})), "9");
        assert_eq!(got.title.chars().count(), MAX_TITLE_CHARS);
        let words = format!("{} tail", "word ".repeat(30));
        let got = default_pull_request(&object(json!({"summary": words})), "9");
        assert_eq!(got.title, "word ".repeat(20).trim_end());
    }

    #[test]
    fn titles_are_cut_between_words() {
        // (the text, the most characters, what is kept)
        let cases = [
            ("short title", 20, "short title"),
            ("exactly ten", 11, "exactly ten"),
            ("one two three", 7, "one two"),
            ("one two three", 8, "one two"),
            ("one two three", 6, "one"),
            ("ééé ééé", 5, "ééé"),
            ("unbroken", 4, "unbr"),
            ("", 4, ""),
        ];
        for (text, max, want) in cases {
            assert_eq!(cut_words(text, max), want, "{text:?} {max}");
        }
    }

    #[test]
    fn a_run_stopped_at_a_limit_is_marked() {
        use crate::session::provider::Class;
        let stopped = harness(Outcome::Timeout, Some("hit the timeout; cancelled"));
        let failed = |class| RunResult {
            provider_error: Some(class),
            ..harness(
                Outcome::Failure,
                Some("session/prompt failed: API Error: 529 Overloaded"),
            )
        };
        // A run its provider failed, of a known class, is stopped by it;
        // the agent's own failure, or one that ended otherwise, is not.
        let by_provider = failed(Class::Overloaded).stopped_by_provider().unwrap();
        assert_eq!(by_provider.result, Outcome::Budget);
        assert_eq!(by_provider.provider_error, Some(Class::Overloaded));
        assert!(by_provider.provider_stopped());
        assert!(!stopped.provider_stopped());
        assert!(failed(Class::Quota).stopped_by_provider().is_some());
        assert!(failed(Class::Other).stopped_by_provider().is_none());
        for outcome in [Outcome::Success, Outcome::Timeout, Outcome::Budget] {
            let ended = RunResult {
                result: outcome,
                ..failed(Class::Overloaded)
            };
            assert!(ended.stopped_by_provider().is_none(), "{outcome:?}");
        }
        // (the outcome, how the session ended, the outcome's stopped_early)
        let cases = [
            (
                json!({}),
                Some(&by_provider),
                json!(
                    "the model provider stopped the run: the provider was overloaded, and the \
                     agent could not hand back"
                ),
            ),
            (
                json!({}),
                Some(&stopped),
                json!("the run was stopped at a limit: hit the timeout; cancelled"),
            ),
            (
                json!({"stopped_early": null}),
                Some(&harness(Outcome::Budget, None)),
                json!("the run was stopped at a limit: budget"),
            ),
            // What the agent said while handing back stands.
            (
                json!({"stopped_early": "out of requests"}),
                Some(&stopped),
                json!("out of requests"),
            ),
            (
                json!({}),
                Some(&harness(Outcome::Success, None)),
                Value::Null,
            ),
            (
                json!({}),
                Some(&harness(Outcome::Failure, Some("the agent failed"))),
                Value::Null,
            ),
            (json!({}), None, Value::Null),
        ];
        for (outcome, harness, want) in cases {
            let got = mark_stopped_early(object(outcome.clone()), harness);
            assert_eq!(
                got.get("stopped_early").cloned().unwrap_or(Value::Null),
                want,
                "{outcome}"
            );
        }
        // The agent's fields stay in the order it wrote them.
        let got = mark_stopped_early(object(json!({"z": 1, "a": 2})), Some(&stopped));
        let text = serde_json::to_string(&got).unwrap();
        assert!(
            text.starts_with("{\"z\":1,\"a\":2,\"stopped_early\":"),
            "{text}"
        );
    }

    #[test]
    fn commit_messages() {
        let trailers = vec!["Generated-by: AI".to_owned()];
        // (title, body, trailers, the message)
        let cases: &[(&str, &str, &[String], &str)] = &[
            ("Fix it", "", &[], "Fix it\n"),
            ("  Fix\n it\t now ", "Why.\n", &[], "Fix it now\n\nWhy.\n"),
            (
                "",
                "Why.",
                &trailers,
                "Agent run 42\n\nWhy.\n\nGenerated-by: AI\n",
            ),
            ("T", "", &trailers, "T\n\nGenerated-by: AI\n"),
            // What git would take for the end of the message or the start
            // of a patch is quoted; the rest of a body is the agent's.
            (
                "T",
                "\n\nOne.\r\n---\n--- a/x\n@@ -1 +1 @@\ndiff --git a/x b/x\nIndex: x\n\
                 From me Mon Sep 17 00:00:00 2001\n-- \n+++ fine\n# kept\n - a list\n\n",
                &[],
                "T\n\nOne.\n    ---\n    --- a/x\n    @@ -1 +1 @@\n    diff --git a/x b/x\n    Index: x\n\
                 \x20   From me Mon Sep 17 00:00:00 2001\n--\n+++ fine\n# kept\n - a list\n",
            ),
            // Headers git would read from the body over the mail's own,
            // a sign-off nobody gave, and a scissors line.
            (
                "T",
                "From: Somebody Else <human@example.org>\nSUBJECT : another\n>date: 1970\n\
                 Signed-off-by: A Human <human@example.org>\n-- >8 --\nFrom here on, prose: fine.\n\
                 Dated: no header\n8< is not scissors",
                &[],
                "T\n\n    From: Somebody Else <human@example.org>\n    SUBJECT : another\n\
                 \x20   >date: 1970\n    Signed-off-by: A Human <human@example.org>\n    -- >8 --\n\
                 From here on, prose: fine.\nDated: no header\n8< is not scissors\n",
            ),
            // A body that starts with its own subject does not say it twice.
            (
                "One thing",
                "\nOne thing\n\nAnd why.",
                &[],
                "One thing\n\nAnd why.\n",
            ),
            (
                "One thing",
                "One thing",
                &trailers,
                "One thing\n\nGenerated-by: AI\n",
            ),
            // A line git would read as the subject, over the title.
            (
                "T",
                "[PATCH] another subject\n [PATCH v2 1/3] and another\nA [PATCH] in prose",
                &[],
                "T\n\n    [PATCH] another subject\n     [PATCH v2 1/3] and another\nA [PATCH] in prose\n",
            ),
        ];
        for (title, body, trailers, want) in cases {
            assert_eq!(
                commit_message(title, body, trailers, RUN_ID),
                *want,
                "{title:?} {body:?}"
            );
        }
        let long = commit_message(&"x".repeat(500), "", &[], RUN_ID);
        assert_eq!(long.trim_end().chars().count(), MAX_SUBJECT_CHARS);
    }

    #[test]
    fn drops_only_confirmed_trailers() {
        // `drop-trailers` keys leave the trailer block of the agent's
        // body, in any case; the configured trailers stay, and lines
        // elsewhere, or that only mention a key, are the agent's.
        let git = Git::new(
            &Unconfined,
            ".",
            &author(&config::Commit::default()).unwrap(),
        );
        let drop = ["Generated-by".to_owned(), "Co-authored-by".to_owned()];
        let trailers = vec!["Assisted-by: AI".to_owned()];
        for (body, want) in [
            (
                "Why.\n\nGenerated-by: me\nCloses #5",
                "T\n\nWhy.\n\nGenerated-by: me\nCloses #5\n\nAssisted-by: AI\n",
            ),
            (
                "Why.\n\ngenerated-BY:me\nCo-Authored-By : A Model <m@example.org>\n",
                "T\n\nWhy.\n\nAssisted-by: AI\n",
            ),
            (
                "Generated-by is ours.\nX-Generated-by: kept\n Generated-by: kept\nGenerated: kept",
                "T\n\nGenerated-by is ours.\nX-Generated-by: kept\n Generated-by: kept\n\
                 Generated: kept\n\nAssisted-by: AI\n",
            ),
            ("Generated-by: me", "T\n\nAssisted-by: AI\n"),
            // A folded trailer goes whole.
            (
                "Why.\n\nCo-authored-by:\n  A Model <m@example.org>\n-A:someone\n kept",
                "T\n\nWhy.\n\n-A:someone\n kept\n\nAssisted-by: AI\n",
            ),
            // An example in the prose is not a trailer.
            (
                "Set\n\nGenerated-by: legacy-import\n  as the old tool did.\n\nThen more.",
                "T\n\nSet\n\nGenerated-by: legacy-import\n  as the old tool did.\n\nThen more.\n\n\
                 Assisted-by: AI\n",
            ),
            // Nor is a last paragraph with prose in it.
            (
                "Why.\n\nGenerated-by: me\nand more words",
                "T\n\nWhy.\n\nGenerated-by: me\nand more words\n\nAssisted-by: AI\n",
            ),
            // Nor one that starts with a mail header, quoted.
            (
                "The old mail header was:\n\nSubject: Legacy import\nGenerated-by: legacy-import",
                "T\n\nThe old mail header was:\n\n    Subject: Legacy import\n\
                 Generated-by: legacy-import\n\nAssisted-by: AI\n",
            ),
            // Keep the entire paragraph if any line needs mail quoting.
            (
                "Why.\n\nGenerated-by: me\nSigned-off-by: Agent\n  more",
                "T\n\nWhy.\n\nGenerated-by: me\n    Signed-off-by: Agent\n  more\n\nAssisted-by: AI\n",
            ),
        ] {
            assert_eq!(
                format_commit_message("T", body, &trailers, RUN_ID, Some((&git, &drop))),
                want,
                "{body:?}"
            );
        }
        // Without the key, the agent's line stays.
        assert_eq!(
            format_commit_message(
                "T",
                "Generated-by: me",
                &trailers,
                RUN_ID,
                Some((&git, &[]))
            ),
            "T\n\nGenerated-by: me\n\nAssisted-by: AI\n"
        );
    }

    #[test]
    fn authors_and_trailers() {
        let commit = |author: Option<&str>| config::Commit {
            author: author.map(str::to_owned),
            ..config::Commit::default()
        };
        assert_eq!(
            author(&commit(None)).unwrap(),
            ("agent".to_owned(), "agent@localhost".to_owned())
        );
        assert_eq!(
            author(&commit(Some("A Bot <bot@example.com>"))).unwrap(),
            ("A Bot".to_owned(), "bot@example.com".to_owned())
        );
        for bad in [
            "bot@example.com",
            "<bot@example.com>",
            "A Bot <bot>",
            "A Bot <a@b> x",
            "A <B> <a@b>",
            "A\nBot <a@b>",
            "A Bot <a b@c>",
        ] {
            assert!(author(&commit(Some(bad))).is_err(), "{bad}");
        }
        let trailers = |trailers: &[&str], drop: &[&str]| {
            check_trailers(&config::Commit {
                trailers: trailers.iter().map(|&t| t.to_owned()).collect(),
                drop_trailers: drop.iter().map(|&k| k.to_owned()).collect(),
                ..config::Commit::default()
            })
        };
        trailers(
            &["Generated-by: AI", "Refs: #12 and more"],
            &["Co-authored-by", "Generated-by"],
        )
        .unwrap();
        for bad in [
            "Generated-by:AI",
            "No colon",
            ": x",
            "A b: c",
            "A: b\nC: d",
            "A: ",
        ] {
            assert!(trailers(&[bad], &[]).is_err(), "{bad}");
        }
        let ours = ["Assisted-by: AI"];
        for bad in ["", "Generated-by:", "A b", "Ä", "A\n", "-", "-A"] {
            assert!(trailers(&ours, &[bad]).is_err(), "{bad:?}");
        }
        let keys: Vec<String> = (0..=MAX_DROP_TRAILERS).map(|i| format!("K{i}")).collect();
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        trailers(&ours, &keys[1..]).unwrap();
        assert!(trailers(&ours, &keys).is_err());
        // Dropping the agent's attribution with none of the caller's.
        assert!(trailers(&[], &["Generated-by"]).is_err());
    }

    #[test]
    fn changed_file_names() {
        assert_eq!(
            changed_files(b" M b.rs\0?? a dir/new\0D  gone\0"),
            ["a dir/new", "b.rs", "gone"]
        );
        assert!(changed_files(b"").is_empty());
    }

    fn sh(dir: &Path, script: &str) -> String {
        let out = Command::new("sh")
            .args(["-ec", script])
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A home with a checkout in it, as a run leaves one for the agent.
    struct Home {
        dir: tempfile::TempDir,
        checkout: Checkout,
    }

    impl Home {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for sub in ["work/r", "out", "results"] {
                std::fs::create_dir_all(dir.path().join(sub)).unwrap();
            }
            let repo = dir.path().join("work/r");
            sh(
                &repo,
                "git init -q -b main . && echo one > a.txt && git add . && \
                 git -c user.name=t -c user.email=t@example.invalid commit -q -m Base",
            );
            let head = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo)
                .output()
                .unwrap();
            let checkout = Checkout {
                dir: repo,
                base_commit: String::from_utf8(head.stdout).unwrap().trim().to_owned(),
                secondary: None,
            };
            Self { dir, checkout }
        }

        /// The same, with a clone of the secondary pull request's
        /// repository `o/tool` beside the checkout, as `clone::secondary`
        /// leaves one.
        fn with_secondary() -> Self {
            let mut home = Self::new();
            let repo = home.path("work/secondary/o/tool");
            std::fs::create_dir_all(&repo).unwrap();
            let head = sh(
                &repo,
                "git init -q -b main . && echo tool > tool.txt && git add . && \
                 git -c user.name=t -c user.email=t@example.invalid commit -q -m Tool && \
                 git rev-parse HEAD",
            );
            home.checkout.secondary = Some(Box::new(Checkout {
                dir: repo,
                base_commit: head.trim().to_owned(),
                secondary: None,
            }));
            home
        }

        fn secondary(&self) -> &Checkout {
            self.checkout.secondary.as_deref().unwrap()
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }

        /// The names of the files `collect` handed back, sorted.
        fn handed_back(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.path("safe-outputs"))
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        }

        /// The outcome `collect` saved with the run's results.
        fn outcome(&self) -> Value {
            serde_json::from_slice(&std::fs::read(self.path("results/outcome.json")).unwrap())
                .unwrap()
        }

        fn collect(&self, policy: &Policy, commit: &config::Commit) -> Change {
            self.collect_with_harness(policy, commit, None)
        }

        fn collect_with_harness(
            &self,
            policy: &Policy,
            commit: &config::Commit,
            harness: Option<&RunResult>,
        ) -> Change {
            let _ = std::fs::remove_dir_all(self.path("safe-outputs"));
            collect(&Request {
                runner: &Unconfined,
                home: self.dir.path(),
                checkout: &self.checkout,
                policy,
                commit,
                run_id: RUN_ID,
                harness,
                run_dir: &self.path("results"),
                safe_outputs: &self.path("safe-outputs"),
            })
            .unwrap()
        }

        /// What `check` makes of the hand-back, with the requests as
        /// gh-aw's collector would pass them on.
        fn verdict(&self, policy: &Policy) -> check::Verdict {
            let outputs = std::fs::read_to_string(self.path("safe-outputs/outputs.jsonl"))
                .unwrap_or_default();
            let items: Vec<Value> = outputs
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let collected = self.path("collected.json");
            std::fs::write(
                &collected,
                json!({"items": items, "errors": []}).to_string(),
            )
            .unwrap();
            check::check_run_outputs(&self.path("safe-outputs"), &collected, policy, RUN_ID)
                .unwrap()
        }

        /// What `check --stage` reports of the hand-back and the
        /// `collected.json` beside it, with the caller's `--stopped`, and
        /// the files it staged.
        fn staged(&self, policy: &Policy, stopped: bool) -> (Value, Vec<String>) {
            let stage = tempfile::tempdir().unwrap();
            let policy_file = stage.path().join("policy.json");
            std::fs::write(&policy_file, serde_json::to_vec(policy).unwrap()).unwrap();
            let checked = stage.path().join("checked");
            std::fs::create_dir(&checked).unwrap();
            let report = stage.path().join("report.json");
            check::run(&check::Args {
                continuation_context: None,
                run_attempt: None,
                policy: policy_file,
                outputs: self.path("safe-outputs"),
                collected: self.path("collected.json"),
                report: Some(report.clone()),
                comment_repo: None,
                comment_target: None,
                review_head: None,
                run_id: Some(RUN_ID.into()),
                base_secret_evidence: None,
                run_summary: None,
                stage: Some(checked.clone()),
                stopped,
                review_verdict_checked: false,
                draft: Default::default(),
            })
            .unwrap();
            let mut files: Vec<_> = std::fs::read_dir(&checked)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name != "secondary")
                .collect();
            files.sort();
            let report = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
            (report, files)
        }
    }

    /// What counts as the output a run requires, for the reminder: a
    /// request, a replacement, or a change of a branch run that may carry
    /// one; a run that allows no output requires none.
    #[test]
    fn what_counts_as_output() {
        let analysis = policy(Kind::Analysis, json!({"add_comment": {"max": 1}}));
        let branch = policy(Kind::Branch, pull_requests());
        let no_carrier = policy(Kind::Branch, json!({"noop": {"max": 1}}));
        assert!(!requires_output(&policy(Kind::Branch, json!({}))));
        assert!(requires_output(&analysis) && requires_output(&branch));
        // (the case, what the agent does, the policy, whether it counts)
        let cases = [
            ("nothing", "true", &branch, false),
            (
                "blank requests",
                "printf '\\n \\n' > ../../out/safe-outputs.jsonl",
                &analysis,
                false,
            ),
            (
                "a request",
                "echo '{}' > ../../out/safe-outputs.jsonl",
                &analysis,
                true,
            ),
            (
                "a replacement",
                "echo '{}' > ../../out/replacement.json",
                &analysis,
                true,
            ),
            ("an edit", "echo two >> a.txt", &branch, true),
            ("a new file", "echo new > b.txt", &branch, true),
            (
                "a commit",
                "git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m X",
                &branch,
                true,
            ),
            (
                "an edit no output carries",
                "echo two >> a.txt",
                &no_carrier,
                false,
            ),
            (
                "an edit of an analysis",
                "echo two >> a.txt",
                &analysis,
                false,
            ),
            (
                "a checkout git cannot read",
                "rm -rf .git/objects",
                &branch,
                true,
            ),
            // Left, though not taken: `missing` says what is wrong with it.
            (
                "requests over the cap",
                "truncate -s 1048577 ../../out/safe-outputs.jsonl",
                &analysis,
                true,
            ),
            (
                "requests that are a link",
                "ln -s /etc/hostname ../../out/safe-outputs.jsonl",
                &no_carrier,
                true,
            ),
        ];
        for (case, script, policy, counts) in cases {
            let home = Home::new();
            sh(&home.checkout.dir, script);
            assert_eq!(
                has_output(&Unconfined, home.dir.path(), &home.checkout, policy),
                counts,
                "{case}"
            );
        }
    }

    /// A file of the agent's is told apart from none, and refused for
    /// more than its size.
    #[test]
    fn agent_files_absent_refused_or_taken() {
        let home = Home::new();
        let read = |name: &str| read_agent_file(&Unconfined, &home.path(name), 8);
        assert_eq!(read("out/none"), AgentFile::Absent);
        assert_eq!(read("nowhere/none"), AgentFile::Absent);
        std::fs::write(home.path("out/small"), "12345678").unwrap();
        assert_eq!(read("out/small"), AgentFile::Taken(b"12345678".to_vec()));
        std::fs::write(home.path("out/big"), "123456789").unwrap();
        assert_eq!(read("out/big"), AgentFile::Refused);
        symlink(home.path("out/small"), home.path("out/link")).unwrap();
        assert_eq!(read("out/link"), AgentFile::Refused);
        symlink(home.path("out/none"), home.path("out/dangling")).unwrap();
        assert_eq!(read("out/dangling"), AgentFile::Refused);
        assert_eq!(read("out"), AgentFile::Refused);
    }

    #[test]
    fn fix_completion() {
        let policy = crate::policy::tests::push_policy();
        assert!(requires_output(&policy));
        let cases = [
            ("nothing", "true", Some("No hand-back")),
            ("edit", "echo two >> a.txt", None),
            (
                "push alone",
                "echo '{\"type\":\"push_to_pull_request_branch\"}' > ../../out/safe-outputs.jsonl",
                Some("No hand-back"),
            ),
            (
                "noop",
                "echo '{\"type\":\"noop\",\"message\":\"Already fixed\"}' > ../../out/safe-outputs.jsonl",
                None,
            ),
            (
                "empty noop",
                "echo '{\"type\":\"noop\",\"message\":\" \"}' > ../../out/safe-outputs.jsonl",
                Some("No hand-back"),
            ),
            (
                "missing data",
                "echo '{\"type\":\"missing_data\",\"reason\":\"Need the failing log\"}' > ../../out/safe-outputs.jsonl",
                None,
            ),
            (
                "merge rebase",
                "mkdir .git/rebase-merge; echo two >> a.txt",
                Some("rebase is still in progress"),
            ),
            (
                "apply rebase",
                "mkdir .git/rebase-apply",
                Some("rebase is still in progress"),
            ),
            (
                "noop during rebase",
                "mkdir .git/rebase-merge; echo '{\"type\":\"noop\",\"message\":\"Done\"}' > ../../out/safe-outputs.jsonl",
                Some("rebase is still in progress"),
            ),
            (
                "conflicts",
                "export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid; git checkout -qb other; echo other > a.txt; git commit -qam other; git checkout -q -; echo ours > a.txt; git commit -qam ours; git merge other >/dev/null 2>&1 || true",
                Some("unresolved conflicts"),
            ),
            (
                "unreadable",
                "rm -rf .git/objects",
                Some("could not be inspected"),
            ),
            // With an edit, which would otherwise count as the hand-back.
            (
                "requests over the cap",
                "echo two >> a.txt; truncate -s 1048577 ../../out/safe-outputs.jsonl",
                Some("safe-outputs.jsonl is not a regular file of at most 1024 KiB"),
            ),
            (
                "requests over the line cap",
                "echo two >> a.txt; yes '{\"type\":\"noop\"}' | head -n 1001 > ../../out/safe-outputs.jsonl",
                Some("safe-outputs.jsonl exceeds 1000 nonblank lines"),
            ),
        ];
        for (case, script, expected) in cases {
            let home = Home::new();
            sh(&home.checkout.dir, script);
            let reason = output_missing(&Unconfined, home.dir.path(), &home.checkout, &policy);
            match expected {
                Some(text) => assert!(
                    reason.as_deref().is_some_and(|r| r.contains(text)),
                    "{case}: {reason:?}"
                ),
                None => assert_eq!(reason, None, "{case}"),
            }
        }
    }

    #[test]
    fn build_cache_refusal_leaves_no_patch() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        let commit = config::Commit {
            refuse_build_caches: true,
            ..Default::default()
        };
        let repo = &home.checkout.dir;
        std::fs::create_dir(repo.join("cache")).unwrap();
        std::fs::write(repo.join("cache/CACHEDIR.TAG"), "tag\n").unwrap();
        std::fs::write(repo.join("cache/output"), "built\n").unwrap();
        std::fs::write(repo.join("a.txt"), "intended change\n").unwrap();
        std::fs::write(home.path(AGENT_OUTCOME), r#"{"summary":"Change a.txt"}"#).unwrap();
        let change = home.collect(&policy, &commit);
        let why = change.dropped.unwrap();
        assert!(why.contains("build cache paths refused"), "{why}");
        assert!(why.contains("cache/CACHEDIR.TAG"), "{why}");
        assert!(why.contains("cache/output"), "{why}");
        assert!(home.handed_back().is_empty());
    }

    /// A change with a pull request body that tries everything `check`
    /// refuses in one is handed back as a patch `check` accepts, with only
    /// the title and trailers as its message.
    #[test]
    fn a_change_is_handed_back_as_a_patch_the_check_accepts() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        let commit = config::Commit {
            author: Some("A Bot <bot@example.com>".into()),
            trailers: vec!["Generated-by: AI".into()],
            ..Default::default()
        };
        sh(
            &home.checkout.dir,
            "echo two >> a.txt && mkdir sub && printf 'caf\\303\\251\\n' > 'sub/new-file.txt'",
        );
        let body = "From: Somebody Else <human@example.org>\nSubject: another subject\n\
                    Date: Thu, 1 Jan 1970 00:00:00 +0000\n\n\
                    Why: the parser dropped a line \u{2014} caf\u{e9}.\n\n---\n--- a/x\n+++ b/x\n\
                    @@ -1 +1 @@\ndiff --git a/.github/x b/.github/x\nFrom x Mon Sep 17 00:00:00 2001\n\
                    Signed-off-by: Somebody Else <human@example.org>";
        let request = json!({"type": "create_pull_request", "title": "parser: Keep the last line", "body": body});
        std::fs::write(
            home.path(AGENT_OUTPUTS),
            format!("{request}\n{{\"type\":\"noop\",\"message\":\"m\"}}\n"),
        )
        .unwrap();
        std::fs::write(
            home.path(AGENT_OUTCOME),
            "{\"summary\": \"Done.\", \"tests\": []}",
        )
        .unwrap();

        let change = home.collect(&policy, &commit);
        assert_eq!(change.files, ["a.txt", "sub/new-file.txt"]);
        assert_eq!(change.dropped, None);
        assert_eq!(home.outcome()["summary"], "Done.");
        let patch_name = "aw-agent-run-42.patch";
        let patch = std::fs::read_to_string(home.path("safe-outputs").join(patch_name)).unwrap();
        assert_eq!(
            change.patch,
            json!({"base": home.checkout.base_commit, "bytes": patch.len()})
        );
        let mut lines = patch.lines();
        assert!(lines.next().unwrap().starts_with("From "), "{patch}");
        assert_eq!(
            lines.next().unwrap(),
            format!("X-GH-AW-Base-Commit: {}", home.checkout.base_commit)
        );
        assert_eq!(lines.next().unwrap(), "From: A Bot <bot@example.com>");
        assert!(
            patch.contains("Subject: [PATCH] parser: Keep the last line\n"),
            "{patch}"
        );
        // The pull request's body is not the commit's: its subject, then
        // the trailers.
        assert!(
            patch
                .contains("Subject: [PATCH] parser: Keep the last line\n\nGenerated-by: AI\n---\n"),
            "{patch}"
        );
        assert!(!patch.contains("Somebody Else"), "{patch}");
        assert!(!patch.contains("Why: the parser"), "{patch}");
        assert_eq!(
            std::fs::read_to_string(home.path("safe-outputs/base.json")).unwrap(),
            format!(
                "{{\"repo\":\"o/r\",\"ref\":\"main\",\"commit\":\"{}\"}}\n",
                home.checkout.base_commit
            )
        );
        assert_eq!(
            std::fs::read_to_string(home.path("results/outcome.json")).unwrap(),
            "{\"summary\":\"Done.\",\"tests\":[]}\n"
        );
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        let checked = verdict.patch.unwrap();
        assert_eq!(checked.files, ["a.txt", "sub/new-file.txt"]);
        assert_eq!(checked.base_commit, home.checkout.base_commit);

        // Applied as the apply job applies it, the commit is by the
        // configured author and says what the request said: nothing in
        // the agent's text chose its author, its date or its subject, cut
        // its message short or signed it off.
        let applied = home.path("applied");
        sh(
            home.dir.path(),
            &format!(
                "git clone -q work/r applied && cd applied && git checkout -q {} && \
                 git -c user.name=apply -c user.email=apply@example.invalid am -q --3way ../safe-outputs/{patch_name}",
                home.checkout.base_commit
            ),
        );
        let log = sh(&applied, "git log -1 --format='%an <%ae>%n%ad%n%B'");
        let mut lines = log.lines();
        assert_eq!(lines.next(), Some("A Bot <bot@example.com>"), "{log}");
        assert!(!lines.next().unwrap().contains("1970"), "{log}");
        let message: Vec<&str> = lines.collect();
        assert_eq!(
            message.join("\n").trim_end(),
            commit_message("parser: Keep the last line", "", &commit.trailers, RUN_ID).trim_end(),
        );
        assert_eq!(
            sh(&applied, "git log -1 --format='%(trailers:only,unfold)'").trim(),
            "Generated-by: AI"
        );
        assert_eq!(
            sh(&applied, "git diff --name-only HEAD~1"),
            "a.txt\nsub/new-file.txt\n"
        );
    }

    /// With `[commit] format`, misformatted Rust the agent leaves is
    /// handed back formatted: by `cargo fmt`, or by the Justfile's `fmt`
    /// recipe where it has one. Without rustfmt, the change is handed back
    /// as it is.
    #[test]
    fn the_agents_rust_is_handed_back_formatted() {
        const MISFORMATTED: &str = "+pub fn  f( ){}";
        const FORMATTED: &str = "+pub fn f() {}";
        let rustfmt = Command::new("cargo")
            .args(["fmt", "--version"])
            .output()
            .is_ok_and(|out| out.status.success());
        let just = Command::new("just")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        const FORMATTED_BASE: &str = "mod untouched;\\npub fn g() {}\\n";
        let misformat = "printf 'mod untouched;\\npub fn g() {}\\npub fn  f( ){}\\n' > src/lib.rs";
        let by_just = format!(
            "printf 'fmt:\\n\\tprintf \"pub fn f() {{}}\\\\n\" > src/lib.rs\\n\\tprintf changed > a.txt\\n\\tprintf litter > litter.txt\\n\\trm removed.txt\\n' > Justfile && {misformat}"
        );
        // (the case, whether it formats, the base's src/lib.rs, what the
        // agent does, what the patch has and has not)
        let mut cases = vec![
            (
                "off",
                false,
                FORMATTED_BASE,
                misformat.to_owned(),
                MISFORMATTED,
                FORMATTED,
            ),
            (
                "on",
                true,
                FORMATTED_BASE,
                misformat.to_owned(),
                if rustfmt { FORMATTED } else { MISFORMATTED },
                if rustfmt { MISFORMATTED } else { FORMATTED },
            ),
            (
                "absent formatter",
                true,
                FORMATTED_BASE,
                misformat.to_owned(),
                MISFORMATTED,
                FORMATTED,
            ),
            (
                "failed formatter",
                true,
                FORMATTED_BASE,
                format!(
                    "printf 'fmt:\\n\\tprintf broken > src/lib.rs\\n\\texit 1\\n' > Justfile && {misformat}"
                ),
                MISFORMATTED,
                "+broken",
            ),
            (
                "on, committed",
                true,
                FORMATTED_BASE,
                format!(
                    "{misformat} && git -c user.name=t -c user.email=t@example.invalid \
                     commit -qam F"
                ),
                if rustfmt { FORMATTED } else { MISFORMATTED },
                if rustfmt { MISFORMATTED } else { FORMATTED },
            ),
            // Only a change with Rust in it is formatted: the base's
            // misformatted file is left as it is.
            (
                "no Rust changed",
                true,
                "pub fn  g( ){}\\n",
                "echo two >> a.txt".to_owned(),
                "+two",
                "src/lib.rs",
            ),
        ];
        if just {
            cases.push((
                "just fmt",
                true,
                FORMATTED_BASE,
                by_just,
                FORMATTED,
                MISFORMATTED,
            ));
        } else {
            eprintln!("skipped the just fmt case: just is not installed");
        }
        let policy = policy(Kind::Branch, pull_requests());
        for (case, format, base_lib, script, has, has_not) in cases {
            if case == "failed formatter" && !just {
                eprintln!("skipped the failed formatter case: just is not installed");
                continue;
            }
            let mut home = Home::new();
            let repo = home.checkout.dir.clone();
            let head = sh(
                &repo,
                &format!(
                    "mkdir src && printf '[package]\\nname = \"fixture\"\\nversion = \"0.1.0\"\\n\
                     edition = \"2021\"\\n\\n[workspace]\\n' > Cargo.toml && \
                     printf '{base_lib}' > src/lib.rs && \
                     printf 'pub fn  untouched( ){{}}\\n' > src/untouched.rs && \
                     printf keep > removed.txt && git add . && \
                     git -c user.name=t -c user.email=t@example.invalid commit -q -m Crate && \
                     git rev-parse HEAD"
                ),
            );
            home.checkout.base_commit = head.trim().to_owned();
            sh(&repo, &script);
            std::fs::write(
                home.path(AGENT_OUTPUTS),
                "{\"type\":\"create_pull_request\",\"title\":\"Add f\",\"body\":\"Adds f.\"}\n",
            )
            .unwrap();
            let commit = config::Commit {
                format,
                ..config::Commit::default()
            };
            // Only the formatter sees a PATH without cargo/rustfmt. Git
            // collection still uses the ordinary fixture runner.
            struct WithoutFormatter(std::path::PathBuf);
            impl Runner for WithoutFormatter {
                fn run(
                    &self,
                    argv: &[&str],
                    input: &[u8],
                    max: usize,
                ) -> Result<super::super::enter::Output> {
                    let path = format!("PATH={}", self.0.display());
                    let mut args = argv.to_vec();
                    if argv.contains(&FORMAT_SCRIPT) {
                        args.insert(1, &path);
                    }
                    Unconfined.run(&args, input, max)
                }
            }
            let bin = home.path("bin");
            std::fs::create_dir(&bin).unwrap();
            for tool in ["timeout", "sh"] {
                std::os::unix::fs::symlink(format!("/usr/bin/{tool}"), bin.join(tool)).unwrap();
            }
            let runner = WithoutFormatter(bin);
            let change = if case == "absent formatter" {
                collect(&Request {
                    runner: &runner,
                    home: home.dir.path(),
                    checkout: &home.checkout,
                    policy: &policy,
                    commit: &commit,
                    run_id: RUN_ID,
                    harness: None,
                    run_dir: &home.path("results"),
                    safe_outputs: &home.path("safe-outputs"),
                })
                .unwrap()
            } else {
                home.collect(&policy, &commit)
            };
            assert_eq!(change.dropped, None, "{case}");
            let patch =
                std::fs::read_to_string(home.path("safe-outputs/aw-agent-run-42.patch")).unwrap();
            assert!(patch.contains(has), "{case}: {patch}");
            assert!(!patch.contains(has_not), "{case}: {patch}");
            for untouched in ["a.txt", "src/untouched.rs", "litter.txt", "removed.txt"] {
                if case != "no Rust changed" || untouched != "a.txt" {
                    assert!(
                        !patch.contains(&format!("diff --git a/{untouched}")),
                        "{case}: {patch}"
                    );
                }
            }
            assert_eq!(
                std::fs::read_to_string(repo.join("src/untouched.rs")).unwrap(),
                "pub fn  untouched( ){}\n"
            );
            assert_eq!(
                std::fs::read_to_string(repo.join("removed.txt")).unwrap(),
                "keep"
            );
            assert!(!repo.join("litter.txt").exists());
            let verdict = home.verdict(&policy);
            assert!(verdict.ok, "{case}: {:?}", verdict.errors);
        }
    }

    /// A run of [`policy`] that may also open a pull request in `o/tool`.
    fn secondary_policy() -> Policy {
        Policy {
            secondary_pull_request: Some(crate::policy::Secondary {
                repo: "o/tool".into(),
                clone_url: "https://example.invalid/o/tool".into(),
                base: "main".into(),
                branch_prefix: "agentic-job/".into(),
                max: 1,
                max_patch_bytes: 4096,
                max_patch_files: 2,
                protected_files: vec!["go.mod".into()],
                protect_top_level_dot_folders: true,
                unprotected_dot_folders: Vec::new(),
                protected_paths: Vec::new(),
            }),
            ..policy(Kind::Branch, pull_requests())
        }
    }

    /// The secondary repository's change goes back as a patch of its own,
    /// only with a request that names it, and the check holds that patch
    /// to the secondary's bounds and the rest to the run's own.
    #[test]
    fn a_secondary_change_is_handed_back_as_its_own_patch() {
        let policy = secondary_policy();
        let own = r#"{"type":"create_pull_request","title":"r: Edit","body":"Why."}"#;
        let tool = r#"{"type":"create_pull_request","repo":"o/tool","title":"tool: Edit","body":"Why there."}"#;
        let shouting =
            r#"{"type":"create_pull_request","repo":"O/Tool","title":"tool: Edit","body":"B"}"#;
        let other = r#"{"type":"create_pull_request","repo":"o/other","title":"T","body":"B"}"#;
        let own_patch = "aw-agent-run-42.patch";
        let tool_patch = "aw-o-tool-agentic-job-agent-run-42.patch";
        // The names `run` registers base-file evidence under.
        assert_eq!(patch_name(&policy, RUN_ID), own_patch);
        assert_eq!(
            secondary_patch_name(policy.secondary_pull_request.as_ref().unwrap(), RUN_ID),
            tool_patch
        );
        // (case, change of the run's checkout, change of the secondary
        // clone, requests, the hand-back's patches, why the change or the
        // secondary change is dropped, and what check refuses)
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a str,
            String,
            &'a [&'a str],
            Option<&'a str>,
            Option<&'a str>,
        );
        let cases: &[Case] = &[
            (
                "both",
                "echo two >> a.txt",
                "echo two >> tool.txt",
                format!("{own}\n{tool}"),
                &[own_patch, tool_patch],
                None,
                None,
            ),
            (
                "the secondary alone",
                "true",
                "echo two >> tool.txt",
                tool.to_owned(),
                &[tool_patch],
                None,
                None,
            ),
            (
                "named in another case",
                "true",
                "echo two >> tool.txt",
                shouting.to_owned(),
                &[tool_patch],
                None,
                None,
            ),
            (
                "a secondary change nobody asked for",
                "echo two >> a.txt",
                "echo two >> tool.txt",
                own.to_owned(),
                &[own_patch],
                Some("changes to o/tool dropped: no create_pull_request names it"),
                None,
            ),
            (
                "a secondary request without a change",
                "echo two >> a.txt",
                "true",
                format!("{own}\n{tool}"),
                &[own_patch],
                None,
                Some(
                    "the create_pull_request for o/tool needs its patch, \
                     aw-o-tool-agentic-job-agent-run-42.patch",
                ),
            ),
            (
                "a protected file of the secondary's own",
                "true",
                "echo m > go.mod",
                tool.to_owned(),
                &[tool_patch],
                None,
                Some("protected"),
            ),
            (
                "over the secondary's file count",
                "true",
                "echo 1 > one && echo 2 > two && echo 3 > three",
                tool.to_owned(),
                &[tool_patch],
                None,
                Some("files, over 2"),
            ),
            (
                "two secondary requests",
                "true",
                "echo two >> tool.txt",
                format!("{tool}\n{tool}"),
                &[tool_patch],
                None,
                Some("2 outputs of type \"create_pull_request\" for o/tool, over 1"),
            ),
            (
                "another repository",
                "echo two >> a.txt",
                "true",
                other.to_owned(),
                &[own_patch],
                None,
                Some("with repo \"o/other\", which is not the policy's"),
            ),
        ];
        for (case, own_change, tool_change, requests, patches, dropped, refused) in cases {
            let home = Home::with_secondary();
            sh(&home.checkout.dir, own_change);
            sh(&home.secondary().dir, tool_change);
            std::fs::write(home.path(AGENT_OUTPUTS), format!("{requests}\n")).unwrap();
            let change = home.collect(&policy, &config::Commit::default());
            assert_eq!(change.dropped, None, "{case}");
            assert_eq!(
                change
                    .secondary_dropped
                    .as_deref()
                    .map(|why| why.split(" as its").next().unwrap_or_default()),
                *dropped,
                "{case}"
            );
            let mut names: Vec<String> = std::fs::read_dir(home.path("safe-outputs"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.ends_with(".patch"))
                .collect();
            names.sort();
            let mut want = patches.to_vec();
            want.sort_unstable();
            assert_eq!(names, want, "{case}");
            let verdict = home.verdict(&policy);
            match refused {
                None => assert!(verdict.ok, "{case}: {:?}", verdict.errors),
                Some(want) => assert!(
                    verdict.errors.iter().any(|error| error.contains(want)),
                    "{case}: {:?}",
                    verdict.errors
                ),
            }
            if patches.contains(&tool_patch) {
                // Named as the policy names it, on the run's branch.
                let outputs =
                    std::fs::read_to_string(home.path("safe-outputs/outputs.jsonl")).unwrap();
                let first = outputs
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .find(|item| item.get("repo").is_some())
                    .unwrap();
                assert_eq!(
                    (&first["repo"], &first["branch"]),
                    (&json!("o/tool"), &json!("agentic-job/agent-run-42")),
                    "{case}"
                );
                assert_eq!(
                    std::fs::read_to_string(home.path("safe-outputs/secondary-base.json")).unwrap(),
                    format!(
                        "{{\"repo\":\"o/tool\",\"ref\":\"main\",\"commit\":\"{}\"}}\n",
                        home.secondary().base_commit
                    ),
                    "{case}"
                );
                assert_eq!(
                    change.secondary_patch["base"],
                    json!(home.secondary().base_commit),
                    "{case}"
                );
            }
            if verdict.ok && patches.contains(&tool_patch) {
                // Applied in a clone of the secondary repository, the
                // commit is the agent's request's.
                let checked = verdict.secondary_patch.unwrap();
                assert_eq!(checked.file, tool_patch, "{case}");
                assert_eq!(checked.files, ["tool.txt"], "{case}");
                sh(
                    home.dir.path(),
                    &format!(
                        "git clone -q work/secondary/o/tool applied && cd applied && \
                         git checkout -q {} && \
                         git -c user.name=a -c user.email=a@example.invalid am -q \
                         ../safe-outputs/{tool_patch}",
                        home.secondary().base_commit
                    ),
                );
                let subject = sh(&home.path("applied"), "git log -1 --format=%s");
                assert_eq!(subject.trim(), "tool: Edit", "{case}");
            }
        }
    }

    /// A secondary patch that cannot be handed back takes everything with
    /// it, as the run's own does: the requests go with the change.
    #[test]
    fn a_secondary_change_over_its_budget_drops_the_hand_back() {
        let home = Home::with_secondary();
        let policy = secondary_policy();
        sh(&home.checkout.dir, "echo two >> a.txt");
        sh(
            &home.secondary().dir,
            "head -c 8000 /dev/zero | tr '\\0' x > big.txt",
        );
        std::fs::write(
            home.path(AGENT_OUTPUTS),
            "{\"type\":\"create_pull_request\",\"repo\":\"o/tool\",\"title\":\"T\",\"body\":\"B\"}\n",
        )
        .unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        let why = change.dropped.unwrap();
        assert!(
            why.contains("o/tool") && why.contains("over 4096 bytes"),
            "{why}"
        );
        assert!(!home.path("safe-outputs").exists());
    }

    #[test]
    fn continuation_request_uses_only_the_serialized_policy_identity() {
        let home = Home::new();
        let mut policy = crate::policy::tests::push_policy();
        let push = policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        push.head.clone_from(&home.checkout.base_commit);
        policy.continuation = Some(crate::policy::Continuation {
            repository: policy.repo.clone(),
            pull_request: push.target.parse().unwrap(),
            head: push.head.clone(),
            run_id: RUN_ID.parse().unwrap(),
            attempt: 2,
            verification: None,
        });
        let serialized = serde_json::to_vec(&policy).unwrap();
        let policy: Policy = serde_json::from_slice(&serialized).unwrap();
        policy.validate().unwrap();
        std::fs::write(home.path(AGENT_OUTCOME), r#"{"summary":"No change","run_id":999,"run_attempt":999,"checkpoint":{"complete":true}}"#).unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert!(change.dropped.is_none(), "{:?}", change.dropped);
        assert_eq!(policy.continuation.as_ref().unwrap().attempt, 2);
        let mut wrong = policy;
        wrong.continuation.as_mut().unwrap().head = "b".repeat(40);
        let result = collect(&Request {
            runner: &Unconfined,
            home: home.dir.path(),
            checkout: &home.checkout,
            policy: &wrong,
            commit: &config::Commit::default(),
            run_id: RUN_ID,
            harness: None,
            run_dir: &home.path("results"),
            safe_outputs: &home.path("safe-outputs"),
        });
        assert!(result.is_err());
    }

    /// Even identity-bound policy is not unchanged-completion authority.
    #[test]
    fn unchanged_completion_claims_are_not_checked_evidence() {
        let cases = [
            ("complete", json!({"checkpoint": {"complete": true}})),
            ("absent checkpoint", json!({"checkpoint": null})),
            ("incomplete", json!({"checkpoint": {"complete": false}})),
            ("malformed checkpoint", json!({"checkpoint": "complete"})),
            ("stopped", json!({"stopped_early": "timeout"})),
            (
                "failed verification",
                json!({"tests": [{"command": "just check", "exit_code": 1}]}),
            ),
            ("unavailable verification", json!({"tests": []})),
            ("wrong repository", json!({"repo": "other/repo"})),
            ("wrong target", json!({"target": 999})),
            ("wrong head", json!({"head": "b".repeat(40)})),
            ("wrong run", json!({"run_id": "999"})),
            ("wrong attempt", json!({"run_attempt": 999})),
        ];
        for (name, fields) in cases {
            let home = Home::new();
            let mut policy = crate::policy::tests::push_policy();
            let push = policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap();
            push.head.clone_from(&home.checkout.base_commit);
            push.ready_when_complete = true;
            policy.continuation = Some(crate::policy::Continuation {
                repository: policy.repo.clone(),
                pull_request: push.target.parse().unwrap(),
                head: push.head.clone(),
                run_id: RUN_ID.parse().unwrap(),
                attempt: 2,
                verification: None,
            });
            let policy: Policy =
                serde_json::from_slice(&serde_json::to_vec(&policy).unwrap()).unwrap();
            policy.validate().unwrap();
            let mut outcome = json!({
                "summary": "No change required",
                "checkpoint": {"complete": true},
                "stopped_early": null,
                "tests": [{"command": "just check", "exit_code": 0}],
                // Deliberately untrusted claims, not a proposed wire format.
                "unchanged_completion": {
                    "repo": policy.repo, "target": policy.continuation.as_ref().unwrap().pull_request,
                    "head": home.checkout.base_commit, "run_id": RUN_ID, "run_attempt": 2
                }
            });
            for (key, value) in fields.as_object().unwrap() {
                if outcome["unchanged_completion"].get(key).is_some() {
                    outcome["unchanged_completion"][key] = value.clone();
                } else if value.is_null() {
                    outcome.as_object_mut().unwrap().remove(key);
                } else {
                    outcome[key] = value.clone();
                }
            }
            std::fs::write(
                home.path(AGENT_OUTCOME),
                serde_json::to_vec(&outcome).unwrap(),
            )
            .unwrap();
            std::fs::write(
                home.path(AGENT_OUTPUTS),
                json!({
                    "type": "noop", "message": "Already complete",
                    "unchanged_completion": outcome["unchanged_completion"]
                })
                .to_string(),
            )
            .unwrap();
            let change = home.collect(&policy, &config::Commit::default());
            assert!(!change.handed_back_patch(), "{name}");
            assert_eq!(home.handed_back(), [OUTPUTS_FILE], "{name}");
            assert_eq!(home.outcome(), outcome, "{name}");

            // Use the real collector, not Home::verdict's collector stand-in.
            let config = serde_json::to_value(&policy.safe_outputs).unwrap();
            let outputs = std::fs::read(home.path("safe-outputs/outputs.jsonl")).unwrap();
            let collected = safe_outputs::collect::collect_bytes(
                &outputs,
                config.as_object().unwrap(),
                policy.forge,
                &|host| policy.keeps_link_to(host),
            )
            .unwrap();
            let collected_path = home.path("collected.json");
            std::fs::write(&collected_path, serde_json::to_vec(&collected).unwrap()).unwrap();
            let check = || {
                check::check_session_outputs_with_public(
                    &home.path("safe-outputs"),
                    &collected_path,
                    &policy,
                    RUN_ID,
                    &crate::run::public_addresses::PublicAddresses::default(),
                    false,
                )
                .unwrap()
            };
            let verdict = check();
            assert!(verdict.ok, "{name}: {:?}", verdict.errors);
            assert!(
                verdict.patch.is_none() && verdict.checkpoint.is_none(),
                "{name}"
            );
            let report = serde_json::to_value(&verdict).unwrap();
            assert!(report.get("unchanged_completion").is_none(), "{name}");
            assert!(
                report["items"][0].get("unchanged_completion").is_none(),
                "{name}"
            );

            // Smuggling the raw outcome or an invented evidence file into
            // the checked upload must fail, rather than authenticate it.
            for file in [OUTCOME_FILE, "unchanged-completion.json"] {
                let path = home.path(&format!("safe-outputs/{file}"));
                for payload in [
                    serde_json::to_vec(&outcome).unwrap(),
                    b"{}".to_vec(),
                    b"{".to_vec(),
                    b"{\"complete\":true,\"complete\":false}".to_vec(),
                ] {
                    std::fs::write(&path, payload).unwrap();
                    let verdict = check();
                    assert!(!verdict.ok, "{name}: {file}");
                    assert!(
                        verdict.errors.iter().any(|e| e.contains("unexpected file")),
                        "{name}: {:?}",
                        verdict.errors
                    );
                }
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    /// A push is handed back as a patch named for the pull request's
    /// branch, against the head the policy pins, and the check takes it.
    #[test]
    fn a_push_is_handed_back_as_a_patch_the_check_accepts() {
        let prose = "Use this example:\n\nGenerated-by: legacy-import\n  as the old tool did.\n\nThen continue.";
        let legacy = "The legacy job ended with these lines:\n\nGenerated-by: legacy-import\n  from the cron wrapper\nCloses #5";
        for (body, expected) in [
            (
                format!(
                    "{prose}\n\ngenerated-BY:Agent\n  (folded attribution)\nGenerated-by : Other"
                ),
                prose,
            ),
            (legacy.to_owned(), legacy),
            (
                "Why.\n\nGenerated-by: legacy-import\n---".to_owned(),
                "Why.\n\nGenerated-by: legacy-import\n    ---",
            ),
            (
                "Why.\n\nGenerated-by: Agent\nSigned-off-by: Example".to_owned(),
                "Why.\n\nGenerated-by: Agent\n    Signed-off-by: Example",
            ),
            (
                "Example: Old mail from the importer\nSubject: Legacy import\nGenerated-by: legacy-import".to_owned(),
                "Example: Old mail from the importer\n    Subject: Legacy import\nGenerated-by: legacy-import",
            ),
        ] {
            assert_push_patch_message(&body, expected);
        }
    }

    fn assert_push_patch_message(body: &str, expected: &str) {
        let home = Home::new();
        let mut policy = crate::policy::tests::push_policy();
        policy.repo = "o/r".into();
        if let Some(push) = policy.safe_outputs.push_to_pull_request_branch.as_mut() {
            push.head.clone_from(&home.checkout.base_commit);
        }
        sh(&home.checkout.dir, "echo two >> a.txt");
        let message = format!("parser: Keep the last line\n\n{body}");
        std::fs::write(
            home.path(AGENT_OUTPUTS),
            format!(
                "{}\n",
                json!({"type": "push_to_pull_request_branch", "message": message})
            ),
        )
        .unwrap();
        let attribution = "Generated-by: Caller";
        let commit = config::Commit {
            trailers: vec![attribution.into()],
            drop_trailers: vec!["Generated-by".into()],
            ..config::Commit::default()
        };
        let change = home.collect(&policy, &commit);
        assert_eq!(change.dropped, None);
        // Named for the pull request's branch, not the run's.
        let patch_name = patch_name(&policy, RUN_ID);
        assert_eq!(patch_name, "aw-agent-run-12.patch");
        let patch =
            std::fs::read_to_string(home.path(&format!("safe-outputs/{patch_name}"))).unwrap();
        assert!(
            patch.contains("Subject: [PATCH] parser: Keep the last line\n"),
            "{patch}"
        );
        assert_eq!(
            std::fs::read_to_string(home.path("safe-outputs/base.json")).unwrap(),
            format!(
                "{{\"repo\":\"o/r\",\"ref\":\"agent-run-12\",\"commit\":\"{}\"}}\n",
                home.checkout.base_commit
            )
        );
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.patch.unwrap().files, ["a.txt"]);

        sh(
            home.dir.path(),
            &format!(
                "git clone -q work/r applied && cd applied && git checkout -q {} && \
                 git -c user.name=apply -c user.email=apply@example.invalid am -q --3way ../safe-outputs/{patch_name}",
                home.checkout.base_commit
            ),
        );
        let applied = home.path("applied");
        assert_eq!(
            sh(&applied, "git log -1 --format=%b"),
            format!("{expected}\n\n{attribution}\n\n")
        );
        assert_eq!(
            sh(&applied, "git log -1 --format='%(trailers:only,unfold)'"),
            format!("{attribution}\n\n")
        );
    }

    #[test]
    fn a_push_without_a_message_uses_the_patch_message() {
        let home = Home::new();
        let mut policy = crate::policy::tests::push_policy();
        policy.repo = "o/r".into();
        policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap()
            .head
            .clone_from(&home.checkout.base_commit);
        sh(&home.checkout.dir, "echo two >> a.txt");
        std::fs::write(
            home.path(AGENT_OUTPUTS),
            "{\"type\":\"push_to_pull_request_branch\"}\n",
        )
        .unwrap();
        std::fs::write(
            home.path(AGENT_OUTCOME),
            "{\"summary\":\"parser: Keep the last line\\nIt was dropped.\"}\n",
        )
        .unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert_eq!(change.dropped, None);
        let outputs = std::fs::read_to_string(home.path("safe-outputs/outputs.jsonl")).unwrap();
        let item: Value = serde_json::from_str(outputs.trim()).unwrap();
        assert_eq!(
            item["message"],
            "parser: Keep the last line\n\nparser: Keep the last line\nIt was dropped."
        );
        let patch =
            std::fs::read_to_string(home.path("safe-outputs/aw-agent-run-12.patch")).unwrap();
        // The outcome's subject alone: its summary is not the commit's.
        assert!(patch.contains("Subject: [PATCH] parser: Keep the last line\n\n---\n"));
        assert!(!patch.contains("It was dropped."));
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.patch.unwrap().files, ["a.txt"]);
    }

    /// A home whose checkout has one commit over its base, the policy that
    /// allows replacing the branch with it, and that commit's mail.
    fn replacement_home() -> (Home, Policy, String) {
        let home = Home::new();
        let mut policy = crate::policy::tests::push_policy();
        policy.repo = "o/r".into();
        let push = policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        push.head.clone_from(&home.checkout.base_commit);
        push.replacement_base = Some(home.checkout.base_commit.clone());
        push.replacement_max_commits = 2;
        sh(
            &home.checkout.dir,
            "echo two >> a.txt && git add a.txt && git -c user.name=t -c user.email=t@example.invalid commit -qm 'parser: Keep the last line'",
        );
        let mail = sh(
            &home.checkout.dir,
            "git format-patch --stdout --no-signature --no-renames -1 HEAD",
        );
        std::fs::write(
            home.path(AGENT_OUTPUTS),
            "{\"type\":\"push_to_pull_request_branch\",\"message\":\"Replace the series\"}\n",
        )
        .unwrap();
        (home, policy, mail)
    }

    #[test]
    fn a_replacement_preserves_the_series_and_checkout() {
        let (home, mut policy, mail) = replacement_home();
        // Memory goes with a replacement too.
        policy.memory = Some(toml::from_str("").unwrap());
        sh(home.dir.path(), "mkdir memory && echo note > memory/a.md");
        let head = sh(&home.checkout.dir, "git rev-parse HEAD");
        let series =
            json!({"base_commit": home.checkout.base_commit, "commits": [mail]}).to_string();
        std::fs::write(home.path("out/replacement.json"), &series).unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert_eq!((change.dropped, change.memory_dropped), (None, None));
        assert!(home.path("safe-outputs/memory.json").exists());
        assert_eq!(sh(&home.checkout.dir, "git rev-parse HEAD"), head);
        assert_eq!(
            std::fs::read_to_string(home.path("safe-outputs/replacement.json")).unwrap(),
            series
        );
        assert!(!home.path("safe-outputs/base.json").exists());
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(
            verdict.patch.unwrap().commit_files,
            Some(vec![vec!["a.txt".into()]])
        );
    }

    #[test]
    fn timeout_collection_does_not_depend_on_finishing_the_handback_turn() {
        for (handed_back, message) in [
            (false, "hit the timeout; cancelled"),
            (true, "hit the timeout; the agent handed back"),
        ] {
            // Inject the result of the session fixture here, so collector
            // cases exercise the same stop without waiting on the clock.
            let result = RunResult {
                handed_back,
                ..harness(Outcome::Timeout, Some(message))
            };
            assert_eq!(result.result.exit().code(), 124);
            assert!(result.stopped_by_provider().is_none());
            for artifact in ["replacement", "fenced", "patch", "missing", "invalid"] {
                let (home, mut policy, mail) = replacement_home();
                // Git takes this head, the checkpoint parser does not.
                let mail = if artifact == "fenced" {
                    let example = format!("\n\nFor example:\n\n{}\n\n---\n", checkpoint::FENCE);
                    mail.replacen("\n\n---\n", &example, 1)
                } else {
                    mail
                };
                policy
                    .safe_outputs
                    .push_to_pull_request_branch
                    .as_mut()
                    .unwrap()
                    .ready_when_complete = true;
                let checkpoint = json!({"complete": false, "done": "Edited the parser",
                    "left": "Verify the final diff", "next": "Run the required checks"});
                let outcome = json!({"stopped_early": null, "checkpoint": checkpoint});
                // The last commit is plain: the stop left no turn to amend it.
                let series = json!({"base_commit": home.checkout.base_commit, "commits": [mail]});
                match artifact {
                    "replacement" | "fenced" => {
                        std::fs::write(home.path(REPLACEMENT_PATH), series.to_string()).unwrap();
                    }
                    "patch" => {}
                    "missing" => {
                        sh(&home.checkout.dir, "git reset -q --hard HEAD^");
                        std::fs::remove_file(home.path(AGENT_OUTPUTS)).unwrap();
                    }
                    "invalid" => {
                        std::fs::write(home.path(REPLACEMENT_PATH), "{}").unwrap();
                    }
                    _ => unreachable!(),
                }
                std::fs::write(home.path(AGENT_OUTCOME), outcome.to_string()).unwrap();

                let change =
                    home.collect_with_harness(&policy, &config::Commit::default(), Some(&result));
                let context = format!("{artifact}, completed turn: {handed_back}");
                assert_eq!(
                    home.outcome()["stopped_early"],
                    format!("the run was stopped at a limit: {message}"),
                    "{context}"
                );
                assert_eq!(home.outcome()["checkpoint"], checkpoint, "{context}");
                let files = match artifact {
                    "replacement" | "fenced" => vec!["outputs.jsonl", "replacement.json"],
                    "patch" => vec!["aw-agent-run-12.patch", "base.json", "outputs.jsonl"],
                    _ => vec![],
                };
                assert_eq!(home.handed_back(), files, "{context}");
                assert_eq!(change.handed_back_patch(), !files.is_empty(), "{context}");
                if artifact == "invalid" {
                    assert!(
                        change
                            .dropped
                            .as_deref()
                            .unwrap()
                            .starts_with("replacement.json:"),
                        "{context}"
                    );
                }
                if files.is_empty() {
                    continue;
                }
                home.verdict(&policy);
                if artifact != "patch" {
                    let captured: Value = serde_json::from_slice(
                        &std::fs::read(home.path("safe-outputs/replacement.json")).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(captured, series, "{context}");
                    // Without the caller's word that the run stopped, its
                    // plain head would be published as complete.
                    let (report, staged) = home.staged(&policy, false);
                    assert_eq!(report["ok"], false, "{context}");
                    let refusal = if artifact == "fenced" {
                        "without its closing fence"
                    } else {
                        "last replacement commit does not"
                    };
                    assert!(
                        report["errors"].to_string().contains(refusal),
                        "{context}: {report}"
                    );
                    assert!(staged.is_empty(), "{context}: {staged:?}");
                    // A series at the byte limit stays checked for recovery.
                    policy.max_patch_bytes = Some(
                        std::fs::metadata(home.path("safe-outputs/replacement.json"))
                            .unwrap()
                            .len(),
                    );
                }
                let (report, staged) = home.staged(&policy, true);
                assert_eq!(report["ok"], true, "{context}: {report}");
                assert_eq!(report["checkpoint"]["reason"], "incomplete", "{context}");
                assert_eq!(
                    report["checkpoint"]["next"], "Run the required checks",
                    "{context}"
                );
                let file = report["patch"]["file"].as_str().unwrap();
                assert_eq!(staged, [file], "{context}");
            }
        }
    }

    #[test]
    fn a_replacement_cannot_lose_the_outcomes_checkpoint_to_truncation() {
        for kind in [PUSH_TO_PULL_REQUEST_BRANCH, "push-to-pull-request-branch"] {
            // Collection drops the whole checkpoint, or cuts through it.
            for length in [65_000, 64_970] {
                for head_open in [false, true] {
                    replacement_checkpoint_truncation(kind, length, head_open);
                }
            }
        }
    }

    fn replacement_checkpoint_truncation(kind: &str, length: usize, head_open: bool) {
        let case = format!("{kind}, {length}, head open: {head_open}");
        let (home, mut policy, mail) = replacement_home();
        policy
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap()
            .ready_when_complete = true;
        let outcome = json!({"summary": "Partial.", "checkpoint":
            {"complete": false, "done": "parser", "left": "tests", "next": "add tests"}});
        let open = open_checkpoint(&object(outcome.clone())).unwrap();
        let mail = if head_open {
            mail.replacen("\n\n---\n", &format!("\n\n{}\n\n---\n", open.markdown()), 1)
        } else {
            mail
        };
        let series = json!({"base_commit": home.checkout.base_commit, "commits": [mail]});
        std::fs::write(home.path(REPLACEMENT_PATH), series.to_string()).unwrap();
        let item = json!({"type": kind, "message": "a".repeat(length)});
        std::fs::write(home.path(AGENT_OUTPUTS), format!("{item}\n")).unwrap();
        std::fs::write(home.path(AGENT_OUTCOME), outcome.to_string()).unwrap();

        let change = home.collect(&policy, &config::Commit::default());
        assert!(change.dropped.is_none(), "{case}: {:?}", change.dropped);
        let collected = crate::collect::collect_dir(&home.path("safe-outputs"), &policy).unwrap();
        let message = collected.items[0]["message"].as_str().unwrap();
        if length == 65_000 {
            assert!(!message.contains(checkpoint::FENCE), "{case}");
        } else {
            assert!(
                message.contains(checkpoint::FENCE) && checkpoint::find(message).is_err(),
                "{case}"
            );
        }
        let collected_path = home.path("collected.json");
        std::fs::write(&collected_path, serde_json::to_vec(&collected).unwrap()).unwrap();
        let verdict =
            check::check_run_outputs(&home.path("safe-outputs"), &collected_path, &policy, RUN_ID)
                .unwrap();
        if head_open {
            assert!(verdict.ok, "{case}: {:?}", verdict.errors);
            assert_eq!(verdict.checkpoint.as_ref(), Some(&open), "{case}");
        } else {
            assert!(!verdict.ok, "{case}");
            assert!(
                verdict
                    .errors
                    .iter()
                    .any(|err| err.contains("last replacement commit does not")),
                "{case}: {:?}",
                verdict.errors
            );
        }
        // A stopped run's series is never published: kept for recovery
        // whatever collection made of the request's checkpoint.
        let (report, staged) = home.staged(&policy, true);
        assert_eq!(report["ok"], true, "{case}: {report}");
        assert_eq!(
            staged,
            [crate::check::replacement::REPLACEMENT_FILE],
            "{case}"
        );
    }

    /// What `$(git format-patch ...)` leaves: the mail without its final
    /// newline, which `git am` calls corrupt at apply.
    #[test]
    fn a_replacement_mail_without_its_final_newline_is_normalized_at_capture() {
        let (home, policy, mail) = replacement_home();
        let series =
            json!({"base_commit": home.checkout.base_commit, "commits": [mail.trim_end()]});
        std::fs::write(home.path("out/replacement.json"), series.to_string()).unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert!(change.dropped.is_none());
        let captured: crate::check::replacement::Replacement = serde_json::from_slice(
            &std::fs::read(home.path("safe-outputs/replacement.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(captured.commits[0], mail);
    }

    #[test]
    fn untracked_binary_litter_does_not_spoil_the_handback() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        std::fs::write(home.checkout.dir.join("a.txt"), "changed\n").unwrap();
        std::fs::write(home.checkout.dir.join("new.txt"), "new text\n").unwrap();
        std::fs::create_dir(home.checkout.dir.join("__pycache__")).unwrap();
        let litter = "__pycache__/module.pyc";
        std::fs::write(home.checkout.dir.join(litter), b"compiled\0python").unwrap();
        std::fs::write(home.path(AGENT_OUTCOME), r#"{"summary":"Partial work."}"#).unwrap();
        let harness = harness(Outcome::Budget, Some("max-requests"));
        let change = home.collect_with_harness(&policy, &config::Commit::default(), Some(&harness));
        assert!(
            home.outcome()["stopped_early"]
                .as_str()
                .unwrap()
                .contains("limit")
        );
        assert_eq!(change.dropped, None);
        assert_eq!(home.outcome()[OMITTED_BINARY_FILES], json!([litter]));
        assert!(
            home.outcome()["summary"]
                .as_str()
                .unwrap()
                .contains("omitted 1")
        );
        assert!(home.checkout.dir.join(litter).exists());
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.patch.unwrap().files, ["a.txt", "new.txt"]);
    }

    /// A run cut off before it wrote an outcome has no summary to add the
    /// note to, and the pull request keeps its default title.
    #[test]
    fn omitted_litter_does_not_title_the_pull_request() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        std::fs::write(home.checkout.dir.join("a.txt"), "changed\n").unwrap();
        std::fs::write(home.checkout.dir.join("cache.pyc"), b"compiled\0python").unwrap();
        home.collect(&policy, &config::Commit::default());
        assert_eq!(home.outcome()[OMITTED_BINARY_FILES], json!(["cache.pyc"]));
        assert!(home.outcome().get("summary").is_none());
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(
            verdict.items[0]["title"],
            default_pull_request(&Object::default(), RUN_ID).title
        );
        assert_eq!(verdict.patch.unwrap().files, ["a.txt"]);
    }

    #[test]
    fn binary_litter_alone_does_not_create_a_pull_request() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        std::fs::write(home.checkout.dir.join("cache.pyc"), b"compiled\0python").unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert!(change.patch.is_null());
        assert_eq!(change.dropped, None);
        assert_eq!(home.outcome()[OMITTED_BINARY_FILES], json!(["cache.pyc"]));
        assert!(!home.path("safe-outputs").exists());
    }

    #[test]
    fn tracked_binary_changes_are_not_silently_omitted() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        std::fs::write(home.checkout.dir.join("a.txt"), b"changed\0binary").unwrap();
        home.collect(&policy, &config::Commit::default());
        assert!(home.outcome().get(OMITTED_BINARY_FILES).is_none());
        assert!(!home.verdict(&policy).ok);
    }

    #[test]
    fn binary_additions_use_literal_paths_and_preserve_staged_files() {
        for name in ["cache.pyc", "tab\tname", "line\nname", ":(glob)*", "-cache"] {
            for staged in [false, true] {
                let home = Home::new();
                let policy = policy(Kind::Branch, pull_requests());
                std::fs::write(home.checkout.dir.join("a.txt"), "changed\n").unwrap();
                std::fs::write(home.checkout.dir.join(name), b"compiled\0binary").unwrap();
                // A matching-looking text filename must never be reset along
                // with the binary, even when its name contains pathspec magic.
                std::fs::write(home.checkout.dir.join("keep.txt"), "keep\n").unwrap();
                if staged {
                    sh(&home.checkout.dir, "git add --all");
                }
                let change = home.collect(&policy, &config::Commit::default());
                assert_eq!(change.dropped, None, "{name:?}, staged={staged}");
                assert!(home.checkout.dir.join(name).exists());
                let verdict = home.verdict(&policy);
                if staged {
                    assert!(home.outcome().get(OMITTED_BINARY_FILES).is_none());
                    assert!(!verdict.ok, "{name:?}: {:?}", verdict.errors);
                } else {
                    assert_eq!(home.outcome()[OMITTED_BINARY_FILES], json!([name]));
                    assert!(verdict.ok, "{name:?}: {:?}", verdict.errors);
                    assert_eq!(verdict.patch.unwrap().files, ["a.txt", "keep.txt"]);
                }
            }
        }
    }

    #[test]
    fn larger_mixed_set_omits_only_untracked_binaries() {
        let home = Home::new();
        let policy = policy(Kind::Branch, pull_requests());
        let mut expected = Vec::new();
        for i in 0..512 {
            for (kind, contents) in [
                ("binary", b"compiled\0binary".as_slice()),
                ("text", b"text\n"),
            ] {
                let name = format!("{kind}-{i:04}");
                std::fs::write(home.checkout.dir.join(&name), contents).unwrap();
                if kind == "binary" {
                    expected.push(name);
                }
            }
        }
        sh(&home.checkout.dir, "git add -- binary-0000 text-0000");
        expected.remove(0);
        let change = home.collect(&policy, &config::Commit::default());
        assert_eq!(change.dropped, None);
        assert_eq!(home.outcome()[OMITTED_BINARY_FILES], json!(expected));
        let remaining = sh(&home.checkout.dir, "git ls-tree --name-only HEAD");
        let mut expected_remaining = vec!["a.txt".to_owned(), "binary-0000".to_owned()];
        expected_remaining.extend((0..512).map(|i| format!("text-{i:04}")));
        assert_eq!(remaining.lines().collect::<Vec<_>>(), expected_remaining);
    }

    /// The checkout's git configuration is the agent's, and so is the
    /// sandbox user's own. It does not choose who the commit is by; and
    /// what it can do to the patch gets the patch refused, not accepted
    /// as something else.
    #[test]
    fn the_checkouts_configuration_does_not_choose_the_author() {
        let policy = policy(Kind::Branch, pull_requests());
        let commit = config::Commit {
            author: Some("A Bot <bot@example.com>".into()),
            ..config::Commit::default()
        };
        let identity = "git config author.name Evil && git config author.email evil@example.org && \
            git config committer.name Evil && git config committer.email evil@example.org && \
            git config user.name Evil && git config user.email evil@example.org && \
            git config commit.cleanup strip && git config commit.gpgsign true && \
            mkdir -p .git/hooks && printf '#!/bin/sh\\nexit 1\\n' > .git/hooks/pre-commit && \
            chmod +x .git/hooks/pre-commit && echo two >> a.txt";
        let home = Home::new();
        sh(&home.checkout.dir, identity);
        let change = home.collect(&policy, &commit);
        assert_eq!(change.dropped, None, "{}", change.patch);
        let patch =
            std::fs::read_to_string(home.path("safe-outputs/aw-agent-run-42.patch")).unwrap();
        assert!(
            patch.contains("\nFrom: A Bot <bot@example.com>\n"),
            "{patch}"
        );
        assert!(!patch.contains("Evil"), "{patch}");
        assert!(home.verdict(&policy).ok);

        // Nor does what it would have `format-patch` add to the mail:
        // applied, the commit is still the configured author's, of now,
        // with the request's subject, and nobody signed it off.
        let hostile = [
            "git config format.headers 'From: Evil <evil@example.org>\nDate: Thu, 1 Jan 1970 00:00:00 +0000\n'",
            "git config format.from 'Evil <evil@example.org>'",
            "git config format.signoff true",
            "git config format.subjectPrefix EVIL && git config format.numbered true && \
             git config format.attach true && git config format.thread true && \
             git config format.to evil@example.org && git config format.cc evil@example.org && \
             git config format.useAutoBase whenAble",
        ];
        for settings in hostile {
            let home = Home::new();
            sh(
                &home.checkout.dir,
                &format!("{settings} && echo two >> a.txt"),
            );
            std::fs::write(
                home.path(AGENT_OUTPUTS),
                "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"B\"}\n",
            )
            .unwrap();
            let change = home.collect(&policy, &commit);
            assert_eq!(change.dropped, None, "{settings}");
            let verdict = home.verdict(&policy);
            assert!(verdict.ok, "{settings}: {:?}", verdict.errors);
            // The mail as well as the commit: `--no-from` and the subject
            // options change only the first.
            let patch =
                std::fs::read_to_string(home.path("safe-outputs/aw-agent-run-42.patch")).unwrap();
            for line in [
                "\nFrom: A Bot <bot@example.com>\n",
                "\nSubject: [PATCH] T\n",
            ] {
                assert!(patch.contains(line), "{settings}: {patch}");
            }
            let applied = home.path("applied");
            sh(
                home.dir.path(),
                &format!(
                    "git clone -q work/r applied && cd applied && git checkout -q {} && \
                     git -c user.name=apply -c user.email=apply@example.invalid am -q --3way \
                     ../safe-outputs/aw-agent-run-42.patch",
                    home.checkout.base_commit
                ),
            );
            let log = sh(&applied, "git log -1 --format='%an <%ae>|%ad|%s|%b'");
            let fields: Vec<&str> = log.trim().split('|').collect();
            assert_eq!(fields[0], "A Bot <bot@example.com>", "{settings}: {log}");
            assert!(!fields[1].contains("1970"), "{settings}: {log}");
            assert_eq!(&fields[2..], ["T", ""], "{settings}: {log}");
        }
    }

    /// An author the bounds pin is the one committed as, over the
    /// configuration's, and the one `check` then takes.
    #[test]
    fn a_pinned_author_is_committed_as() {
        let bot = "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>";
        let mut policy = policy(Kind::Branch, pull_requests());
        policy.commit_author = Some(bot.into());
        let commit = config::Commit {
            author: Some("A Bot <bot@example.com>".into()),
            ..config::Commit::default()
        };
        let home = Home::new();
        sh(&home.checkout.dir, "echo two >> a.txt");
        let change = home.collect(&policy, &commit);
        assert_eq!(change.dropped, None, "{}", change.patch);
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        let log = sh(&home.checkout.dir, "git log -1 --format='%an <%ae>'");
        assert_eq!(log.trim(), bot);
    }

    /// A command's status is read whatever it writes to standard error,
    /// which the runner keeps only the start of.
    #[test]
    fn a_status_survives_a_noisy_command() {
        let noisy = "head -c 100000 /dev/zero | tr '\\0' x >&2; echo out";
        let argv = ["sh", "-c", LIMIT_SCRIPT, "sh", "100", "sh", "-c", noisy];
        let out = Unconfined.run(&argv, b"", 100).unwrap();
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"0\n");
    }

    /// A checkout git cannot read is not taken for one with no change:
    /// neither one without its repository, nor one whose index is
    /// damaged, where only the listing of changes fails.
    #[test]
    fn a_checkout_git_cannot_read_is_said_to_be() {
        let policy = policy(Kind::Branch, pull_requests());
        for damage in ["rm -rf .git", "printf garbage > .git/index"] {
            let home = Home::new();
            sh(
                &home.checkout.dir,
                &format!("echo two >> a.txt && {damage}"),
            );
            let change = home.collect(&policy, &config::Commit::default());
            assert_eq!(
                change.dropped.as_deref(),
                Some("git cannot read the checkout any more"),
                "{damage}"
            );
            assert!(!home.path("safe-outputs").exists(), "{damage}");
        }
    }

    /// What is not handed back, and why the summary says so.
    #[test]
    fn changes_that_are_not_handed_back() {
        let pull = policy(Kind::Branch, pull_requests());
        let noop_only = policy(Kind::Branch, json!({"noop": {"max": 1}}));
        let analysis = policy(Kind::Analysis, json!({"noop": {"max": 1}}));
        let mut small = pull.clone();
        small.max_patch_bytes = Some(64);
        let noop = "{\"type\":\"noop\",\"message\":\"m\"}\n";
        // (the case, the policy, the agent's requests, whether it changes
        // a file, why the change was dropped, the files handed back)
        type Case<'a> = (
            &'a str,
            &'a Policy,
            &'a str,
            bool,
            Option<&'a str>,
            &'a [&'a str],
        );
        let cases: &[Case] = &[
            ("nothing at all", &pull, "", false, None, &[]),
            (
                "only a request",
                &pull,
                noop,
                false,
                None,
                &["outputs.jsonl"],
            ),
            (
                "pull requests are not allowed",
                &noop_only,
                noop,
                true,
                Some("changes dropped: create_pull_request is not an allowed output"),
                &["outputs.jsonl"],
            ),
            (
                "an analysis run",
                &analysis,
                "",
                true,
                Some("changes dropped: an analysis run hands back no change"),
                &[],
            ),
            (
                "an analysis run's request",
                &analysis,
                noop,
                true,
                Some("changes dropped: an analysis run hands back no change"),
                &["outputs.jsonl"],
            ),
            (
                "an analysis run without a change",
                &analysis,
                noop,
                false,
                None,
                &["outputs.jsonl"],
            ),
            (
                "a change over the cap",
                &small,
                noop,
                true,
                Some("the change is over 64 bytes"),
                &[],
            ),
        ];
        for (name, policy, requests, changes, dropped, handed_back) in cases {
            let home = Home::new();
            if *changes {
                sh(&home.checkout.dir, "echo two >> a.txt");
            }
            if !requests.is_empty() {
                std::fs::write(home.path(AGENT_OUTPUTS), requests).unwrap();
            }
            let change = home.collect(policy, &config::Commit::default());
            assert_eq!(change.dropped.as_deref(), *dropped, "{name}");
            assert_eq!(change.patch["error"].as_str(), *dropped, "{name}");
            assert_eq!(change.files.is_empty(), !changes, "{name}");
            let mut names: Vec<String> = std::fs::read_dir(home.path("safe-outputs"))
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            assert_eq!(names, *handed_back, "{name}");
        }
    }

    /// A session that ended with subagents still running, at a limit
    /// or not, hands back neither the change nor the requests: what the
    /// subagents left is half done.
    #[test]
    fn unfinished_subagents_hand_back_nothing() {
        let pull = policy(Kind::Branch, pull_requests());
        for (result, open_children) in [
            (Outcome::Timeout, 0),
            (Outcome::Timeout, 2),
            (Outcome::Success, 1),
        ] {
            let home = Home::new();
            sh(&home.checkout.dir, "echo two >> a.txt");
            std::fs::write(
                home.path(AGENT_OUTPUTS),
                "{\"type\":\"noop\",\"message\":\"m\"}\n",
            )
            .unwrap();
            let harness = RunResult {
                open_children,
                ..harness(result, None)
            };
            let change =
                home.collect_with_harness(&pull, &config::Commit::default(), Some(&harness));
            let case = format!("{result:?} with {open_children} running");
            if open_children == 0 {
                assert!(change.handed_back_patch(), "{case}");
                assert_eq!(change.requests_dropped, None, "{case}");
                continue;
            }
            let why = format!(
                "{open_children} subagent session(s) were still running when the session \
                 ended: none of its requests is taken, nor a change"
            );
            assert!(!change.handed_back_patch(), "{case}");
            assert_eq!(change.requests_dropped.as_deref(), Some(why.as_str()));
            assert_eq!(
                change.dropped.as_deref(),
                Some(format!("changes dropped: {why}").as_str())
            );
            assert!(!home.path("safe-outputs").exists(), "{case}");
        }
    }

    /// The reason a malformed `replacement.json` is refused quotes the
    /// value the agent wrote, which can be the run token: the change is
    /// redacted of it, wherever the reason is kept.
    #[test]
    fn the_reasons_a_change_was_dropped_are_redacted() {
        let (home, policy, _mail) = replacement_home();
        let token = format!("praxis-run-{}", "0f".repeat(32));
        let series = json!({"base_commit": home.checkout.base_commit, "commits": token});
        std::fs::write(home.path("out/replacement.json"), series.to_string()).unwrap();
        let mut change = home.collect(&policy, &config::Commit::default());
        let why = change.dropped.clone().expect("the change must be dropped");
        assert!(
            why.starts_with(&format!(
                "replacement.json: invalid type: string \"{token}\", expected a sequence"
            )),
            "{why}"
        );
        assert_eq!(change.patch["error"], why);
        change.memory_dropped = Some(format!("memory: {token} is in a note"));
        change.requests_dropped = Some(format!("requests: {token} is in a reason"));

        let mut redactor = Redactor::new([&token]).unwrap();
        change.redact(&mut redactor);
        let redacted = why.replace(&token, crate::redact::REPLACEMENT);
        assert_eq!(change.dropped.as_deref(), Some(redacted.as_str()));
        assert_eq!(change.patch["error"], redacted);
        assert_eq!(
            change.memory_dropped.as_deref(),
            Some("memory: [REDACTED] is in a note")
        );
        assert_eq!(
            change.requests_dropped.as_deref(),
            Some("requests: [REDACTED] is in a reason")
        );
        assert_eq!(redactor.count(), 4);
        // A change with nothing dropped is left as it is.
        let mut change = Change {
            patch: json!({"base": "abc", "bytes": 10}),
            ..Change::default()
        };
        change.redact(&mut redactor);
        assert_eq!(change.patch, json!({"base": "abc", "bytes": 10}));
        assert_eq!(redactor.count(), 4);
    }

    /// A requests file over [`MAX_LINES`] nonblank lines drops the
    /// hand-back whole on every path, before any fallback request or
    /// replacement carrier is made: no prefix is published (#2750).
    #[test]
    fn request_line_cap_refuses_the_whole_artifact_before_any_carrier() {
        let noop = "{\"type\":\"noop\",\"message\":\"Done\"}\n";
        for (name, prefix, tail, refused) in [
            ("cap", noop, "", false),
            ("cap plus one", noop, noop, true),
            ("blank lines", " \r\n\t\n", "", false),
            (
                "cap with blanks",
                " \r\n{\"type\":\"noop\",\"message\":\"Done\"}\r\n\t\n",
                "",
                false,
            ),
            ("malformed at cap", noop, "not JSON", false),
            ("malformed after cap", noop, "not JSON", true),
        ] {
            let count = MAX_LINES - usize::from(name == "malformed at cap");
            let requests = format!("{}{tail}", prefix.repeat(count));
            for path in ["analysis", "changed", "replacement"] {
                let (home, mut policy, mail) = replacement_home();
                if path == "analysis" {
                    policy = self::policy(Kind::Analysis, json!({"noop": {"max": 1}}));
                } else if path == "changed" {
                    policy = self::policy(Kind::Branch, pull_requests());
                } else {
                    let series =
                        json!({"base_commit": home.checkout.base_commit, "commits": [mail]});
                    std::fs::write(home.path(REPLACEMENT_PATH), series.to_string()).unwrap();
                }
                std::fs::write(home.path(AGENT_OUTPUTS), &requests).unwrap();
                let change = home.collect(&policy, &config::Commit::default());
                assert_eq!(change.requests_dropped.is_some(), refused, "{name}/{path}");
                if refused {
                    assert_eq!(
                        change.requests_dropped.as_deref(),
                        Some(
                            "~/out/safe-outputs.jsonl exceeds 1000 nonblank lines: none of its requests is taken, nor a change without them"
                        )
                    );
                    assert!(home.handed_back().is_empty(), "{name}/{path}");
                    assert!(!change.handed_back_patch(), "{name}/{path}");
                } else {
                    if path == "analysis" && name == "blank lines" {
                        assert!(home.handed_back().is_empty());
                        continue;
                    }
                    let captured =
                        std::fs::read_to_string(home.path("safe-outputs/outputs.jsonl")).unwrap();
                    let mut expected = request_lines(&requests)
                        .map(|line| format!("{line}\n"))
                        .collect::<String>();
                    if path != "analysis" {
                        // The existing fallback still goes at the boundary; it
                        // must never turn an overflow refusal into publication.
                        let carrier = captured.lines().last().unwrap();
                        assert!(carrier.contains(super::carrier(&policy, RUN_ID).0));
                        expected.push_str(&format!("{carrier}\n"));
                    }
                    assert_eq!(captured, expected, "{name}/{path}");
                    assert_eq!(change.handed_back_patch(), path != "analysis");
                }
            }
        }
    }

    /// A requests file the agent left that is not taken drops the
    /// hand-back whole, with the reason: not a pull request made up from
    /// the outcome in place of what the agent wrote (#1463).
    #[test]
    fn requests_that_are_not_taken_drop_the_hand_back_whole() {
        let pull = policy(Kind::Branch, pull_requests());
        let analysis = policy(Kind::Analysis, json!({"noop": {"max": 1}}));
        let over_cap = format!(
            "{{\"type\":\"noop\",\"message\":\"m\"}}\n{}",
            " ".repeat(MAX_OUTPUTS_BYTES)
        );
        let at_cap = format!("{}\n", " ".repeat(MAX_OUTPUTS_BYTES - 1));
        let refused = "~/out/safe-outputs.jsonl is not a regular file of at most 1024 KiB";
        // (the case, the policy, what is left as the requests, whether it
        // changes a file, why the change was dropped, the files handed back)
        type Case<'a> = (
            &'a str,
            &'a Policy,
            &'a dyn Fn(&Home),
            bool,
            Option<&'a str>,
            &'a [&'a str],
        );
        let cases: &[Case] = &[
            (
                "a change with requests over the cap",
                &pull,
                &|home| std::fs::write(home.path(AGENT_OUTPUTS), &over_cap).unwrap(),
                true,
                Some("changes dropped: ~/out/safe-outputs.jsonl is not a regular file"),
                &[],
            ),
            (
                "requests over the cap alone",
                &pull,
                &|home| std::fs::write(home.path(AGENT_OUTPUTS), &over_cap).unwrap(),
                false,
                None,
                &[],
            ),
            (
                "a change with a link for the requests",
                &pull,
                &|home| symlink("/etc/hostname", home.path(AGENT_OUTPUTS)).unwrap(),
                true,
                Some("changes dropped: ~/out/safe-outputs.jsonl is not a regular file"),
                &[],
            ),
            (
                "an analysis run's change with requests over the cap",
                &analysis,
                &|home| std::fs::write(home.path(AGENT_OUTPUTS), &over_cap).unwrap(),
                true,
                Some("changes dropped: an analysis run hands back no change"),
                &[],
            ),
        ];
        for (name, policy, leave, changes, dropped, handed_back) in cases {
            let home = Home::new();
            std::fs::write(
                home.path(AGENT_OUTCOME),
                "{\"summary\":\"Not done\",\"checkpoint\":{\"complete\":false}}",
            )
            .unwrap();
            if *changes {
                sh(&home.checkout.dir, "echo two >> a.txt");
            }
            leave(&home);
            let change = home.collect(policy, &config::Commit::default());
            let why = change.requests_dropped.as_deref().unwrap_or_default();
            assert!(why.starts_with(refused), "{name}: {why}");
            let dropped_as_expected = match (change.dropped.as_deref(), *dropped) {
                (Some(got), Some(want)) => got.starts_with(want),
                (None, None) => true,
                _ => false,
            };
            assert!(dropped_as_expected, "{name}: {:?}", change.dropped);
            assert_eq!(
                change.patch["error"].as_str(),
                change.dropped.as_deref(),
                "{name}"
            );
            assert_eq!(change.files.is_empty(), !changes, "{name}");
            // Nothing handed back, so nothing is made up; the agent's own
            // report is still saved.
            assert_eq!(home.handed_back(), *handed_back, "{name}");
            assert_eq!(home.outcome()["summary"], "Not done", "{name}");
        }
        // The memory goes apart from the change, as ever.
        let mut remembering = pull.clone();
        remembering.memory = Some(toml::from_str("").unwrap());
        let home = Home::new();
        sh(home.dir.path(), "mkdir memory && echo note > memory/a.md");
        std::fs::write(home.path(AGENT_OUTPUTS), &over_cap).unwrap();
        let change = home.collect(&remembering, &config::Commit::default());
        assert!(change.requests_dropped.is_some());
        assert_eq!(change.memory_dropped, None);
        assert_eq!(home.handed_back(), ["memory.json"]);
        // At the cap, taken: a request the agent did write goes.
        let home = Home::new();
        sh(&home.checkout.dir, "echo two >> a.txt");
        std::fs::write(home.path(AGENT_OUTPUTS), &at_cap).unwrap();
        let change = home.collect(&pull, &config::Commit::default());
        assert_eq!(change.requests_dropped, None);
        assert_eq!(change.dropped, None);
        assert!(home.path("safe-outputs/outputs.jsonl").exists());
    }

    /// The agent's own commits are part of the change, and a tree it
    /// committed and then put back hands back nothing, saying so: not a
    /// request for a pull request without its patch.
    #[test]
    fn commits_of_the_agent_are_part_of_the_change() {
        let policy = policy(Kind::Branch, pull_requests());
        let commit = "git -c user.name=a -c user.email=a@example.invalid commit -q -am";
        let home = Home::new();
        sh(
            &home.checkout.dir,
            &format!("echo two >> a.txt && {commit} Mine"),
        );
        let change = home.collect(&policy, &config::Commit::default());
        assert!(change.files.is_empty());
        assert!(change.patch["bytes"].as_u64().is_some(), "{}", change.patch);
        let verdict = home.verdict(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.patch.unwrap().files, ["a.txt"]);

        let home = Home::new();
        sh(
            &home.checkout.dir,
            &format!("echo two >> a.txt && {commit} Mine && echo one > a.txt && {commit} Back"),
        );
        let change = home.collect(&policy, &config::Commit::default());
        let why = change.dropped.unwrap();
        assert!(why.contains("leave the tree as it was"), "{why}");
        assert_eq!(change.patch["error"], why.as_str());
        assert!(!home.path("safe-outputs").exists());
    }

    /// `~/memory` is handed back as `memory.json` beside the change, and
    /// dropped whole, with the change kept, for anything `check` refuses.
    #[test]
    fn memory_is_handed_back_apart_from_the_change() {
        let mut branch = policy(Kind::Branch, pull_requests());
        branch.memory = Some(crate::policy::Memory {
            max_file_bytes: 8,
            max_bytes: 8,
            ..toml::from_str("").unwrap()
        });
        let mut roomy = branch.clone();
        roomy.memory = Some(toml::from_str("").unwrap());
        let mut analysis = policy(Kind::Analysis, json!({"noop": {"max": 1}}));
        analysis.memory.clone_from(&branch.memory);
        let two = "mkdir memory && printf 'one\\n' > memory/a.md && printf 'two' > memory/b.txt";
        let token = "gh".to_owned() + "p_" + &"a1B2".repeat(10);
        let secret = format!("mkdir memory && printf {token} > memory/a.md");
        let many = |name: &str| {
            format!("mkdir memory && cd memory && for i in $(seq 21); do touch {name}$i.md; done")
        };
        let (many, long) = (many("a"), many(&"a".repeat(200)));
        // (the case, the agent's script in its home, the policy, the
        // memory.json handed back, or why it was dropped)
        type Case<'a> = (&'a str, &'a str, &'a Policy, Result<Option<Value>, &'a str>);
        let cases: &[Case] = &[
            (
                "two files",
                two,
                &branch,
                Ok(Some(json!({"files": {"a.md": "one\n", "b.txt": "two"}}))),
            ),
            (
                "two files of an analysis",
                two,
                &analysis,
                Ok(Some(json!({"files": {"a.md": "one\n", "b.txt": "two"}}))),
            ),
            (
                "no [memory]",
                two,
                &self::policy(Kind::Branch, pull_requests()),
                Ok(None),
            ),
            ("no directory", "true", &branch, Ok(None)),
            (
                "an empty one",
                "mkdir memory",
                &branch,
                Ok(Some(json!({"files": {}}))),
            ),
            (
                "a link in it",
                "mkdir memory && ln -s ../work/r/a.txt memory/a.md",
                &branch,
                Err("~/memory/\"a.md\" is not a regular file"),
            ),
            (
                "a directory in it",
                "mkdir -p memory/sub",
                &branch,
                Err("~/memory/\"sub\" is not a regular file"),
            ),
            (
                "a link for it",
                "mkdir elsewhere && ln -s elsewhere memory",
                &branch,
                Err("~/memory is a symbolic link"),
            ),
            (
                "a file for it",
                "touch memory",
                &branch,
                Err("~/memory is not a directory"),
            ),
            (
                "a file too big",
                "mkdir memory && printf 123456789 > memory/a.md",
                &branch,
                Err("~/memory/\"a.md\" is not a regular file of at most 8 bytes"),
            ),
            (
                "a script",
                "mkdir memory && touch memory/run.sh",
                &branch,
                Err("has none of the extensions"),
            ),
            (
                "a hidden file",
                "mkdir memory && touch memory/.a.md",
                &branch,
                Err("\".a.md\" is not a plain file name"),
            ),
            (
                "too many files",
                &many,
                &branch,
                Err("21 memory files, over 20"),
            ),
            (
                "too many long names to list",
                &long,
                &branch,
                Err("~/memory has more than 20 entries, or names too long"),
            ),
            (
                "too much in all",
                "mkdir memory && printf 12345 > memory/a.md && printf 12345 > memory/b.md",
                &branch,
                Err("memory is 10 bytes, over 8"),
            ),
            ("a secret", &secret, &roomy, Err("secret-shaped string")),
            (
                "not UTF-8",
                "mkdir memory && printf '\\377' > memory/a.md",
                &branch,
                Err("~/memory/\"a.md\" is not UTF-8"),
            ),
            (
                "an escape",
                "mkdir memory && printf '\\033[2J' > memory/a.md",
                &branch,
                Err("control character"),
            ),
        ];
        for (name, script, policy, want) in cases {
            let home = Home::new();
            sh(home.dir.path(), script);
            let branch_run = policy.kind == Kind::Branch;
            if branch_run {
                sh(&home.checkout.dir, "echo two >> a.txt");
            }
            let change = home.collect(policy, &config::Commit::default());
            assert_eq!(change.dropped, None, "{name}");
            assert_eq!(change.patch["bytes"].is_u64(), branch_run, "{name}");
            let handed_back = std::fs::read(home.path("safe-outputs/memory.json"))
                .ok()
                .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap());
            match want {
                Ok(want) => {
                    assert_eq!(change.memory_dropped, None, "{name}");
                    assert_eq!(&handed_back, want, "{name}");
                }
                Err(want) => {
                    let why = change.memory_dropped.unwrap_or_default();
                    assert!(why.contains(want), "{name}: {why}");
                    assert_eq!(handed_back, None, "{name}");
                }
            }
            let verdict = home.verdict(policy);
            assert!(verdict.ok, "{name}: {:?}", verdict.errors);
            assert_eq!(
                verdict.memory.is_some(),
                matches!(want, Ok(Some(_))),
                "{name}"
            );
        }
        // Memory alone is a hand-back: the directory `run` uploads.
        let home = Home::new();
        sh(home.dir.path(), "mkdir memory");
        home.collect(&analysis, &config::Commit::default());
        let names: Vec<_> = std::fs::read_dir(home.path("safe-outputs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["memory.json"]);
    }

    /// `~/out/test-evidence.json` and its logs are handed back beside the
    /// patch where the policy has `[test_evidence]`, and `check` takes them
    /// from there; evidence `check` would refuse is dropped, never the
    /// change with it.
    #[test]
    fn test_evidence_is_handed_back_beside_the_patch() {
        use crate::check::test_evidence::tests::{manifest, rules};
        let mut tested = policy(Kind::Branch, pull_requests());
        tested.test_evidence = Some(crate::policy::TestEvidence {
            max_log_bytes: 64,
            ..rules()
        });
        let untested = policy(Kind::Branch, pull_requests());
        let logs = "printf one > out/test-evidence-1.log && printf two > out/test-evidence-2.log \
                    && printf three > out/test-evidence-3.log";
        let token = "gh".to_owned() + "p_" + &"a1B2".repeat(10);
        let secret = format!("{logs} && printf {token} > out/test-evidence-2.log");
        let link = format!("{logs} && ln -sf ../work/r/a.txt out/test-evidence-2.log");
        let big = format!("{logs} && head -c 65 /dev/zero > out/test-evidence-2.log");
        let dir = format!("{logs} && rm out/test-evidence-2.log && mkdir out/test-evidence-2.log");
        let missing = format!("{logs} && rm out/test-evidence-3.log");
        let stale = |m: &mut Value| m["head"] = json!("3333333333333333333333333333333333333333");
        let drop_last = |m: &mut Value| {
            m["attempts"].as_array_mut().unwrap().pop();
        };
        let keep = |_: &mut Value| {};
        // (the case, the agent's script in its home, the change to the
        // manifest, whether it changes the checkout, the policy, and the
        // files handed back beside the patch or why the evidence was dropped)
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a dyn Fn(&mut Value),
            bool,
            &'a Policy,
            Result<usize, &'a str>,
        );
        let cases: &[Case] = &[
            ("evidence", logs, &keep, true, &tested, Ok(4)),
            ("no [test_evidence]", logs, &keep, true, &untested, Ok(0)),
            (
                "no change",
                logs,
                &keep,
                false,
                &tested,
                Err("no patch was handed back to bind the test evidence to"),
            ),
            (
                "another head",
                logs,
                &stale,
                true,
                &tested,
                Err("head 3333333333333333333333333333333333333333 is not"),
            ),
            (
                "a dropped attempt",
                &missing,
                &drop_last,
                true,
                &tested,
                Err("plans 3 attempts and reports 2"),
            ),
            (
                "a missing log",
                &missing,
                &keep,
                true,
                &tested,
                Err("attempt 3 has no log, test-evidence-3.log"),
            ),
            (
                "a linked log",
                &link,
                &keep,
                true,
                &tested,
                Err("~/out/test-evidence-2.log is not a regular file of at most 64 bytes"),
            ),
            (
                "a directory for a log",
                &dir,
                &keep,
                true,
                &tested,
                Err("~/out/test-evidence-2.log is not a regular file"),
            ),
            (
                "an oversized log",
                &big,
                &keep,
                true,
                &tested,
                Err("~/out/test-evidence-2.log is not a regular file of at most 64 bytes"),
            ),
            (
                "a secret in a log",
                &secret,
                &keep,
                true,
                &tested,
                Err("a secret-shaped string in ~/out/test-evidence-2.log"),
            ),
        ];
        for (name, script, change_manifest, changes, policy, want) in cases {
            let home = Home::new();
            let mut evidence = manifest();
            evidence["base"] = json!(home.checkout.base_commit);
            evidence["head"] = json!(home.checkout.base_commit);
            change_manifest(&mut evidence);
            std::fs::write(home.path("out/test-evidence.json"), evidence.to_string()).unwrap();
            sh(home.dir.path(), script);
            if *changes {
                sh(&home.checkout.dir, "echo two >> a.txt");
            }
            let change = home.collect(policy, &config::Commit::default());
            assert_eq!(change.dropped, None, "{name}");
            assert_eq!(change.patch["bytes"].is_u64(), *changes, "{name}");
            let evidence: Vec<String> = home
                .handed_back()
                .into_iter()
                .filter(|file| file.starts_with("test-evidence"))
                .collect();
            match want {
                Ok(count) => {
                    assert_eq!(change.test_evidence_dropped, None, "{name}");
                    assert_eq!(evidence.len(), *count, "{name}");
                }
                Err(want) => {
                    let why = change.test_evidence_dropped.unwrap_or_default();
                    assert!(why.contains(want), "{name}: {why}");
                    assert!(!why.contains(&token), "{name}: {why}");
                    assert_eq!(evidence, Vec::<String>::new(), "{name}");
                }
            }
            if *changes {
                let verdict = home.verdict(policy);
                assert!(verdict.ok, "{name}: {:?}", verdict.errors);
                assert_eq!(verdict.test_evidence.is_some(), *want == Ok(4), "{name}");
            }
        }
    }

    /// From the agent's `~/out` to the draft: `collect` hands the evidence
    /// back, `check` reports it, and apply's binding takes it only for the
    /// tree that `git am` of the checked patch on its base makes, as
    /// apply.yml's trial does. A manifest of the tree before the change is
    /// refused there.
    #[test]
    fn test_evidence_goes_from_collect_through_check_to_the_draft() {
        use crate::apply::test_evidence::{Args, run};
        use crate::check::test_evidence::tests::{manifest, rules};
        let mut policy = policy(Kind::Branch, pull_requests());
        policy.test_evidence = Some(crate::policy::TestEvidence {
            max_attempts: 4,
            ..rules()
        });
        let base_tree = |home: &Home| sh(&home.checkout.dir, "git rev-parse 'HEAD^{tree}'");
        for name in ["valid", "stale", "absent", "dropped", "disabled"] {
            let mut policy = policy.clone();
            if name == "disabled" {
                policy.test_evidence = None;
            }
            let home = Home::new();
            // The tree the tests ran on: the base with the change, as the
            // agent's own index makes it, then left unstaged again.
            let tested = sh(
                &home.checkout.dir,
                "echo two >> a.txt && git add a.txt && git write-tree && git reset -q",
            );
            let tested = if name == "stale" {
                base_tree(&home)
            } else {
                tested
            };
            let mut evidence = manifest();
            evidence["base"] = json!(home.checkout.base_commit);
            evidence["head"] = json!(home.checkout.base_commit);
            evidence["tree"] = json!(tested.trim());
            evidence["planned_attempts"] = json!(4);
            evidence["attempts"][1]["outcome"] = json!("skipped");
            evidence["attempts"].as_array_mut().unwrap().push(json!({
                "attempt": 4, "outcome": "not-run", "duration_s": 0, "log": "test-evidence-4.log"
            }));
            if name != "absent" {
                let content = if name == "dropped" {
                    "not a manifest <unsafe>".to_owned()
                } else {
                    evidence.to_string()
                };
                std::fs::write(home.path("out/test-evidence.json"), content).unwrap();
            }
            sh(
                home.dir.path(),
                "printf one > out/test-evidence-1.log && printf two > out/test-evidence-2.log \
                  && printf three > out/test-evidence-3.log && printf not-run > out/test-evidence-4.log",
            );
            let change = home.collect(&policy, &config::Commit::default());
            assert_eq!(
                change.test_evidence_dropped.is_some(),
                name == "dropped",
                "{name}"
            );
            let verdict = home.verdict(&policy);
            assert!(verdict.ok, "{name}: {:?}", verdict.errors);
            assert_eq!(
                verdict.test_evidence_missing,
                matches!(name, "absent" | "dropped"),
                "{name}"
            );
            let patch = home
                .path("safe-outputs")
                .join(&verdict.patch.as_ref().unwrap().file);
            let applied = sh(
                &home.checkout.dir,
                &format!(
                    "git worktree add -q --detach ../trial {} && cd ../trial && \
                     git -c user.name=t -c user.email=t@example.invalid am -q --keep-cr {} && \
                     git rev-parse 'HEAD^{{tree}}'",
                    home.checkout.base_commit,
                    patch.display()
                ),
            );
            let args = Args {
                report: home.path("report.json"),
                file: home.path("agent_output.json"),
                tree: applied.trim().to_owned(),
                run_url: "https://github.com/o/r/actions/runs/7".into(),
            };
            std::fs::write(&args.report, serde_json::to_vec(&verdict).unwrap()).unwrap();
            let items: Vec<_> = verdict.items.iter().map(|item| json!(item)).collect();
            std::fs::write(
                &args.file,
                json!({"items": items, "errors": []}).to_string(),
            )
            .unwrap();
            match run(&args) {
                Ok(_) if name != "stale" => {
                    let output: Value =
                        serde_json::from_slice(&std::fs::read(&args.file).unwrap()).unwrap();
                    let body = output["items"][0]["body"].as_str().unwrap();
                    if matches!(name, "absent" | "dropped") {
                        assert!(
                            body.contains("No repeated-test acceptance is claimed."),
                            "{body}"
                        );
                        assert_eq!(body.matches("Test evidence:").count(), 1, "{body}");
                        assert!(!body.contains("<unsafe>"), "{body}");
                    } else if name == "disabled" {
                        assert!(!body.contains("Test evidence:"), "{body}");
                    } else {
                        assert!(
                            body.contains(
                                "1 pass, 1 fail, 1 skipped, 1 not run; not every attempt passed"
                            ),
                            "{body}"
                        );
                        assert!(body.contains("/actions/runs/7)."), "{body}");
                        assert_eq!(
                            std::fs::read(home.path("safe-outputs/test-evidence.json")).unwrap(),
                            evidence.to_string().as_bytes()
                        );
                    }
                }
                Err(err) if name == "stale" => {
                    assert!(
                        format!("{err:#}").contains("ran on another change"),
                        "{err:#}"
                    );
                }
                got => panic!("{name}: {got:?}"),
            }
        }
    }

    #[test]
    fn secret_names_are_not_quoted_in_memory_rejections() {
        let mut policy = policy(Kind::Branch, pull_requests());
        policy.memory = Some(crate::policy::Memory {
            max_file_bytes: 8,
            ..toml::from_str("").unwrap()
        });
        let token = "gh".to_owned() + "p_" + &"a1B2".repeat(10);
        for command in [
            format!("mkdir memory/{token}.md"),
            format!("ln -s ../work/r/a.txt memory/{token}.md"),
            format!("touch memory/{token}.sh"),
            format!("printf 123456789 > memory/{token}.md"),
            format!("touch memory/{token}.md && chmod 000 memory/{token}.md"),
        ] {
            let home = Home::new();
            sh(home.dir.path(), &format!("mkdir memory && {command}"));
            let change = home.collect(&policy, &config::Commit::default());
            let why = change.memory_dropped.expect("memory must be dropped");
            assert!(!why.contains(&token), "rejection disclosed the name");
            assert!(why.contains("secret-shaped string"), "{why}");
            assert!(!home.path("safe-outputs/memory.json").exists());
        }
    }

    /// A link where a hand-back file should be is not read, whatever it
    /// names; neither is a file over the cap, or one that is no object.
    #[test]
    fn files_that_are_not_taken() {
        let policy = policy(Kind::Branch, pull_requests());
        let home = Home::new();
        let elsewhere = home.path("elsewhere.json");
        std::fs::write(&elsewhere, "{\"summary\": \"LINKED-CONTENT\"}\n").unwrap();
        symlink(&elsewhere, home.path(AGENT_OUTCOME)).unwrap();
        symlink(&elsewhere, home.path(AGENT_OUTPUTS)).unwrap();
        let change = home.collect(&policy, &config::Commit::default());
        assert_eq!(home.outcome(), json!({}));
        assert!(!home.path("safe-outputs").exists());
        assert!(change.requests_dropped.is_some());
        assert_eq!(
            std::fs::read_to_string(home.path("results/outcome.json")).unwrap(),
            "{}\n"
        );

        // (the outcome file, the outcome taken)
        let big = format!("{{\"summary\": \"{}\"}}", "x".repeat(MAX_OUTCOME_BYTES));
        let cases = [
            (big.as_str(), json!({})),
            ("[1, 2]", json!({})),
            ("not json", json!({})),
            ("{\"summary\": \"s\"}", json!({"summary": "s"})),
        ];
        for (text, want) in cases {
            let home = Home::new();
            std::fs::write(home.path(AGENT_OUTCOME), text).unwrap();
            home.collect(&policy, &config::Commit::default());
            assert_eq!(home.outcome(), want, "{}", &text[..text.len().min(40)]);
        }
    }
}
