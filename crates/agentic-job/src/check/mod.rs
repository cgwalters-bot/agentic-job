//! `agentic-job check`: check handed-back outputs and the patch against
//! the policy. Step 4 of docs/plan.md.
//!
//! This is the second half of the check. The first is the collector,
//! `agentic-job collect`, gh-aw's (`collect_ndjson_output.cjs`) ported,
//! which knows the request types, counts them, and validates and
//! sanitizes their fields; it is run before this, configured with the
//! policy's `safe_outputs`, and its result is given here with
//! `--collected`. Nothing of it is done again. What is done here is what
//! gh-aw leaves to the workflow it generates, or does not do at all, and
//! most of it is the safe-outputs library's ([`safe_outputs::check`]): the
//! requests fit the policy; a pull request comes with exactly its patch,
//! against the policy's repository and base; and the patch passes the
//! rules of [`read_patch`]. This is the run's side of it: the hand-back
//! holds only the files it may, within their sizes, read without
//! following a link, and free of private keys (other secret-shaped
//! strings are warnings: see [`redact`]); its memory, checkpoint and test
//! evidence ([`memory`], [`checkpoint`], [`test_evidence`]); and the report.

pub mod base;
pub mod checkpoint;
pub mod memory;
pub mod replay;
pub mod test_evidence;
pub mod unchanged;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::exit::Exit;
use crate::files;
use crate::policy::{
    CREATE_PULL_REQUEST, Forge, Load, MISSING_DATA, NOOP, PUSH_TO_PULL_REQUEST_BRANCH, Policy,
};
use crate::redact;
use crate::run::public_addresses::PublicAddresses;
use safe_outputs::check::inline::CheckedTarget;
use safe_outputs::check::{Collected, Publishers, Trusted};

pub use safe_outputs::check::{
    BASE_COMMIT_HEADER, BASE_FILE, PatchInfo, PatchReading, RUN_BRANCH_PREFIX, SECONDARY_BASE_FILE,
    handler_limits, is_patch_file_name, is_run_branch, item_type, links, map_holds_marker,
    patch_file_name, patch_file_name_in, read_patch, replacement, secondary_target,
};
#[cfg(test)]
use safe_outputs::check::{CREATE_ISSUE, ISSUE_LINKS, target_key};
pub use safe_outputs::{MAX_OUTPUTS_BYTES, OUTPUTS_FILE};

const MAX_BASE_BYTES: u64 = 4096;
const MAX_CONTINUATION_CONTEXT_BYTES: usize = 4096;
/// How much of a `memory.json` is read where the policy allows none: it
/// is refused whatever it holds, but read with a bound like the rest.
const MAX_UNEXPECTED_MEMORY_BYTES: u64 = 4096;

/// The collector's result is the requests again, sanitized, as one JSON
/// value: a little more than the requests themselves.
const MAX_COLLECTED_BYTES: u64 = 4 * MAX_OUTPUTS_BYTES;

/// How much of a request's title, or of a reason, one line of the summary
/// or of the log shows.
const SHOWN_CHARS: usize = 300;

/// How much of a commit id the summary shows.
const SHORT_COMMIT: usize = 12;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Full admitted continuation identity from the trusted caller, never the hand-back
    #[arg(long, value_name = "JSON")]
    pub continuation_context: Option<String>,
    /// Current attempt from trusted workflow context
    #[arg(long)]
    pub run_attempt: Option<u64>,
    /// The policy.json that `policy` printed for this run
    #[arg(long, value_name = "FILE")]
    pub policy: PathBuf,
    /// The directory holding the handed-back outputs
    #[arg(long, value_name = "DIR")]
    pub outputs: PathBuf,
    /// What gh-aw's collector made of the outputs (its agent_output.json)
    #[arg(long, value_name = "FILE")]
    pub collected: PathBuf,
    /// Where to write the verdict, with the reasons for a refusal, as JSON
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,
    /// Fixed repository for comments, supplied by the trusted caller
    #[arg(long, requires = "comment_target", value_name = "OWNER/REPO")]
    pub comment_repo: Option<String>,
    /// Fixed issue or pull request number for comments
    #[arg(long, requires = "comment_repo", value_name = "NUMBER", value_parser = clap::value_parser!(u64).range(1..))]
    pub comment_target: Option<u64>,
    /// Admitted PR/MR head for neutral inline comments; never read from agent output
    #[arg(long, requires = "comment_target", value_name = "SHA")]
    pub review_head: Option<String>,
    /// The identifier `run` was given (`--meta`'s `run_id`): the only run
    /// whose branch a secondary pull request may be on
    #[arg(long, value_name = "ID")]
    pub run_id: Option<String>,
    /// Trusted pre-agent public-base evidence, never a file from --outputs
    #[arg(long, value_name = "FILE")]
    pub base_secret_evidence: Option<PathBuf>,
    /// `run`'s summary.md, checked into the report for apply to post
    #[arg(long, value_name = "FILE")]
    pub run_summary: Option<PathBuf>,
    /// Write an accepted hand-back's patch, its secondary patch (in
    /// `secondary/`) and its test evidence into DIR, for upload: the bytes
    /// check verified, each a new file. Use a fresh, existing private
    /// directory with no `secondary/`. Require exit 0 as well as `ok: true`
    /// in the report. A staging error exits 2 even if the report says
    /// `ok: true`, and may leave partial staging; discard it
    #[arg(long, value_name = "DIR")]
    pub stage: Option<PathBuf>,
    /// The trusted caller's word that the agent was stopped at a limit,
    /// from its exit state: apply publishes no push of such a run, so its
    /// replacement series is checked for recovery without requiring the
    /// last commit's checkpoint
    #[arg(long)]
    pub stopped: bool,
    /// The trusted workflow ran `review verdict`, which checks the verdict's publisher limits.
    #[arg(long, requires = "comment_target")]
    pub review_verdict_checked: bool,
    #[command(flatten)]
    pub draft: DraftContext,
}

/// Trusted inputs to apply's draft preparation, not fields of the request.
#[derive(Debug, Default, clap::Args)]
pub struct DraftContext {
    /// The run URL apply uses in the accepted evidence paragraph
    #[arg(long)]
    draft_run_url: Option<String>,
    /// The caller's source issue, distinct from the comment target
    #[arg(long, requires_all = ["draft_issue_repo", "draft_output_repo"], value_parser = clap::value_parser!(u64).range(1..))]
    draft_issue: Option<u64>,
    /// Repository containing the caller's source issue
    #[arg(long)]
    draft_issue_repo: Option<String>,
    /// Repository receiving the draft, which may be an admitted stack base
    #[arg(long)]
    draft_output_repo: Option<String>,
    /// Apply stages the patch instead of preparing a pull request
    #[arg(long)]
    apply_staged: bool,
}

/// Where [`stage`] puts the secondary pull request's patch, apart from
/// the run's own: apply's trial of that one never takes it.
const SECONDARY_DIR: &str = "secondary";

#[cfg(test)]
thread_local! {
    /// Run once after check has read the hand-back: a test's change to the
    /// outputs directory between check's read and its use of the bytes.
    pub(crate) static AFTER_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The most of a run summary [`checked_run_summary`] keeps, in UTF-16
/// units: below GitLab's 1,000,000-character note, with room for apply's
/// footer and its breaking of mentions.
const MAX_RUN_SUMMARY_UNITS: usize = 900_000;

/// Producer-reported provenance only: never an attestation or authorization.
pub(crate) const HOST_ISOLATION_FILE: &str = "host-isolation.json";
const MAX_HOST_ISOLATION_BYTES: u64 = 128;

/// `run`'s summary.md at PATH as apply may post it: read without
/// following a link, at most the size `run` writes it to for GitHub's job
/// summary, and sanitized as the collector sanitizes a comment's body, so
/// that a link the policy does not keep is redacted (an image URL would
/// otherwise send what the agent read to its host from every reader's
/// browser). One shaped like a credential, which `run` should have
/// redacted, is refused.
fn checked_run_summary(path: &Path, policy: &Policy) -> Result<String> {
    let bytes = files::read_regular(path, crate::run::SUMMARY_BYTES as u64)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    anyhow::ensure!(
        !redact::is_secret_shaped(&bytes),
        "it holds a string shaped like a credential"
    );
    let markdown = String::from_utf8(bytes).context("it is not UTF-8")?;
    Ok(safe_outputs::collect::sanitize::sanitize(
        &markdown,
        MAX_RUN_SUMMARY_UNITS,
        false,
        &|host| policy.keeps_link_to(host),
    ))
}

/// What `check` decided. `--report` holds this as JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Verdict {
    /// Independent required-job results, not semantic task completion or readiness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchanged_completion: Option<unchanged::Checked>,
    /// Bounded producer provenance, not evidence of passed host controls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_isolation: Option<crate::config::Isolation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) host_isolation_source: Option<crate::run::isolation::Source>,

    /// Identity checked against independent caller context; not completion evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<crate::policy::Continuation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_target: Option<CheckedTarget>,
    pub ok: bool,
    /// Every reason for a refusal.
    pub errors: Vec<String>,
    /// The requests, as the collector sanitized them.
    pub items: Vec<Map<String, Value>>,
    pub patch: Option<PatchInfo>,
    /// The patch of the policy's secondary pull request, in its own
    /// repository: apply applies it there, and only there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_patch: Option<PatchInfo>,
    /// Where the policy has complete work opened ready, the checkpoint the
    /// pull request or push says the work stopped at: apply keeps it a draft.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<checkpoint::Checkpoint>,
    /// Where the hand-back holds a string shaped like a credential, by
    /// file, line and pattern: not a refusal, since the run holds none but
    /// its own, which `run` refuses before anything is uploaded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// What an accepted `memory.json` holds, in counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<memory::MemoryInfo>,
    /// What accepted `test-evidence.json` says, in names, commits and
    /// counts: apply holds its tree to the patch's and puts its counts in
    /// the draft.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_evidence: Option<test_evidence::Info>,
    /// Trusted opt-in with a pull request patch but no collected evidence.
    /// A producer's drop reason is deliberately not carried into the draft.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub test_evidence_missing: bool,
    /// The run is blocked, not failed: see [`Verdict::is_blocked`]. Apply
    /// reports it so and succeeds.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    /// `run`'s summary.md from `--run-summary`, sanitized as a request's
    /// text is, for apply to post where the forge has no job summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_summary: Option<String>,
}

impl Verdict {
    fn new(
        mut errors: Vec<String>,
        items: Vec<Map<String, Value>>,
        patch: Option<PatchInfo>,
    ) -> Self {
        // Each once, in the order found.
        let mut seen = BTreeSet::new();
        errors.retain(|error| seen.insert(error.clone()));
        Self {
            unchanged_completion: None,
            host_isolation: None,
            host_isolation_source: None,
            continuation: None,
            inline_target: None,
            ok: errors.is_empty(),
            errors,
            items,
            patch,
            secondary_patch: None,
            checkpoint: None,
            warnings: Vec::new(),
            memory: None,
            test_evidence: None,
            test_evidence_missing: false,
            blocked: false,
            run_summary: None,
        }
    }

    /// Whether the run handed back that it is blocked, and nothing else:
    /// at least one `missing_data`, at most `noop`s beside it, and no
    /// patch or memory. Such a run did what it could (a prerequisite is
    /// not merged yet, a decision is needed, the work is in another
    /// repository), and showing it as a failure hides real ones. Anything
    /// more, a `missing_tool` included, keeps the run's outcome as it was.
    fn is_blocked(&self) -> bool {
        self.ok
            && self.patch.is_none()
            && self.secondary_patch.is_none()
            && self.memory.is_none()
            && self
                .items
                .iter()
                .any(|item| item_type(item) == MISSING_DATA)
            && self
                .items
                .iter()
                .all(|item| [MISSING_DATA, NOOP].contains(&item_type(item)))
    }

    /// A Markdown summary, for a job's summary page.
    pub fn markdown(&self, policy: &Policy) -> String {
        let mut lines = vec![
            format!(
                "### Safe outputs: {}",
                if self.ok { "accepted" } else { "refused" }
            ),
            String::new(),
            format!(
                "Policy: {} @ {}, outputs {}, at most {}.",
                policy.repo,
                policy.base,
                policy.safe_outputs.types().collect::<Vec<_>>().join(", "),
                policy.max_outputs
            ),
            String::new(),
        ];
        lines.extend(self.items.iter().map(|item| {
            let text = ["title", "message"]
                .iter()
                .find_map(|key| item.get(*key).and_then(Value::as_str))
                .filter(|text| !text.is_empty());
            match text {
                Some(text) => format!("- `{}`: {}", item_type(item), one_line(text)),
                None => format!("- `{}`", item_type(item)),
            }
        }));
        if self.items.is_empty() {
            lines.push("- no outputs".to_owned());
        }
        if self.blocked {
            lines.push(
                "- blocked: the run handed back missing_data and nothing to apply".to_owned(),
            );
        }
        if let Some(patch) = &self.patch {
            let commit: String = patch.base_commit.chars().take(SHORT_COMMIT).collect();
            lines.push(format!(
                "- patch `{}` ({} bytes) against {commit}",
                patch.file, patch.bytes
            ));
        }
        if let (Some(patch), Some(target)) = (&self.secondary_patch, &policy.secondary_pull_request)
        {
            let commit: String = patch.base_commit.chars().take(SHORT_COMMIT).collect();
            lines.push(format!(
                "- patch `{}` ({} bytes) against {} @ {commit}",
                patch.file, patch.bytes, target.repo
            ));
        }
        if let Some(memory) = &self.memory {
            lines.push(format!(
                "- memory: {} file(s), {} bytes",
                memory.files, memory.bytes
            ));
        }
        // Where the bounds take evidence, its absence is said, so that a
        // patch without it is not read as tested.
        match &self.test_evidence {
            Some(evidence) => lines.push(format!("- {}", evidence.line())),
            None if self.test_evidence_missing => {
                lines.push("- test evidence: none handed back; no test result is claimed".into());
            }
            None => {}
        }
        lines.extend(
            self.errors
                .iter()
                .map(|error| format!("- refused: {}", one_line(error))),
        );
        lines.extend(
            self.warnings
                .iter()
                .map(|warning| format!("- warning: a secret-shaped string in {warning}")),
        );
        lines.join("\n") + "\n"
    }
}

/// `text` as one line of bounded length. The requests and the reasons
/// quote what the agent wrote, and a line of the agent's own in a job's
/// log could be read as a command to the CI system.
fn one_line(text: &str) -> String {
    text.chars()
        .take(SHOWN_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// apply's own publishers, whose refusals check makes before the session
/// ends rather than after it: neutral inline comments, and the types the
/// bounds route to `agentic-job publish`.
pub(crate) struct Apply;

impl Publishers for Apply {
    fn inline_comment(&self, item: &Map<String, Value>, forge: Forge) -> Result<()> {
        crate::apply::inline::fields(item, forge)
    }

    fn native_refusals(&self, items: &[Value], routed: &[String]) -> Vec<String> {
        crate::apply::publish::refusals(items, routed)
    }
}

/// The fields of a request that would take it out of the policy
/// ([`safe_outputs::check::redirections_to`]), with apply's publishers.
#[cfg(test)]
fn redirections(item: &Map<String, Value>, policy: &Policy) -> Vec<String> {
    redirections_to(item, policy, None)
}

#[cfg(test)]
fn redirections_to(
    item: &Map<String, Value>,
    policy: &Policy,
    comment: Option<(&str, u64)>,
) -> Vec<String> {
    safe_outputs::check::redirections_to(item, policy, comment, &Apply)
}

pub(crate) fn is_handback_file(name: &str) -> bool {
    name == OUTPUTS_FILE
        || name == unchanged::FILE
        || name == HOST_ISOLATION_FILE
        || name == BASE_FILE
        || name == SECONDARY_BASE_FILE
        || name == replacement::REPLACEMENT_FILE
        || name == memory::MEMORY_FILE
        || name == test_evidence::TEST_EVIDENCE_FILE
        || test_evidence::is_log_name(name)
        || is_patch_file_name(name)
}

/// The most a file of a hand-back may hold. Which patch is which is
/// known only from the requests, so each is read within the larger
/// budget and held to its own once it is.
fn max_bytes_of(name: &str, policy: &Policy) -> u64 {
    match name {
        unchanged::FILE => unchanged::MAX_BYTES,
        HOST_ISOLATION_FILE => MAX_HOST_ISOLATION_BYTES,
        OUTPUTS_FILE => MAX_OUTPUTS_BYTES,
        BASE_FILE | SECONDARY_BASE_FILE => MAX_BASE_BYTES,
        memory::MEMORY_FILE => policy
            .memory
            .as_ref()
            .map_or(MAX_UNEXPECTED_MEMORY_BYTES, memory::max_json_bytes),
        test_evidence::TEST_EVIDENCE_FILE => test_evidence::MAX_MANIFEST_BYTES,
        _ if test_evidence::is_log_name(name) => policy
            .test_evidence
            .as_ref()
            .map_or(test_evidence::MAX_UNEXPECTED_LOG_BYTES, |rules| {
                rules.max_log_bytes
            }),
        replacement::REPLACEMENT_FILE => policy.replacement_read_limit(),
        _ => policy
            .secondary_pull_request
            .as_ref()
            .map_or(policy.patch_read_limit(), |target| {
                target.max_patch_bytes.max(policy.patch_read_limit())
            }),
    }
}

/// Checks the hand-back in `dir` (`outputs.jsonl`, `base.json`, one
/// `aw-*.patch` or `replacement.json`, `memory.json`) and the collector's result for it against `policy`.
///
/// An error is something wrong with the check's own inputs, the
/// directory or the collector's result; whatever is wrong with the
/// hand-back is a refusal, in the verdict.
pub fn check_outputs(dir: &Path, collected: &Path, policy: &Policy) -> Result<Verdict> {
    check_outputs_to(dir, collected, policy, None, None)
}

/// The same, for the run RUN_ID, the only one whose branch a secondary
/// pull request may be on.
pub fn check_run_outputs(
    dir: &Path,
    collected: &Path,
    policy: &Policy,
    run_id: &str,
) -> Result<Verdict> {
    check_outputs_to(dir, collected, policy, None, Some(run_id))
}

fn check_outputs_to(
    dir: &Path,
    collected: &Path,
    policy: &Policy,
    comment: Option<(&str, u64)>,
    run_id: Option<&str>,
) -> Result<Verdict> {
    check_outputs_with_public(
        dir,
        collected,
        policy,
        Trusted {
            comment,
            run_id,
            ..Default::default()
        },
        &PublicAddresses::default(),
    )
}

pub(crate) fn check_session_outputs_with_public(
    dir: &Path,
    collected: &Path,
    policy: &Policy,
    run_id: &str,
    public: &PublicAddresses,
    review: bool,
) -> Result<Verdict> {
    // Producer-side feedback uses the policy's destination: an advisory
    // run's, or the pull request an own_author run pushes to, the only one
    // its comment may go to. The trusted check still supplies its
    // independently admitted event destination.
    let comment = policy
        .advisory
        .as_ref()
        .map(|advisory| (advisory.repo.as_str(), advisory.pull))
        .or_else(|| {
            let push = policy.safe_outputs.push_to_pull_request_branch.as_ref()?;
            push.author.as_ref()?;
            Some((policy.repo.as_str(), push.target.parse().ok()?))
        });
    check_outputs_with_public(
        dir,
        collected,
        policy,
        Trusted {
            comment,
            run_id: Some(run_id),
            continuation: policy.continuation.as_ref(),
            // Defer to the trusted verdict step; the session does not know the route.
            review_verdict_checked: review,
            ..Default::default()
        },
        public,
    )
}

fn check_outputs_with_public(
    dir: &Path,
    collected: &Path,
    policy: &Policy,
    trusted: Trusted<'_>,
    public: &PublicAddresses,
) -> Result<Verdict> {
    let (mut verdict, _) = verdict_of(dir, collected, policy, trusted, false, public)?;
    report_json(&mut verdict)?;
    Ok(verdict)
}

/// The verdict, and the hand-back's files as check read them, by name:
/// what endpoint replay uses rather than reading the directory again.
/// STOPPED is the trusted caller's [`Args::stopped`].
fn verdict_of(
    dir: &Path,
    collected: &Path,
    policy: &Policy,
    trusted: Trusted<'_>,
    stopped: bool,
    public: &PublicAddresses,
) -> Result<(Verdict, BTreeMap<String, Vec<u8>>)> {
    // Taken now, so that a check that stops early leaves none for the next.
    #[cfg(test)]
    let after_read = AFTER_READ.with_borrow_mut(Option::take);
    let mut errors = Vec::new();
    let mut names = std::fs::read_dir(dir)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|e| e.file_name()))
                .collect::<Result<Vec<_>, _>>()
        })
        .with_context(|| format!("reading the outputs directory {}", dir.display()))?;
    names.sort();

    // An external hand-back is what the trusted fetch extracted and
    // receipted, file for file, not whatever reached this directory since.
    // Its names are held to the receipt before any file is opened, so a
    // file the receipt never named spends none of the read or scan budget.
    if let Some(external) = &policy.external {
        let present: Vec<_> = names.iter().map(|name| name.to_string_lossy()).collect();
        let present = present.iter().map(AsRef::as_ref).collect();
        if let Err(error) = crate::external::names(&present, &external.files) {
            return Ok((
                Verdict::new(vec![format!("{error:#}")], Vec::new(), None),
                BTreeMap::new(),
            ));
        }
    }

    // Refuse excess patch artifacts before reading any of them: per-file
    // read bounds alone would allow unbounded aggregate memory use.
    // The role of each patch is established later, from the requests.
    const MAX_PATCH_ARTIFACTS: usize = 2;
    let excess_patches = names
        .iter()
        .filter(|name| name.to_str().is_some_and(is_patch_file_name))
        .count()
        > MAX_PATCH_ARTIFACTS;
    if excess_patches {
        errors.push("the hand-back allows at most one primary and one secondary patch".into());
    }

    let mut contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut warnings = Vec::new();
    for name in &names {
        let Some(name) = name.to_str().filter(|name| is_handback_file(name)) else {
            errors.push(format!("unexpected file {name:?}"));
            continue;
        };
        if excess_patches && is_patch_file_name(name) {
            continue;
        }
        match files::read_regular(&dir.join(name), max_bytes_of(name, policy)) {
            Ok(content) => {
                let allowed = if !policy.private && is_patch_file_name(name) {
                    std::str::from_utf8(&content)
                        .map(|text| public.allowed_secret_lines(name, text))
                        .unwrap_or_default()
                } else {
                    BTreeSet::new()
                };
                let mut refused = false;
                for (index, line) in content.split(|&b| b == b'\n').enumerate() {
                    if redact::is_private_key(line) {
                        if allowed.contains(&(index + 1)) {
                            eprintln!(
                                "{name}, line {}: base already contains this; allowed",
                                index + 1
                            );
                            warnings.push(format!(
                                "{name}, line {}: base already contains this; allowed",
                                index + 1
                            ));
                        } else {
                            refused = true;
                        }
                    }
                }
                if refused {
                    errors.push(format!("a secret-shaped string in {name}: a private key"));
                    continue;
                }
                let shaped = redact::shaped_lines(&content[..])
                    .with_context(|| format!("searching {name}"))?;
                warnings.extend(
                    shaped
                        .into_iter()
                        .map(|(line, pattern)| format!("{name}, line {line}: matches `{pattern}`")),
                );
                contents.insert(name.to_owned(), content);
            }
            Err(err) => errors.push(format!("{name} {err}")),
        }
    }
    warnings.truncate(redact::MAX_SHAPE_WARNINGS);
    #[cfg(test)]
    if let Some(hook) = after_read {
        hook();
    }
    // And each is the bytes it receipted: these, which check goes on to use.
    if let Some(external) = &policy.external
        && let Err(error) = crate::external::bound(&contents, &external.files)
    {
        errors.push(format!("{error:#}"));
    }
    let isolation = contents.get(HOST_ISOLATION_FILE).and_then(|bytes| {
        // Only external provenance is supported. In particular a producer
        // cannot assert that managed isolation was proved. Missing provenance
        // on older hand-backs means unknown, never managed or attested.
        let record = (bytes.trim_ascii_start().first() == Some(&b'{'))
            .then(|| serde_json::from_slice::<crate::run::isolation::Record>(bytes).ok())
            .flatten();
        match record {
            Some(record) if record.host_isolation == crate::config::Isolation::External => Some(record),
            _ => {
                errors.push(format!(
                    "{HOST_ISOLATION_FILE}: expected external isolation with a declared or detected source"
                ));
                None
            }
        }
    });
    // Taken from a path of its own and never from `dir`, which the agent's
    // machine uploaded: a result found there could be the agent's.
    let collected_bytes = files::read_regular(collected, MAX_COLLECTED_BYTES)
        .with_context(|| format!("the collector's result {}", collected.display()))?;
    if redact::is_private_key(&collected_bytes) {
        errors.push("a secret-shaped string in the collected outputs: a private key".to_owned());
    }
    // Nor are its requests whatever collector result came with it: they
    // are what the collector makes of the receipted bytes read above.
    if errors.is_empty() && policy.external.is_some() {
        let outputs = contents.get(OUTPUTS_FILE).map_or(&[][..], Vec::as_slice);
        let outputs =
            std::str::from_utf8(outputs).with_context(|| format!("{OUTPUTS_FILE} is not UTF-8"))?;
        let expected = serde_json::to_value(crate::collect::collect_text(outputs, policy)?)?;
        let given: Value = serde_json::from_slice(&collected_bytes).with_context(|| {
            format!(
                "{} is not the result of gh-aw's collector",
                collected.display()
            )
        })?;
        if given != expected {
            errors.push(format!(
                "the collector's result is not of the receipted {OUTPUTS_FILE}"
            ));
        }
    }
    if !errors.is_empty() {
        let verdict = Verdict {
            warnings,
            ..Verdict::new(errors, Vec::new(), None)
        };
        return Ok((verdict, contents));
    }

    let collected: Collected = serde_json::from_slice(&collected_bytes).with_context(|| {
        format!(
            "{} is not the result of gh-aw's collector",
            collected.display()
        )
    })?;
    let handback = safe_outputs::check::Handback {
        outputs: contents.get(OUTPUTS_FILE).map(Vec::as_slice),
        base: contents.get(BASE_FILE).map(Vec::as_slice),
        secondary_base: contents.get(SECONDARY_BASE_FILE).map(Vec::as_slice),
        replacement: contents
            .get(replacement::REPLACEMENT_FILE)
            .map(Vec::as_slice),
        patches: contents
            .iter()
            .filter(|(name, _)| is_patch_file_name(name))
            .map(|(name, content)| (name.as_str(), content.as_slice()))
            .collect(),
    };
    // The run's own checks, where the library's order puts them: before
    // a replacement's, so that memory goes with either.
    let mut checkpoint = None;
    let mut request_error = None;
    let mut memory = None;
    let lifecycle = |request: Option<&Map<String, Value>>| {
        let mut errors = Vec::new();
        // Read only where it decides something: a policy without
        // `ready_when_complete` opens every pull request as a draft anyway.
        if let Some(item) = request.filter(|_| policy.safe_outputs.ready_when_complete()) {
            let output = item_type(item);
            let push = output == PUSH_TO_PULL_REQUEST_BRANCH;
            let key = if push { "message" } else { "body" };
            match checkpoint::find(item.get(key).and_then(Value::as_str).unwrap_or_default()) {
                Ok(found) => checkpoint = found,
                // A replacement's request is read below, before collection
                // can cut through its checkpoint, and its last commit decides.
                Err(err) if push && handback.replacement.is_some() => {
                    request_error = Some(format!("the {output}'s {key}: {err:#}"));
                }
                Err(err) => errors.push(format!("the {output}'s {key}: {err:#}")),
            }
        }
        if let Some(content) = contents.get(memory::MEMORY_FILE) {
            match &policy.memory {
                None => errors.push(format!("{} without a [memory] bound", memory::MEMORY_FILE)),
                Some(rules) => match memory::check(content, rules) {
                    Ok(info) => memory = Some(info),
                    Err(error) => errors.push(format!("memory: {error:#}")),
                },
            }
        }
        errors
    };
    let mut checked = safe_outputs::check::check(
        &handback,
        collected,
        policy,
        Trusted { stopped, ..trusted },
        &Apply,
        lifecycle,
    );
    // Apply ignores the push request's message for a replacement. Do not
    // publish unfinished work whose new head would look complete to a poller.
    if policy.safe_outputs.ready_when_complete()
        && checked.errors.is_empty()
        && checked
            .patch
            .as_ref()
            .is_some_and(|patch| patch.commit_files.is_some())
        && let Some(content) = handback.replacement
    {
        let head = (|| -> Result<_> {
            if stopped {
                // Never published, only kept for recovery: neither a head
                // the checkpoint parser refuses nor a request whose
                // checkpoint collection cut loses the series.
                let head = checkpoint::replacement_head(content).ok().flatten();
                return Ok(head.or_else(|| checkpoint.clone()));
            }
            let head = checkpoint::replacement_head(content)
                .context("the last replacement commit's checkpoint")?;
            let request_open = checkpoint.is_some()
                || checkpoint::push_declares_open(handback.outputs.unwrap_or_default())?;
            anyhow::ensure!(
                !request_open || head.is_some(),
                "the push request has an open checkpoint but the last replacement commit does not; \
                 amend its message to include the checkpoint and rerun `agentic-job handback replace`"
            );
            Ok(head)
        })();
        match head {
            Ok(head) => checkpoint = head,
            Err(err) => checked.errors.push(format!("{err:#}")),
        }
    } else {
        // Refused for something else: report it with the rest.
        checked.errors.extend(request_error);
    }
    if let Some(bytes) = contents.get(unchanged::FILE) {
        let candidate = (|| -> Result<()> {
            let identity = policy
                .continuation
                .as_ref()
                .context("unchanged candidate without continuation")?;
            let candidate: unchanged::Candidate = serde_json::from_slice(bytes)?;
            candidate.validate(identity)?;
            anyhow::ensure!(
                checked.patch.is_none()
                    && checked.secondary_patch.is_none()
                    && memory.is_none()
                    && checked.items.iter().all(|item| item_type(item) == NOOP)
                    && checked.items.len() <= 1,
                "changed or blocked result claimed unchanged"
            );
            Ok(())
        })();
        if let Err(error) = candidate {
            checked
                .errors
                .push(format!("unchanged candidate: {error:#}"));
        }
    }
    let evidence = checked_test_evidence(&contents, &checked.items, checked.patch.as_ref(), policy);
    let test_evidence = evidence.unwrap_or_else(|error| {
        checked.errors.push(format!("test evidence: {error:#}"));
        None
    });
    // Absence is not acceptance: carry the trusted expectation to apply,
    // without trusting a producer-supplied status or diagnostic.
    let test_evidence_missing = policy.test_evidence.is_some()
        && !contents.contains_key(test_evidence::TEST_EVIDENCE_FILE)
        && checked
            .patch
            .as_ref()
            .is_some_and(|patch| patch.commit_files.is_none())
        && checked
            .items
            .iter()
            .any(|item| item_type(item) == CREATE_PULL_REQUEST)
        && checked
            .items
            .iter()
            .all(|item| item_type(item) != PUSH_TO_PULL_REQUEST_BRANCH);
    let mut verdict = Verdict {
        host_isolation: isolation.as_ref().map(|record| record.host_isolation),
        host_isolation_source: isolation.map(|record| record.host_isolation_source),
        secondary_patch: checked.secondary_patch,
        checkpoint,
        warnings,
        memory,
        test_evidence,
        test_evidence_missing,
        ..Verdict::new(checked.errors, checked.items, checked.patch)
    };
    verdict.blocked = verdict.is_blocked();
    Ok((verdict, contents))
}

/// The hand-back's test evidence, if any, held to the policy and bound to
/// PATCH, the run's own pull request's checked patch: none to bind it to,
/// a replacement series or a push, which has no draft to summarize it in,
/// refuses it.
fn checked_test_evidence(
    contents: &BTreeMap<String, Vec<u8>>,
    items: &[Map<String, Value>],
    patch: Option<&PatchInfo>,
    policy: &Policy,
) -> Result<Option<test_evidence::Info>> {
    let logs: BTreeSet<&str> = contents
        .keys()
        .map(String::as_str)
        .filter(|name| test_evidence::is_log_name(name))
        .collect();
    let Some(manifest) = contents.get(test_evidence::TEST_EVIDENCE_FILE) else {
        if let Some(log) = logs.first() {
            anyhow::bail!("{log} without {}", test_evidence::TEST_EVIDENCE_FILE);
        }
        return Ok(None);
    };
    let Some(rules) = &policy.test_evidence else {
        anyhow::bail!(
            "{} without a [test_evidence] bound",
            test_evidence::TEST_EVIDENCE_FILE
        );
    };
    let patch = patch
        .filter(|patch| patch.commit_files.is_none())
        .filter(|_| {
            items
                .iter()
                .all(|item| item_type(item) != PUSH_TO_PULL_REQUEST_BRANCH)
        })
        .with_context(|| {
            format!(
                "{} without a pull request's checked patch to bind it to",
                test_evidence::TEST_EVIDENCE_FILE
            )
        })?;
    test_evidence::check(manifest, &logs, rules, &patch.base_commit).map(Some)
}

/// Apply appends the caller's issue reference and then the checked evidence.
/// Measure that copy, leaving the report's body untouched for apply. The
/// native publisher's trailer and stopped-run note have their own reserve.
fn check_draft_additions(
    verdict: &mut Verdict,
    policy: &Policy,
    context: &DraftContext,
    stopped: bool,
) -> Result<()> {
    use crate::apply::{issue_reference, test_evidence};

    let output = CREATE_PULL_REQUEST;
    let Some(footer) = safe_outputs::check::native_provenance_footer(policy, output) else {
        return Ok(());
    };
    if context.apply_staged || verdict.patch.is_none() || !verdict.ok {
        return Ok(());
    }
    let issue = context.draft_issue.zip(
        context
            .draft_issue_repo
            .as_deref()
            .zip(context.draft_output_repo.as_deref()),
    );
    let fallback;
    let run_url = match context.draft_run_url.as_deref() {
        Some(url) => url,
        None => {
            fallback = safe_outputs::apply::publish::longest_hosted_run_url();
            &fallback
        }
    };
    let evidence = test_evidence::paragraph(
        verdict.test_evidence.as_ref(),
        verdict.test_evidence_missing,
        run_url,
    )?;
    for (index, item) in verdict.items.iter().enumerate() {
        // Check stages a secondary draft separately; it does not go through
        // the primary PR's link-issue, test-evidence or publish steps.
        if item_type(item) != output || secondary_target(item, policy).is_some() {
            continue;
        }
        let body = item.get("body").and_then(Value::as_str).unwrap_or_default();
        let mut prepared = issue.map_or_else(
            || body.to_owned(),
            |(issue, (repo, output_repo))| {
                issue_reference::with_reference(body, repo, output_repo, issue)
            },
        );
        if let Some(paragraph) = &evidence
            && test_evidence::describes_draft(
                verdict.test_evidence.is_some(),
                item.get("branch").and_then(Value::as_str),
            )
        {
            prepared = test_evidence::with_paragraph(&prepared, paragraph);
        }
        // Even without an issue or evidence addition, `run` may already
        // have appended external provenance since the initial body check.
        let units = handler_limits::native_body_units(output, &prepared);
        let max = handler_limits::native_body_limit(output, footer, index, stopped);
        if units > max {
            verdict.errors.push(format!(
                "a {output} with a body of {units} UTF-16 units after draft preparation, over {max} with the configured provenance footer"
            ));
            verdict.ok = false;
        }
    }
    Ok(())
}

pub fn run(args: &Args) -> Result<Exit> {
    let policy = Policy::load(&args.policy)?;
    anyhow::ensure!(
        args.continuation_context
            .as_ref()
            .is_none_or(|context| context.len() <= MAX_CONTINUATION_CONTEXT_BYTES),
        "trusted continuation context exceeds {MAX_CONTINUATION_CONTEXT_BYTES} bytes"
    );
    let continuation: Option<crate::policy::Continuation> = args
        .continuation_context
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .context("trusted continuation context")?;
    if let Some(identity) = &continuation {
        anyhow::ensure!(
            args.run_attempt == Some(identity.attempt),
            "continuation attempt differs from current check attempt"
        );
    }
    crate::external::caller_policy(&policy)?;
    let comment = args.comment_repo.as_deref().zip(args.comment_target);
    let public = args
        .base_secret_evidence
        .as_deref()
        .map(|path| {
            let bytes = files::read_regular(path, 1 << 20)
                .map_err(|err| anyhow::anyhow!("base secret evidence {err}"))?;
            serde_json::from_slice::<PublicAddresses>(&bytes)
                .context("reading trusted base secret evidence")
        })
        .transpose()?
        .unwrap_or_default();
    let trusted = Trusted {
        comment,
        run_id: args.run_id.as_deref(),
        continuation: continuation.as_ref(),
        stopped: false,
        review_verdict_checked: args.review_verdict_checked,
    };
    let (mut verdict, contents) = verdict_of(
        &args.outputs,
        &args.collected,
        &policy,
        trusted,
        args.stopped,
        &public,
    )?;
    if verdict.ok
        && let Err(error) = replay::check(
            &mut verdict,
            &contents,
            &policy,
            public
                .replay
                .as_deref()
                .map(|provenance| provenance.literals.as_slice()),
        )
    {
        verdict.errors.push(format!("{error:#}"));
        verdict.ok = false;
    }
    if let Some(external) = &policy.external {
        for item in &mut verdict.items {
            if item_type(item) == crate::policy::CREATE_PULL_REQUEST {
                let body = item.get("body").and_then(Value::as_str).unwrap_or_default();
                let provenance = match &external.gitlab {
                    Some(gitlab) => format!(
                        "{body}\n\nExternal pipeline: {}/{}/-/pipelines/{}.\nRaw hand-back digest: `{}` (computed by the caller's fetch, not test provenance).",
                        gitlab.server, external.repository, external.run_id, external.raw_digest
                    ),
                    None => format!(
                        "{body}\n\nExternal run: https://github.com/{}/actions/runs/{} (attempt 1).\nRaw hand-back API digest: `{}` (transfer integrity, not test provenance).",
                        external.repository, external.run_id, external.raw_digest
                    ),
                };
                if provenance.encode_utf16().count() > 60_000 {
                    verdict
                        .errors
                        .push("external provenance would exceed the draft body budget".into());
                    verdict.ok = false;
                } else {
                    item.insert("body".into(), Value::String(provenance));
                }
            }
        }
    }
    if let Err(error) = check_draft_additions(&mut verdict, &policy, &args.draft, args.stopped) {
        verdict.errors.push(format!("draft body: {error:#}"));
        verdict.ok = false;
    }
    if policy.forge != crate::policy::Forge::Github
        && verdict
            .items
            .iter()
            .any(|item| item_type(item) == crate::policy::CREATE_REVIEW_COMMENT)
    {
        match safe_outputs::check::inline::checked_target(
            comment,
            args.review_head.as_deref(),
            &policy,
        ) {
            Ok(target) => verdict.inline_target = Some(target),
            Err(err) => {
                verdict.errors.push(format!("{err:#}"));
                verdict.ok = false;
            }
        }
    }
    // An extra: one that fails its checks is left out, and the run's
    // requests are decided without it.
    if let Some(path) = &args.run_summary {
        match checked_run_summary(path, &policy) {
            Ok(summary) => verdict.run_summary = Some(summary),
            Err(err) => eprintln!(
                "warning: the run summary {} is left out: {err:#}",
                path.display()
            ),
        }
    }
    if verdict.ok && args.outputs.join(unchanged::FILE).try_exists()? {
        match continuation
            .as_ref()
            .context("missing trusted unchanged context")
            .and_then(unchanged::verify)
        {
            Ok(checked) => verdict.unchanged_completion = Some(checked),
            Err(error) => {
                verdict
                    .errors
                    .push(format!("independent verification: {error:#}"));
                verdict.ok = false;
            }
        }
    }
    if verdict.ok {
        verdict.continuation = continuation;
    }
    let json = report_json(&mut verdict)?;
    if let Some(report) = &args.report {
        std::fs::write(report, json)
            .with_context(|| format!("writing the report {}", report.display()))?;
    }
    if let Some(dir) = args.stage.as_deref().filter(|_| verdict.ok) {
        stage(dir, &verdict, &contents)?;
    }
    for error in &verdict.errors {
        eprintln!("error: {}", one_line(error));
    }
    for warning in &verdict.warnings {
        eprintln!("warning: a secret-shaped string in {warning}");
    }
    print!("{}", verdict.markdown(&policy));
    if verdict.ok {
        for patch in verdict.patch.iter().chain(&verdict.secondary_patch) {
            // Log only the identity of the bounded bytes check verified,
            // never patch text that could expose data or issue CI log commands.
            let bytes = contents
                .get(&patch.file)
                .with_context(|| format!("digesting {}: not read by check", patch.file))?;
            println!(
                "- patch `{}` digest: {}",
                patch.file,
                crate::external::sha256(bytes)
            );
        }
    }
    Ok(if verdict.ok {
        Exit::Success
    } else {
        Exit::Failure
    })
}

/// Writes into DIR what apply takes of an accepted VERDICT: its patch, its
/// secondary patch in [`SECONDARY_DIR`], and its test evidence with every
/// log. Each is written from CONTENTS, the bytes check read and verified
/// (an external hand-back's against its receipt), never copied from the
/// outputs directory: a file replaced or removed there since is not what
/// check vouched for, nor what apply's artifact digest should. A file check
/// did not read refuses the staging, and none is written over.
fn stage(dir: &Path, verdict: &Verdict, contents: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    use std::io::Write;
    let secondary = dir.join(SECONDARY_DIR);
    std::fs::create_dir(&secondary).with_context(|| format!("creating {}", secondary.display()))?;
    let mut staged: Vec<(&Path, &str)> = Vec::new();
    staged.extend(verdict.patch.iter().map(|info| (dir, info.file.as_str())));
    staged.extend(
        verdict
            .secondary_patch
            .iter()
            .map(|info| (secondary.as_path(), info.file.as_str())),
    );
    if verdict.test_evidence.is_some() {
        staged.push((dir, test_evidence::TEST_EVIDENCE_FILE));
        staged.extend(
            contents
                .keys()
                .filter(|name| test_evidence::is_log_name(name))
                .map(|name| (dir, name.as_str())),
        );
    }
    for (to, name) in staged {
        let bytes = contents
            .get(name)
            .with_context(|| format!("staging {name}: not read by check"))?;
        let path = to.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(bytes))
            .with_context(|| format!("staging {}", path.display()))?;
    }
    Ok(())
}

/// Refuse a checked result apply could not read, without uploading its
/// oversized path lists or diagnostics as a refusal report either.
fn report_json(verdict: &mut Verdict) -> Result<String> {
    let mut json = serde_json::to_string_pretty(verdict).context("writing the verdict")?;
    let max = safe_outputs::apply::MAX_REPORT_BYTES;
    if json.len() as u64 >= max {
        *verdict = Verdict::new(
            vec![format!("the check report exceeds {max} bytes")],
            Vec::new(),
            None,
        );
        json = serde_json::to_string_pretty(verdict).context("writing the refusal")?;
    }
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use serde_json::json;

    use super::*;
    use crate::policy::tests::policy;
    use crate::policy::{
        Forge, HIDE_COMMENT, MARK_READY, REVIEW_THREAD_OUTPUTS, Secondary, update_fields,
    };

    const BASE: &str = "1111111111111111111111111111111111111111";
    const RUN_ID: &str = "7";
    const RUN_TRUSTED: Trusted<'static> = Trusted {
        comment: None,
        run_id: Some(RUN_ID),
        continuation: None,
        stopped: false,
        review_verdict_checked: false,
    };
    const BRANCH: &str = "agent-run-7";
    const PATCH_NAME: &str = "aw-agent-run-7.patch";

    #[test]
    fn fixed_comment_destination() {
        let policy = policy();
        for (fields, accepted) in [
            (json!({}), true),
            (json!({"repo": "TRACKER/ITEMS", "item_number": 64}), true),
            (json!({"repo": "tracker/items", "pr_number": "64"}), true),
            (json!({"repo": "example-org/example"}), false),
            (json!({"item_number": 65}), false),
            (json!({"pr": 65}), false),
            (json!({"pr_number": 65}), false),
            (json!({"item_number": "aw_other"}), false),
            (json!({"item_number": null}), false),
            (json!({"comment_id": 64}), false),
            (json!({"reply_to_id": "other"}), false),
            (json!({"target": "status"}), false),
        ] {
            let mut item = fields.as_object().unwrap().clone();
            item.insert("type".into(), json!("add_comment"));
            assert_eq!(
                redirections_to(&item, &policy, Some(("tracker/items", 64))).is_empty(),
                accepted,
                "{fields}"
            );
        }
        let item = json!({"type": "create_pull_request", "repo": "tracker/items"});
        assert!(
            !redirections_to(
                item.as_object().unwrap(),
                &policy,
                Some(("tracker/items", 64))
            )
            .is_empty()
        );
    }

    /// A run summary is sanitized as a comment's body, links to hosts the
    /// policy does not keep redacted; one that is a link, larger than the
    /// job summary, not text or shaped like a credential is left out.
    #[test]
    fn checks_the_run_summary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summary.md");
        std::fs::write(
            &path,
            "## Agent run\n\n![x](https://attacker.example/p?d=abc) <!-- hidden -->\n",
        )
        .unwrap();
        let summary = checked_run_summary(&path, &policy()).unwrap();
        assert!(summary.starts_with("## Agent run"), "{summary}");
        assert!(!summary.contains("d=abc"), "{summary}");
        assert!(summary.contains("attacker.example/redacted"), "{summary}");
        assert!(!summary.contains("hidden"), "{summary}");

        // Built here, so that no credential-shaped string is in the source.
        let token = format!("gh{}_{}", "p", "A1b2C3d4".repeat(5));
        let link = dir.path().join("link.md");
        symlink(&path, &link).unwrap();
        let cases: [(&str, &Path, Option<Vec<u8>>); 4] = [
            ("a link", &link, None),
            (
                "too large",
                &path,
                Some(vec![b'x'; crate::run::SUMMARY_BYTES + 1]),
            ),
            ("not text", &path, Some(vec![0xff, b'\n'])),
            ("a credential", &path, Some(format!("t {token}\n").into())),
        ];
        for (name, read, content) in cases {
            if let Some(content) = content {
                std::fs::write(&path, content).unwrap();
            }
            assert!(checked_run_summary(read, &policy()).is_err(), "{name}");
        }
    }

    #[test]
    fn item_number_is_refused_where_issues_and_pull_requests_are_numbered_apart() {
        for (forge, fields, accepted) in [
            (Forge::Github, json!({"item_number": 64}), true),
            (Forge::Forgejo, json!({"item_number": 64}), true),
            (Forge::Gitlab, json!({"item_number": 64}), false),
            (Forge::Gitlab, json!({"issue_number": 64}), true),
            (Forge::Gitlab, json!({"pull_request_number": 64}), true),
        ] {
            let policy = Policy { forge, ..policy() };
            let mut item = fields.as_object().unwrap().clone();
            item.insert("type".into(), json!("add_comment"));
            let problems = redirections_to(&item, &policy, Some(("tracker/items", 64)));
            assert_eq!(
                problems.is_empty(),
                accepted,
                "{forge:?} {fields}: {problems:?}"
            );
        }
    }

    /// A label request names one item explicitly: by `item_number` where
    /// issues and pull requests are numbered together, and on GitLab by
    /// exactly one target of its kind.
    #[test]
    fn label_targets_by_forge() {
        let label = |forge, fields: Value| {
            let policy = Policy { forge, ..policy() };
            let mut item = fields.as_object().unwrap().clone();
            item.insert("type".into(), json!("remove_labels"));
            item.insert("repo".into(), json!(policy.repo));
            item.insert("labels".into(), json!(["bug"]));
            redirections_to(&item, &policy, None)
        };
        // The forge, the target fields, and a part of the refusal.
        let cases: &[(Forge, Value, Option<&str>)] = &[
            (Forge::Github, json!({"item_number": 5}), None),
            (Forge::Forgejo, json!({"item_number": 5}), None),
            (
                Forge::Forgejo,
                json!({"issue_number": 5}),
                Some("requires a positive integer item_number"),
            ),
            (Forge::Gitlab, json!({"issue_number": 5}), None),
            (Forge::Gitlab, json!({"pull_request_number": 5}), None),
            (
                Forge::Gitlab,
                json!({"item_number": 5}),
                Some("requires a positive integer issue_number"),
            ),
            (
                Forge::Gitlab,
                json!({"issue_number": 5, "pull_request_number": 5}),
                Some("with unsupported target field pull_request_number"),
            ),
            (
                Forge::Gitlab,
                json!({}),
                Some("requires a positive integer issue_number"),
            ),
            (
                Forge::Gitlab,
                json!({"pull_request_number": "5"}),
                Some("requires a positive integer pull_request_number"),
            ),
        ];
        for (forge, fields, refusal) in cases {
            let problems = label(*forge, fields.clone());
            match refusal {
                None => assert!(problems.is_empty(), "{forge:?} {fields}: {problems:?}"),
                Some(refusal) => assert!(
                    problems.iter().any(|problem| problem.contains(refusal)),
                    "{forge:?} {fields}: {problems:?}"
                ),
            }
        }
    }

    fn patch_of(path: &str) -> String {
        format!(
            "From 2222222222222222222222222222222222222222 Mon Sep 17 00:00:00 2001\n\
             {BASE_COMMIT_HEADER}: {BASE}\n\
             From: agent <agent@localhost>\n\
             Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
             Subject: [PATCH] Change things\n\
             \n\
             ---\n \
             {path} | 1 +\n\
             \n\
             diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..c600332\n\
             --- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n"
        )
    }

    fn pull_request() -> Value {
        json!({"type": "create_pull_request", "title": "Fix the thing", "body": "Why.", "branch": BRANCH})
    }

    fn noop() -> Value {
        json!({"type": "noop", "message": "Nothing to do."})
    }

    fn missing_tool() -> Value {
        json!({"type": "missing_tool", "tool": "podman", "reason": "Not installed."})
    }

    /// What gh-aw's collector appends to a result without a request.
    fn incomplete() -> Value {
        json!({"type": "report_incomplete", "reason": "missing_terminal_safe_output",
            "failureCause": "missing_terminal_safe_output", "retryCount": 0})
    }

    fn base_json() -> String {
        json!({"repo": "example-org/example", "ref": "main", "commit": BASE}).to_string()
    }

    /// A hand-back and the collector's result for it.
    #[derive(Default, Clone)]
    struct Handback {
        /// The collector's items; also written as `outputs.jsonl`.
        items: Vec<Value>,
        /// The collector's errors.
        refused: Vec<&'static str>,
        /// Other files of the hand-back.
        files: Vec<(&'static str, String)>,
        /// Leave `outputs.jsonl` out.
        no_outputs: bool,
        /// Append, to the collector's items only, the incomplete report
        /// it adds of its own.
        incomplete: bool,
        /// Check it without the run's identifier, [`RUN_ID`].
        no_run_id: bool,
    }

    impl Handback {
        fn pull_request() -> Self {
            Self {
                items: vec![pull_request()],
                files: vec![
                    (PATCH_NAME, patch_of("src/new.rs")),
                    (BASE_FILE, base_json()),
                ],
                ..Self::default()
            }
        }

        /// The same with one file replaced, added (or removed, for `None`).
        fn with(mut self, name: &'static str, content: Option<String>) -> Self {
            self.files.retain(|(file, _)| *file != name);
            self.files.extend(content.map(|content| (name, content)));
            self
        }

        fn check(&self) -> Verdict {
            self.check_against(&policy())
        }

        fn check_against(&self, policy: &Policy) -> Verdict {
            let dir = tempfile::tempdir().unwrap();
            let (out, collected) = self.write(dir.path());
            if self.no_run_id {
                check_outputs(&out, &collected, policy).unwrap()
            } else {
                check_run_outputs(&out, &collected, policy, RUN_ID).unwrap()
            }
        }

        /// Writes the hand-back into `out` in ROOT and the collector's
        /// result beside it, and returns their paths.
        fn write(&self, root: &Path) -> (PathBuf, PathBuf) {
            let out = root.join("out");
            std::fs::create_dir(&out).unwrap();
            if !self.no_outputs {
                let lines: String = self.items.iter().map(|item| format!("{item}\n")).collect();
                std::fs::write(out.join(OUTPUTS_FILE), lines).unwrap();
            }
            for (name, content) in &self.files {
                std::fs::write(out.join(name), content).unwrap();
            }
            let collected = root.join("agent_output.json");
            let mut items = self.items.clone();
            items.extend(self.incomplete.then(incomplete));
            let result = json!({"items": items, "errors": self.refused});
            std::fs::write(&collected, result.to_string()).unwrap();
            (out, collected)
        }
    }

    const TOOL_PATCH: &str = "aw-o-tool-agentic-job-agent-run-7.patch";

    /// [`policy`], which may also open one pull request in `o/tool`.
    fn secondary_policy() -> Policy {
        Policy {
            secondary_pull_request: Some(Secondary {
                repo: "o/tool".into(),
                clone_url: "https://github.com/o/tool".into(),
                base: "main".into(),
                branch_prefix: "agentic-job/".into(),
                max: 1,
                max_patch_bytes: 2048,
                max_patch_files: 1,
                protected_files: vec!["go.mod".into()],
                protect_top_level_dot_folders: true,
                unprotected_dot_folders: Vec::new(),
                protected_paths: vec!["raw/**".into()],
            }),
            ..policy()
        }
    }

    fn tool_request() -> Value {
        json!({"type": "create_pull_request", "repo": "o/tool", "title": "Fix the tool",
            "body": "Why.", "branch": format!("agentic-job/{BRANCH}")})
    }

    /// The run's own pull request and the secondary one, each with its
    /// patch and base.
    fn both() -> Handback {
        let mut handback = Handback::pull_request()
            .with(TOOL_PATCH, Some(patch_of("tool.rs")))
            .with(
                SECONDARY_BASE_FILE,
                Some(json!({"repo": "o/tool", "ref": "main", "commit": BASE}).to_string()),
            );
        handback.items.push(tool_request());
        handback
    }

    #[test]
    fn missing_test_evidence_annotates_only_the_primary_of_two_drafts() {
        use crate::apply::test_evidence::{Args, run};

        for enabled in [false, true] {
            let mut policy = secondary_policy();
            policy.test_evidence = enabled.then(test_evidence::tests::rules);
            let verdict = both().check_against(&policy);
            assert!(verdict.ok, "{:?}", verdict.errors);
            assert_eq!(verdict.test_evidence_missing, enabled);
            let dir = tempfile::tempdir().unwrap();
            let args = Args {
                report: dir.path().join("report.json"),
                file: dir.path().join("agent_output.json"),
                tree: String::new(),
                run_url: String::new(),
            };
            std::fs::write(&args.report, serde_json::to_vec(&verdict).unwrap()).unwrap();
            let output = json!({"items": verdict.items});
            std::fs::write(&args.file, output.to_string()).unwrap();
            run(&args).unwrap();
            let written: Value =
                serde_json::from_slice(&std::fs::read(&args.file).unwrap()).unwrap();
            assert_eq!(written["items"][1], output["items"][1]);
            let body = written["items"][0]["body"].as_str().unwrap();
            assert_eq!(
                body.matches("No repeated-test acceptance is claimed.")
                    .count(),
                usize::from(enabled)
            );
            if !enabled {
                assert_eq!(written, output);
            }
        }
    }

    /// The secondary pull request is checked as a destination of its own:
    /// its exact repository, base and draft, its own patch and base file,
    /// count, budgets and protected files; a request for any other
    /// repository, or without the policy's secondary, is refused.
    #[test]
    fn a_secondary_pull_request_is_held_to_its_own_bounds() {
        let policy = secondary_policy();
        let verdict = both().check_against(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.patch.unwrap().file, PATCH_NAME);
        let secondary = verdict.secondary_patch.unwrap();
        assert_eq!(
            (secondary.file.as_str(), &secondary.files[..]),
            (TOOL_PATCH, &["tool.rs".to_owned()][..])
        );
        assert!(
            both()
                .check_against(&policy)
                .markdown(&policy)
                .contains(&format!("- patch `{TOOL_PATCH}`")),
        );
        let alone = Handback {
            items: vec![tool_request()],
            ..both().with(PATCH_NAME, None).with(BASE_FILE, None)
        };
        let verdict = alone.check_against(&policy);
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert!(verdict.patch.is_none() && verdict.secondary_patch.is_some());

        let with_item = |fields: Value| {
            let mut handback = both();
            for (key, value) in fields.as_object().unwrap() {
                handback.items[1][key] = value.clone();
            }
            handback
        };
        let big = format!("{}+{}\n", patch_of("tool.rs"), "x".repeat(2048));
        let cases: Vec<(&str, Handback, &Policy, &str)> = vec![
            (
                "its base, missing",
                both().with(SECONDARY_BASE_FILE, None),
                &policy,
                "secondary-base.json is not {repo: o/tool, ref: main, commit: SHA}",
            ),
            (
                "its base, of another branch",
                both().with(
                    SECONDARY_BASE_FILE,
                    Some(json!({"repo": "o/tool", "ref": "dev", "commit": BASE}).to_string()),
                ),
                &policy,
                "secondary-base.json is not",
            ),
            (
                "its base, of the run's repository",
                both().with(SECONDARY_BASE_FILE, Some(base_json())),
                &policy,
                "secondary-base.json is not",
            ),
            (
                "its patch, missing",
                both().with(TOOL_PATCH, None),
                &policy,
                "needs its patch, aw-o-tool-agentic-job-agent-run-7.patch",
            ),
            // A branch that names its patch as anything but the run's
            // under the prefix: the name gh-aw's handler could look for
            // the run's own patch by, in `o/tool-agentic-job`.
            (
                "the run's branch, without the prefix",
                with_item(json!({"branch": BRANCH}))
                    .with(TOOL_PATCH, None)
                    .with("aw-o-tool-agent-run-7.patch", Some(patch_of("tool.rs"))),
                &policy,
                "on branch \"agent-run-7\", which is not the run's branch under \"agentic-job/\"",
            ),
            (
                "another run's branch",
                with_item(json!({"branch": "agentic-job/agent-run-8"})),
                &policy,
                "which is not the run's branch",
            ),
            (
                "a branch of its own",
                with_item(json!({"branch": "agentic-job/docs-agent-run-7"})),
                &policy,
                "which is not the run's branch",
            ),
            // Alone, there is no run's own request to compare it with:
            // an earlier run's branch, whose open pull request it would
            // push to, is refused all the same.
            (
                "alone, another run's branch",
                Handback {
                    items: vec![json!({"type": "create_pull_request", "repo": "o/tool",
                        "title": "Fix the tool", "body": "Why.",
                        "branch": "agentic-job/agent-run-8"})],
                    ..both()
                        .with(PATCH_NAME, None)
                        .with(BASE_FILE, None)
                        .with(TOOL_PATCH, None)
                        .with(
                            "aw-o-tool-agentic-job-agent-run-8.patch",
                            Some(patch_of("tool.rs")),
                        )
                },
                &policy,
                "on branch \"agentic-job/agent-run-8\", which is not the run's branch",
            ),
            (
                "without the run's identifier",
                Handback {
                    no_run_id: true,
                    ..both()
                },
                &policy,
                "without the run's identifier to hold its branch to (`check --run-id`)",
            ),
            (
                "its patch, over its budget",
                both().with(TOOL_PATCH, Some(big)),
                &policy,
                "bytes, over 2048",
            ),
            (
                "its patch, of a protected file",
                both().with(TOOL_PATCH, Some(patch_of("go.mod"))),
                &policy,
                "protected",
            ),
            (
                "its patch, under the bounds' protected glob",
                both().with(TOOL_PATCH, Some(patch_of("raw/page.md"))),
                &policy,
                "raw/page.md",
            ),
            (
                "its patch, under .github",
                both().with(TOOL_PATCH, Some(patch_of(".github/x.yml"))),
                &policy,
                "protected",
            ),
            (
                "another base",
                with_item(json!({"base": "dev"})),
                &policy,
                "with base \"dev\", which is not the policy's",
            ),
            (
                "not a draft",
                with_item(json!({"draft": false})),
                &policy,
                "that is not a draft",
            ),
            (
                "its name in another case",
                with_item(json!({"repo": "O/Tool"})),
                &policy,
                "with repo \"O/Tool\", which is not the policy's",
            ),
            (
                "another repository",
                with_item(json!({"repo": "o/other"})),
                &policy,
                "with repo \"o/other\", which is not the policy's",
            ),
            (
                "a base file without its request",
                Handback::pull_request().with(
                    SECONDARY_BASE_FILE,
                    Some(json!({"repo": "o/tool", "ref": "main", "commit": BASE}).to_string()),
                ),
                &policy,
                "secondary-base.json without a create_pull_request for the policy's secondary repository",
            ),
        ];
        for (case, handback, policy, want) in &cases {
            let verdict = handback.check_against(policy);
            assert!(
                verdict.errors.iter().any(|error| error.contains(want)),
                "{case}: {:?}",
                verdict.errors
            );
        }
        // Patches are read within the larger budget, a secondary's here,
        // but the run's own is still held to its own.
        let mut wider = secondary_policy();
        wider.max_patch_bytes = Some(2048);
        wider
            .secondary_pull_request
            .as_mut()
            .unwrap()
            .max_patch_bytes = 8192;
        let between = format!("{}+{}\n", patch_of("own.rs"), "x".repeat(4096));
        let verdict = both().with(PATCH_NAME, Some(between)).check_against(&wider);
        let over = format!("{PATCH_NAME} is ");
        let refused = |error: &String| error.starts_with(&over) && error.ends_with(", over 2048");
        assert!(verdict.errors.iter().any(refused), "{:?}", verdict.errors);
        // Without a secondary in the policy, the request names another
        // repository like any other.
        let verdict = both().check_against(&crate::policy::tests::policy());
        assert!(
            verdict
                .errors
                .iter()
                .any(|error| error.contains("with repo \"o/tool\", which is not the policy's")),
            "{:?}",
            verdict.errors
        );
    }

    /// Under `ready_when_complete` the check reports the checkpoint that
    /// keeps a pull request a draft, and refuses a malformed one rather
    /// than let apply take it for complete work. Without it, a body's
    /// checkpoint is text like any other.
    #[test]
    fn a_checkpoint_is_reported_where_complete_work_opens_ready() {
        let checkpoint = checkpoint::Checkpoint {
            reason: "budget".into(),
            done: "the parser".into(),
            left: "its tests".into(),
            next: "write the tests".into(),
        };
        let mut ready = policy();
        ready
            .safe_outputs
            .create_pull_request
            .as_mut()
            .unwrap()
            .ready_when_complete = true;
        let with_body = |body: String| {
            let mut handback = Handback::pull_request();
            handback.items[0]["body"] = json!(body);
            handback
        };
        let saved = with_body(format!("Why.\n\n{}", checkpoint.markdown()));
        let malformed = with_body(format!("Why.\n\n{}\n{{}}\n```", checkpoint::FENCE));
        for (name, handback, policy, want) in [
            ("complete", Handback::pull_request(), &ready, Ok(None)),
            ("a checkpoint", saved.clone(), &ready, Ok(Some(&checkpoint))),
            (
                "malformed",
                malformed.clone(),
                &ready,
                Err("create_pull_request's body"),
            ),
            ("not opted in", saved, &policy(), Ok(None)),
            ("malformed, not opted in", malformed, &policy(), Ok(None)),
        ] {
            let verdict = handback.check_against(policy);
            match want {
                Ok(want) => {
                    assert_eq!(verdict.errors, Vec::<String>::new(), "{name}");
                    assert_eq!(verdict.checkpoint.as_ref(), want, "{name}");
                }
                Err(want) => {
                    assert!(
                        verdict.errors.iter().any(|error| error.contains(want)),
                        "{name}: {:?}",
                        verdict.errors
                    );
                }
            }
        }
        let report = serde_json::to_value(Handback::pull_request().check_against(&ready)).unwrap();
        assert!(report.get("checkpoint").is_none());
    }

    /// The policy's commit author reaches the reading of the patch.
    #[test]
    fn a_pinned_author_is_held_to() {
        let mut pinned = policy();
        // The patch is by `agent <agent@localhost>`.
        for author in ["agent <agent@localhost.example>", "Other <o@x.org>"] {
            pinned.commit_author = Some(author.into());
            let verdict = Handback::pull_request().check_against(&pinned);
            assert!(!verdict.ok, "{author}");
            assert!(
                verdict.errors.iter().any(|e| e.contains("commit author")),
                "{author}: {:?}",
                verdict.errors
            );
        }
        let handback = Handback::pull_request().with(
            PATCH_NAME,
            Some(patch_of("src/new.rs").replace("agent <agent@localhost>", "A Bot <a@b.org>")),
        );
        pinned.commit_author = Some("A Bot <a@b.org>".into());
        let verdict = handback.check_against(&pinned);
        assert!(verdict.ok, "{:?}", verdict.errors);
    }

    #[test]
    fn batched_pull_request_closing_references_are_preserved() {
        let body = "Batch sibling work\n\nCloses #64\nCloses #65\nCloses owner/tracker#66";
        let mut handback = Handback::pull_request();
        handback.items[0]["body"] = json!(body);
        let verdict = handback.check();
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.items.len(), 1);
        assert_eq!(verdict.items[0]["body"], body);
        assert!(verdict.patch.is_some());
    }

    /// What apply posts of a link the collector redacted is valid Markdown
    /// naming the host.
    #[test]
    fn redacted_links_are_handed_to_apply_as_text() {
        let mut handback = Handback::pull_request();
        handback.items[0]["body"] = json!("Per [the spec]((src.fedoraproject.org/redacted).");
        let verdict = handback.check();
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(
            verdict.items[0]["body"],
            "Per the spec (src.fedoraproject.org/redacted)."
        );

        // Text before a link is not joined to its own.
        let token = format!("gh[p_{}]((e.example/redacted)", "a1B2".repeat(9));
        handback.items[0]["body"] = json!(token);
        let verdict = handback.check();
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(verdict.items[0]["body"], token);
    }

    #[test]
    fn what_is_accepted() {
        let cases = [
            ("a pull request", Handback::pull_request(), 1, true),
            (
                "a pull request and a noop",
                Handback {
                    items: vec![pull_request(), noop()],
                    ..Handback::pull_request()
                },
                2,
                true,
            ),
            (
                "a noop alone",
                Handback {
                    items: vec![noop()],
                    ..Handback::default()
                },
                1,
                false,
            ),
            ("nothing", Handback::default(), 0, false),
            (
                "no file at all",
                Handback {
                    no_outputs: true,
                    ..Handback::default()
                },
                0,
                false,
            ),
            // gh-aw's collector reports these incomplete, of its own.
            (
                "nothing, reported incomplete",
                Handback {
                    incomplete: true,
                    ..Handback::default()
                },
                0,
                false,
            ),
            (
                "no file at all, reported incomplete",
                Handback {
                    no_outputs: true,
                    incomplete: true,
                    ..Handback::default()
                },
                0,
                false,
            ),
            (
                "a missing tool, reported incomplete",
                Handback {
                    items: vec![missing_tool()],
                    incomplete: true,
                    ..Handback::default()
                },
                1,
                false,
            ),
        ];
        // The diagnostics a run may be allowed beside its requests.
        let mut policy = policy();
        policy.safe_outputs.others.insert(
            "missing_tool".into(),
            crate::policy::OutputLimit {
                max: 1,
                ..Default::default()
            },
        );
        for (name, handback, items, patch) in cases {
            let verdict = handback.check_against(&policy);
            assert_eq!(verdict.errors, Vec::<String>::new(), "{name}");
            assert!(verdict.ok, "{name}");
            assert_eq!(verdict.items.len(), items, "{name}");
            assert_eq!(verdict.patch.is_some(), patch, "{name}");
        }
        let patch = Handback::pull_request().check().patch.unwrap();
        assert_eq!(
            (patch.file.as_str(), patch.base_commit.as_str()),
            (PATCH_NAME, BASE)
        );
        assert_eq!(patch.bytes, patch_of("src/new.rs").len());
        assert_eq!(patch.files, ["src/new.rs"]);
    }

    /// What `agentic-job publish` would refuse after the session is refused
    /// here, where the agent can still mend it.
    #[test]
    fn native_handlers_refusals() {
        let comment = json!({"type": "add_comment", "body": "Done."});
        let mut policy = Policy {
            native_handlers: vec!["add_comment".into()],
            ..policy()
        };
        policy.safe_outputs.others.insert(
            "add_comment".into(),
            crate::policy::OutputLimit {
                max: 1,
                ..Default::default()
            },
        );
        for (name, items, refused) in [
            (
                "a comment first",
                vec![comment.clone(), pull_request()],
                None,
            ),
            (
                "a comment after gh-aw's request",
                vec![pull_request(), comment.clone()],
                Some("a add_comment after a create_pull_request"),
            ),
            (
                "a comment with a field publish does not publish",
                vec![
                    json!({"type": "add_comment", "body": "Done.", "target": "7"}),
                    pull_request(),
                ],
                Some("the field \"target\""),
            ),
        ] {
            let handback = Handback {
                items,
                ..Handback::pull_request()
            };
            let verdict = handback.check_against(&policy);
            let found = verdict
                .errors
                .iter()
                .any(|e| refused.is_some_and(|r| e.contains(r)));
            assert_eq!(
                (verdict.ok, found),
                (refused.is_none(), refused.is_some()),
                "{name}: {:?}",
                verdict.errors
            );
        }
    }

    /// A run is blocked only when it hands back `missing_data`, with at
    /// most `noop` beside it, and nothing that changes anything.
    #[test]
    fn blocked_is_missing_data_and_nothing_else() {
        let missing_data = || json!({"type": MISSING_DATA, "reason": "Needs #630 merged."});
        let memory = json!({"files": {"notes.md": "Waiting on #630.\n"}}).to_string();
        let mut policy = policy();
        for output in ["missing_tool", MISSING_DATA] {
            policy.safe_outputs.others.insert(
                output.into(),
                crate::policy::OutputLimit {
                    max: 2,
                    ..Default::default()
                },
            );
        }
        policy.memory = Some(memory_rules());
        let only = |items: Vec<Value>| Handback {
            items,
            ..Handback::default()
        };
        // (the case, the hand-back, accepted, blocked)
        let cases = [
            ("missing_data", only(vec![missing_data()]), true, true),
            (
                "missing_data, reported incomplete",
                Handback {
                    incomplete: true,
                    ..only(vec![missing_data()])
                },
                true,
                true,
            ),
            (
                "two missing_data",
                only(vec![missing_data(), missing_data()]),
                true,
                true,
            ),
            (
                "missing_data and noop",
                only(vec![noop(), missing_data()]),
                true,
                true,
            ),
            ("nothing", only(vec![]), true, false),
            ("noop", only(vec![noop()]), true, false),
            ("missing_tool", only(vec![missing_tool()]), true, false),
            (
                "missing_data and missing_tool",
                only(vec![missing_data(), missing_tool()]),
                true,
                false,
            ),
            (
                "missing_data and a pull request",
                Handback {
                    items: vec![pull_request(), missing_data()],
                    ..Handback::pull_request()
                },
                true,
                false,
            ),
            (
                "missing_data and memory",
                only(vec![missing_data()]).with(memory::MEMORY_FILE, Some(memory)),
                true,
                false,
            ),
            (
                "missing_data and a patch, refused",
                only(vec![missing_data()]).with(PATCH_NAME, Some(patch_of("src/new.rs"))),
                false,
                false,
            ),
        ];
        for (name, handback, accepted, blocked) in cases {
            let verdict = handback.check_against(&policy);
            assert_eq!(verdict.ok, accepted, "{name}: {:?}", verdict.errors);
            assert_eq!(verdict.blocked, blocked, "{name}");
            let report = serde_json::to_value(&verdict).unwrap();
            assert_eq!(
                report.get("blocked") == Some(&json!(true)),
                blocked,
                "{name}"
            );
            assert_eq!(
                verdict.markdown(&policy).contains("- blocked: "),
                blocked,
                "{name}"
            );
        }
    }

    /// A push to pull request 42's branch `agent-run-12` at `HEAD`.
    mod push {
        use super::*;
        use crate::policy::tests::{HEAD, push_policy};

        const PUSH_PATCH: &str = "aw-agent-run-12.patch";

        #[test]
        fn checked_replacement_trial_survives_base_branch_advancing() {
            use safe_outputs::apply::replacement::{TrialArgs, git, trial};

            let temp = tempfile::tempdir().unwrap();
            let repo = temp.path().join("repo");
            std::fs::create_dir(&repo).unwrap();
            let run = |args: &[&str]| git(&repo, args).unwrap();
            run(&["init", "-q", "--initial-branch=main"]);
            let commit = |file: &str, message: &str| {
                std::fs::write(repo.join(file), format!("{file}\n")).unwrap();
                run(&["add", "."]);
                run(&[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-qm",
                    message,
                ]);
                run(&["rev-parse", "HEAD"])
            };
            let older = commit("older.txt", "An older base");
            let pinned = commit("pinned.txt", "The pinned base");
            let base = commit("base.txt", "A newer base");
            run(&["checkout", "-qb", "proposal"]);
            for n in 0..101 {
                std::fs::write(repo.join(format!("wide-{n:03}.txt")), "new\n").unwrap();
            }
            commit("a.txt", "First change");
            let first = run(&[
                "format-patch",
                "--stdout",
                "--no-signature",
                "--no-renames",
                "-1",
            ]) + "\n";
            let open = checkpoint::Checkpoint {
                reason: "incomplete".into(),
                done: "parser".into(),
                left: "tests".into(),
                next: "add tests".into(),
            };
            commit(
                "b.txt",
                &format!(
                    "Second change\n\n{}\n\n------------------------ >8 ------------------------\n\nStill part of the message.",
                    open.markdown()
                ),
            );
            let second = run(&[
                "format-patch",
                "--stdout",
                "--no-signature",
                "--no-renames",
                "-1",
            ]) + "\n";
            let tree = run(&["rev-parse", "HEAD^{tree}"]);
            let proposal_head = run(&["rev-parse", "HEAD"]);
            run(&["checkout", "-q", "main"]);
            let current = commit("advanced.txt", "Base advances again");

            let mut policy = push_policy();
            let config = policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap();
            config.replacement_max_commits = 2;
            config.replacement_base = Some(pinned.clone());
            config.ready_when_complete = true;
            config.head = proposal_head.clone();
            let series = json!({"base_commit": base, "commits": [first, second]});
            let handback = Handback {
                items: vec![push()],
                files: vec![(replacement::REPLACEMENT_FILE, series.to_string())],
                ..Handback::default()
            };
            config.max_patch_files = Some(100);
            assert!(!handback.check_against(&policy).ok);
            policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .max_patch_files = None;
            let verdict = handback.check_against(&policy);
            assert!(verdict.ok, "{:?}", verdict.errors);
            assert_eq!(verdict.checkpoint.as_ref(), Some(&open));
            let report = temp.path().join("report.json");
            std::fs::write(&report, serde_json::to_vec(&verdict).unwrap()).unwrap();
            let series_file = temp.path().join("replacement.json");
            std::fs::write(&series_file, series.to_string()).unwrap();
            let config_file = temp.path().join("config.json");
            std::fs::write(
                &config_file,
                serde_json::to_vec(&policy.safe_outputs).unwrap(),
            )
            .unwrap();
            let mut args = TrialArgs {
                report,
                series: series_file,
                config: config_file,
                current_base: current.clone(),
                remote: repo.to_str().unwrap().into(),
                temp: temp.path().into(),
            };
            run(&["config", "mailinfo.scissors", "true"]);
            let built = trial(&args, &repo, &crate::apply::read_checked).unwrap();
            assert_eq!(built.tree, tree);
            assert_eq!(
                checkpoint::find(&run(&["show", "-s", "--format=%B", &built.head])).unwrap(),
                Some(open)
            );
            assert_eq!(
                run(&["rev-list", "--count", &format!("{base}..{}", built.head)]),
                "2"
            );
            // A producer's branch is not an admitted base snapshot.
            args.current_base = pinned.clone();
            let error = trial(&args, &repo, &crate::apply::read_checked).unwrap_err();
            assert!(error.to_string().contains("not an ancestor"), "{error:#}");
            // No claim in the series supplies the trusted current base.
            args.current_base.clear();
            assert!(trial(&args, &repo, &crate::apply::read_checked).is_err());

            args.current_base = current;
            for (claimed, reason) in [
                (older, "does not descend from the policy snapshot"),
                (proposal_head, "not an ancestor of the trusted current base"),
            ] {
                let mut series = series.clone();
                series["base_commit"] = claimed.into();
                let verdict = Handback {
                    items: vec![push()],
                    files: vec![(replacement::REPLACEMENT_FILE, series.to_string())],
                    ..Handback::default()
                }
                .check_against(&policy);
                assert!(verdict.ok, "{:?}", verdict.errors);
                std::fs::write(&args.report, serde_json::to_vec(&verdict).unwrap()).unwrap();
                std::fs::write(&args.series, series.to_string()).unwrap();
                let error = trial(&args, &repo, &crate::apply::read_checked).unwrap_err();
                assert!(error.to_string().contains(reason), "{error:#}");
            }
        }

        #[test]
        fn replacement_feedback_distinguishes_divergence_from_an_old_target_tip() {
            use crate::run::{enter::Unconfined, handback::ReplacementBases};
            use safe_outputs::apply::replacement::{TrialArgs, git, trial};

            let temp = tempfile::tempdir().unwrap();
            let repo = temp.path().join("producer");
            let consumer = temp.path().join("apply");
            for dir in [&repo, &consumer] {
                std::fs::create_dir(dir).unwrap();
                git(dir, &["init", "-q", "--initial-branch=main"]).unwrap();
            }
            let run = |args: &[&str]| git(&repo, args).unwrap();
            run(&["config", "user.name", "Test"]);
            run(&["config", "user.email", "test@example.com"]);
            let commit = |file: &str, message: &str| {
                std::fs::write(repo.join(file), format!("{file}\n")).unwrap();
                run(&["add", file]);
                run(&["commit", "-qm", message]);
                run(&["rev-parse", "HEAD"])
            };
            let mail = || {
                run(&[
                    "format-patch",
                    "--stdout",
                    "--no-signature",
                    "--no-renames",
                    "-1",
                ]) + "\n"
            };

            // The PR diverged before the old target tip, and policy pinned
            // a still newer tip. The old target tip is not the PR's base.
            let divergence = commit("common.txt", "Common history");
            let intermediate = commit("old-target.txt", "Old target tip");
            let pinned = commit("new-target.txt", "Policy target tip");
            run(&["checkout", "-qb", "proposal", &divergence]);
            let head = commit("pr.txt", "Original PR commit");
            run(&["checkout", "-q", "--detach", &head]);
            run(&[
                "commit",
                "--amend",
                "-qm",
                "Rewrite PR commit\n\nReviewed-by: Reviewer <reviewer@example.com>",
            ]);
            let rewritten = run(&["rev-parse", "HEAD"]);
            let same_base_tree = run(&["rev-parse", "HEAD^{tree}"]);
            let same_base_mail = mail();
            run(&["checkout", "-q", "--detach", &pinned]);
            run(&["cherry-pick", &rewritten]);
            let rebased_tree = run(&["rev-parse", "HEAD^{tree}"]);
            let rebased_mail = mail();
            run(&["checkout", "-q", "--orphan", "unrelated"]);
            run(&["rm", "-qrf", "."]);
            let unrelated = commit("unrelated.txt", "Unrelated history");

            let mut policy = push_policy();
            let config = policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap();
            config.replacement_max_commits = 2;
            config.replacement_base = Some(pinned.clone());
            config.head.clone_from(&head);
            let shallow = |depth: &str, name: &str| {
                run(&[
                    "clone",
                    "-q",
                    "--depth",
                    depth,
                    "--no-single-branch",
                    "-b",
                    "main",
                    &format!("file://{}", repo.display()),
                    temp.path().join(name).to_str().unwrap(),
                ]);
                temp.path().join(name)
            };
            let limited = shallow("2", "limited");
            let limited_bases = ReplacementBases::new(&Unconfined, &limited, &policy).unwrap();
            assert!(
                limited_bases
                    .guidance()
                    .contains("No unique merge base was proved")
            );
            assert!(limited_bases.warning(&intermediate).is_none()); // Leave unknown ancestry to apply.
            let checkout = shallow("3", "checkout");
            let bases = ReplacementBases::new(&Unconfined, &checkout, &policy).unwrap();
            let guidance = bases.guidance();
            assert!(guidance.contains(&divergence) && guidance.contains(&pinned));
            assert!(!guidance.contains(&intermediate));
            let warning = bases.warning(&intermediate).unwrap();
            assert!(
                warning.contains(&intermediate)
                    && warning.contains(&divergence)
                    && warning.contains(&pinned)
            );

            let args = TrialArgs {
                report: temp.path().join("report.json"),
                series: temp.path().join("replacement.json"),
                config: temp.path().join("config.json"),
                current_base: pinned.clone(),
                remote: repo.to_str().unwrap().into(),
                temp: temp.path().into(),
            };
            std::fs::write(
                &args.config,
                serde_json::to_vec(&policy.safe_outputs).unwrap(),
            )
            .unwrap();
            let submit = |args: &TrialArgs, base: &str, mail: &str| {
                let series = json!({"base_commit": base, "commits": [mail]}).to_string();
                let verdict = Handback {
                    items: vec![push()],
                    files: vec![(replacement::REPLACEMENT_FILE, series.clone())],
                    ..Handback::default()
                }
                .check_against(&policy);
                // The offline artifact check has no repository; bypassing
                // producer feedback must not bypass apply's ancestry proof.
                assert!(verdict.ok, "{:?}", verdict.errors);
                std::fs::write(&args.report, serde_json::to_vec(&verdict).unwrap()).unwrap();
                std::fs::write(&args.series, series).unwrap();
                trial(args, &consumer, &crate::apply::read_checked)
            };
            for invalid in [&intermediate, &head, &unrelated] {
                let error = submit(&args, invalid, &same_base_mail)
                    .unwrap_err()
                    .to_string();
                assert!(
                    error.contains("does not descend from the policy snapshot"),
                    "{error}"
                );
                for expected in [
                    invalid.as_str(),
                    &pinned,
                    &divergence,
                    "handback replace --base",
                ] {
                    assert!(error.contains(expected), "{error}");
                }
            }
            for (base, mail, tree) in [
                (&divergence, &same_base_mail, same_base_tree),
                (&pinned, &rebased_mail, rebased_tree),
            ] {
                assert!(bases.warning(base).is_none());
                let built = submit(&args, base, mail).unwrap();
                assert_eq!(built.tree, tree);
                assert_eq!(
                    git(&consumer, &["show", "-s", "--format=%P", &built.head]).unwrap(),
                    *base
                );
                assert!(
                    git(&consumer, &["show", "-s", "--format=%B", &built.head])
                        .unwrap()
                        .contains("Reviewed-by: Reviewer <reviewer@example.com>")
                );
                run(&["update-ref", "refs/heads/proposal", &rewritten]);
                let error = safe_outputs::apply::replacement::push(
                    &consumer,
                    &args.remote,
                    "proposal",
                    &head,
                    &built.head,
                )
                .unwrap_err();
                assert!(error.to_string().contains("branch moved"), "{error:#}");
                assert_eq!(run(&["rev-parse", "proposal"]), rewritten);
            }
            // Only apply can tell if the target was rewound after policy pinned it.
            run(&["update-ref", "refs/heads/main", &intermediate]);
            let rewound = TrialArgs {
                current_base: run(&["rev-parse", "main"]),
                ..args
            };
            let built = submit(&rewound, &intermediate, &same_base_mail).unwrap();
            assert_eq!(
                git(&consumer, &["show", "-s", "--format=%P", &built.head]).unwrap(),
                intermediate
            );
        }

        #[test]
        fn replacement_series_are_individually_bounded() {
            let mut policy = push_policy();
            let config = policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap();
            config.replacement_max_commits = 2;
            config.replacement_base = Some(BASE.into());
            let mail =
                |path| patch_of(path).replace(&format!("{BASE_COMMIT_HEADER}: {BASE}\n"), "");
            let series =
                json!({"base_commit": BASE, "commits": [mail("src/a.rs"), mail("src/b.rs")]});
            let proposal = |series: Value| Handback {
                items: vec![push()],
                files: vec![(replacement::REPLACEMENT_FILE, series.to_string())],
                ..Handback::default()
            };
            let verdict = proposal(series.clone()).check_against(&policy);
            assert!(verdict.ok, "{:?}", verdict.errors);
            assert_eq!(verdict.patch.unwrap().commit_files.unwrap().len(), 2);
            let workflow =
                json!({"base_commit": BASE, "commits": [mail(".github/workflows/test.yml")]});
            assert!(!proposal(workflow.clone()).check_against(&policy).ok);
            let mut exempt = policy.clone();
            exempt
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .unprotected_dot_folders = vec![".github".into()];
            assert!(proposal(workflow).check_against(&exempt).ok);
            // A newer base is a claim until trusted apply resolves it.
            assert!(
                proposal(json!({"base_commit": HEAD, "commits": [mail("src/a.rs")]}))
                    .check_against(&policy)
                    .ok
            );
            for invalid in [
                json!({"base_commit": "main", "commits": [mail("src/a.rs")]}),
                json!({"base_commit": "A".repeat(40), "commits": [mail("src/a.rs")]}),
                json!({"base_commit": BASE, "commits": []}),
                json!({"base_commit": BASE, "commits": [mail("src/a.rs"), mail("src/b.rs"), mail("src/c.rs")]}),
                // Forbidden intermediate files cannot hide behind a later revert.
                json!({"base_commit": BASE, "commits": [mail("package.json"), mail("src/a.rs")]}),
                json!({"base_commit": BASE, "commits": [mail("src/a.rs") + &mail("src/b.rs")]}),
                json!({"base_commit": BASE, "commits": [mail("src/a.rs")], "bundle": "ignored?"}),
                json!({"base_commit": BASE, "commits": [mail("src/a.rs").lines().filter(|line| !line.starts_with("Date:")).collect::<Vec<_>>().join("\n") + "\n"]}),
                // `git am` calls a mail without its final newline corrupt.
                json!({"base_commit": BASE, "commits": [mail("src/a.rs").trim_end()]}),
            ] {
                let verdict = proposal(invalid.clone()).check_against(&policy);
                assert!(!verdict.ok, "{invalid}");
            }
            let mut off = policy.clone();
            off.safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .replacement_max_commits = 0;
            assert!(!proposal(series.clone()).check_against(&off).ok);
            let mut small = policy.clone();
            small.max_patch_bytes = Some(10);
            assert!(!proposal(series.clone()).check_against(&small).ok);
            policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .max_patch_files = Some(1);
            assert!(!proposal(series).check_against(&policy).ok);
        }

        fn push() -> Value {
            json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "Fix the thing\n\nWhy.", "branch": "agent-run-12"})
        }

        fn handback() -> Handback {
            Handback {
                items: vec![push()],
                files: vec![
                    (PUSH_PATCH, patch_of("src/new.rs").replace(BASE, HEAD)),
                    (
                        BASE_FILE,
                        json!({"repo": "example-org/example", "ref": "agent-run-12", "commit": HEAD})
                            .to_string(),
                    ),
                ],
                ..Handback::default()
            }
        }

        /// A push's message holds its checkpoint, as a pull request's body does.
        #[test]
        fn a_push_reports_its_checkpoint() {
            let mut policy = push_policy();
            policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .ready_when_complete = true;
            let verdict = handback().check_against(&policy);
            assert_eq!((verdict.errors, verdict.checkpoint), (Vec::new(), None));
            let message = format!(
                "Fix the thing\n\n{}\n{{\"reason\": \"runtime\", \"done\": \"a\", \"left\": \"b\", \"next\": \"c\"}}\n```",
                checkpoint::FENCE
            );
            let verdict = with_item(json!({"message": message})).check_against(&policy);
            assert_eq!(verdict.errors, Vec::<String>::new());
            assert_eq!(verdict.checkpoint.unwrap().reason, "runtime");
        }

        #[test]
        fn replacement_requires_an_open_checkpoint_on_its_head() {
            let open = checkpoint::Checkpoint {
                reason: "incomplete".into(),
                done: "parser".into(),
                left: "tests".into(),
                next: "add tests".into(),
            };
            let block = open.markdown();
            let mail = |path, body: &str| {
                patch_of(path)
                    .replace(&format!("{BASE_COMMIT_HEADER}: {BASE}\n"), "")
                    .replacen("\n\n---\n", &format!("\n\n{body}\n\n---\n"), 1)
            };
            let head = mail("b.txt", &block);
            let plain = mail("b.txt", "Done.");
            // This fence is after the format-patch separator, not in the message.
            let diffstat = plain.replacen("\n---\n", &format!("\n---\n{block}\n"), 1);
            let malformed = mail("b.txt", checkpoint::FENCE);
            let subject_fence = plain.replace("[PATCH] Change things", "[PATCH] ```checkpoint");
            let duplicate = mail("b.txt", &format!("{block}\n\n{block}"));
            let first = mail("a.txt", &block);
            let mut policy = push_policy();
            let config = policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap();
            config.replacement_max_commits = 2;
            config.replacement_base = Some(BASE.into());
            config.ready_when_complete = true;
            let mut off = policy.clone();
            off.safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .ready_when_complete = false;
            for (name, policy, request_open, last, expected) in [
                ("open on head", &policy, true, &head, Ok(Some(&open))),
                ("head only", &policy, false, &head, Ok(Some(&open))),
                ("complete", &policy, false, &plain, Ok(None)),
                ("opt-out", &off, true, &plain, Ok(None)),
                (
                    "subject fence",
                    &policy,
                    false,
                    &subject_fence,
                    Err("closing fence"),
                ),
                (
                    "earlier only",
                    &policy,
                    true,
                    &plain,
                    Err("last replacement commit does not"),
                ),
                (
                    "after separator",
                    &policy,
                    true,
                    &diffstat,
                    Err("last replacement commit does not"),
                ),
                (
                    "malformed head",
                    &policy,
                    false,
                    &malformed,
                    Err("closing fence"),
                ),
                (
                    "duplicate on head",
                    &policy,
                    true,
                    &duplicate,
                    Err("more than one checkpoint"),
                ),
            ] {
                let mut item = push();
                if request_open {
                    item["message"] = format!("Fix the thing\n\n{block}").into();
                }
                let series = json!({"base_commit": BASE, "commits": [first, last]});
                let verdict = Handback {
                    items: vec![item],
                    files: vec![(replacement::REPLACEMENT_FILE, series.to_string())],
                    ..Handback::default()
                }
                .check_against(policy);
                match expected {
                    Ok(checkpoint) => {
                        assert!(verdict.ok, "{name}: {:?}", verdict.errors);
                        assert_eq!(verdict.checkpoint.as_ref(), checkpoint, "{name}");
                    }
                    Err(why) => {
                        assert!(!verdict.ok, "{name}");
                        assert!(
                            verdict.errors.iter().any(|e| e.contains(why)),
                            "{name}: {:?}",
                            verdict.errors
                        );
                    }
                }
            }
        }

        fn with_item(fields: Value) -> Handback {
            let mut item = push();
            for (key, value) in fields.as_object().unwrap() {
                item[key] = value.clone();
            }
            Handback {
                items: vec![item],
                ..handback()
            }
        }

        #[test]
        fn a_push_on_the_pinned_head_is_accepted() {
            let verdict = handback().check_against(&push_policy());
            assert_eq!(verdict.errors, Vec::<String>::new());
            let patch = verdict.patch.unwrap();
            assert_eq!(
                (patch.file.as_str(), patch.base_commit.as_str()),
                (PUSH_PATCH, HEAD)
            );
            let verdict =
                with_item(json!({"pull_request_number": 42})).check_against(&push_policy());
            assert_eq!(verdict.errors, Vec::<String>::new());
            let verdict =
                with_item(json!({"pull_request_number": "42"})).check_against(&push_policy());
            assert_eq!(verdict.errors, Vec::<String>::new());
        }

        #[test]
        fn owned_pushes_use_the_same_dot_folder_rules() {
            let mut policy = push_policy();
            policy
                .safe_outputs
                .push_to_pull_request_branch
                .as_mut()
                .unwrap()
                .unprotected_dot_folders = vec![".github".into()];
            for (path, admitted) in [
                (".github/workflows/test.yml", true),
                (".github/agentic-job/allow.toml", true),
                (".github/CODEOWNERS", false),
                (".github/agentic-job/merge.toml", false),
                (".github/.git/config", false),
                (".husky/hook", false),
            ] {
                let verdict = handback()
                    .with(PUSH_PATCH, Some(patch_of(path).replace(BASE, HEAD)))
                    .check_against(&policy);
                assert_eq!(verdict.ok, admitted, "{path}: {:?}", verdict.errors);
            }
        }

        #[test]
        fn what_is_refused_of_a_push() {
            let stale_base =
                json!({"repo": "example-org/example", "ref": "agent-run-12", "commit": BASE})
                    .to_string();
            let cases: Vec<(&str, Handback, &str)> = vec![
                (
                    "another branch",
                    with_item(json!({"branch": "main"})),
                    "a push_to_pull_request_branch with branch \"main\", which is not the policy's",
                ),
                (
                    "another pull request",
                    with_item(json!({"pull_request_number": 43})),
                    "with pull_request_number 43, which is not the policy's pull request",
                ),
                (
                    "another pull request by an alias",
                    with_item(json!({"pr_number": "7"})),
                    "with pr_number \"7\", which is not the policy's pull request",
                ),
                (
                    "another repository",
                    with_item(json!({"repo": "evil/example"})),
                    "with repo \"evil/example\", which is not the policy's",
                ),
                (
                    "a head that moved since the run was asked for",
                    handback()
                        .with(BASE_FILE, Some(stale_base))
                        .with(PUSH_PATCH, Some(patch_of("src/new.rs"))),
                    "the pull request's head the run was asked for",
                ),
                (
                    "a patch on another commit than base.json's",
                    handback().with(PUSH_PATCH, Some(patch_of("src/new.rs"))),
                    "aw-agent-run-12.patch: ",
                ),
                (
                    "a patch to a workflow",
                    handback().with(
                        PUSH_PATCH,
                        Some(patch_of(".github/workflows/ci.yml").replace(BASE, HEAD)),
                    ),
                    "protected files: .github/workflows/ci.yml",
                ),
                (
                    "a pull request instead",
                    Handback {
                        items: vec![pull_request()],
                        ..handback()
                    },
                    "an output of type \"create_pull_request\", which the policy does not allow",
                ),
                (
                    "a patch without the push",
                    Handback {
                        items: vec![noop()],
                        ..handback()
                    },
                    "a patch without a push_to_pull_request_branch",
                ),
                (
                    "a push without its patch",
                    handback().with(PUSH_PATCH, None),
                    "push_to_pull_request_branch needs exactly one patch, aw-agent-run-12.patch; there is none",
                ),
                (
                    "two pushes",
                    Handback {
                        items: vec![push(), push()],
                        ..handback()
                    },
                    "2 outputs of type \"push_to_pull_request_branch\", over 1",
                ),
            ];
            for (name, handback, want) in cases {
                let verdict = handback.check_against(&push_policy());
                assert!(!verdict.ok, "{name}");
                assert!(
                    verdict.errors.iter().any(|error| error.contains(want)),
                    "{name}: {:?}",
                    verdict.errors
                );
            }
            // And a push where the policy opens pull requests.
            let verdict = handback().check();
            assert!(
                verdict
                    .errors
                    .iter()
                    .any(|error| error.contains("which the policy does not allow")),
                "{:?}",
                verdict.errors
            );
        }
    }

    /// An issue that names other issues is refused by this rule, and one
    /// that does not passes it.
    #[test]
    fn an_issue_that_links_other_issues_is_refused() {
        let policy = policy();
        let plain = json!({"type": "create_issue", "title": "t", "body": "b"});
        assert!(redirections(plain.as_object().unwrap(), &policy).is_empty());
        for key in ISSUE_LINKS {
            let mut item = plain.clone();
            item[*key] = json!(7);
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy),
                [format!(
                    "a create_issue with {key}, which links another issue"
                )],
                "{key}"
            );
        }
    }

    #[test]
    fn bounded_issue_actions() {
        for (output, number_key, field) in [
            ("close_issue", "issue_number", "body"),
            ("add_labels", "item_number", "labels"),
            ("remove_labels", "item_number", "labels"),
            ("update_issue", "issue_number", "body"),
            ("update_pull_request", "pull_request_number", "title"),
            (MARK_READY, "pull_request_number", "reason"),
        ] {
            let mut policy = policy();
            let labels = matches!(output, "add_labels" | "remove_labels");
            policy.safe_outputs.others.insert(
                output.to_owned(),
                crate::policy::OutputLimit {
                    max: 1,
                    allowed: labels.then(|| vec!["triage".to_owned()]),
                    fields: update_fields(output).map_or_else(Vec::new, |_| vec![field.to_owned()]),
                    ..Default::default()
                },
            );
            let mut plain = json!({"type": output, "repo": policy.repo});
            plain[field] = if field == "labels" {
                json!(["triage"])
            } else {
                json!("text")
            };
            plain[number_key] = json!(7);
            for (key, value, ok) in [
                (number_key, json!(7), true),
                (number_key, json!(0), false),
                (number_key, json!("7"), false),
                (number_key, Value::Null, false),
                ("repo", json!("other/repo"), false),
                ("repo", Value::Null, false),
                ("target", json!("*"), false),
                ("pr_number", json!(8), false),
                ("item_number", json!(7), number_key == "item_number"),
                ("duplicate_of", json!("other/repo#8"), false),
            ] {
                let mut item = plain.clone();
                item[key] = value;
                assert_eq!(
                    redirections(item.as_object().unwrap(), &policy).is_empty(),
                    ok,
                    "{output} {key}: {item}"
                );
            }
            if labels {
                for labels in [json!(["release"]), json!([{"name": "triage"}])] {
                    let mut item = plain.clone();
                    item["labels"] = labels;
                    assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
                }
            }
            if output == "remove_labels" {
                for labels in [
                    None,
                    Some(Value::Null),
                    Some(json!("triage")),
                    Some(json!([])),
                ] {
                    let mut item = plain.clone();
                    item.as_object_mut().unwrap().remove("labels");
                    if let Some(labels) = labels {
                        item["labels"] = labels;
                    }
                    assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
                }
                let limit = policy.safe_outputs.others.get_mut(output).unwrap();
                limit.allowed = Some(vec![]);
                assert!(!redirections(plain.as_object().unwrap(), &policy).is_empty());
                policy.safe_outputs.others.get_mut(output).unwrap().allowed =
                    Some(vec!["triage".to_owned()]);
            }
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::write(out.join(OUTPUTS_FILE), format!("{plain}\n")).unwrap();
            let collected = dir.path().join("collected.json");
            for count in [1, 2] {
                std::fs::write(
                    &collected,
                    json!({"items": vec![plain.clone(); count], "errors": []}).to_string(),
                )
                .unwrap();
                assert_eq!(
                    check_outputs(&out, &collected, &policy).unwrap().ok,
                    count == 1,
                    "{output}: {count}"
                );
            }
        }
    }

    #[test]
    fn updates_change_only_the_fields_the_policy_lists() {
        for (output, listed, item, ok) in [
            ("update_issue", &["body"][..], json!({"body": "b"}), true),
            (
                "update_issue",
                &["body"],
                json!({"body": "b", "operation": "replace-island"}),
                true,
            ),
            ("update_issue", &["body"], json!({"title": "t"}), false),
            (
                "update_issue",
                &["body"],
                json!({"status": "closed"}),
                false,
            ),
            (
                "update_issue",
                &["title", "status"],
                json!({"title": "t", "status": "closed"}),
                true,
            ),
            (
                "update_issue",
                &["title"],
                json!({"title": "t", "operation": "append"}),
                false,
            ),
            // Not listable: they would pass label and assignee bounds by.
            (
                "update_issue",
                &["body"],
                json!({"body": "b", "labels": ["x"]}),
                false,
            ),
            (
                "update_issue",
                &["body"],
                json!({"body": "b", "assignees": ["x"]}),
                false,
            ),
            (
                "update_issue",
                &["body"],
                json!({"body": "b", "milestone": 1}),
                false,
            ),
            (
                "update_pull_request",
                &["title", "body"],
                json!({"title": "t", "body": "b"}),
                true,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"body": "b"}),
                false,
            ),
            // Out of draft only where the bounds list `draft`.
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "draft": false}),
                false,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "draft": true}),
                false,
            ),
            (
                "update_pull_request",
                &["title", "draft"],
                json!({"draft": false}),
                true,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "update_branch": true}),
                false,
            ),
            (
                "update_pull_request",
                &["update_branch"],
                json!({"update_branch": true}),
                true,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "state": "closed"}),
                false,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "base": "other"}),
                false,
            ),
            (
                "update_pull_request",
                &["title"],
                json!({"title": "t", "pr": 7}),
                false,
            ),
            (MARK_READY, &[], json!({"reason": "r"}), true),
            (MARK_READY, &[], json!({"reason": "r", "body": "b"}), false),
            (
                MARK_READY,
                &[],
                json!({"reason": "r", "draft": false}),
                false,
            ),
        ] {
            let mut policy = policy();
            policy.safe_outputs.others.insert(
                output.to_owned(),
                crate::policy::OutputLimit {
                    max: 1,
                    fields: listed.iter().map(|field| (*field).to_owned()).collect(),
                    ..Default::default()
                },
            );
            let mut item = item.clone();
            item["type"] = json!(output);
            item["repo"] = json!(policy.repo);
            item[target_key(output).unwrap()] = json!(7);
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{listed:?}: {item}"
            );
        }
        // A type the policy does not list allows nothing, mark-ready included.
        for output in ["update_issue", "update_pull_request", MARK_READY] {
            let item = json!({"type": output, "repo": policy().repo, "title": "t", "reason": "r"});
            assert!(!redirections(item.as_object().unwrap(), &policy()).is_empty());
        }
    }

    #[test]
    fn person_actions_name_only_allowed_logins() {
        for (output, number_key, people, alias) in [
            (
                "add_reviewer",
                "pull_request_number",
                "reviewers",
                "team_reviewers",
            ),
            ("assign_to_user", "issue_number", "assignees", "assignee"),
        ] {
            let mut policy = policy();
            policy.safe_outputs.others.insert(
                output.to_owned(),
                crate::policy::OutputLimit {
                    max: 2,
                    allowed: Some(vec!["octocat".to_owned(), "hubot".to_owned()]),
                    ..Default::default()
                },
            );
            let mut plain = json!({"type": output, "repo": policy.repo});
            plain[number_key] = json!(7);
            plain[people] = json!(["octocat"]);
            for (key, value, ok) in [
                (number_key, json!(7), true),
                (people, json!(["octocat", "hubot"]), true),
                (people, json!(["octocat", "hubot", "octocat"]), false),
                (people, json!(["mallory"]), false),
                (people, json!(["octocat", "mallory"]), false),
                (people, json!(["OctoCat"]), false),
                (people, json!(["@octocat"]), false),
                (people, json!([{"login": "octocat"}]), false),
                (people, json!([]), false),
                (people, json!("octocat"), false),
                (people, Value::Null, false),
                (number_key, json!(0), false),
                (number_key, json!("7"), false),
                (number_key, Value::Null, false),
                ("repo", json!("other/repo"), false),
                ("repo", Value::Null, false),
                ("target", json!("*"), false),
                ("item_number", json!(7), false),
                ("pr_number", json!(8), false),
                (alias, json!(["mallory"]), false),
            ] {
                let mut item = plain.clone();
                item[key] = value;
                assert_eq!(
                    redirections(item.as_object().unwrap(), &policy).is_empty(),
                    ok,
                    "{output} {key}: {item}"
                );
            }
            policy.safe_outputs.others.remove(output);
            assert!(!redirections(plain.as_object().unwrap(), &policy).is_empty());
        }
    }

    #[test]
    fn hidden_comments_stay_on_the_triggering_item_for_pinned_reasons() {
        let mut policy = policy();
        policy.safe_outputs.others.insert(
            HIDE_COMMENT.to_owned(),
            crate::policy::OutputLimit {
                max: 1,
                allowed_reasons: vec!["SPAM".to_owned(), "OUTDATED".to_owned()],
                ..Default::default()
            },
        );
        let item = Some(("tracker/items", 64));
        for (fields, comment, ok) in [
            (json!({}), item, true),
            (json!({"reason": "OUTDATED"}), item, true),
            (
                json!({"repo": "TRACKER/ITEMS", "reason": "SPAM"}),
                item,
                true,
            ),
            (json!({"reason": "ABUSE"}), item, false),
            (json!({"reason": "outdated"}), item, false),
            (json!({"reason": null}), item, false),
            (json!({"reason": ["SPAM"]}), item, false),
            (json!({"repo": "example-org/example"}), item, false),
            (json!({"repo": "other/repo"}), item, false),
            // No triggering item to hold the handler to.
            (json!({}), None, false),
        ] {
            let mut request = fields.as_object().unwrap().clone();
            request.insert("type".into(), json!(HIDE_COMMENT));
            request.insert("comment_id".into(), json!("IC_kwDOABCD123456"));
            assert_eq!(
                redirections_to(&request, &policy, comment).is_empty(),
                ok,
                "{fields} {comment:?}"
            );
        }
    }

    #[test]
    fn review_threads_stay_on_the_triggering_pull_request() {
        let mut policy = policy();
        for output in REVIEW_THREAD_OUTPUTS {
            policy.safe_outputs.others.insert(
                (*output).to_owned(),
                crate::policy::OutputLimit {
                    max: 1,
                    ..Default::default()
                },
            );
        }
        let item = Some(("tracker/items", 64));
        for (output, fields, comment, ok) in [
            (
                "create_pull_request_review_comment",
                json!({"path": "src/lib.rs", "line": 3, "body": "b"}),
                item,
                true,
            ),
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "body": "b", "pull_request_number": 64, "repo": "Tracker/Items"}),
                item,
                true,
            ),
            // A review's inline finding (review.yml): a range, either side.
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "start_line": 1, "side": "LEFT", "body": "b", "pull_request_number": 64}),
                item,
                true,
            ),
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "body": "b", "pull_request_number": 65}),
                item,
                false,
            ),
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "start_line": 1, "body": "b", "pull_request_number": "65"}),
                item,
                false,
            ),
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "body": "b", "repo": "example-org/example"}),
                item,
                false,
            ),
            (
                "reply_to_pull_request_review_comment",
                json!({"comment_id": 1001, "body": "b"}),
                item,
                true,
            ),
            (
                "reply_to_pull_request_review_comment",
                json!({"comment_id": 1001, "body": "b", "pull_request_number": 64}),
                item,
                true,
            ),
            (
                "reply_to_pull_request_review_comment",
                json!({"comment_id": 1001, "body": "b", "pull_request_number": 63}),
                item,
                false,
            ),
            (
                "reply_to_pull_request_review_comment",
                json!({"comment_id": 1001, "body": "b", "repo": "other/repo"}),
                item,
                false,
            ),
            (
                "resolve_pull_request_review_thread",
                json!({"thread_id": "PRRT_kwDOABCD123456"}),
                item,
                true,
            ),
            // No triggering pull request to hold the handlers to.
            (
                "create_pull_request_review_comment",
                json!({"path": "a", "line": 3, "body": "b", "pull_request_number": 64}),
                None,
                false,
            ),
            (
                "reply_to_pull_request_review_comment",
                json!({"comment_id": 1001, "body": "b"}),
                None,
                false,
            ),
            (
                "resolve_pull_request_review_thread",
                json!({"thread_id": "PRRT_kwDOABCD123456"}),
                None,
                false,
            ),
        ] {
            let mut request = fields.as_object().unwrap().clone();
            request.insert("type".into(), json!(output));
            assert_eq!(
                redirections_to(&request, &policy, comment).is_empty(),
                ok,
                "{output} {fields} {comment:?}"
            );
        }
    }

    #[test]
    fn discussions_keep_the_pinned_category_and_repo() {
        let mut policy = policy();
        policy.safe_outputs.others.insert(
            "create_discussion".to_owned(),
            crate::policy::OutputLimit {
                max: 1,
                category: Some("Agent reports".to_owned()),
                ..Default::default()
            },
        );
        let plain = json!({"type": "create_discussion", "title": "t", "body": "b"});
        for (key, value, ok) in [
            ("category", json!("Agent reports"), true),
            ("category", json!("agent reports"), false),
            ("category", json!("Announcements"), false),
            ("category", json!(""), false),
            ("category", json!(["Agent reports"]), false),
            ("category", Value::Null, false),
            ("repo", json!(policy.repo.to_uppercase()), true),
            ("repo", json!("other/repo"), false),
        ] {
            let mut item = plain.clone();
            item[key] = value;
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{key}: {item}"
            );
        }
        assert!(redirections(plain.as_object().unwrap(), &policy).is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join(OUTPUTS_FILE), format!("{plain}\n")).unwrap();
        let collected = dir.path().join("collected.json");
        for count in [1, 2] {
            std::fs::write(
                &collected,
                json!({"items": vec![plain.clone(); count], "errors": []}).to_string(),
            )
            .unwrap();
            assert_eq!(
                check_outputs(&out, &collected, &policy).unwrap().ok,
                count == 1,
                "{count}"
            );
        }
    }

    #[test]
    fn check_runs_keep_the_pinned_name_and_no_success() {
        let mut policy = policy();
        policy.safe_outputs.others.insert(
            "create_check_run".to_owned(),
            crate::policy::OutputLimit {
                max: 1,
                name: Some("agent verdict".to_owned()),
                ..Default::default()
            },
        );
        let plain = json!({"type": "create_check_run", "conclusion": "neutral",
            "title": "t", "summary": "s", "pull_request_number": 7});
        for (key, value, ok) in [
            ("conclusion", json!("neutral"), true),
            ("conclusion", json!("failure"), true),
            ("conclusion", json!("success"), false),
            ("pull_request_number", json!(0), false),
            ("pull_request_number", json!("7"), false),
            ("pull_request_number", Value::Null, false),
            ("pr_number", json!(8), false),
            ("target", json!("*"), false),
            ("repo", json!("other/repo"), false),
        ] {
            let mut item = plain.clone();
            item[key] = value;
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{key}: {item}"
            );
        }
        let mut item = plain.clone();
        item.as_object_mut().unwrap().remove("pull_request_number");
        assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join(OUTPUTS_FILE), format!("{plain}\n")).unwrap();
        let collected = dir.path().join("collected.json");
        for count in [1, 2] {
            std::fs::write(
                &collected,
                json!({"items": vec![plain.clone(); count], "errors": []}).to_string(),
            )
            .unwrap();
            assert_eq!(
                check_outputs(&out, &collected, &policy).unwrap().ok,
                count == 1,
                "{count}"
            );
        }
        // The collector drops `name`, so it is looked for in the agent's lines.
        std::fs::write(
            &collected,
            json!({"items": [plain], "errors": []}).to_string(),
        )
        .unwrap();
        for (name, ok) in [
            (json!("agent verdict"), true),
            (json!("Agent Verdict"), false),
            (json!("required-ci"), false),
            (json!(["agent verdict"]), false),
            (Value::Null, false),
        ] {
            for kind in ["create_check_run", "create-check-run"] {
                let mut item = plain.clone();
                item["type"] = json!(kind);
                item["name"] = name.clone();
                std::fs::write(out.join(OUTPUTS_FILE), format!("{item}\n")).unwrap();
                assert_eq!(
                    check_outputs(&out, &collected, &policy).unwrap().ok,
                    ok,
                    "{item}"
                );
            }
        }
    }

    #[test]
    fn issue_action_payloads_are_not_silently_changed() {
        for output in ["add_labels", "remove_labels"] {
            for (labels, max, ok) in [
                (vec!["triage", "docs"], 2, true),
                (vec!["triage", "docs"], 1, false),
                (vec!["release&"], 1, false),
                (vec!["release\u{200b}"], 1, false),
                (vec!["ｒｅｌｅａｓｅ"], 1, false),
                (vec!["@release"], 1, false),
                (vec!["-release"], 1, false),
                (vec![""], 1, false),
                (vec!["triage "], 1, false),
                (vec!["area/docs: needs_triage"], 1, true),
            ] {
                let mut policy = policy();
                policy.safe_outputs.others.insert(
                    output.to_owned(),
                    crate::policy::OutputLimit {
                        max,
                        allowed: Some(labels.iter().map(|label| (*label).to_owned()).collect()),
                        blocked: vec!["release".to_owned()],
                        ..crate::policy::OutputLimit::default()
                    },
                );
                let item = json!({"type": output, "repo": policy.repo, "item_number": 7, "labels": labels});
                assert_eq!(
                    redirections(item.as_object().unwrap(), &policy).is_empty(),
                    ok,
                    "{item}"
                );
            }
        }
        let policy = policy();
        for (body, ok) in [
            (Some(json!("Done in #8.")), true),
            (Some(json!("")), false),
            (Some(json!(" \n")), false),
            (Some(Value::Null), false),
            (Some(json!(["Done"])), false),
            (None, false),
        ] {
            let mut item = json!({"type": "close_issue", "repo": policy.repo, "issue_number": 7});
            if let Some(body) = body {
                item["body"] = body;
            }
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{item}"
            );
        }
        for (reason, ok) in [
            (Some(json!("completed")), true),
            (Some(json!("not_planned")), true),
            (None, true),
            (Some(json!("duplicate")), false),
            (Some(json!("COMPLETED")), false),
            (Some(json!("")), false),
            (Some(Value::Null), false),
        ] {
            let mut item = json!({"type": "close_issue", "repo": policy.repo, "issue_number": 7, "body": "Done."});
            if let Some(reason) = reason {
                item["state_reason"] = reason;
            }
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{item}"
            );
        }
    }

    #[test]
    fn issue_labels_are_checked_not_silently_filtered() {
        let mut policy = policy();
        policy.safe_outputs.others.insert(
            CREATE_ISSUE.to_owned(),
            crate::policy::OutputLimit {
                max: 1,
                allowed: Some(vec!["triage".to_owned(), "blocked".to_owned()]),
                blocked: vec!["blocked".to_owned()],
                ..crate::policy::OutputLimit::default()
            },
        );
        for (labels, ok) in [
            (json!([]), true),
            (json!(["TRIAGE"]), true),
            (json!(["triage", "other"]), false),
            (json!(["BLOCKED"]), false),
            (json!(["blocked "]), false),
            (json!([7]), false),
            (json!("triage"), false),
            (Value::Null, false),
        ] {
            let item = json!({"type": CREATE_ISSUE, "labels": labels});
            assert_eq!(
                redirections(item.as_object().unwrap(), &policy).is_empty(),
                ok,
                "{labels}"
            );
        }
        let limit = policy.safe_outputs.others.get_mut(CREATE_ISSUE).unwrap();
        limit.allowed = Some(Vec::new());
        let item = json!({"type": CREATE_ISSUE, "labels": ["triage"]});
        assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
        policy
            .safe_outputs
            .others
            .get_mut(CREATE_ISSUE)
            .unwrap()
            .allowed = None;
        assert!(redirections(item.as_object().unwrap(), &policy).is_empty());
    }

    #[test]
    fn what_is_refused() {
        // Put together, so that this file holds no private key.
        let key = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let pr = Handback::pull_request;
        let comment = json!({"type": "add_comment", "body": "x", "item_number": 1});
        let other_base = |repo: &str, branch: &str, commit: &str| {
            Some(json!({"repo": repo, "ref": branch, "commit": commit}).to_string())
        };
        let cases = [
            (
                "what the collector refused",
                Handback {
                    refused: vec!["Line 1: Unexpected output type 'add_comment'"],
                    ..Handback::default()
                },
                "Unexpected output type",
            ),
            (
                "a type the policy does not have",
                Handback {
                    items: vec![comment],
                    ..Handback::default()
                },
                "\"add_comment\", which the policy does not allow",
            ),
            (
                "more of a type than its maximum",
                Handback {
                    items: vec![pull_request(), pull_request()],
                    ..pr()
                },
                "2 outputs of type \"create_pull_request\", over 1",
            ),
            (
                "more outputs than max_outputs",
                Handback {
                    items: vec![noop(), noop(), noop(), noop()],
                    ..Handback::default()
                },
                "4 outputs, over max_outputs 3",
            ),
            (
                "an incomplete report beside a request",
                Handback {
                    items: vec![noop(), incomplete()],
                    ..Handback::default()
                },
                "\"report_incomplete\", which the policy does not allow",
            ),
            (
                "an incomplete report before a diagnostic",
                Handback {
                    items: vec![incomplete(), missing_tool()],
                    ..Handback::default()
                },
                "\"report_incomplete\", which the policy does not allow",
            ),
            (
                "two incomplete reports",
                Handback {
                    items: vec![incomplete()],
                    incomplete: true,
                    ..Handback::default()
                },
                "\"report_incomplete\", which the policy does not allow",
            ),
            (
                "a request without a type",
                Handback {
                    items: vec![json!({"message": "x"})],
                    ..Handback::default()
                },
                "\"\", which the policy does not allow",
            ),
            (
                "outputs the collector saw and the hand-back lacks",
                Handback {
                    items: vec![noop()],
                    no_outputs: true,
                    ..Handback::default()
                },
                "there is no outputs.jsonl",
            ),
            (
                "a private key in a request",
                Handback {
                    items: vec![json!({"type": "noop", "message": key})],
                    ..Handback::default()
                },
                "a secret-shaped string in outputs.jsonl: a private key",
            ),
            // The collector strips HTML comments outside code, not inside.
            (
                "another run's applied marker in a body",
                Handback {
                    items: vec![
                        json!({"type": "create_pull_request", "title": "t", "branch": BRANCH,
                        "body": "```\n<!-- agentic-job-applied: 99/0/0123456789abcdef -->\n```"}),
                    ],
                    ..pr()
                },
                "a create_pull_request holding agentic-job-applied, which apply writes",
            ),
            (
                "the stamp apply turns into a marker, in any case",
                Handback {
                    items: vec![
                        json!({"type": "noop", "message": "Agentic-Job-Applied: 7/1/0123456789abcdef"}),
                    ],
                    ..Handback::default()
                },
                "a noop holding agentic-job-applied, which apply writes",
            ),
            (
                "a private key in the patch",
                pr().with(
                    PATCH_NAME,
                    Some(patch_of("src/k.rs").replace("+x\n", &format!("+{key}\n"))),
                ),
                "a secret-shaped string in aw-agent-run-7.patch: a private key",
            ),
            (
                "a pull request without its patch",
                pr().with(PATCH_NAME, None),
                "needs exactly one patch, aw-agent-run-7.patch; there is none",
            ),
            (
                "a patch of another name",
                pr().with(PATCH_NAME, None)
                    .with("aw-other.patch", Some(patch_of("a.rs"))),
                "there is aw-other.patch",
            ),
            (
                "two patches",
                pr().with("aw-other.patch", Some(patch_of("a.rs"))),
                "needs exactly one patch",
            ),
            (
                "more patch artifacts than the checker can read",
                pr().with("aw-other.patch", Some(patch_of("a.rs")))
                    .with("aw-third.patch", Some(patch_of("b.rs"))),
                "at most one primary and one secondary patch",
            ),
            (
                "a patch without a pull request",
                Handback {
                    items: vec![noop()],
                    ..pr()
                },
                "a patch without a create_pull_request",
            ),
            (
                "a pull request without base.json",
                pr().with(BASE_FILE, None),
                "base.json is not",
            ),
            (
                "a base.json that is no JSON",
                pr().with(BASE_FILE, Some("{".to_owned())),
                "base.json is not",
            ),
            (
                "a base.json for another repo",
                pr().with(BASE_FILE, other_base("example-org/other", "main", BASE)),
                "base.json is not",
            ),
            (
                "a base.json for another base",
                pr().with(BASE_FILE, other_base("example-org/example", "bot/x", BASE)),
                "base.json is not",
            ),
            (
                "a base.json with a short commit",
                pr().with(
                    BASE_FILE,
                    other_base("example-org/example", "main", "1111111"),
                ),
                "base.json is not",
            ),
            (
                "a patch of another base commit",
                pr().with(
                    BASE_FILE,
                    other_base("example-org/example", "main", &"0".repeat(40)),
                ),
                "is not the base commit",
            ),
            (
                "a stray file",
                pr().with("notes.txt", Some("hi".to_owned())),
                "unexpected file \"notes.txt\"",
            ),
            (
                "a collector's result among the files",
                pr().with("agent_output.json", Some("{}".to_owned())),
                "unexpected file \"agent_output.json\"",
            ),
            (
                "a base.json too big",
                pr().with(BASE_FILE, Some(" ".repeat(5000))),
                "base.json is 5000 bytes, over 4096",
            ),
            (
                "a protected file",
                pr().with(PATCH_NAME, Some(patch_of("CONTRIBUTING.md"))),
                "aw-agent-run-7.patch: protected files: CONTRIBUTING.md",
            ),
            (
                "a pull request for another repository",
                Handback {
                    items: vec![
                        json!({"type": "create_pull_request", "title": "t", "body": "b", "branch": BRANCH, "repo": "evil/other"}),
                    ],
                    ..pr()
                },
                "with repo \"evil/other\", which is not the policy's",
            ),
            (
                "a comment in another repository",
                Handback {
                    items: vec![json!({"type": "noop", "message": "m", "repo": ["x"]})],
                    ..Handback::default()
                },
                "a noop with repo [\"x\"]",
            ),
            (
                "a pull request onto another base",
                Handback {
                    items: vec![
                        json!({"type": "create_pull_request", "title": "t", "body": "b", "branch": BRANCH, "base": "release"}),
                    ],
                    ..pr()
                },
                "with base \"release\", which is not the policy's",
            ),
            (
                "a pull request that is not a draft",
                Handback {
                    items: vec![
                        json!({"type": "create_pull_request", "title": "t", "body": "b", "branch": BRANCH, "draft": false}),
                    ],
                    ..pr()
                },
                "a create_pull_request that is not a draft",
            ),
            (
                "a pull request without a branch",
                Handback {
                    items: vec![json!({"type": "create_pull_request", "title": "t", "body": "b"})],
                    ..pr()
                },
                "needs exactly one patch, aw-.patch",
            ),
        ];
        for (name, handback, want) in cases {
            let verdict = handback.check();
            assert!(!verdict.ok, "{name}");
            assert!(
                verdict.errors.iter().any(|e| e.contains(want)),
                "{name}: {:#?}",
                verdict.errors
            );
        }
    }

    /// A string only shaped like a credential, a test fixture's fake key,
    /// is accepted and named by place, never shown.
    #[test]
    fn a_fixture_shaped_like_a_key_is_a_warning() {
        let token = format!("gh{}_{}", "p", "a1B2".repeat(10));
        let patch = patch_of("src/k.rs").replace("+x\n", &format!("+{token}\n"));
        let line = 1 + patch[..patch.find(&token).unwrap()].matches('\n').count();
        let verdict = Handback::pull_request()
            .with(PATCH_NAME, Some(patch))
            .check();
        assert!(verdict.ok, "{:?}", verdict.errors);
        assert_eq!(
            verdict.warnings,
            [format!(
                "{PATCH_NAME}, line {line}: matches `gh[posur]_[A-Za-z0-9_]{{20,}}`"
            )]
        );
        let shown = format!(
            "{}{}",
            verdict.markdown(&policy()),
            serde_json::to_string(&verdict).unwrap()
        );
        assert!(shown.contains("- warning: a secret-shaped string in aw-agent-run-7.patch"));
        assert!(!shown.contains(&token));
    }

    #[test]
    fn a_request_may_repeat_what_the_policy_says() {
        let base =
            json!({"repo": "Example-Org/EXAMPLE", "ref": "main", "commit": BASE}).to_string();
        assert!(
            Handback::pull_request()
                .with(BASE_FILE, Some(base))
                .check()
                .ok
        );
        let request = json!({
            "type": "create_pull_request", "title": "t", "body": "b", "branch": BRANCH,
            "repo": "Example-Org/example", "base": "main", "draft": true,
        });
        let verdict = Handback {
            items: vec![request],
            ..Handback::pull_request()
        }
        .check();
        assert_eq!(verdict.errors, Vec::<String>::new());
    }

    #[test]
    fn links_and_directories_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(
            &secret,
            "{\"type\":\"noop\",\"message\":\"the runner's file\"}\n",
        )
        .unwrap();
        symlink(&secret, out.join(OUTPUTS_FILE)).unwrap();
        symlink(&secret, out.join(memory::MEMORY_FILE)).unwrap();
        symlink(&secret, out.join(test_evidence::log_name(1))).unwrap();
        std::fs::create_dir(out.join(BASE_FILE)).unwrap();
        let collected = dir.path().join("agent_output.json");
        std::fs::write(&collected, r#"{"items":[],"errors":[]}"#).unwrap();

        let mut with_memory = policy();
        with_memory.memory = Some(memory_rules());
        let verdict = check_outputs(&out, &collected, &with_memory).unwrap();
        assert_eq!(
            verdict.errors,
            [
                "base.json is not a regular file",
                "memory.json is not a regular file",
                "outputs.jsonl is not a regular file",
                "test-evidence-1.log is not a regular file"
            ]
        );
        // The collector's result is the check's own input: a bad one is
        // an error and no verdict.
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        for bad in ["not json", r#"{"items":[]}"#] {
            std::fs::write(&collected, bad).unwrap();
            assert!(
                check_outputs(&empty, &collected, &policy()).is_err(),
                "{bad}"
            );
        }
        assert!(check_outputs(&out, &dir.path().join("missing"), &policy()).is_err());
    }

    fn memory_rules() -> crate::policy::Memory {
        toml::from_str("").unwrap()
    }

    /// `memory.json` is held to the policy's `[memory]`, beside a patch or
    /// a replacement, and refused without one; a report counts it.
    #[test]
    fn memory_is_checked_where_the_policy_allows_it() {
        let notes = json!({"files": {"notes.md": "Ran the tests.\n"}}).to_string();
        let token = "gh".to_owned() + "p_" + &"a1B2".repeat(10);
        let secret = json!({"files": {"notes.md": token}}).to_string();
        let script = json!({"files": {"run.sh": "x"}}).to_string();
        let without = policy();
        let mut with_memory = policy();
        with_memory.memory = Some(memory_rules());
        let mut push = crate::policy::tests::push_policy();
        let config = push
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        config.replacement_max_commits = 1;
        config.replacement_base = Some(BASE.into());
        push.memory = Some(memory_rules());
        let mail = patch_of("src/a.rs").replace(&format!("{BASE_COMMIT_HEADER}: {BASE}\n"), "");
        let replacing = |memory: &str| Handback {
            items: vec![
                json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "Fix\n\nWhy.", "branch": "agent-run-12"}),
            ],
            files: vec![
                (
                    replacement::REPLACEMENT_FILE,
                    json!({"base_commit": BASE, "commits": [mail]}).to_string(),
                ),
                (memory::MEMORY_FILE, memory.to_owned()),
            ],
            ..Handback::default()
        };
        let only =
            |memory: &str| Handback::default().with(memory::MEMORY_FILE, Some(memory.to_owned()));
        // (the case, the hand-back, the policy, what refuses it)
        let cases: Vec<(&str, Handback, &Policy, Option<&str>)> = vec![
            ("memory alone", only(&notes), &with_memory, None),
            (
                "memory and a patch",
                Handback::pull_request().with(memory::MEMORY_FILE, Some(notes.clone())),
                &with_memory,
                None,
            ),
            ("memory and a replacement", replacing(&notes), &push, None),
            (
                "no [memory]",
                only(&notes),
                &without,
                Some("memory.json without a [memory] bound"),
            ),
            (
                "a script",
                only(&script),
                &with_memory,
                Some("memory: memory file \"run.sh\" has none of the extensions"),
            ),
            (
                "a script beside a replacement",
                replacing(&script),
                &push,
                Some("memory: memory file \"run.sh\""),
            ),
            (
                "a secret",
                only(&secret),
                &with_memory,
                Some("memory: a memory file holds a secret-shaped string"),
            ),
            (
                "too big to read",
                only(&format!(
                    "{{\"files\": {{\"a.md\": \"{}\"}}}}",
                    " ".repeat(5000)
                )),
                &without,
                Some("memory.json is 50"),
            ),
        ];
        for (name, handback, policy, want) in cases {
            let verdict = handback.check_against(policy);
            match want {
                None => {
                    assert_eq!(verdict.errors, Vec::<String>::new(), "{name}");
                    assert_eq!(
                        verdict.memory,
                        Some(memory::MemoryInfo {
                            files: 1,
                            bytes: 15
                        }),
                        "{name}"
                    );
                    let report = serde_json::to_value(&verdict).unwrap();
                    assert_eq!(report["memory"], json!({"files": 1, "bytes": 15}), "{name}");
                    assert!(
                        verdict
                            .markdown(policy)
                            .contains("- memory: 1 file(s), 15 bytes\n"),
                        "{name}"
                    );
                }
                Some(want) => {
                    assert!(
                        verdict.errors.iter().any(|error| error.contains(want)),
                        "{name}: {:?}",
                        verdict.errors
                    );
                    assert_eq!(verdict.memory, None, "{name}");
                }
            }
        }
        let report = serde_json::to_value(Handback::pull_request().check()).unwrap();
        assert!(report.get("memory").is_none());
    }

    /// `test-evidence.json` and its logs are held to the policy's
    /// `[test_evidence]` and bound to the pull request's checked patch; a
    /// report and the summary count every outcome. A hand-back without
    /// any is checked as before, and said to claim no test result where
    /// the bounds take evidence.
    #[test]
    fn test_evidence_is_bound_to_the_checked_patch() {
        use test_evidence::tests::{manifest, rules};
        let mut with_evidence = policy();
        with_evidence.test_evidence = Some(rules());
        let without = policy();
        let mut push = crate::policy::tests::push_policy();
        push.test_evidence = Some(rules());
        let config = push
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        config.replacement_max_commits = 1;
        config.replacement_base = Some(BASE.into());
        let mail = patch_of("src/a.rs").replace(&format!("{BASE_COMMIT_HEADER}: {BASE}\n"), "");
        let log = |n: u32| "x".repeat(n as usize);
        let evidence = |handback: Handback, manifest: Value| {
            handback
                .with(
                    test_evidence::TEST_EVIDENCE_FILE,
                    Some(manifest.to_string()),
                )
                .with("test-evidence-1.log", Some(log(1)))
                .with("test-evidence-2.log", Some(log(2)))
                .with("test-evidence-3.log", Some(log(3)))
        };
        let tested = || evidence(Handback::pull_request(), manifest());
        let mut stale = manifest();
        stale["base"] = json!("3333333333333333333333333333333333333333");
        let mut dropped = manifest();
        dropped["attempts"].as_array_mut().unwrap().pop();
        let replacing = Handback {
            items: vec![
                json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "Fix\n\nWhy.", "branch": "agent-run-12"}),
            ],
            files: vec![(
                replacement::REPLACEMENT_FILE,
                json!({"base_commit": BASE, "commits": [mail]}).to_string(),
            )],
            ..Handback::default()
        };
        let noop_only = Handback {
            items: vec![noop()],
            ..Handback::default()
        };
        // (the case, the hand-back, the policy, what refuses it)
        let cases: Vec<(&str, Handback, &Policy, Option<&str>)> = vec![
            ("evidence beside a patch", tested(), &with_evidence, None),
            (
                "no [test_evidence]",
                tested(),
                &without,
                Some("test evidence: test-evidence.json without a [test_evidence] bound"),
            ),
            (
                "a log without a manifest",
                Handback::pull_request().with("test-evidence-1.log", Some(log(1))),
                &with_evidence,
                Some("test evidence: test-evidence-1.log without test-evidence.json"),
            ),
            (
                "no patch to bind it to",
                evidence(noop_only, manifest()),
                &with_evidence,
                Some("test-evidence.json without a pull request's checked patch"),
            ),
            (
                "beside a replacement",
                evidence(replacing, manifest()),
                &push,
                Some("test-evidence.json without a pull request's checked patch"),
            ),
            (
                "tested on another base",
                evidence(Handback::pull_request(), stale),
                &with_evidence,
                Some("base 3333333333333333333333333333333333333333 is not 1111"),
            ),
            (
                "a dropped attempt",
                evidence(Handback::pull_request(), dropped),
                &with_evidence,
                Some("plans 3 attempts and reports 2"),
            ),
            (
                "an oversized log",
                tested().with("test-evidence-2.log", Some(log(1025))),
                &with_evidence,
                Some("test-evidence-2.log is 1025 bytes, over 1024"),
            ),
            (
                "a log beyond the attempts",
                tested().with("test-evidence-4.log", Some(log(4))),
                &with_evidence,
                Some("test-evidence-4.log is the log of no attempt"),
            ),
            (
                "a log of another name",
                tested().with("test-evidence-1.txt", Some(log(1))),
                &with_evidence,
                Some("unexpected file \"test-evidence-1.txt\""),
            ),
        ];
        for (name, handback, policy, want) in cases {
            let verdict = handback.check_against(policy);
            match want {
                None => {
                    assert_eq!(verdict.errors, Vec::<String>::new(), "{name}");
                    let info = verdict.test_evidence.clone().unwrap();
                    assert_eq!(
                        [
                            info.planned,
                            info.pass,
                            info.fail,
                            info.skipped,
                            info.not_run
                        ],
                        [3, 1, 2, 0, 0],
                        "{name}"
                    );
                    let report = serde_json::to_value(&verdict).unwrap();
                    assert_eq!(report["test_evidence"]["tree"], json!(info.tree), "{name}");
                    assert!(
                        verdict.markdown(policy).contains(
                            "1 pass, 2 fail, 0 skipped, 0 not run; not every attempt passed"
                        ),
                        "{name}"
                    );
                }
                Some(want) => {
                    assert!(
                        verdict.errors.iter().any(|error| error.contains(want)),
                        "{name}: {:?}",
                        verdict.errors
                    );
                    assert_eq!(verdict.test_evidence, None, "{name}");
                }
            }
        }
        // Without evidence: accepted as before, and said to claim nothing
        // only where the bounds take evidence.
        for (policy, said) in [(&with_evidence, true), (&without, false)] {
            let verdict = Handback::pull_request().check_against(policy);
            assert_eq!(verdict.test_evidence_missing, said);
            assert_eq!(
                serde_json::to_value(&verdict)
                    .unwrap()
                    .get("test_evidence_missing"),
                said.then_some(&json!(true))
            );
            assert_eq!(verdict.errors, Vec::<String>::new());
            assert!(
                serde_json::to_value(&verdict)
                    .unwrap()
                    .get("test_evidence")
                    .is_none()
            );
            assert_eq!(
                verdict
                    .markdown(policy)
                    .contains("- test evidence: none handed back; no test result is claimed\n"),
                said
            );
        }
    }

    /// `check --stage` writes the bytes check verified: a patch swapped or
    /// a log removed in the outputs after check's read changes nothing
    /// staged, for a hosted policy or one with an external receipt. The
    /// real binary's staging is tested in tests/external.rs; this hook
    /// times the swap between check's read and its use of the bytes.
    #[test]
    fn the_upload_is_staged_from_the_bytes_check_verified() {
        use test_evidence::tests::{manifest, rules};
        const LOG: &str = "test-evidence-2.log";
        let tested = Handback::pull_request()
            .with(
                test_evidence::TEST_EVIDENCE_FILE,
                Some(manifest().to_string()),
            )
            .with("test-evidence-1.log", Some("1".into()))
            .with(LOG, Some("22".into()))
            .with("test-evidence-3.log", Some("333".into()));
        let mut hosted = policy();
        hosted.test_evidence = Some(rules());
        let receipted = |handback: &Handback| {
            let mut policy = hosted.clone();
            let mut files: BTreeMap<_, _> = handback
                .files
                .iter()
                .map(|(name, content)| {
                    (
                        (*name).to_owned(),
                        crate::external::sha256(content.as_bytes()),
                    )
                })
                .collect();
            let outputs: String = handback
                .items
                .iter()
                .map(|item| format!("{item}\n"))
                .collect();
            files.insert(
                OUTPUTS_FILE.to_owned(),
                crate::external::sha256(outputs.as_bytes()),
            );
            policy.external = Some(crate::policy::ExternalRun {
                caller_repository: "example-org/caller".into(),
                caller_run_id: 90,
                caller_attempt: 1,
                repository: "example-org/external".into(),
                run_id: RUN_ID.parse().unwrap(),
                base_commit: BASE.into(),
                raw_digest: format!("sha256:{}", "a".repeat(64)),
                files,
                gitlab: None,
            });
            policy
        };
        // (the case, the hand-back, the policy)
        let cases = [
            ("hosted", tested.clone(), hosted.clone()),
            ("receipted", tested.clone(), receipted(&tested)),
            ("secondary", both(), secondary_policy()),
        ];
        for (what, handback, policy) in &cases {
            let dir = tempfile::tempdir().unwrap();
            let (out, collected) = handback.write(dir.path());
            if policy.external.is_some() {
                let outputs = std::fs::read_to_string(out.join(OUTPUTS_FILE)).unwrap();
                let result = crate::collect::collect_text(&outputs, policy).unwrap();
                std::fs::write(&collected, serde_json::to_vec(&result).unwrap()).unwrap();
            }
            let original = |name: &str| {
                let (_, content) = handback
                    .files
                    .iter()
                    .find(|(file, _)| *file == name)
                    .unwrap();
                content.clone()
            };
            AFTER_READ.set(Some(Box::new({
                let out = out.clone();
                move || {
                    std::fs::write(out.join(PATCH_NAME), patch_of("src/swapped.rs")).unwrap();
                    std::fs::remove_file(out.join(LOG)).ok();
                }
            })));
            let public = PublicAddresses::default();
            let (verdict, contents) =
                verdict_of(&out, &collected, policy, RUN_TRUSTED, false, &public).unwrap();
            assert!(verdict.ok, "{what}: {:?}", verdict.errors);
            let tmp = dir.path().join("gh-aw");
            std::fs::create_dir(&tmp).unwrap();
            stage(&tmp, &verdict, &contents).unwrap();
            let read = |path: &Path| std::fs::read_to_string(path).unwrap();
            assert_eq!(read(&tmp.join(PATCH_NAME)), original(PATCH_NAME), "{what}");
            if *what == "secondary" {
                let staged = tmp.join(SECONDARY_DIR).join(TOOL_PATCH);
                assert_eq!(read(&staged), original(TOOL_PATCH), "{what}");
                assert!(!tmp.join(TOOL_PATCH).exists(), "{what}");
                assert!(
                    !tmp.join(test_evidence::TEST_EVIDENCE_FILE).exists(),
                    "{what}"
                );
            } else {
                for name in [test_evidence::TEST_EVIDENCE_FILE, LOG] {
                    assert_eq!(read(&tmp.join(name)), original(name), "{what}: {name}");
                }
            }
            // Nothing is written over, and nothing check did not read is
            // staged.
            let again = dir.path().join("again");
            std::fs::create_dir(&again).unwrap();
            std::fs::write(again.join(PATCH_NAME), "").unwrap();
            assert!(stage(&again, &verdict, &contents).is_err(), "{what}");
            let mut unread = contents.clone();
            unread.remove(PATCH_NAME);
            let fresh = dir.path().join("fresh");
            std::fs::create_dir(&fresh).unwrap();
            let error = stage(&fresh, &verdict, &unread).unwrap_err();
            assert!(
                format!("{error:#}").contains("not read by check"),
                "{what}: {error:#}"
            );
        }
        // A log already missing when check reads is refused, so nothing is
        // staged without it.
        let missing = tested.clone().with(LOG, None);
        for policy in [&hosted, &receipted(&tested)] {
            let verdict = missing.check_against(policy);
            assert!(!verdict.ok);
        }
        // A replacement series is reported, staged and read by apply as
        // `replacement.json`.
        let mut push = crate::policy::tests::push_policy();
        let config = push
            .safe_outputs
            .push_to_pull_request_branch
            .as_mut()
            .unwrap();
        config.replacement_max_commits = 1;
        config.replacement_base = Some(BASE.into());
        let mail = patch_of("src/a.rs").replace(&format!("{BASE_COMMIT_HEADER}: {BASE}\n"), "");
        let series = json!({"base_commit": BASE, "commits": [mail]}).to_string();
        let replacing = Handback {
            items: vec![
                json!({"type": PUSH_TO_PULL_REQUEST_BRANCH, "message": "Fix\n\nWhy.", "branch": "agent-run-12"}),
            ],
            files: vec![(replacement::REPLACEMENT_FILE, series.clone())],
            ..Handback::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let (out, collected) = replacing.write(dir.path());
        let public = PublicAddresses::default();
        let (verdict, contents) =
            verdict_of(&out, &collected, &push, RUN_TRUSTED, false, &public).unwrap();
        assert!(verdict.ok, "{:?}", verdict.errors);
        let tmp = dir.path().join("gh-aw");
        std::fs::create_dir(&tmp).unwrap();
        stage(&tmp, &verdict, &contents).unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.join(replacement::REPLACEMENT_FILE)).unwrap(),
            series
        );
    }

    #[test]
    fn patch_file_names() {
        let cases = [
            ("agent-run-7", "aw-agent-run-7.patch"),
            ("Feature/Fix: it", "aw-feature-fix- it.patch"),
            ("a//b", "aw-a-b.patch"),
            ("/a/", "aw-a.patch"),
            ("a--b", "aw-a-b.patch"),
            ("", "aw-.patch"),
        ];
        for (branch, want) in cases {
            assert_eq!(patch_file_name(branch), want, "{branch}");
        }
    }

    #[test]
    fn the_summary_holds_no_line_of_the_agents_own() {
        let hostile =
            json!({"type": "noop", "message": "done\n::error::owned\r\n::stop-commands::x"});
        let verdict = Handback {
            items: vec![hostile],
            ..Handback::default()
        }
        .check();
        let markdown = verdict.markdown(&policy());
        assert!(
            markdown.starts_with("### Safe outputs: accepted\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("- `noop`: done ::error::owned  ::stop-commands::x\n"),
            "{markdown}"
        );
        assert!(
            markdown.lines().all(|line| !line.starts_with("::")),
            "{markdown}"
        );

        let refused = Handback::pull_request().with(PATCH_NAME, None).check();
        let markdown = refused.markdown(&policy());
        assert!(
            markdown.starts_with("### Safe outputs: refused\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("- refused: create_pull_request needs exactly one patch"),
            "{markdown}"
        );
    }

    #[test]
    fn bounded_close_and_link_actions() {
        for (output, number_keys) in [
            ("close_issue", &["issue_number"][..]),
            ("add_labels", &["item_number"]),
            ("remove_labels", &["item_number"]),
            ("close_pull_request", &["pull_request_number"]),
            (
                "link_sub_issue",
                &["parent_issue_number", "sub_issue_number"],
            ),
        ] {
            let labels = output.ends_with("_labels");
            let mut policy = policy();
            policy.safe_outputs.others.insert(
                output.to_owned(),
                crate::policy::OutputLimit {
                    max: 1,
                    allowed: labels.then(|| vec!["triage".to_owned()]),
                    ..Default::default()
                },
            );
            let mut plain = json!({"type": output, "repo": policy.repo});
            if labels {
                plain["labels"] = json!(["triage"]);
            }
            if matches!(output, "close_issue" | "close_pull_request") {
                // Posted on the item as it is closed.
                plain["body"] = json!("Superseded.");
            }
            for (n, key) in number_keys.iter().enumerate() {
                plain[*key] = json!(7 + n);
            }
            let mut cases = vec![
                ("repo", json!(policy.repo.to_uppercase()), true),
                ("repo", json!("other/repo"), false),
                ("repo", Value::Null, false),
                ("target", json!("*"), false),
                ("duplicate_of", json!("other/repo#8"), false),
            ];
            for key in number_keys {
                cases.extend([
                    (*key, json!(9), true),
                    (*key, json!(0), false),
                    (*key, json!("9"), false),
                    (*key, json!("aw_parent1"), false),
                    (*key, Value::Null, false),
                ]);
            }
            for alias in [
                "item_number",
                "issue_number",
                "pr_number",
                "pull_request_number",
            ] {
                if !number_keys.contains(&alias) {
                    cases.push((alias, json!(8), false));
                }
            }
            for (key, value, ok) in cases {
                let mut item = plain.clone();
                item[key] = value;
                assert_eq!(
                    redirections(item.as_object().unwrap(), &policy).is_empty(),
                    ok,
                    "{output} {key}: {item}"
                );
            }
            let mut item = plain.clone();
            item.as_object_mut().unwrap().remove("repo");
            assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
            if labels {
                for labels in [json!(["release"]), json!([{"name": "triage"}])] {
                    let mut item = plain.clone();
                    item["labels"] = labels;
                    assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
                }
            }
            if output == "remove_labels" {
                for labels in [
                    None,
                    Some(Value::Null),
                    Some(json!("triage")),
                    Some(json!([])),
                ] {
                    let mut item = plain.clone();
                    item.as_object_mut().unwrap().remove("labels");
                    if let Some(labels) = labels {
                        item["labels"] = labels;
                    }
                    assert!(!redirections(item.as_object().unwrap(), &policy).is_empty());
                }
                let limit = policy.safe_outputs.others.get_mut(output).unwrap();
                limit.allowed = Some(vec![]);
                assert!(!redirections(plain.as_object().unwrap(), &policy).is_empty());
                policy.safe_outputs.others.get_mut(output).unwrap().allowed =
                    Some(vec!["triage".to_owned()]);
            }
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::write(out.join(OUTPUTS_FILE), format!("{plain}\n")).unwrap();
            let collected = dir.path().join("collected.json");
            for count in [1, 2] {
                std::fs::write(
                    &collected,
                    json!({"items": vec![plain.clone(); count], "errors": []}).to_string(),
                )
                .unwrap();
                assert_eq!(
                    check_outputs(&out, &collected, &policy).unwrap().ok,
                    count == 1,
                    "{output}: {count}"
                );
            }
        }
    }
}
