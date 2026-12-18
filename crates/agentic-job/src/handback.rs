//! Producer-side convenience only: trusted capture and check still enforce policy.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};

use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::check::replacement::Replacement;
use crate::check::{self, OUTPUTS_FILE};
use crate::collect;
use crate::config;
use crate::exit::Exit;
use crate::files::ReadError;
use crate::policy::{MISSING_DATA, Policy};
use crate::redact;
use crate::run::brief;
use crate::run::clone::Checkout;
use crate::run::enter::Unconfined;
use crate::run::handback::{
    self as capture, AGENT_OUTCOME, AGENT_OUTPUTS, MAX_OUTCOME_BYTES, REPLACEMENT_PATH,
};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Preserve format-patch mails and test the complete series on its base
    Replace {
        #[arg(long)]
        base: String,
        /// Defaults to BASE..HEAD; include every commit to retain
        range: Option<String>,
    },
    /// Find secret-shaped strings in what the run would hand back: the
    /// change against BASE, and the files in `out/` under your home. Exits
    /// 1 only for a private key or a run token, which the run refuses;
    /// others are warnings
    Scan {
        /// The commit the change is made against: the one the run started from
        #[arg(long, default_value = "HEAD")]
        base: String,
    },
    /// Check what this run would hand back now, as the run checks it after
    /// the session: name each problem and how to fix it
    Check {
        /// Run as Claude Code's Stop hook, reading the hook's input on
        /// standard input: exit 2 with the problems on standard error, which
        /// sends the agent back to work, but only for a stop no Stop hook
        /// caused
        #[arg(long)]
        stop_hook: bool,
    },
    /// Print this run's rules for handing back, in full
    Guide,
}

impl Command {
    pub fn run(&self) -> Result<Exit> {
        match self {
            Self::Replace { base, range } => {
                let home = std::env::var_os("HOME").context("HOME is not set")?;
                let home = Path::new(&home);
                let output = home.join(REPLACEMENT_PATH);
                let repo = Path::new(".");
                let run = RunFile::read(home).ok();
                let bases = run.as_ref().and_then(|run| {
                    let root = git(repo, &["rev-parse", "--show-toplevel"]).ok()?;
                    let root = Path::new(std::str::from_utf8(&root).ok()?.trim_end_matches('\n'));
                    (root == run.checkout).then_some(())?;
                    capture::ReplacementBases::new(&Unconfined, &run.checkout, &run.policy)
                });
                replace(repo, base, range.as_deref(), &output, bases.as_ref())?;
                eprintln!("Validated replacement written to {}", output.display());
            }
            Self::Scan { base } => {
                let home = std::env::var_os("HOME").context("HOME is not set")?;
                let found = scan(Path::new("."), base, Path::new(&home))?;
                for finding in &found {
                    println!("{finding}");
                }
                let refused = found.iter().filter(|f| f.is_refused()).count();
                if refused > 0 {
                    eprintln!(
                        "{refused} private key(s) or run token(s): `run` refuses everything \
                         this run hands back while one is there. Remove each, or build it at \
                         run time from parts that do not match, then scan again."
                    );
                    return Ok(Exit::Failure);
                }
                if found.is_empty() {
                    eprintln!("No secret-shaped string in the change or in {}", OUT_DIR);
                } else {
                    eprintln!(
                        "{} secret-shaped string(s), kept and reported by line as warnings: \
                         make sure each is a fixture and no real credential.",
                        found.len()
                    );
                }
            }
            Self::Check { stop_hook } => {
                let home = std::env::var_os("HOME").context("HOME is not set")?;
                let home = Path::new(&home);
                if *stop_hook {
                    let exe = std::env::current_exe().context("finding this program's own path")?;
                    return Ok(self::stop_hook(home, &exe, std::io::stdin().lock()));
                }
                let report = validate(home, &RunFile::read(home)?)?;
                for note in &report.notes {
                    println!("note: {note}");
                }
                for problem in &report.problems {
                    println!("{problem}");
                }
                if !report.problems.is_empty() {
                    eprintln!(
                        "{} problem(s): the run refuses this hand-back, or loses part of it. \
                         Fix each, then run `agentic-job handback check` again.",
                        report.problems.len()
                    );
                    return Ok(Exit::Failure);
                }
                eprintln!("No problem found in what this run would hand back now.");
            }
            Self::Guide => {
                let home = std::env::var_os("HOME").context("HOME is not set")?;
                let home = Path::new(&home);
                let run = RunFile::read(home)?;
                print!(
                    "{}",
                    brief::guide(
                        &run.policy,
                        home,
                        &run.checkout,
                        run.secondary.as_ref().map(|tree| tree.checkout.as_path()),
                        &run.base,
                        run.review.is_some()
                    )
                );
                if let Some(bases) =
                    capture::ReplacementBases::new(&Unconfined, &run.checkout, &run.policy)
                {
                    print!("{}", bases.guidance());
                }
            }
        }
        Ok(Exit::Success)
    }
}

/// The exit status with which a Claude Code Stop hook keeps the agent
/// from stopping, its standard error what the agent is told.
const STOP_HOOK_BLOCK: u8 = 2;

/// The most of a Stop hook's input read: it quotes the agent's last
/// message.
const MAX_HOOK_INPUT_BYTES: u64 = 16 << 20;

/// What the agent sent back to work by the Stop hook is told after the
/// problems.
const STOP_HOOK_REASON: &str = "`agentic-job handback check` found the problems above in what \
                                this run would hand back. Fix each and run the check again \
                                until it exits 0; if you stop early, record why in your \
                                hand-back, as the brief says.";

/// `handback check --stop-hook`, the managed Stop hook of a Claude Code
/// run with `[session] goal`, its INPUT the hook's. It blocks a stop only
/// where Claude Code says no Stop hook caused the turn it ends
/// (`stop_hook_active`), so at most once a turn: the session's reminder,
/// not the hook, decides whether the run failed. An input it cannot read,
/// or a check that fails to run, lets the agent stop.
///
/// The check is EXE's `handback check` in HOME, with no environment but
/// HOME and the host's fixed PATH: the hook runs outside the session's
/// permission requests, in whatever environment Claude Code's settings
/// give it, and the check is to depend on none of that.
fn stop_hook(home: &Path, exe: &Path, input: impl std::io::Read) -> Exit {
    use std::io::Read;
    let mut bytes = Vec::new();
    if input
        .take(MAX_HOOK_INPUT_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
        || !first_stop(&bytes)
    {
        return Exit::Success;
    }
    // As the session sets no goal for a run that requires no output.
    if RunFile::read(home).is_ok_and(|run| !capture::requires_output(&run.policy)) {
        return Exit::Success;
    }
    let checked = Process::new(exe)
        .args(["handback", "check"])
        .env_clear()
        .env("HOME", home)
        .env("PATH", crate::sandbox::host::PATH_DIRS.join(":"))
        .current_dir(home)
        .stdin(Stdio::null())
        .output();
    let output = match checked {
        Ok(output) => output,
        Err(err) => {
            eprintln!(
                "agentic-job handback check: running {}: {err}",
                exe.display()
            );
            return Exit::Failure;
        }
    };
    let said = || {
        eprint!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    };
    match output.status.code() {
        Some(0) => Exit::Success,
        // Problems found: the agent is to fix them.
        Some(code) if code == i32::from(Exit::Failure.code()) => {
            said();
            eprintln!("{STOP_HOOK_REASON}");
            Exit::Command(STOP_HOOK_BLOCK)
        }
        _ => {
            said();
            Exit::Failure
        }
    }
}

/// Whether the Stop hook INPUT is of a stop that no Stop hook caused.
fn first_stop(input: &[u8]) -> bool {
    serde_json::from_slice::<Value>(input)
        .is_ok_and(|input| input.get("stop_hook_active") == Some(&Value::Bool(false)))
}

/// Where `run` tells `handback check` and `handback guide`, under the
/// agent's home, what they need of the run.
pub const RUN_FILE: &str = ".config/agentic-job/handback.json";

/// Far bigger than a run file: a policy is a few KiB.
const MAX_RUN_FILE_BYTES: u64 = 1 << 20;

/// What [`RUN_FILE`] holds. The agent may change it, and so mislead only
/// itself: `check` reads the policy the run's policy job printed, never
/// this copy.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunFile {
    #[serde(default)]
    host_isolation: config::Isolation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_isolation_source: Option<crate::run::isolation::Source>,
    #[serde(default)]
    public_base: crate::run::public_addresses::PublicAddresses,
    policy: Policy,
    checkout: PathBuf,
    /// The commit the change is against.
    base: String,
    run_id: String,
    commit: config::Commit,
    /// The clone of the policy's secondary pull request's repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secondary: Option<Tree>,
    /// Present for a review run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    review: Option<Review>,
}

/// What `handback` knows of a review run.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Review {
    /// The pull request its verdict comment is on; none for a draft
    /// classifier's review, whose verdict only the check job can check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
}

/// A clone, and the commit its change is against.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    checkout: PathBuf,
    base: String,
}

impl RunFile {
    /// The checkouts the run's agent works in, as `run` collects them.
    fn checkout(&self) -> Checkout {
        Checkout {
            dir: self.checkout.clone(),
            base_commit: self.base.clone(),
            secondary: self.secondary.as_ref().map(|tree| {
                Box::new(Checkout {
                    dir: tree.checkout.clone(),
                    base_commit: tree.base.clone(),
                    secondary: None,
                })
            }),
        }
    }

    fn read(home: &Path) -> Result<Self> {
        let path = home.join(RUN_FILE);
        let bytes = crate::files::read_regular(&path, MAX_RUN_FILE_BYTES).map_err(|err| {
            anyhow::anyhow!(
                "{} {err}: `agentic-job run` writes it for its agent, and only there do \
                 `handback check` and `handback guide` work",
                path.display()
            )
        })?;
        serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))
    }
}

/// The content of [`RUN_FILE`] for the run of POLICY that started its
/// agent in CHECKOUT. Its clone URLs, the secondary repository's
/// included, are no business of the agent's, and nothing of the check
/// reads them.
pub fn run_file(
    policy: &Policy,
    checkout: &Checkout,
    run_id: &str,
    commit: &config::Commit,
) -> Result<String> {
    run_file_with_public(policy, checkout, run_id, commit, &Default::default())
}

pub(crate) fn run_file_with_public(
    policy: &Policy,
    checkout: &Checkout,
    run_id: &str,
    commit: &config::Commit,
    public: &crate::run::public_addresses::PublicAddresses,
) -> Result<String> {
    run_file_with_isolation(policy, checkout, run_id, commit, public, None, None)
}

pub(crate) fn run_file_with_isolation(
    policy: &Policy,
    checkout: &Checkout,
    run_id: &str,
    commit: &config::Commit,
    public: &crate::run::public_addresses::PublicAddresses,
    isolation_source: Option<crate::run::isolation::Source>,
    review: Option<Review>,
) -> Result<String> {
    let mut policy = Policy {
        clone_url: String::new(),
        context: Vec::new(),
        ..policy.clone()
    };
    if let Some(secondary) = &mut policy.secondary_pull_request {
        secondary.clone_url = String::new();
    }
    let mut file = json!({
        "host_isolation": crate::run::isolation::mode(isolation_source),
        "public_base": public,
        "policy": policy,
        "checkout": checkout.dir,
        "base": checkout.base_commit,
        "run_id": run_id,
        "commit": commit,
    });
    if let Some(source) = isolation_source {
        file["host_isolation_source"] = json!(source);
    }
    if let Some(tree) = &checkout.secondary {
        file["secondary"] = json!({"checkout": tree.dir, "base": tree.base_commit});
    }
    if let Some(review) = review {
        file["review"] = json!(review);
    }
    let text = serde_json::to_string(&file)?;
    Ok(text + "\n")
}

/// Something in the hand-back the run would refuse or lose.
#[derive(Debug, PartialEq, Eq)]
struct Problem {
    /// The file, line or request it is in.
    at: String,
    what: String,
    fix: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}; {}", self.at, self.what, self.fix)
    }
}

#[derive(Debug, Default)]
struct Report {
    problems: Vec<Problem>,
    /// What is not a problem but changes what is handed back.
    notes: Vec<String>,
}

/// How to fix what `check` refuses, by a phrase of its reason (in
/// `check` and `check::patch`). A reason none of them names is pointed at
/// the guide.
const FIXES: &[(&str, &str)] = &[
    (
        "protected",
        "restore each as it was (`git checkout HEAD -- PATH`, or delete it if you added it), \
         and say in your report what you left out",
    ),
    (
        "files, over",
        "change fewer files: restore those the task does not need",
    ),
    (
        "mode change",
        "restore the file's mode (`chmod`): a file may be made executable (755) or not (644), \
         nothing else",
    ),
    (
        "special file",
        "make it a regular file, executable or not, or restore it",
    ),
    (
        "private key",
        "remove it, or build it at run time from parts that do not match",
    ),
    (
        "run token",
        "remove it, or build it at run time from parts that do not match",
    ),
    (
        "checkpoint",
        "write at most one checkpoint, exactly as `agentic-job handback guide` shows",
    ),
    (
        "which the policy does not allow",
        "remove that request: only the types the brief lists are allowed",
    ),
    (
        "outputs of type",
        "remove requests of that type to its limit",
    ),
    ("over max_outputs", "make fewer requests in all"),
    // The collector's words for the same.
    (
        "Unexpected output type",
        "remove that request: only the types the brief lists are allowed",
    ),
    (
        "Too many items of type",
        "remove requests of that type to its limit",
    ),
    (
        "Invalid JSON",
        "write each request as one JSON object, on a line of its own",
    ),
    (
        "Missing required 'type'",
        "write each request as one JSON object with a `type`",
    ),
];
const GUIDE_FIX: &str = "fix what it names: `agentic-job handback guide` gives the rule";
/// For any other refusal of the collector's: of a request's field.
const FIELDS_FIX: &str = "give the request the fields of its type that `agentic-job handback \
                          guide` lists, each of the kind it names";

/// How to fix REASON, which the collector gave if COLLECTOR.
fn fix_for(reason: &str, collector: bool) -> &'static str {
    let other = if collector { FIELDS_FIX } else { GUIDE_FIX };
    FIXES
        .iter()
        .find(|(phrase, _)| reason.contains(phrase))
        .map_or(other, |(_, fix)| fix)
}

/// What the run would refuse or lose of what the agent of RUN, whose
/// home is HOME, would hand back now. It is the run's own code: `run`'s
/// `collect`, on a copy of the checkout, since it commits there, then
/// gh-aw's collector as [`collect`](crate::collect) ports it, then
/// `check`'s `check_outputs`, then the scan of the final gate's patterns.
fn validate(home: &Path, run: &RunFile) -> Result<Report> {
    let mut report = Report::default();
    if run.host_isolation == config::Isolation::External {
        let source = run.host_isolation_source.unwrap_or_default();
        report.notes.push(format!(
            "host isolation is external: {}, not proved by agentic-job",
            source.description()
        ));
    }
    let mut base_shapes_checked = false;
    let policy = &run.policy;
    let outcome = home.join(AGENT_OUTCOME);
    let outcome_fix = "write one JSON object: `{\"summary\": \"...\", \"tests\": [...], \
                       \"stopped_early\": null}`";
    let outcome_problem = |what: String| Problem {
        at: outcome.display().to_string(),
        what,
        fix: outcome_fix.to_owned(),
    };
    // `collect` takes an unreadable report for none; the pull request is
    // then made from no summary, as partial work.
    match crate::files::read_regular(&outcome, MAX_OUTCOME_BYTES as u64) {
        Err(ReadError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            report
                .problems
                .push(outcome_problem("there is no report".to_owned()));
        }
        Err(err) => report.problems.push(outcome_problem(err.to_string())),
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(object)) => {
                if object
                    .get("summary")
                    .and_then(Value::as_str)
                    .is_none_or(|summary| summary.trim().is_empty())
                {
                    report.problems.push(outcome_problem(
                        "there is no `summary`, so what you hand back is taken for partial work"
                            .to_owned(),
                    ));
                }
            }
            _ => report
                .problems
                .push(outcome_problem("it is not one JSON object".to_owned())),
        },
    }

    let checkout = run.checkout();
    if capture::requires_output(policy)
        && let Some(why) = capture::output_missing(&Unconfined, home, &checkout, policy)
    {
        report.problems.push(Problem {
            at: "the hand-back".to_owned(),
            what: why,
            fix: "leave a change or a request, as the brief says".to_owned(),
        });
    }

    let scratch = tempfile::tempdir()?;
    let copy = copy_tree(&checkout, &scratch.path().join("checkout"), &mut report);
    let secondary = match checkout.secondary.as_deref() {
        Some(tree) => copy_tree(tree, &scratch.path().join("secondary"), &mut report)
            .map(|copy| Some(Box::new(copy))),
        None => Some(None),
    };
    if let (Some(copy), Some(secondary)) = (copy, secondary) {
        let copy = Checkout { secondary, ..copy };
        let (results, outputs) = (scratch.path().join("run"), scratch.path().join("outputs"));
        std::fs::create_dir(&results)?;
        let change = capture::collect_snapshot(
            &capture::Request {
                runner: &Unconfined,
                home,
                checkout: &copy,
                policy,
                commit: &run.commit,
                run_id: &run.run_id,
                harness: None,
                run_dir: &results,
                safe_outputs: &outputs,
            },
            &checkout,
        )?;
        if let Some(why) = change.requests_dropped {
            report.problems.push(Problem {
                at: home.join(AGENT_OUTPUTS).display().to_string(),
                what: why,
                fix: GUIDE_FIX.to_owned(),
            });
        }
        if let Some(why) = change.dropped {
            report.problems.push(Problem {
                at: "the change".to_owned(),
                what: why,
                fix: GUIDE_FIX.to_owned(),
            });
        }
        if let (Some(why), Some(tree)) = (change.secondary_dropped, &checkout.secondary) {
            report.problems.push(Problem {
                at: tree.dir.display().to_string(),
                what: why,
                fix: "propose it with a `create_pull_request` that names that repository as \
                          its `repo`, or restore it, as `agentic-job handback guide` says"
                    .to_owned(),
            });
        }
        // The second output, said where it goes, as the run's own is not:
        // the agent could take it for part of the run's own pull request.
        if let (Some(bytes), Some(tree), Some(target)) = (
            change.secondary_patch["bytes"].as_u64(),
            &checkout.secondary,
            &policy.secondary_pull_request,
        ) {
            report.notes.push(format!(
                "the change in {} ({bytes} bytes) is proposed to {} as a draft pull request of \
                 its own, on `{}`",
                tree.dir.display(),
                target.repo,
                target.base
            ));
        }
        if let Some(why) = change.memory_dropped {
            report.problems.push(Problem {
                at: format!("~/{}", capture::MEMORY_DIR),
                what: why,
                fix: "keep only plain text files there, within the policy's [memory] bounds"
                    .to_owned(),
            });
        }
        if let Some(why) = change.test_evidence_dropped {
            report.problems.push(Problem {
                at: format!("~/{}", capture::AGENT_EVIDENCE_DIR),
                what: why,
                fix: "report every planned attempt of the tests on the patched tree, each with \
                      its regular-file log, within the policy's [test_evidence] bounds"
                    .to_owned(),
            });
        }
        if outputs.is_dir() {
            let path = scratch.path().join("collected.json");
            let collected = collect::collect_dir(&outputs, policy)?;
            std::fs::write(&path, serde_json::to_string(&collected)?)?;
            report
                .notes
                .extend(redacted_links(&outputs.join(OUTPUTS_FILE), policy));
            report
                .problems
                .extend(over_handler_limits(&collected.items));
            // What the collector refused is reported below in its words.
            if let Some(target) = run.review.as_ref().and_then(|review| review.target)
                && collected.errors.is_empty()
            {
                report
                    .problems
                    .extend(review_refusal(&collected.items, target));
            }
            let verdict = check::check_run_outputs_with_public(
                &outputs,
                &path,
                policy,
                &run.run_id,
                &run.public_base,
            )?;
            base_shapes_checked = verdict.ok && verdict.patch.is_some();
            if let Some(patch) = &verdict.patch
                && patch.commit_files.is_some()
                && let Some(bases) =
                    capture::ReplacementBases::new(&Unconfined, &checkout.dir, policy)
                && let Some(warning) = bases.warning(&patch.base_commit)
            {
                report.notes.push(format!("warning: {warning}"));
            }
            report.notes.extend(
                verdict
                    .warnings
                    .iter()
                    .filter(|warning| warning.contains("base already contains this; allowed"))
                    .cloned(),
            );
            report
                .problems
                .extend(verdict.errors.iter().map(|error| Problem {
                    at: "check".to_owned(),
                    what: error.clone(),
                    fix: fix_for(error, collected.errors.contains(error)).to_owned(),
                }));
            if let Some(checkpoint) = verdict.checkpoint {
                report.notes.push(format!(
                    "the change is handed back as a draft to be continued, at a checkpoint \
                         ({}): when the work is done, set `complete` to true in {}'s checkpoint, \
                         and leave none in your request",
                    checkpoint.reason,
                    outcome.display()
                ));
            }
        }
    }

    let mut found = scan_change(&run.checkout, &run.base)?;
    // The exact captured patch was checked above, including authenticated base
    // allowances. The advisory diff scan has no evidence and would otherwise
    // contradict that verdict. Output JSON still receives its ordinary scan.
    if base_shapes_checked {
        found.retain(|finding| finding.pattern != redact::PRIVATE_KEY);
    }
    scan_out(home, &run.checkout, &run.base, &mut found)?;
    if let Some(tree) = &checkout.secondary {
        // Located by the clone as well: a path alone could be either's.
        found.extend(
            scan_change(&tree.dir, &tree.base_commit)?
                .into_iter()
                .map(|finding| Finding {
                    location: format!("{}: {}", tree.dir.display(), finding.location),
                    ..finding
                }),
        );
    }
    for finding in found {
        if let Some(what) = finding.refused() {
            report.problems.push(Problem {
                at: finding.location,
                what: what.to_owned(),
                fix: fix_for(what, false).to_owned(),
            });
        } else {
            report.notes.push(format!(
                "{finding}: a secret-shaped string, kept and reported as a warning; make sure \
                 it is a fixture and no real credential"
            ));
        }
    }
    Ok(report)
}

/// A copy of TREE at TO that `collect` can commit in ([`snapshot`]), or
/// none, with the problems that stop one or that `check` would refuse in
/// REPORT.
fn copy_tree(tree: &Checkout, to: &Path, report: &mut Report) -> Option<Checkout> {
    match snapshot(&tree.dir, to) {
        Err(err) => {
            report.problems.push(Problem {
                at: tree.dir.display().to_string(),
                what: format!("{err:#}"),
                fix: "fix what it names: the check copies the checkout under $TMPDIR".to_owned(),
            });
            None
        }
        Ok(nested) => {
            for path in nested {
                report.problems.push(Problem {
                    at: path,
                    what: "a nested repository, which the run stages as a submodule and \
                           `check` refuses with the whole change"
                        .to_owned(),
                    fix: "delete it, or move it out of the checkout".to_owned(),
                });
            }
            Some(Checkout {
                dir: to.to_owned(),
                base_commit: tree.base_commit.clone(),
                secondary: None,
            })
        }
    }
}

/// A note for each request in REQUESTS, the `outputs.jsonl` `run` hands
/// back, with links the collector will redact under POLICY: the reader
/// sees the host and not the link, so the agent can say what it cites
/// another way. Read from the requests as written: the collector's result
/// has the links redacted already.
fn redacted_links(requests: &Path, policy: &Policy) -> Vec<String> {
    let text = std::fs::read_to_string(requests).unwrap_or_default();
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(Value::is_object)
        .enumerate()
        .filter_map(|(number, item)| {
            let hosts = check::links::redacted_hosts(&item, policy);
            (!hosts.is_empty()).then(|| {
                format!(
                    "{AGENT_OUTPUTS}, request {} ({}): its links to {} are posted as \
                     `text (host/redacted)`, without the link: only https links to a public \
                     domain are kept outside code; link with https, or name each such source \
                     in words a reader can find it by",
                    number + 1,
                    item.get("type").and_then(Value::as_str).unwrap_or("?"),
                    hosts.join(", ")
                )
            })
        })
        .collect()
}

/// What `review verdict` refuses in the check job of a review's requests
/// ITEMS, the collector's, on pull request TARGET: the same function. Its
/// `add_labels` rule and a draft classifier's budget need values only the
/// check job has, the caller's label bound and the classifier's pull
/// request, so `add_labels` is left to it, and `run` is given no target
/// for a draft classifier's review.
fn review_refusal(items: &[serde_json::Map<String, Value>], target: u64) -> Option<Problem> {
    let items: Vec<_> = items
        .iter()
        .filter(|item| item.get("type").and_then(Value::as_str) != Some("add_labels"))
        .collect();
    let refused = crate::review::verdict::check_scoped(
        &json!({ "items": items }),
        &target.to_string(),
        None,
        "",
        &Value::Null,
    )
    .err()?;
    Some(Problem {
        at: AGENT_OUTPUTS.to_owned(),
        what: refused.to_string(),
        fix: "write one verdict comment, with only the fields `agentic-job handback guide` \
              lists, or a noop"
            .to_owned(),
    })
}

/// A problem for each request ITEMS, the collector's, holds that gh-aw's
/// handler would refuse at apply, after the session, over a limit of
/// its own ([`check::handler_limits`]), or that would be applied saying
/// nothing ([`unexplained_missing_data`]).
fn over_handler_limits(items: &[serde_json::Map<String, Value>]) -> Vec<Problem> {
    items
        .iter()
        .enumerate()
        .flat_map(|(number, item)| {
            let at = format!(
                "{AGENT_OUTPUTS}, request {} ({})",
                number + 1,
                item.get("type").and_then(Value::as_str).unwrap_or("?")
            );
            let limits = check::handler_limits::refusals(item)
                .into_iter()
                .map(|what| Problem {
                    at: at.clone(),
                    what,
                    fix: "change the request to hold within the limit: apply refuses it whole, \
                          when it can no longer be changed"
                        .to_owned(),
                });
            let unexplained = unexplained_missing_data(item).map(|what| Problem {
                at: at.clone(),
                what,
                fix: format!(
                    "say in `reason` what is missing and why it blocks the task, and name it \
                     in `data_type`; {MISSING_DATA} takes only `data_type`, `reason`, \
                     `context` and `alternatives`"
                ),
            });
            limits.chain(unexplained).collect::<Vec<_>>()
        })
        .collect()
}

/// Why ITEM is a `missing_data` that nobody can act on: one with no
/// `reason`. gh-aw's collector takes it, as none of its fields is
/// required, and the status comment then cannot say why ("none given"),
/// so the item stalls until someone reads the session. Such runs wrote
/// `title` and `body`, which are not its fields and are not quoted (#1102).
/// Refused in the session only, where the agent can still say why:
/// `check` would refuse the whole hand-back with it, a change included.
fn unexplained_missing_data(item: &serde_json::Map<String, Value>) -> Option<String> {
    let reason = item.get("reason").and_then(Value::as_str);
    (item.get("type").and_then(Value::as_str) == Some(MISSING_DATA)
        && reason.is_none_or(|reason| reason.trim().is_empty()))
    .then(|| {
        format!(
            "a {MISSING_DATA} with no `reason`, so the status comment cannot say what was \
             missing or why it blocks the task"
        )
    })
}

/// A repository at TO that `collect` can commit in as it does in the
/// checkout REPO, which is left as it is: REPO's HEAD, REPO's index, and
/// a working tree of what `git add --all` would stage in REPO, files that
/// are not in its index as well. Its objects are REPO's, by reference;
/// those `git add` writes are what `run` writes there too. It returns the
/// nested repositories that `git add --all` stages as new submodules,
/// which `check` refuses: the copy holds an empty directory for each, so
/// `collect` there would not see them.
fn snapshot(repo: &Path, to: &Path) -> Result<Vec<String>> {
    let scratch = tempfile::tempdir()?;
    let index = copy_index(repo, &scratch.path().join("index"))?;
    let indexed = git_with_index(repo, &index, &["write-tree"])
        .context("writing the index as a tree: are there unresolved conflicts?")?;
    git_with_index(repo, &index, &["add", "--all"])?;
    let staged = git_with_index(repo, &index, &["write-tree"])?;
    let gitlinks = |tree: &[u8]| -> Result<Vec<String>> {
        let tree = String::from_utf8_lossy(tree).trim().to_owned();
        let list = git(repo, &["ls-tree", "-r", "-z", &tree])?;
        Ok(list
            .split(|&b| b == 0)
            .filter_map(|entry| {
                let (meta, path) = std::str::from_utf8(entry).ok()?.split_once('\t')?;
                meta.starts_with("160000 ").then(|| path.to_owned())
            })
            .collect())
    };
    let known = gitlinks(&indexed)?;
    let nested: Vec<String> = gitlinks(&staged)?
        .into_iter()
        .filter(|path| !known.contains(path))
        .collect();
    let head = git(repo, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let objects = git(repo, &["rev-parse", "--git-path", "objects"])?;
    let objects = repo.join(String::from_utf8(objects)?.trim());
    let objects = objects
        .canonicalize()
        .with_context(|| format!("finding {}", objects.display()))?;

    std::fs::create_dir(to)?;
    git(to, &["init", "--quiet"])?;
    let alternates = format!("{}\n", objects.display());
    std::fs::write(to.join(".git/objects/info/alternates"), alternates)?;
    git(to, &["update-ref", "HEAD", String::from_utf8(head)?.trim()])?;
    let tree = scratch.path().join("tree");
    git_with_index(to, &tree, &["read-tree", String::from_utf8(staged)?.trim()])?;
    git_with_index(to, &tree, &["checkout-index", "--all"])?;
    git(to, &["read-tree", String::from_utf8(indexed)?.trim()])?;
    Ok(nested)
}

/// A copy at TO of the index of the checkout REPO, so that REPO's own
/// stays as it is.
fn copy_index(repo: &Path, to: &Path) -> Result<PathBuf> {
    let own = String::from_utf8(git(repo, &["rev-parse", "--git-path", "index"])?)?;
    match std::fs::copy(repo.join(own.trim()), to) {
        Ok(_) => {}
        // No index yet: `git add` starts an empty one.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("copying the index"),
    }
    Ok(to.to_owned())
}

fn git_with_index(repo: &Path, index: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = git_command(repo)
        .env("GIT_INDEX_FILE", index)
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

/// Where under the agent's home `run` takes its requests and report from.
const OUT_DIR: &str = "out";

/// Bigger than any file `run` takes from `out/`; one this big is refused
/// there anyway.
const MAX_SCANNED_BYTES: u64 = 64 << 20;

/// A secret-shaped string, by where it is and the pattern it matches;
/// never by the string, which may be real.
#[derive(Debug, PartialEq, Eq)]
struct Finding {
    location: String,
    pattern: &'static str,
    /// On a line the change removes or quotes as context: one the base
    /// commit holds, made before this run's token was.
    from_base: bool,
}

impl Finding {
    /// What `run` refuses, if it is that: a private key cannot be a
    /// harmless fixture. A run token can be one, but the final gate
    /// refuses this session's own by value as a real leak, and the agent
    /// cannot tell its own from another by shape, so a new one is refused
    /// here; one the base holds already cannot be this run's. Any other
    /// shape is a warning (see [`redact`]).
    fn refused(&self) -> Option<&'static str> {
        match self.pattern {
            redact::PRIVATE_KEY => Some("a private key"),
            redact::RUN_TOKEN if !self.from_base => Some("a run token"),
            _ => None,
        }
    }

    fn is_refused(&self) -> bool {
        self.refused().is_some()
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: matches `{}`", self.location, self.pattern)
    }
}

/// The secret-shaped strings in the change of the checkout REPO against
/// BASE and in HOME's `out/`, while the session can still fix them: the
/// private keys and run tokens `run`'s final gate refuses (found only
/// then, a refusal cost runs all their work, #720) and the shapes it
/// reports as warnings. Not the gate itself, which knows the run's own
/// secrets by value, not shape, and scans
/// the patch as it is made; a line at a time, which finds what the gate
/// finds, since no pattern but a private key's spans lines and that one
/// also matches its first line alone.
fn scan(repo: &Path, base: &str, home: &Path) -> Result<Vec<Finding>> {
    let mut found = scan_change(repo, base)?;
    scan_out(home, repo, base, &mut found)?;
    Ok(found)
}

/// The findings of the change in the checkout REPO against BASE, as `run`
/// stages it.
fn scan_change(repo: &Path, base: &str) -> Result<Vec<Finding>> {
    let base = String::from_utf8(git(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
    )?)?;
    let scratch = tempfile::tempdir()?;
    let index = copy_index(repo, &scratch.path().join("index"))?;
    let with_index = |args: &[&str]| git_with_index(repo, &index, args);
    // As `run` stages it; the patch holds the same lines, context included.
    with_index(&["add", "--all"])?;
    let diff = with_index(&[
        "diff",
        "--cached",
        "--no-renames",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        base.trim(),
        "--",
    ])?;
    Ok(diff_findings(&diff))
}

/// The findings in HOME's `out/`, added to FOUND; a replacement's against
/// the checkout REPO, which BASE the run started from is in.
fn scan_out(home: &Path, repo: &Path, base: &str, found: &mut Vec<Finding>) -> Result<()> {
    // Whatever `run` reads from there: the requests, the report (a
    // summary can become a request and its first line the commit's
    // subject) and a replacement series.
    let names = [AGENT_OUTPUTS, AGENT_OUTCOME, REPLACEMENT_PATH];
    for name in names {
        let path = home.join(name);
        let content = match crate::files::read_regular(&path, MAX_SCANNED_BYTES) {
            Ok(content) => content,
            Err(ReadError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => bail!("{} {err}", path.display()),
        };
        if name == REPLACEMENT_PATH
            && let Ok(series) = serde_json::from_slice::<Replacement>(&content)
        {
            let tokens = base_run_tokens(repo, &[base, &series.base_commit]);
            found.extend(series_findings(&path, &series, &tokens)?);
            continue;
        }
        for (number, line) in content.split(|&b| b == b'\n').enumerate() {
            let mut patterns = redact::secret_shapes(line);
            // `run` decodes and writes again what it takes from JSON, so
            // an escape (`\u0067hp_`) is a match by then.
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) {
                for pattern in redact::secret_shapes(value.to_string().as_bytes()) {
                    if !patterns.contains(&pattern) {
                        patterns.push(pattern);
                    }
                }
            }
            for pattern in patterns {
                found.push(Finding {
                    location: format!("{}:{}", path.display(), number + 1),
                    pattern,
                    from_base: false,
                });
            }
        }
    }
    Ok(())
}

/// The run tokens' shapes the commits REVS of the checkout REPO hold. The
/// run's base predates its token; a series' `base_commit` is the agent's
/// to name, so this is advice to the agent, and `run`'s gate still refuses
/// this run's token by value. A revision that does not resolve holds none.
fn base_run_tokens(repo: &Path, revs: &[&str]) -> BTreeSet<Vec<u8>> {
    let mut tokens = BTreeSet::new();
    for rev in revs {
        let Ok(commit) = git(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &format!("{rev}^{{commit}}"),
            ],
        ) else {
            continue;
        };
        let commit = String::from_utf8_lossy(&commit).trim().to_owned();
        // Exit 1, no match, holds none as well.
        let Ok(output) = git_command(repo)
            .args([
                "grep",
                "-h",
                "-o",
                "-I",
                "-E",
                redact::RUN_TOKEN,
                &commit,
                "--",
            ])
            .output()
        else {
            continue;
        };
        if output.status.success() {
            tokens.extend(
                output
                    .stdout
                    .split(|&b| b == b'\n')
                    .filter(|token| !token.is_empty())
                    .map(<[u8]>::to_vec),
            );
        }
    }
    tokens
}

/// The findings in SERIES, the replacement at PATH, mail by mail as the
/// change's. The mails are the agent's text, not a diff git made: a line
/// one removes or quotes as context counts as the base's only where each
/// run token's shape on it is one of TOKENS, what the base holds
/// ([`base_run_tokens`]). So a rebase that deletes a fixture of the base
/// is not refused for it (#3017), and a line an earlier mail added, or
/// one no commit has, still is. Its message, up to the diff where
/// `git am` starts reading one, is the agent's.
fn series_findings(
    path: &Path,
    series: &Replacement,
    tokens: &BTreeSet<Vec<u8>>,
) -> Result<Vec<Finding>> {
    let run_token = regex::bytes::Regex::new(redact::RUN_TOKEN)?;
    let base_holds = |line: &[u8]| {
        run_token
            .find_iter(line)
            .all(|token| tokens.contains(token.as_bytes()))
    };
    let mut found: Vec<Finding> = redact::secret_shapes(series.base_commit.as_bytes())
        .into_iter()
        .map(|pattern| Finding {
            location: format!("{}: its base_commit", path.display()),
            pattern,
            from_base: false,
        })
        .collect();
    for (index, mail) in series.commits.iter().enumerate() {
        let at = |location: &str| format!("{} commit {}: {location}", path.display(), index + 1);
        let (message, diff) = match mail.find("\ndiff --git ") {
            Some(start) => mail.split_at(start + 1),
            None => (mail.as_str(), ""),
        };
        for (number, line) in message.split('\n').enumerate() {
            for pattern in redact::secret_shapes(line.as_bytes()) {
                found.push(Finding {
                    location: at(&format!("line {} of its message", number + 1)),
                    pattern,
                    from_base: false,
                });
            }
        }
        found.extend(
            diff_findings_with(diff.as_bytes(), &base_holds)
                .into_iter()
                .map(|finding| Finding {
                    location: at(&finding.location),
                    ..finding
                }),
        );
    }
    Ok(found)
}

/// PATH as a location, unless it is itself what may not be shown.
fn shown(path: &[u8]) -> String {
    if redact::secret_shapes(path).is_empty() {
        String::from_utf8_lossy(path).into_owned()
    } else {
        "a file whose name is secret-shaped".to_owned()
    }
}

/// The secret-shaped strings in DIFF, `git diff` output, each by the file
/// and line it is on: the new file's for an added line and for an
/// unchanged one the patch quotes as context, the old file's for one it
/// removes, since the patch holds all three.
fn diff_findings(diff: &[u8]) -> Vec<Finding> {
    // Git made it from the base: what it removes or quotes is the base's.
    diff_findings_with(diff, &|_| true)
}

/// As [`diff_findings`], with a line DIFF removes or quotes as context
/// counted as the base's only where BASE_HOLDS it.
fn diff_findings_with(diff: &[u8], base_holds: &dyn Fn(&[u8]) -> bool) -> Vec<Finding> {
    let mut found = Vec::new();
    let (mut old_path, mut new_path) = (String::new(), String::new());
    let (mut old, mut new) = (0_usize, 0_usize);
    let mut in_hunk = false;
    for line in diff.split(|&b| b == b'\n') {
        let location = if line.starts_with(b"diff --git ") {
            in_hunk = false;
            // The names are on the lines after; this one may hold the match.
            "a file name in the diff (`git diff --name-only` lists them)".to_owned()
        } else if let Some(hunk) = line.strip_prefix(b"@@ ") {
            // `@@ -OLD[,COUNT] +NEW[,COUNT] @@ CONTEXT`
            let hunk = String::from_utf8_lossy(hunk);
            let start = |sign: char| {
                hunk.split(' ')
                    .find_map(|part| part.strip_prefix(sign))
                    .and_then(|range| range.split(',').next())
                    .and_then(|start| start.parse::<usize>().ok())
                    .unwrap_or(0)
            };
            (old, new) = (start('-'), start('+'));
            in_hunk = true;
            format!("{new_path} (a hunk header)")
        } else if in_hunk {
            match line.first() {
                Some(b'+') => {
                    new += 1;
                    format!("{new_path}:{}", new - 1)
                }
                Some(b'-') => {
                    old += 1;
                    format!("{old_path}:{} (a line the change removes)", old - 1)
                }
                Some(b' ') => {
                    (old, new) = (old + 1, new + 1);
                    format!(
                        "{new_path}:{} (an unchanged line quoted as context)",
                        new - 1
                    )
                }
                _ => format!("{new_path} (a diff line)"),
            }
        } else {
            if let Some(path) = line.strip_prefix(b"--- ") {
                old_path = shown(path.strip_prefix(b"a/").unwrap_or(path));
            } else if let Some(path) = line.strip_prefix(b"+++ ") {
                new_path = shown(path.strip_prefix(b"b/").unwrap_or(path));
            }
            format!("{new_path} (a diff header)")
        };
        let from_base =
            in_hunk && matches!(line.first(), Some(b'-' | b' ')) && base_holds(&line[1..]);
        for pattern in redact::secret_shapes(line) {
            found.push(Finding {
                location: location.clone(),
                pattern,
                from_base,
            });
        }
    }
    found
}

fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = git_command(repo).args(args).output()?;
    ensure!(
        output.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn git_command(repo: &Path) -> Process {
    let mut command = Process::new("git");
    // Repository-selection overrides can make `-C scratch` operate on the
    // producer's checkout instead. Never carry Git's ambient overrides into
    // either side of this local validation.
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_") {
            command.env_remove(key);
        }
    }
    command.arg("-C").arg(repo);
    // As the run's own capture: `handback check` also runs as the Stop
    // hook, which no permission request precedes.
    for setting in capture::GIT_SETTINGS {
        command.args(["-c", setting]);
    }
    command
}

fn replace(
    repo: &Path,
    base: &str,
    range: Option<&str>,
    output: &Path,
    bases: Option<&capture::ReplacementBases<'_>>,
) -> Result<()> {
    let base = String::from_utf8(git(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
    )?)?;
    let base = base.trim();
    if let Some(warning) = bases.and_then(|bases| bases.warning(base)) {
        eprintln!("warning: {warning}");
    }
    let default_range = format!("{base}..HEAD");
    let range = range.unwrap_or(&default_range);
    ensure!(!range.starts_with('-'), "range must not be an option");
    let ids = String::from_utf8(git(
        repo,
        &["rev-list", "--reverse", "--topo-order", range, "--"],
    )?)?;
    let ids: Vec<_> = ids.lines().collect();
    ensure!(
        !ids.is_empty() && ids.len() <= 50,
        "replacement requires 1..=50 commits"
    );
    let scratch = tempfile::tempdir()?;
    git(scratch.path(), &["init", "--quiet"])?;
    // An independent repository avoids worktree registration and leaves the
    // producer's index, HEAD and in-progress operations untouched on failure.
    let source = String::from_utf8(git(repo, &["rev-parse", "--absolute-git-dir"])?)?;
    git(
        scratch.path(),
        &["fetch", "--quiet", "--", source.trim(), base],
    )?;
    git(scratch.path(), &["checkout", "--quiet", "--detach", base])?;
    let mut commits = Vec::new();
    for id in ids {
        let defaults = crate::run::handback::FORMAT_PATCH;
        let mut args = defaults[..defaults.len() - 1].to_vec();
        args.extend([id, "--"]);
        let mail = git(repo, &args)?;
        ensure!(
            !mail.is_empty(),
            "commit {id} has no patch (empty or merge commit)"
        );
        let mut child = git_command(scratch.path())
            .args([
                "-c",
                "user.name=Handback",
                "-c",
                "user.email=handback@localhost",
                "-c",
                "core.hooksPath=/dev/null",
                "am",
                // As apply replays it: CRLF content is the commit's own.
                "--keep-cr",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        use std::io::Write;
        child
            .stdin
            .take()
            .context("git am stdin")?
            .write_all(&mail)?;
        let applied = child.wait_with_output()?;
        ensure!(
            applied.status.success(),
            "commit {id} does not apply on the replacement base: {}",
            String::from_utf8_lossy(&applied.stderr)
        );
        commits.push(String::from_utf8(mail).context("replacement mail must be UTF-8")?);
    }
    ensure!(
        git(scratch.path(), &["rev-parse", "HEAD^{tree}"])?
            == git(repo, &["rev-parse", "HEAD^{tree}"])?,
        "replacement final tree differs from the intended HEAD tree; include the complete series"
    );
    let bytes = serde_json::to_vec(&Replacement {
        base_commit: base.into(),
        commits,
    })?;
    let parent = output.parent().context("output has no parent")?;
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    file.write_all(&bytes)?;
    file.persist(output).context("writing replacement.json")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Kind;

    fn sh(dir: &Path, script: &str) -> String {
        let out = Process::new("sh")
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

    /// An agent's home with its checkout, and the run file `run` leaves.
    fn home(outputs: Value) -> (tempfile::TempDir, RunFile) {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("work/r");
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::create_dir(dir.path().join("out")).unwrap();
        sh(
            &checkout,
            "git init -q -b main . && echo one > a.txt && git add . && \
             git -c user.name=t -c user.email=t@example.invalid commit -q -m Base",
        );
        let base = sh(&checkout, "git rev-parse HEAD").trim().to_owned();
        let policy = Policy {
            external: None,
            continuation: None,
            stack_base: None,
            advisory: None,
            context: Vec::new(),
            repo: "o/r".into(),
            clone_url: "https://example.invalid/o/r".into(),
            base: "main".into(),
            kind: Kind::Branch,
            max_outputs: 3,
            max_patch_bytes: Some(1 << 20),
            safe_outputs: serde_json::from_value(outputs).unwrap(),
            commit_author: None,
            push_repo: None,
            private: false,
            allowed_domains: crate::policy::link_domains().to_vec(),
            allow_http: Vec::new(),
            memory: None,
            test_evidence: None,
            forge: Default::default(),
            contract: crate::policy::CONTRACT,
            secondary_pull_request: None,
            native_handlers: Vec::new(),
            provenance_footer: None,
        };
        let run = RunFile {
            host_isolation: config::Isolation::Managed,
            host_isolation_source: None,
            public_base: Default::default(),
            policy,
            checkout,
            base,
            run_id: "7".into(),
            review: None,
            commit: config::Commit::default(),
            secondary: None,
        };
        (dir, run)
    }

    /// The Stop hook sends the agent back once a turn while the check
    /// finds problems, never where it cannot tell, and runs the check in
    /// an environment of its own.
    #[test]
    fn the_stop_hook_blocks_only_a_first_stop_with_problems() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        // Stands in for `agentic-job`: exits with the status in `status`,
        // having noted its arguments and environment.
        let exe = home.join("check");
        std::fs::write(
            &exe,
            "#!/bin/sh\necho \"$@\" > args\nenv > env\necho a problem\nexit \"$(cat status)\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let first = br#"{"hook_event_name": "Stop", "stop_hook_active": false}"#;
        let again = br#"{"hook_event_name": "Stop", "stop_hook_active": true}"#;
        for (input, status, exit) in [
            (&first[..], "1", Exit::Command(STOP_HOOK_BLOCK)),
            (&first[..], "0", Exit::Success),
            // The check could not run: the agent may stop.
            (&first[..], "2", Exit::Failure),
            (&again[..], "1", Exit::Success),
            (&br#"{"hook_event_name": "Stop"}"#[..], "1", Exit::Success),
            (&b"not json"[..], "1", Exit::Success),
            (&b""[..], "1", Exit::Success),
        ] {
            std::fs::write(home.join("status"), status).unwrap();
            assert_eq!(
                stop_hook(home, &exe, input),
                exit,
                "{} {status}",
                String::from_utf8_lossy(input)
            );
        }
        assert_eq!(
            std::fs::read_to_string(home.join("args")).unwrap(),
            "handback check\n"
        );
        let env = std::fs::read_to_string(home.join("env")).unwrap();
        let names: BTreeSet<&str> = env
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, _)| k)
            .collect();
        assert!(names.contains("HOME") && names.contains("PATH"), "{env}");
        // What sh adds of its own, and nothing else.
        assert!(
            names
                .iter()
                .all(|name| ["HOME", "PATH", "PWD", "SHLVL", "_", "OLDPWD"].contains(name)),
            "{env}"
        );
        assert!(env.contains("PATH=/usr/local/bin:/usr/bin:/bin\n"), "{env}");
        // No program to run the check with.
        assert_eq!(
            stop_hook(home, &home.join("missing"), &first[..]),
            Exit::Failure
        );
        // A run that allows no output is not held to one.
        let (_checkout, run) = self::home(json!({}));
        let file = home.join(RUN_FILE);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, serde_json::to_vec(&run).unwrap()).unwrap();
        std::fs::write(home.join("status"), "1").unwrap();
        assert_eq!(stop_hook(home, &exe, &first[..]), Exit::Success);
    }

    #[test]
    fn advisory_handback_accepts_comment_and_noop() {
        let (dir, mut run) = home(json!({"add_comment":{"max":1}, "noop":{"max":1}}));
        run.policy.kind = Kind::Analysis;
        run.policy.max_outputs = 1;
        run.policy.native_handlers = vec!["add_comment".into()];
        run.policy.advisory = Some(safe_outputs::advisory::Advisory {
            repo: run.policy.repo.clone(),
            pull: 7,
            base: run.policy.base.clone(),
            head: run.base.clone(),
        });
        run.policy.validate().unwrap();
        std::fs::write(
            dir.path().join(AGENT_OUTCOME),
            r#"{"summary":"Done.","tests":[],"stopped_early":null}"#,
        )
        .unwrap();
        for request in [
            json!({"type":"add_comment","repo":"o/r","item_number":7,"body":"Useful prose."}),
            json!({"type":"noop","message":"Nothing useful."}),
        ] {
            std::fs::write(dir.path().join(AGENT_OUTPUTS), request.to_string()).unwrap();
            let report = validate(dir.path(), &run).unwrap();
            assert!(report.problems.is_empty(), "{:?}", report.problems);
        }
    }

    /// A fix run admitted by `own_author` hears from `handback check` what
    /// the trusted check, given its pull request, says of its comment.
    #[test]
    fn replacement_handback_warns_about_an_old_target_tip_without_changing_it() {
        let (dir, mut run) = home(pull_requests());
        let repo = &run.checkout;
        let divergence = run.base.clone();
        let commit = |name: &str| {
            sh(
                repo,
                &format!(
                    "touch {name} && git add {name} && git -c user.name=Test -c user.email=test@example.com commit -qm {name}"
                ),
            );
            sh(repo, "git rev-parse HEAD").trim().to_owned()
        };
        let intermediate = commit("old-target");
        let pinned = commit("new-target");
        sh(repo, &format!("git checkout -q --detach {divergence}"));
        let head = commit("pr-change");
        run.base.clone_from(&head);
        run.policy.safe_outputs = serde_json::from_value(json!({
            "push_to_pull_request_branch": {
                "max": 1, "target": "7", "head": head, "author": "example-bot",
                "replacement_base": pinned, "replacement_max_commits": 2,
                "protected_files": [], "protect_top_level_dot_folders": true,
                "protected_files_policy": "blocked", "max_patch_size": 65536,
            },
        }))
        .unwrap();
        run.policy.validate().unwrap();
        let output = dir.path().join(REPLACEMENT_PATH);
        let guidance = capture::ReplacementBases::new(&Unconfined, repo, &run.policy);
        replace(repo, &divergence, None, &output, guidance.as_ref()).unwrap();
        let valid = std::fs::read(&output).unwrap();
        // The wrong replay cannot match HEAD, and never replaces a valid artifact.
        assert!(replace(repo, &intermediate, None, &output, guidance.as_ref()).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), valid);
        std::fs::write(dir.path().join(AGENT_OUTCOME), r#"{"summary":"Done."}"#).unwrap();
        std::fs::write(
            dir.path().join(AGENT_OUTPUTS),
            r#"{"type":"push_to_pull_request_branch","message":"Rewrite the PR"}"#,
        )
        .unwrap();
        let mut series: Replacement = serde_json::from_slice(&valid).unwrap();
        series.base_commit.clone_from(&intermediate);
        std::fs::write(&output, serde_json::to_vec(&series).unwrap()).unwrap();
        let report = validate(dir.path(), &run).unwrap();
        assert!(report.problems.is_empty());
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("warning: replacement base")
                    && note.contains(&intermediate)
                    && note.contains(&divergence)
                    && note.contains(&pinned)),
            "{:?}",
            report.notes
        );
        assert_eq!(
            std::fs::read(&output).unwrap(),
            serde_json::to_vec(&series).unwrap()
        );
    }

    #[test]
    fn own_author_handback_accepts_its_comment_with_the_push() {
        let (dir, mut run) = home(json!({"add_comment": {"max": 1}, "noop": {"max": 1}}));
        run.policy.safe_outputs = serde_json::from_value(json!({
            "add_comment": {"max": 1},
            "noop": {"max": 1},
            "push_to_pull_request_branch": {
                "max": 1, "target": "7", "head": run.base, "author": "example-bot",
                "protected_files": [], "protect_top_level_dot_folders": true,
                "protected_files_policy": "blocked", "max_patch_size": 65536,
                "max_patch_files": 10,
            },
        }))
        .unwrap();
        run.policy.validate().unwrap();
        std::fs::write(run.checkout.join("a.txt"), "two\n").unwrap();
        std::fs::write(
            dir.path().join(AGENT_OUTCOME),
            r#"{"summary":"Done.","tests":[],"stopped_early":null}"#,
        )
        .unwrap();
        let push = json!({"type": "push_to_pull_request_branch", "message": "Fix a"});
        let comment = json!({"type": "add_comment", "body": "The finding does not apply."});
        let routed = "an add_comment in a run admitted for its own_author's pull request, where \
                      native_handlers does not route both add_comment and \
                      push_to_pull_request_branch to agentic-job publish";
        let native = ["add_comment", "push_to_pull_request_branch"].map(str::to_owned);
        for (requests, routes, want) in [
            ([&push, &comment], &native[..], None),
            ([&comment, &push], &native[..], None),
            ([&push, &comment], &[][..], Some(routed)),
        ] {
            run.policy.native_handlers = routes.to_vec();
            let lines = requests.map(Value::to_string).join("\n");
            std::fs::write(dir.path().join(AGENT_OUTPUTS), lines).unwrap();
            let problems: Vec<String> = validate(dir.path(), &run)
                .unwrap()
                .problems
                .into_iter()
                .map(|problem| problem.what)
                .collect();
            match want {
                None => assert_eq!(problems, Vec::<String>::new()),
                Some(want) => assert_eq!(problems, [want], "{requests:?}"),
            }
        }
    }

    fn pull_requests() -> Value {
        json!({
            "create_pull_request": {
                "max": 1, "protected_files": ["CODEOWNERS"], "protect_top_level_dot_folders": true,
                "protected_files_policy": "blocked", "draft": true, "max_patch_size": 1024,
                "max_patch_files": 3, "ready_when_complete": true,
            },
            "add_comment": {"max": 1},
            "noop": {"max": 1},
            "missing_data": {"max": 1},
        })
    }

    #[test]
    fn build_cache_paths_are_refused_only_when_enabled() {
        for (fixture, base, added, refused) in [
            (
                "ignored tag with a staged descendant",
                &[(".gitignore", "CACHEDIR.TAG\n")][..],
                &[
                    ("cache/CACHEDIR.TAG", "tag\n"),
                    ("cache/sub/output", "built\n"),
                ][..],
                Some("cache/sub/output"),
            ),
            (
                "Cargo target with no tag",
                &[("lint/Cargo.toml", "[workspace]\n")][..],
                &[("lint/target/debug/info", "built\n")][..],
                Some("lint/target/debug/info"),
            ),
            (
                "Cargo target already tracked at the base",
                &[
                    ("Cargo.toml", "[workspace]\n"),
                    ("target/fixture", "fixture\n"),
                ][..],
                &[("target/fixture2", "fixture\n")][..],
                None,
            ),
            (
                "same-named directory without an adjacent manifest",
                &[("Cargo.toml", "[workspace]\n")][..],
                &[("tests/target/fixture", "fixture\n")][..],
                None,
            ),
        ] {
            let (dir, mut run) = home(pull_requests());
            let write = |files: &[(&str, &str)]| {
                for &(name, text) in files {
                    let path = run.checkout.join(name);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, text).unwrap();
                }
            };
            write(base);
            sh(
                &run.checkout,
                "git add --all && git -c user.name=t -c user.email=t@example.invalid commit -qm Fixture",
            );
            run.base = sh(&run.checkout, "git rev-parse HEAD").trim().to_owned();
            write(added);
            sh(&run.checkout, "git add --all");
            std::fs::write(dir.path().join(AGENT_OUTCOME), r#"{"summary":"Done."}"#).unwrap();
            assert!(
                validate(dir.path(), &run).unwrap().problems.is_empty(),
                "{fixture}"
            );

            run.commit.refuse_build_caches = true;
            let report = validate(dir.path(), &run).unwrap();
            if let Some(path) = refused {
                assert_eq!(report.problems.len(), 1, "{fixture}: {:?}", report.problems);
                let what = &report.problems[0].what;
                assert!(
                    what.contains("build cache paths refused")
                        && what.contains(path)
                        && what.contains(".gitignore"),
                    "{fixture}: {what}"
                );
            } else {
                assert!(
                    report.problems.is_empty(),
                    "{fixture}: {:?}",
                    report.problems
                );
            }
        }
    }

    /// What `check` refuses of what `run` hands back of the agent's work
    /// in HOME: `collect` on the checkout itself, as `run` does after the
    /// session, on a copy, since it commits there.
    fn after_the_session(home: &Path, run: &RunFile) -> Vec<String> {
        let copy = tempfile::tempdir().unwrap();
        sh(
            copy.path(),
            &format!("cp -a {}/. checkout", run.checkout.display()),
        );
        std::fs::create_dir(copy.path().join("run")).unwrap();
        let outputs = copy.path().join("outputs");
        capture::collect(&capture::Request {
            runner: &Unconfined,
            home,
            checkout: &Checkout {
                dir: copy.path().join("checkout"),
                base_commit: run.base.clone(),
                secondary: None,
            },
            policy: &run.policy,
            commit: &run.commit,
            run_id: &run.run_id,
            harness: None,
            run_dir: &copy.path().join("run"),
            safe_outputs: &outputs,
        })
        .unwrap();
        if !outputs.is_dir() {
            return Vec::new();
        }
        // As check.yml collects.
        let collected = copy.path().join("collected.json");
        let result = collect::collect_dir(&outputs, &run.policy).unwrap();
        std::fs::write(&collected, serde_json::to_string(&result).unwrap()).unwrap();
        check::check_run_outputs(&outputs, &collected, &run.policy, &run.run_id)
            .unwrap()
            .errors
    }

    /// The clone of the secondary pull request's repository is checked
    /// with the run's own, as `run` collects both, and left as it was.
    #[test]
    fn the_secondary_clone_is_checked_with_the_checkout() {
        let (dir, mut run) = home(pull_requests());
        let tool = dir.path().join("work/secondary/o/tool");
        std::fs::create_dir_all(&tool).unwrap();
        sh(
            &tool,
            "git init -q -b main . && echo tool > tool.txt && git add . && \
             git -c user.name=t -c user.email=t@example.invalid commit -q -m Tool",
        );
        let base = sh(&tool, "git rev-parse HEAD").trim().to_owned();
        run.secondary = Some(Tree {
            checkout: tool.clone(),
            base: base.clone(),
        });
        run.policy.secondary_pull_request = Some(crate::policy::Secondary {
            repo: "o/tool".into(),
            clone_url: "https://example.invalid/o/tool".into(),
            base: "main".into(),
            branch_prefix: "agentic-job/".into(),
            max: 1,
            max_patch_bytes: 1 << 20,
            max_patch_files: 3,
            protected_files: vec!["go.mod".into()],
            protect_top_level_dot_folders: true,
            unprotected_dot_folders: Vec::new(),
            protected_paths: Vec::new(),
        });
        // What `run` writes, `handback check` and `handback guide` read.
        let text = run_file(&run.policy, &run.checkout(), "7", &run.commit).unwrap();
        let read: RunFile = serde_json::from_str(&text).unwrap();
        assert_eq!(read.checkout(), run.checkout());
        // Neither clone URL is the agent's to see, and the check below
        // works from the file without them.
        assert!(!text.contains("example.invalid"), "{text}");
        let run = read;
        std::fs::write(
            dir.path().join(AGENT_OUTCOME),
            "{\"summary\": \"Done.\", \"tests\": []}",
        )
        .unwrap();
        sh(&tool, "echo two >> tool.txt");
        let problems = |run: &RunFile| -> Vec<String> {
            validate(dir.path(), run)
                .unwrap()
                .problems
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let unasked = problems(&run);
        assert!(
            unasked
                .iter()
                .any(|problem| problem.contains("changes to o/tool dropped")
                    && problem.contains("names that repository as its `repo`")),
            "{unasked:?}"
        );
        let request = "{\"type\":\"create_pull_request\",\"repo\":\"o/tool\",\"title\":\"T\",\"body\":\"B\"}\n";
        std::fs::write(dir.path().join(AGENT_OUTPUTS), request).unwrap();
        assert_eq!(problems(&run), Vec::<String>::new());
        let notes = validate(dir.path(), &run).unwrap().notes;
        let proposed = "is proposed to o/tool as a draft pull request of its own, on `main`";
        let said = format!("the change in {} (", tool.display());
        assert!(
            notes
                .iter()
                .any(|note| note.starts_with(&said) && note.ends_with(proposed)),
            "{notes:?}"
        );
        sh(&tool, "echo m > go.mod");
        let protected = problems(&run);
        assert!(
            protected
                .iter()
                .any(|problem| problem.contains("go.mod") && problem.contains("restore each")),
            "{protected:?}"
        );
        // A key in the secondary change is found there, and said to be.
        let key = format!("-----BEGIN {} KEY-----", "PRIVATE");
        sh(&tool, &format!("rm go.mod && echo '{key}' > key.txt"));
        let keyed = problems(&run);
        assert!(
            keyed.iter().any(
                |problem| problem.starts_with(&format!("{}: ", tool.display()))
                    && problem.contains("a private key")
            ),
            "{keyed:?}"
        );
        assert_eq!(sh(&tool, "git rev-parse HEAD").trim(), base);
        assert!(sh(&tool, "git diff --cached --name-only").is_empty());
    }

    /// Each kind of refusal is reported in the session, as `check` gives
    /// it after the session, with how to fix it; and the checkout is left
    /// as it was, however often it is checked.
    #[test]
    fn the_session_is_told_what_check_would_refuse() {
        let token = format!("gh{}_{}", "p", "a1B2".repeat(10));
        let key = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let pull = |body: &str| {
            json!({"type": "create_pull_request", "title": "Fix it", "body": body}).to_string()
        };
        let done = r#"{"summary": "Fixed it.", "tests": [], "stopped_early": null}"#;
        struct Case<'a> {
            name: &'a str,
            script: String,
            requests: String,
            outcome: Option<&'a str>,
            /// In a problem; none for a hand-back with none.
            want: Option<&'a str>,
            note: bool,
            /// Found before `collect`, which cannot see it in the copy.
            nested: bool,
        }
        let case = |name, script: &str, requests: String| Case {
            name,
            script: script.to_owned(),
            requests,
            outcome: Some(done),
            want: None,
            note: false,
            nested: false,
        };
        let cases = [
            case("clean", "echo two >> a.txt", pull("Why.")),
            case(
                "executables",
                "chmod +x a.txt && echo x > run.sh && chmod +x run.sh",
                pull("Why."),
            ),
            Case {
                want: Some("exceeds 1000 nonblank lines"),
                ..case(
                    "line overflow without a change",
                    "true",
                    "{\"type\":\"noop\",\"message\":\"Done\"}\n".repeat(capture::MAX_LINES + 1),
                )
            },
            Case {
                want: Some("exceeds 1000 nonblank lines"),
                ..case(
                    "line overflow with a change",
                    "echo two >> a.txt",
                    "{\"type\":\"noop\",\"message\":\"Done\"}\n".repeat(capture::MAX_LINES)
                        + "not JSON",
                )
            },
            Case {
                name: "untracked binary litter is left out",
                ..case(
                    "",
                    "echo two >> a.txt && printf '\\000\\001' > litter.bin",
                    pull("Why."),
                )
            },
            Case {
                want: Some("protected files: .github/x.yml"),
                ..case(
                    "protected path",
                    "mkdir .github && echo x > .github/x.yml",
                    pull("Why."),
                )
            },
            Case {
                want: Some("protected files: sub/CODEOWNERS"),
                ..case(
                    "protected name",
                    "mkdir sub && echo x > sub/CODEOWNERS",
                    pull("Why."),
                )
            },
            Case {
                want: Some("the patch touches 4 files, over 3"),
                ..case(
                    "too many files",
                    "for f in b c d e; do echo $f > $f.txt; done",
                    pull("Why."),
                )
            },
            Case {
                want: Some("a new symlink, submodule or special file"),
                ..case("a symlink", "ln -s a.txt link", pull("Why."))
            },
            Case {
                want: Some("Line 1: Unexpected output type 'add_labels'. Expected one of: "),
                ..case(
                    "a type not allowed",
                    "",
                    json!({"type": "add_labels", "labels": ["x"]}).to_string(),
                )
            },
            Case {
                want: Some("Line 2: Too many items of type 'noop'. Maximum allowed: 1."),
                ..case(
                    "over a type's count",
                    "",
                    format!("{0}\n{0}", json!({"type": "noop", "message": "m"})),
                )
            },
            Case {
                want: Some("more than one checkpoint"),
                ..case(
                    "two checkpoints",
                    "echo two >> a.txt",
                    pull(&format!(
                        "Why.\n\n{0}\n{1}\n```\n\n{0}\n{1}\n```",
                        crate::check::checkpoint::FENCE,
                        r#"{"reason": "budget", "done": "a", "left": "b", "next": "c"}"#
                    )),
                )
            },
            Case {
                want: Some("Line 1: Invalid JSON - expected ident at line 1 column 2"),
                ..case("a line that is not JSON", "", "noop please".to_owned())
            },
            Case {
                note: true,
                ..case(
                    "a secret-shaped string, a fixture's fake key",
                    &format!("echo 'key = \"{token}\"' > key.txt"),
                    pull("Why."),
                )
            },
            Case {
                want: Some("a private key"),
                ..case(
                    "a private key",
                    &format!("echo '{key}' > key.pem"),
                    pull("Why."),
                )
            },
            Case {
                want: Some("a run token"),
                ..case(
                    "a run token, which the gate refuses when it is this run's",
                    &format!("echo 'praxis-run-{}' > token.txt", "0f".repeat(32)),
                    pull("Why."),
                )
            },
            Case {
                outcome: None,
                want: Some("there is no report"),
                ..case("no report", "echo two >> a.txt", pull("Why."))
            },
            Case {
                outcome: Some(r#"{"tests": []}"#),
                want: Some("there is no `summary`"),
                ..case("no summary", "echo two >> a.txt", pull("Why."))
            },
            Case {
                want: Some("a nested repository"),
                nested: true,
                ..case(
                    "a nested repository",
                    "echo two >> a.txt && git init -q sub && echo x > sub/x && git -C sub add x && \
                     git -C sub -c user.name=t -c user.email=t@example.invalid commit -qm x",
                    pull("Why."),
                )
            },
            Case {
                want: Some("No hand-back was left."),
                ..case("nothing", "", String::new())
            },
            Case {
                outcome: Some(
                    r#"{"summary": "Half.", "checkpoint": {"complete": false, "done": "a",
                        "left": "b", "next": "c"}}"#,
                ),
                note: true,
                ..case("an open checkpoint", "echo two >> a.txt", pull("Why."))
            },
            case(
                "a link gh-aw keeps",
                "echo two >> a.txt",
                pull("Per [the issue](https://github.com/o/r/issues/1)."),
            ),
            case(
                "a link to any public host",
                "echo two >> a.txt",
                pull("Per [the spec](https://src.fedoraproject.org/rpms/x)."),
            ),
            Case {
                note: true,
                ..case(
                    "a link gh-aw redacts, not https",
                    "echo two >> a.txt",
                    pull("Per [the spec](http://src.fedoraproject.org/rpms/x)."),
                )
            },
            // Refused at apply by gh-aw's handler, not by `check`: the
            // comment of tracker's run 38950333437 (#963).
            Case {
                want: Some(
                    "request 1 (add_comment): E008: Comment contains 58 links, maximum is 50.",
                ),
                ..case(
                    "a comment over the handler's limit of links",
                    "",
                    json!({"type": "add_comment", "body": (0..58)
                        .map(|n| format!("- https://example.com/{n}\n"))
                        .collect::<String>()})
                    .to_string(),
                )
            },
            // Within it by the links gh-aw's footer adds.
            case(
                "a comment at the handler's limit of links",
                "",
                json!({"type": "add_comment", "body": "https://example.com/x ".repeat(46)})
                    .to_string(),
            ),
            // Taken by `check`, then quoted as "none given" (#1102): the
            // fields of tracker's run 39008040937.
            Case {
                want: Some("request 1 (missing_data): a missing_data with no `reason`"),
                ..case(
                    "missing data in fields it does not have",
                    "",
                    json!({"type": "missing_data", "title": "Blocked", "body": "On #1012."})
                        .to_string(),
                )
            },
            Case {
                want: Some("request 1 (missing_data): a missing_data with no `reason`"),
                ..case(
                    "missing data with a blank reason",
                    "",
                    json!({"type": "missing_data", "data_type": "log", "reason": " \n"})
                        .to_string(),
                )
            },
            Case {
                want: Some("request 1 (missing_data): a missing_data with no `reason`"),
                ..case(
                    "missing data that names only its type",
                    "",
                    json!({"type": "missing_data", "data_type": "log"}).to_string(),
                )
            },
            case(
                "missing data with a reason",
                "",
                json!({"type": "missing_data", "reason": "The failing log has expired."})
                    .to_string(),
            ),
        ];
        for case in cases {
            let (dir, run) = home(pull_requests());
            let home = dir.path();
            if !case.script.is_empty() {
                sh(&run.checkout, &case.script);
            }
            std::fs::write(home.join(AGENT_OUTPUTS), &case.requests).unwrap();
            if let Some(outcome) = case.outcome {
                std::fs::write(home.join(AGENT_OUTCOME), outcome).unwrap();
            }
            let state = "git status --porcelain=v1 --untracked-files=all && git rev-parse HEAD \
                         && git diff --cached --name-status && git stash list";
            let before = sh(&run.checkout, state);
            let report = validate(home, &run).unwrap();
            let again = validate(home, &run).unwrap();
            assert_eq!(report.problems, again.problems, "{}", case.name);
            assert_eq!(sh(&run.checkout, state), before, "{}", case.name);

            let shown: Vec<String> = report.problems.iter().map(ToString::to_string).collect();
            match case.want {
                None => assert!(shown.is_empty(), "{}: {shown:#?}", case.name),
                Some(want) => assert!(
                    shown
                        .iter()
                        .any(|problem| problem.contains(want) && problem.contains("; ")),
                    "{}: {want} in {shown:#?}",
                    case.name
                ),
            }
            assert_eq!(!report.notes.is_empty(), case.note, "{}", case.name);
            // The same refusals as after the session, in the same words.
            let checked: Vec<&str> = report
                .problems
                .iter()
                .filter(|problem| problem.at == "check")
                .map(|problem| problem.what.as_str())
                .collect();
            let after = after_the_session(home, &run);
            if case.nested {
                assert!(checked.is_empty(), "{}: {checked:?}", case.name);
                assert!(
                    after.iter().any(|error| error.contains("submodule")),
                    "{}: {after:?}",
                    case.name
                );
            } else {
                assert_eq!(checked, after, "{}", case.name);
            }
            assert!(
                shown
                    .iter()
                    .chain(&report.notes)
                    .all(|problem| !problem.contains(&token) && !problem.contains(&key)),
                "{}: {shown:#?}",
                case.name
            );
        }
    }

    /// The four refusals of the check job in the week of 2026-10-16, each
    /// after `handback check` had found no problem (tracker runs
    /// 40008080307, 39032063278, 39051122763 and 39129439624): the
    /// session now refuses each in the check job's words, and takes the
    /// same requests written with the fields the guide lists.
    #[test]
    fn the_session_refuses_a_field_as_the_check_job_does() {
        let cases = [
            (
                json!({"type": "add_comment", "issue_number": 459, "text": "Triaged."}),
                Some("Line 1: add_comment requires a 'body' field (string)"),
            ),
            (
                json!({"type": "add_comment", "item_number": 459, "body": "Triaged."}),
                None,
            ),
            (
                json!({"type": "missing_tool", "tool": "gh"}),
                Some("Line 1: missing_tool requires a 'reason' field (string)"),
            ),
            (
                json!({"type": "missing_tool", "tool": "gh", "reason": "No forge CLI."}),
                None,
            ),
            (
                json!({"type": "missing_data", "reason": "No log.", "alternatives": ["a", "b"]}),
                Some("Line 1: missing_data 'alternatives' must be a string"),
            ),
            (
                json!({"type": "missing_data", "reason": "No log.", "alternatives": "a, b"}),
                None,
            ),
            (
                json!({"type": "noop", "reason": "Nothing to do."}),
                Some("Line 1: noop requires a 'message' field (string)"),
            ),
            (json!({"type": "noop", "message": "Nothing to do."}), None),
        ];
        for (request, want) in cases {
            let (dir, mut run) = home(json!({
                "add_comment": {"max": 1},
                "noop": {"max": 1},
                "missing_tool": {"max": 1},
                "missing_data": {"max": 1},
            }));
            run.policy.kind = Kind::Analysis;
            let home = dir.path();
            std::fs::write(home.join(AGENT_OUTPUTS), request.to_string()).unwrap();
            std::fs::write(
                home.join(AGENT_OUTCOME),
                r#"{"summary": "Triaged.", "tests": []}"#,
            )
            .unwrap();
            let report = validate(home, &run).unwrap();
            let after = after_the_session(home, &run);
            let shown: Vec<(&str, &str)> = report
                .problems
                .iter()
                .map(|problem| (problem.what.as_str(), problem.fix.as_str()))
                .collect();
            match want {
                Some(want) => {
                    assert_eq!(shown, [(want, FIELDS_FIX)], "{request}");
                    assert_eq!(after, [want], "{request}");
                }
                None => {
                    assert_eq!(shown, [], "{request}");
                    assert_eq!(after, Vec::<String>::new(), "{request}");
                }
            }
        }
    }

    /// What `run` leaves its agent names no clone URL, and is what the
    /// validator reads.
    #[test]
    fn the_run_file_is_the_policy_without_its_clone_urls() {
        let (dir, run) = home(pull_requests());
        let checkout = run.checkout();
        let text = run_file(&run.policy, &checkout, "7", &run.commit).unwrap();
        std::fs::create_dir_all(dir.path().join(".config/agentic-job")).unwrap();
        std::fs::write(dir.path().join(RUN_FILE), &text).unwrap();
        let read = RunFile::read(dir.path()).unwrap();
        assert!(!text.contains("example.invalid"), "{text}");
        assert_eq!(read.policy.safe_outputs, run.policy.safe_outputs);
        assert_eq!(
            (read.checkout, read.base, read.run_id),
            (run.checkout, run.base, run.run_id)
        );
    }

    #[test]
    fn preserves_mail_and_rejects_a_wrong_base_without_overwriting() {
        let repo = tempfile::tempdir().unwrap();
        let p = repo.path();
        git(p, &["init", "--quiet"]).unwrap();
        git(p, &["config", "user.name", "Test"]).unwrap();
        git(p, &["config", "user.email", "test@example.org"]).unwrap();
        std::fs::write(p.join("file"), "base\n").unwrap();
        git(p, &["add", "."]).unwrap();
        git(p, &["commit", "-qm", "Base"]).unwrap();
        let base = String::from_utf8(git(p, &["rev-parse", "HEAD"]).unwrap()).unwrap();
        std::fs::write(p.join("file"), "changed\n").unwrap();
        git(p, &["commit", "-qam", "Change"]).unwrap();
        let output = p.join("out/replacement.json");
        replace(p, base.trim(), None, &output, None).unwrap();
        let bytes = std::fs::read(&output).unwrap();
        let series: Replacement = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            series.commits[0].as_bytes(),
            git(
                p,
                &[
                    "format-patch",
                    "--stdout",
                    "--no-signature",
                    "--no-renames",
                    "-1",
                    "HEAD"
                ]
            )
            .unwrap()
        );
        assert!(series.commits[0].ends_with('\n'));
        assert!(replace(p, "HEAD", Some("HEAD~1..HEAD"), &output, None).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        assert!(replace(p, "HEAD", None, &output, None).is_err());
        // A range can replay cleanly yet omit part of the intended tree.
        std::fs::write(p.join("second"), "retained\n").unwrap();
        git(p, &["add", "second"]).unwrap();
        git(p, &["commit", "-qm", "Second change"]).unwrap();
        let error = replace(p, base.trim(), Some("HEAD~2..HEAD~1"), &output, None).unwrap_err();
        assert!(
            error.to_string().contains("intended HEAD tree"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        replace(p, base.trim(), None, &output, None).unwrap();
        // CRLF lines replay as they were committed.
        std::fs::write(p.join("crlf"), "one\r\ntwo\r\n").unwrap();
        git(p, &["add", "crlf"]).unwrap();
        git(p, &["commit", "-qm", "CRLF change"]).unwrap();
        replace(p, base.trim(), None, &output, None).unwrap();
    }

    /// A replacement series is scanned mail by mail as a change is, its
    /// mails held to the base: a rebase that deletes a run-token fixture
    /// the base commit holds is not refused for it (#3017), while one a
    /// mail adds, in its diff or its message, still is, and so is a
    /// removed line no commit before the run holds, such as one an
    /// earlier mail added.
    #[test]
    fn a_replacement_is_refused_only_for_what_its_mails_add() {
        let token = format!("praxis-run-{}", "0f".repeat(32));
        let other = format!("praxis-run-{}", "1e".repeat(32));
        let repo = tempfile::tempdir().unwrap();
        let p = repo.path();
        git(p, &["init", "--quiet"]).unwrap();
        git(p, &["config", "user.name", "Test"]).unwrap();
        git(p, &["config", "user.email", "test@example.org"]).unwrap();
        std::fs::write(p.join("t.rs"), format!("{token}\n{token}\n")).unwrap();
        git(p, &["add", "."]).unwrap();
        git(p, &["commit", "-qm", "Base"]).unwrap();
        let base = String::from_utf8(git(p, &["rev-parse", "HEAD"]).unwrap()).unwrap();
        let base = base.trim();
        let mail = |message: &str, lines: &[String]| {
            format!(
                "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n\
                 From: agent <agent@localhost>\n\
                 Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
                 Subject: [PATCH] Rebase\n\
                 \n\
                 {message}\n\
                 ---\n \
                 t.rs | 1 -\n\
                 \n\
                 diff --git a/t.rs b/t.rs\n\
                 --- a/t.rs\n\
                 +++ b/t.rs\n\
                 @@ -1,2 +1,2 @@\n\
                 \x20{token}\n\
                 {}\n",
                lines.join("\n")
            )
        };
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(OUT_DIR)).unwrap();
        let unknown = "1".repeat(40);
        let why = "Why.".to_owned();
        // (case, the run's base, the series' base_commit, each mail's
        // message and changed lines, which findings are refused)
        for (name, run_base, series_base, mails, want) in [
            (
                "removed",
                base,
                &*unknown,
                vec![(why.clone(), vec![format!("-{token}")])],
                vec![false, false],
            ),
            (
                "removed from the series' base",
                &*unknown,
                base,
                vec![(why.clone(), vec![format!("-{token}")])],
                vec![false, false],
            ),
            (
                "added",
                base,
                base,
                vec![(why.clone(), vec![format!("+{token}")])],
                vec![false, true],
            ),
            (
                "removed, but in no commit",
                base,
                base,
                vec![(why.clone(), vec![format!("-{other}")])],
                vec![false, true],
            ),
            (
                "added, then removed",
                base,
                base,
                vec![
                    (why.clone(), vec![format!("+{other}")]),
                    (why.clone(), vec![format!("-{other}")]),
                ],
                vec![false, true, false, true],
            ),
            (
                "in the message",
                base,
                base,
                vec![(format!("Why: {token}."), vec![format!("-{token}")])],
                vec![true, false, false],
            ),
        ] {
            let commits: Vec<String> = mails
                .iter()
                .map(|(message, lines)| mail(message, lines))
                .collect();
            let series = json!({"base_commit": series_base, "commits": commits});
            let path = home.path().join(REPLACEMENT_PATH);
            std::fs::write(&path, series.to_string()).unwrap();
            let mut found = Vec::new();
            scan_out(home.path(), p, run_base, &mut found).unwrap();
            let refused: Vec<bool> = found.iter().map(Finding::is_refused).collect();
            assert_eq!(refused, want, "{name}: {found:?}");
            assert!(
                found.iter().all(|f| f.location.contains(" commit ")
                    && !f.location.contains(&token)
                    && !f.location.contains(&other)),
                "{name}: {found:?}"
            );
        }
        // One that does not parse is scanned a line at a time, as before.
        let path = home.path().join(REPLACEMENT_PATH);
        std::fs::write(&path, format!("{{\"commits\": \"-{token}\"}}")).unwrap();
        let mut found = Vec::new();
        scan_out(home.path(), p, base, &mut found).unwrap();
        assert!(found.iter().any(Finding::is_refused), "{found:?}");
    }

    #[test]
    fn a_finding_is_located_by_file_and_line_of_its_side() {
        let token = format!("gh{}_{}", "p", "a1B2".repeat(10));
        let diff = format!(
            "diff --git a/src/k.rs b/src/k.rs\n\
             index 1111111..2222222 100644\n\
             --- a/src/k.rs\n\
             +++ b/src/k.rs\n\
             @@ -10,4 +10,4 @@ fn f() {{\n\
             \x20ctx {token}\n\
             -old {token}\n\
             +new {token}\n\
             \x20clean\n\
             diff --git a/gone b/gone\n\
             deleted file mode 100644\n\
             --- a/gone\n\
             +++ /dev/null\n\
             @@ -1 +0,0 @@\n\
             -{token}\n\
             diff --git a/x b/x\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/x\n\
             @@ -0,0 +1,2 @@ {token}\n\
             +clean\n\
             +sk-{token}\n"
        );
        let found: Vec<String> = diff_findings(diff.as_bytes())
            .iter()
            .map(|finding| finding.location.clone())
            .collect();
        let want = [
            "src/k.rs:10 (an unchanged line quoted as context)",
            "src/k.rs:11 (a line the change removes)",
            "src/k.rs:11",
            "gone:1 (a line the change removes)",
            "x (a hunk header)",
            "x:2",
            // Also an OpenAI key's shape.
            "x:2",
        ];
        assert_eq!(found, want);
        assert!(found.iter().all(|location| !location.contains(&token)));
    }

    /// A run token the change adds may be this run's, which the final gate
    /// refuses; one the base holds cannot be, and stays a warning.
    #[test]
    fn a_run_token_is_refused_only_where_the_change_adds_it() {
        let token = format!("praxis-run-{}", "0f".repeat(32));
        let diff = format!(
            "diff --git a/t.rs b/t.rs\n\
             --- a/t.rs\n\
             +++ b/t.rs\n\
             @@ -1,3 +1,3 @@\n\
             \x20{token}\n\
             -{token}\n\
             +{token}\n"
        );
        let refused: Vec<bool> = diff_findings(diff.as_bytes())
            .iter()
            .map(Finding::is_refused)
            .collect();
        assert_eq!(refused, [false, false, true]);
        // One hex digit pair short: no run token's shape.
        let short = format!("praxis-run-{}", "0f".repeat(31));
        assert!(diff_findings(format!("+{short}\n").as_bytes()).is_empty());
    }
}
