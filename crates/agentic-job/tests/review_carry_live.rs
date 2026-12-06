//! review.yml's carry handoff on a disposable caller, which the workflow
//! tests can only model: two `synchronize` pushes that replay an approved
//! head onto a moved base, the first with the carry policy upload in place
//! (one carried approval), the second with it deleted as soon as it appears
//! (no carried approval; one fresh review, or one pending `review` status in
//! record-only mode). Deleting the upload races the `carry` job; a run
//! that still carries says so rather than passing.
//!
//! Ignored, and skipped unless `AGENTIC_JOB_TEST_CARRY_CALLER` names the
//! caller (`OWNER/REPO`, running this repository's `review.yml` with
//! `AGENT_REAL_REVIEWS`, and `REVIEW_CARRY_APPROVAL` or, for a pull request
//! from a fork, record-only for its author) and `AGENTIC_JOB_TEST_CARRY_PULL`
//! its only open pull request, whose head the review approved; a fresh
//! review or a record leaves the next run needing a new approval. `gh` must
//! be logged in with contents write on the base and head repositories,
//! since the test pushes to both, and actions write on the caller to delete
//! the upload:
//!
//! ```text
//! cargo test --locked -p agentic-job --test review_carry_live -- --ignored
//! ```

// Helpers outside a #[test] function are still test code.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

const CALLER: &str = "AGENTIC_JOB_TEST_CARRY_CALLER";

const PULL: &str = "AGENTIC_JOB_TEST_CARRY_PULL";

const WORKFLOW: &str = "review.yml";

const BOT: &str = "github-actions[bot]";

/// review.yml's step in `submit-carry` that posts the carried approval.
const SUBMIT_CARRIED: &str = "Submit the carried approval as the review";

/// How carry.rs opens a carried approval's body after its verdict line.
const CARRIED: &str = "No new review ran:";

/// policy.yml's carry upload, after the caller's artifact prefix.
const CARRY_UPLOAD: &str = "agentic-job-carry-policy-";

/// A fresh review runs the agent; the job allows it up to this long.
const RUN_DEADLINE: Duration = Duration::from_secs(120 * 60);

const POLL: Duration = Duration::from_secs(3);

fn gh(args: &[&str]) -> Value {
    let out = Command::new("gh").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "gh {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "credential.helper=",
            "-c",
            "credential.helper=!gh auth git-credential",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The newest review.yml run's ID for pull request events, or 0.
fn latest_run(repo: &str) -> u64 {
    let runs = gh(&[
        "api",
        &format!(
            "repos/{repo}/actions/workflows/{WORKFLOW}/runs?event=pull_request_target&per_page=1"
        ),
    ]);
    runs["workflow_runs"][0]["id"].as_u64().unwrap_or(0)
}

/// Moves the base on by one commit and pushes the pull request's head
/// replayed onto it, returning the new head.
fn replay_onto_moved_base(repo: &str, pull: &str, case: &str) -> String {
    let pr = gh(&["api", &format!("repos/{repo}/pulls/{pull}")]);
    let (base, head) = (pr["base"]["ref"].as_str().unwrap(), &pr["head"]);
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let url = |repo: &str| format!("https://github.com/{repo}.git");
    git(dir, &["init", "--quiet"]);
    git(dir, &["fetch", "--quiet", &url(repo), base]);
    git(dir, &["checkout", "--quiet", "-B", "base", "FETCH_HEAD"]);
    let old = head["sha"].as_str().unwrap();
    std::fs::write(dir.join("carry-trial.txt"), format!("{case} {old}\n")).unwrap();
    git(dir, &["add", "carry-trial.txt"]);
    git(
        dir,
        &["commit", "--quiet", "-m", "Move the base for a carry trial"],
    );
    git(
        dir,
        &["push", "--quiet", &url(repo), &format!("HEAD:{base}")],
    );
    let head_repo = head["repo"]["full_name"].as_str().unwrap();
    let head_ref = head["ref"].as_str().unwrap();
    git(dir, &["fetch", "--quiet", &url(head_repo), head_ref]);
    // The approved commits alone, replayed: the new base holds the old one.
    git(dir, &["rebase", "--quiet", "base", old]);
    git(
        dir,
        &[
            "push",
            "--quiet",
            "--force",
            &url(head_repo),
            &format!("HEAD:{head_ref}"),
        ],
    );
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

/// Waits for the first run after `after` to complete, deleting its carry
/// upload as soon as it appears when `withhold` is set. Returns the run.
fn await_run(repo: &str, after: u64, withhold: bool) -> Value {
    let start = Instant::now();
    let (mut run, mut withheld) = (None::<u64>, false);
    loop {
        assert!(
            start.elapsed() < RUN_DEADLINE,
            "no completed run after {after}"
        );
        sleep(POLL);
        let id = match run {
            Some(id) => id,
            None => match latest_run(repo) {
                id if id > after => *run.insert(id),
                _ => continue,
            },
        };
        if withhold && !withheld {
            let uploads = gh(&["api", &format!("repos/{repo}/actions/runs/{id}/artifacts")]);
            for upload in uploads["artifacts"].as_array().unwrap() {
                if upload["name"].as_str().unwrap().contains(CARRY_UPLOAD) {
                    let upload = upload["id"].as_u64().unwrap();
                    gh(&[
                        "api",
                        "-X",
                        "DELETE",
                        &format!("repos/{repo}/actions/artifacts/{upload}"),
                        "--silent",
                    ]);
                    withheld = true;
                }
            }
        }
        let got = gh(&["api", &format!("repos/{repo}/actions/runs/{id}")]);
        if got["status"] == "completed" {
            assert!(
                !withhold || withheld,
                "run {id} made no carry upload to withhold"
            );
            return got;
        }
    }
}

/// The bot's reviews of `head`, and the pending `review` statuses on it.
fn outcome(repo: &str, pull: &str, head: &str) -> (Vec<Value>, usize) {
    // Oldest first, so the new head's are on the last page.
    let pages = gh(&[
        "api",
        "--paginate",
        "--slurp",
        &format!("repos/{repo}/pulls/{pull}/reviews?per_page=100"),
    ]);
    let reviews = pages
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|page| page.as_array().unwrap())
        .filter(|r| r["user"]["login"] == BOT && r["commit_id"] == head)
        .cloned()
        .collect();
    let statuses = gh(&[
        "api",
        &format!("repos/{repo}/commits/{head}/statuses?per_page=100"),
    ]);
    let pending = statuses
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["context"] == "review" && s["state"] == "pending")
        .count();
    (reviews, pending)
}

fn carried(review: &Value) -> bool {
    review["body"].as_str().unwrap().contains(CARRIED)
}

/// The step conclusions of the run's `submit-carry` job, which must have
/// run: a head carry did not consider never reaches the handoff.
fn submit_carry_steps(repo: &str, run: u64) -> Vec<(String, String)> {
    let jobs = gh(&[
        "api",
        &format!("repos/{repo}/actions/runs/{run}/jobs?per_page=100"),
    ]);
    let job = jobs["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|job| job["name"] == "submit-carry")
        .unwrap_or_else(|| panic!("run {run} has no submit-carry job"));
    assert_eq!(job["conclusion"], "success", "run {run}: {job}");
    job["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            let field = |key: &str| step[key].as_str().unwrap_or_default().to_owned();
            (field("name"), field("conclusion"))
        })
        .collect()
}

#[test]
#[ignore = "pushes to a disposable caller; run with --ignored and its variables set"]
fn a_live_synchronize_carries_with_the_upload_and_falls_back_without_it() {
    let (Ok(repo), Ok(pull)) = (std::env::var(CALLER), std::env::var(PULL)) else {
        eprintln!("skipped: set {CALLER} and {PULL} to a disposable caller and pull request");
        return;
    };
    for (case, withhold) in [("present", false), ("unavailable", true)] {
        let before = latest_run(&repo);
        let head = replay_onto_moved_base(&repo, &pull, case);
        let run = await_run(&repo, before, withhold);
        let url = run["html_url"].as_str().unwrap();
        assert_eq!(run["conclusion"], "success", "{case}: {url}");
        let submitted = submit_carry_steps(&repo, run["id"].as_u64().unwrap())
            .into_iter()
            .find(|(name, _)| name == SUBMIT_CARRIED)
            .map(|(_, conclusion)| conclusion);
        let expected = if withhold { "skipped" } else { "success" };
        assert_eq!(submitted.as_deref(), Some(expected), "{case}: {url}");
        let (reviews, pending) = outcome(&repo, &pull, &head);
        if !withhold {
            let [review] = reviews.as_slice() else {
                panic!("{case}: expected one carried review: {url}: {reviews:?}")
            };
            assert!(carried(review), "{case}: {url}: {review}");
            assert_eq!(review["state"], "APPROVED", "{case}: {url}");
        } else {
            assert!(
                !reviews.iter().any(carried),
                "{case}: the carry upload was deleted too late or not read: {url}"
            );
            // A fresh review, or record-only's one marker for a dispatch.
            assert!(
                reviews.len() == 1 || (reviews.is_empty() && pending == 1),
                "{case}: {url}: {} reviews, {pending} pending markers",
                reviews.len()
            );
        }
    }
}
