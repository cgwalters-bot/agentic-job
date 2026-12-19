//! review.yml's submit and status jobs: the checked verdict as the pull
//! request's review, and as the commit status `review`. Both run the policy
//! job's binary of the pinned source, never the reviewed head, and read no
//! agent text but check's accepted upload: the verdict is one of two words
//! check set, and the head is the one policy admitted.
//!
//! With AGENT_REAL_REVIEWS, submit posts the verdict once, as an
//! `APPROVED` or `CHANGES_REQUESTED` review bound to `commit_id`, with the
//! job's own token, and apply posts no comment. The body is check's
//! accepted request, read from check's upload in this run rather than back
//! from the forge, then a footer linking the agent job and gh-aw's run
//! marker. Inline findings are the review's own comments when their path
//! and line are in the head's diff, and go in its body otherwise, so a bad
//! anchor neither loses a finding nor fails the submission. When nothing is
//! submitted (a noop, a stopped run, a moved head, a failed submission),
//! apply's comment carries the verdict instead; a 422 refusal (a locked
//! conversation, for example) is posted here as that comment, saying why.
//! A refusal is logged from the response body only, never its headers or
//! URL, which hold the credential. A re-run of failed jobs posts nothing
//! twice: it submits nothing where this run already has an applied comment,
//! and reuses an identical review at the same head.
//!
//! The status is set only when the triggering pull request is the one open
//! pull request at the head. A status belongs to the commit and the pull
//! request's text reaches the agent, so otherwise anyone could open a
//! second pull request at someone else's head and talk its review into
//! APPROVE. The cost is that such a duplicate holds back the status of both
//! until a maintainer closes it and asks for `/review`.

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

use super::carry::{Carried, latest_status};
use super::verdict::{self, Verdict, escape, inline_section, one_line, positive};
use super::{REVIEW_COMMENT, SHA, classifier};

const TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE: u64 = 16 << 20;
// Pages of 100: more open pull requests, comments, reviews or files than
// this fail the job rather than decide on part of them.
pub(super) const PER_PAGE: usize = 100;
const MAX_PAGES: usize = 30;
const DEFAULT_API: &str = "https://api.github.com";
const DEFAULT_SERVER: &str = "https://github.com";
// The job token's user, which posts what this job and apply post.
pub(super) const BOT: &str = "github-actions[bot]";
// Who else may have posted apply's comment: the PAT's user has write access.
pub(super) const WRITERS: [&str; 3] = ["OWNER", "MEMBER", "COLLABORATOR"];
// Why GitHub refused a submission, from its response body, never its
// headers or URL: one line, bounded, as an annotation is.
const REFUSAL_MESSAGE_MAX: usize = 400;
const REFUSAL_ERRORS_MAX: usize = 250;
static APPLIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<!-- agentic-job-applied: (\d+)/\d+/[0-9a-f]{16} -->").expect("valid pattern")
});
static HUNK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@").expect("valid pattern")
});
// review.yml's record job, under GitHub's 140 characters: the head waits
// for a dispatched review, and none ran on this event.
const RECORDED: &str = "Waiting for a dispatched review of this head; no agent ran on this event";
static RUN_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[1-9][0-9]*$").expect("valid pattern"));

/// What the jobs ask of GitHub's REST API, PATH under it.
pub trait Api {
    fn get(&self, path: &str) -> Result<Value>;
    fn post(&self, path: &str, body: &Value) -> Result<Value>;

    fn artifact(&self, _path: &str, _limit: u64) -> Result<Vec<u8>> {
        bail!("artifact downloads unavailable")
    }

    /// Every page of the list at PATH.
    fn list(&self, path: &str) -> Result<Vec<Value>> {
        let mut all = Vec::new();
        let join = if path.contains('?') { '&' } else { '?' };
        for page in 1..=MAX_PAGES {
            let got = self.get(&format!("{path}{join}per_page={PER_PAGE}&page={page}"))?;
            let Value::Array(items) = got else {
                bail!("GET {path}: the response is not a list");
            };
            let last = items.len() < PER_PAGE;
            all.extend(items);
            if last {
                return Ok(all);
            }
        }
        bail!("GET {path}: more than {MAX_PAGES} pages")
    }
}

/// GitHub's answer to a request it refused.
#[derive(Debug)]
pub struct Refused {
    pub(super) status: u16,
    /// Its message and errors, where the body is the usual JSON object.
    why: Option<(String, String)>,
}

impl Refused {
    fn new(status: u16, body: &str) -> Self {
        let why = serde_json::from_str::<Value>(body)
            .ok()
            .filter(Value::is_object)
            .map(|data| {
                let message = one_line(
                    data["message"].as_str().unwrap_or_default(),
                    REFUSAL_MESSAGE_MAX,
                );
                let errors = match &data["errors"] {
                    errors @ Value::Array(_) => one_line(&errors.to_string(), REFUSAL_ERRORS_MAX),
                    _ => String::new(),
                };
                (message, errors)
            });
        Self { status, why }
    }

    /// Why, as `message; errors: [...]`, or empty.
    fn reason(&self) -> String {
        let Some((message, errors)) = &self.why else {
            return String::new();
        };
        let errors = (!errors.is_empty()).then(|| format!("errors: {errors}"));
        [Some(message.clone()).filter(|m| !m.is_empty()), errors]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason() {
            reason if reason.is_empty() => write!(f, "status {}", self.status),
            reason => write!(f, "status {} ({reason})", self.status),
        }
    }
}

impl std::error::Error for Refused {}

/// The REST API with the job's token (GH_TOKEN), at GITHUB_API_URL.
pub struct Github {
    api: String,
    token: String,
    http: ureq::Agent,
}

impl Github {
    pub fn from_env(env: &dyn Fn(&str) -> String) -> Result<Self> {
        let token = env("GH_TOKEN");
        ensure!(!token.is_empty(), "GH_TOKEN must hold the job's token");
        let api = match env("GITHUB_API_URL") {
            api if api.is_empty() => DEFAULT_API.to_owned(),
            api => api.trim_end_matches('/').to_owned(),
        };
        // The token goes nowhere but the forge's API, over TLS.
        ensure!(api.starts_with("https://"), "GITHUB_API_URL must be https");
        let http = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self { api, token, http })
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/{path}", self.api);
        let authorization = format!("Bearer {}", self.token);
        let response = match body {
            Some(body) => self
                .http
                .post(&url)
                .header("Authorization", &authorization)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", env!("CARGO_PKG_NAME"))
                .header("Content-Type", "application/json")
                .send(body.to_string().as_bytes()),
            None => self
                .http
                .get(&url)
                .header("Authorization", &authorization)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", env!("CARGO_PKG_NAME"))
                .call(),
        };
        let mut response = response.with_context(|| format!("{method} {path}"))?;
        let status = response.status();
        let text = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_to_string()
            .with_context(|| format!("{method} {path}"))?;
        if !status.is_success() {
            return Err(anyhow::Error::new(Refused::new(status.as_u16(), &text)))
                .with_context(|| format!("{method} {path}"));
        }
        serde_json::from_str(&text)
            .with_context(|| format!("{method} {path}: the response is not JSON"))
    }
}

impl Api for Github {
    fn artifact(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        crate::external::github_artifact(&self.api, &self.token, path, limit, TIMEOUT)
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.send("GET", path, None)
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.send("POST", path, Some(body))
    }
}

/// A workflow command's message, kept to its one line.
pub(super) fn annotate(kind: &str, message: &str) {
    let message = message
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A");
    println!("::{kind}::{message}");
}

/// The reviewed pull request and head, from the job's environment.
pub(super) struct Run {
    pub(super) repo: String,
    pub(super) pull: u64,
    pub(super) head: String,
}

impl Run {
    pub(super) fn read(env: &dyn Fn(&str) -> String) -> Result<Self> {
        let head = env("HEAD_SHA");
        let pull = positive(&Value::String(env("PULL")));
        let (Some(pull), true) = (pull, SHA.is_match(&head)) else {
            bail!("Review status requires a pull request number and an exact head SHA");
        };
        let repo = env("GITHUB_REPOSITORY");
        ensure!(
            super::REPO.is_match(&repo),
            "GITHUB_REPOSITORY must be OWNER/NAME"
        );
        Ok(Self { repo, pull, head })
    }

    pub(super) fn require_current(&self, api: &dyn Api, base: &str) -> Result<()> {
        ensure!(
            !base.is_empty(),
            "workflow_run publication requires the admitted base"
        );
        let pull = api.get(&format!("repos/{}/pulls/{}", self.repo, self.pull))?;
        ensure!(
            pull["number"] == self.pull
                && pull["state"] == "open"
                && pull["draft"] == false
                && pull["head"]["sha"] == self.head
                && pull["base"]["ref"] == base,
            "the reviewed pull request is no longer open and ready at the admitted head and base"
        );
        Ok(())
    }
}

/// The status for one finished run, or why it sets none.
#[derive(Clone, Debug, PartialEq)]
enum Status {
    Skip(String),
    Set {
        state: &'static str,
        description: String,
    },
}

/// The commit status `review`, from the jobs' results and the open pull
/// requests at the reviewed head. Success needs a checked APPROVE that was
/// posted, as the submitted review or else apply's comment, or an approval
/// the carry job carried, submitted as the review where real reviews are
/// on. With RECORD, the record job's: `pending`, no verdict, for a head
/// left to a dispatched review. A status belongs to the commit, so it is
/// set only when the triggering pull request is the one open there
/// (docs/review.md).
fn review_status(env: &dyn Fn(&str) -> String, run: &Run, open: &[u64]) -> Result<Status> {
    if open != [run.pull] {
        let open = open
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let open = if open.is_empty() { "none".into() } else { open };
        return Ok(Status::Skip(format!(
            "No review status on {}: its open pull requests are {open}, not only #{}",
            run.head, run.pull
        )));
    }
    if let Some(carried) = Carried::read(env)? {
        let (state, description) = if env("REAL_REVIEWS") == "true" && env("REVIEW_URL").is_empty()
        {
            (
                "failure",
                "The carried approval did not post; see the workflow run".to_owned(),
            )
        } else {
            ("success", carried.status())
        };
        return Ok(Status::Set { state, description });
    }
    if env("RECORD") == "true" {
        return Ok(Status::Set {
            state: "pending",
            description: RECORDED.to_owned(),
        });
    }
    let posted = !env("REVIEW_URL").is_empty()
        || (env("APPLY_RESULT") == "success" && !env("RESULT_URL").is_empty());
    let (state, description) = if env("CHECK_RESULT") != "success" || !posted {
        ("failure", "The review did not post; see the workflow run")
    } else {
        match env("VERDICT").as_str() {
            "APPROVE" => ("success", "The review approved this commit"),
            "CHANGES" => ("failure", "The review asked for changes"),
            _ => ("failure", "The review did not approve this commit"),
        }
    };
    Ok(Status::Set {
        state,
        description: description.to_owned(),
    })
}

/// Sets the status `review` on the head, after listing the open pull
/// requests there.
pub fn report_status(env: &dyn Fn(&str) -> String, api: &dyn Api) -> Result<()> {
    // Validated before the head goes into any request.
    let run = Run::read(env)?;
    let pulls = api.list(&format!("repos/{}/pulls?state=open", run.repo))?;
    let open: Vec<u64> = pulls
        .iter()
        .filter(|pull| pull["head"]["sha"] == run.head.as_str())
        .filter_map(|pull| pull["number"].as_u64())
        .collect();
    let mut status = review_status(env, &run, &open)?;
    // A record does not replace a status already there: a reopened pull
    // request's approved head keeps its approval. GitHub has no
    // compare-and-set, so a status set between this read and the write
    // below is overwritten; the next review sets it again.
    if env("RECORD") == "true"
        && matches!(status, Status::Set { .. })
        && let Some(existing) = latest_status(api, &run.repo, &run.head)?
    {
        status = Status::Skip(format!(
            "No review status recorded on {}: it has one already, {}",
            run.head,
            one_line(existing["state"].as_str().unwrap_or_default(), 20)
        ));
    }
    match status {
        Status::Skip(why) => annotate("notice", &why),
        Status::Set { state, description } => {
            if env("GITHUB_EVENT_NAME") == super::workflow_run::EVENT {
                run.require_current(api, &env("BASE"))?;
            }
            api.post(
                &format!("repos/{}/statuses/{}", run.repo, run.head),
                &json!({"context": "review", "state": state, "description": description,
                    "target_url": env("RUN_URL")}),
            )?;
        }
    }
    Ok(())
}

const LEFT: usize = 0;
const RIGHT: usize = 1;

/// For each side of a file, each line of its diff with the hunk it is in.
type Sides = [HashMap<u64, usize>; 2];

/// The lines a review comment can sit on, from the pull request's files as
/// the API lists them. A file without a `patch` (binary, or too large for
/// the API to show) has none.
fn diff_lines(files: &[Value]) -> HashMap<String, Sides> {
    let mut lines = HashMap::new();
    for file in files {
        let (Some(name), Some(patch)) = (file["filename"].as_str(), file["patch"].as_str()) else {
            continue;
        };
        let mut sides: Sides = Default::default();
        let (mut left, mut right, mut hunk) = (0, 0, None);
        for line in patch.split('\n') {
            if let Some(start) = HUNK.captures(line) {
                left = start[1].parse().unwrap_or_default();
                right = start[2].parse().unwrap_or_default();
                hunk = Some(hunk.map_or(0, |h| h + 1));
                continue;
            }
            // A context line is never empty (it starts with a space): this
            // is the end of a patch that ends in a newline.
            let Some(hunk) = hunk.filter(|_| !line.is_empty() && !line.starts_with('\\')) else {
                continue;
            };
            if !line.starts_with('-') {
                sides[RIGHT].insert(right, hunk);
                right += 1;
            }
            if !line.starts_with('+') {
                sides[LEFT].insert(left, hunk);
                left += 1;
            }
        }
        lines.insert(name.to_owned(), sides);
    }
    lines
}

/// A review comment, as the API takes it; its JSON, in this order, is
/// also what the review's digest is of.
#[derive(Debug, PartialEq, Serialize)]
struct Comment {
    path: String,
    line: u64,
    side: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_side: Option<&'static str>,
    body: String,
}

/// The review comment for an inline finding, or `None` where GitHub would
/// refuse its anchor and with it the whole review: a path or line outside
/// the diff, or lines across hunks.
fn review_comment(lines: &HashMap<String, Sides>, item: &Value) -> Option<Comment> {
    let (index, side) = if item["side"] == "LEFT" {
        (LEFT, "LEFT")
    } else {
        (RIGHT, "RIGHT")
    };
    let line = positive(&item["line"])?;
    let start = positive(&item["start_line"]).unwrap_or(line);
    let path = item["path"].as_str()?;
    let hunks = &lines.get(path)?[index];
    let hunk = hunks.get(&line)?;
    (hunks.get(&start) == Some(hunk)).then(|| Comment {
        path: path.to_owned(),
        line,
        side,
        start_line: (start < line).then_some(start),
        start_side: (start < line).then_some(side),
        body: item["body"].as_str().unwrap_or_default().to_owned(),
    })
}

/// The visible footer gh-aw's handler puts on a comment (messages_footer.cjs,
/// "> Generated by [workflow](run) for #N"), which a submitted review would
/// otherwise lack: without it a reader of an approval cannot get to the job
/// that made it (#592). Everything in it is this job's own context, never
/// agent output, so the review text cannot choose where it points; a footer
/// the text imitates comes before this one, which is last. As with gh-aw's
/// own footer, text that leaves a <details> or code fence open can still
/// fold this footer away or show it as code, under an imitation above it;
/// the raw body still ends with this one. It links the agent job where its
/// ID is known, else the run, and names the head the verdict is for, as the
/// review's commit_id binds it.
fn footer(env: &dyn Fn(&str) -> String, run_url: &str, run: &Run, job: Option<&str>) -> String {
    let link = match job {
        Some(job) => format!("{run_url}/job/{job}"),
        None => run_url.to_owned(),
    };
    // A workflow's name is the repository's; it is kept to plain
    // characters so that it neither ends the link text nor mentions anyone.
    let name: String = env("GITHUB_WORKFLOW")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " _.:()-".contains(c) {
                c
            } else {
                ' '
            }
        })
        .collect();
    let name = match name.trim() {
        "" => "review",
        name => name,
    };
    format!(
        "> Generated by [{name}]({link}) for #{} at {}",
        run.pull, run.head
    )
}

/// The agent job's ID the workflow passes, where it is a numeric job ID.
fn agent_job(env: &dyn Fn(&str) -> String) -> Option<String> {
    Some(env("AGENT_JOB")).filter(|job| RUN_ID.is_match(job))
}

struct Trailer {
    footer: String,
    configured: bool,
    job_marker: String,
    run_marker: String,
    run_id: String,
    server: String,
}

impl Trailer {
    fn read(
        env: &dyn Fn(&str) -> String,
        run: &Run,
        provenance_footer: Option<&str>,
        job: Option<&str>,
    ) -> Result<Self> {
        let run_id = env("GITHUB_RUN_ID");
        ensure!(RUN_ID.is_match(&run_id), "Review requires this run's ID");
        let server = match env("GITHUB_SERVER_URL") {
            server if server.is_empty() => DEFAULT_SERVER.to_owned(),
            server => server.trim_end_matches('/').to_owned(),
        };
        let run_url = format!("{server}/{}/actions/runs/{run_id}", run.repo);
        // The board uses the run marker to tie the review to this run.
        let run_marker = format!(
            "<!-- gh-aw-agentic-workflow: review, id: {run_id}, workflow_id: agentic-job, run: {run_url} -->"
        );
        let (footer, job_marker) = match provenance_footer {
            Some(template) => {
                safe_outputs::contract::check_provenance_footer(template)?;
                // The configured footer need not link the agent job, but
                // the review still needs to distinguish separate executions.
                let marker = job.map_or_else(String::new, |job| {
                    format!("<!-- agentic-job-review-job: {job} -->\n\n")
                });
                (template.replace("{run_url}", &run_url), marker)
            }
            None => (footer(env, &run_url, run, job), String::new()),
        };
        Ok(Self {
            footer,
            configured: provenance_footer.is_some(),
            job_marker,
            run_marker,
            run_id,
            server,
        })
    }

    fn suffix(&self, digest: &str) -> String {
        format!(
            "\n\n{}\n\n{}{digest}{}",
            self.footer, self.job_marker, self.run_marker
        )
    }
}

// The agent job ID is not available at admission. Reserve the widest u64
// decimal ID even when submit later has a shorter ID or none.
const MAX_AGENT_JOB: &str = "18446744073709551615";

pub(super) fn classifier_budget(
    env: &dyn Fn(&str) -> String,
    run: &Run,
    provenance_footer: Option<&str>,
) -> Result<usize> {
    let trailer = Trailer::read(env, run, provenance_footer, Some(MAX_AGENT_JOB))?;
    if trailer.configured {
        classifier::check_footer(&trailer.footer)?;
    }
    // Classifier reviews have no inline findings, hence no comment digest.
    let max = classifier::MAX_BODY_BYTES.saturating_sub(trailer.suffix("").len());
    ensure!(
        max > 0,
        "The review trailer leaves no room for a draft classifier result"
    );
    Ok(max.min(classifier::MAX_COMMENT_BYTES))
}

fn sha256_hex(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where a posted review or comment is, from what the API answered: its
/// `html_url` where that is one plain line on the server, else made from
/// its ID. It goes into $GITHUB_OUTPUT, where a newline would add an output.
fn posted_url(server: &str, data: &Value, fallback: impl FnOnce(u64) -> String) -> Result<String> {
    match data["html_url"].as_str() {
        Some(url)
            if url.starts_with(&format!("{server}/"))
                && !url.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            Ok(url.to_owned())
        }
        _ => Ok(fallback(
            data["id"].as_u64().context("the response names no id")?,
        )),
    }
}

/// With real reviews on, the verdict is posted once, as the pull request's
/// review, and apply posts no comment (#583); its URL, or empty where
/// nothing was submitted. OUTPUT is check's accepted output, read from
/// check's upload in this run, so what is submitted is exactly what check
/// and the collector's sanitizing passed, never text read back from the
/// forge. Nothing submitted (off, a noop, a run stopped at a limit, a moved
/// head, a failed submission) leaves the comment to apply as before. An
/// approval the carry job carried has no OUTPUT: its body is ours.
pub fn submit(
    env: &dyn Fn(&str) -> String,
    output: Option<&Value>,
    provenance_footer: Option<&str>,
    api: &dyn Api,
) -> Result<String> {
    if env("REAL_REVIEWS") != "true" {
        return Ok(String::new());
    }
    // Validated before any API call.
    let classifier = classifier::enabled(env)?;
    let run = Run::read(env)?;
    let job = agent_job(env);
    let base = env("BASE");
    ensure!(
        !classifier || !base.is_empty(),
        "A draft classifier review's submission needs the configured BASE"
    );
    let (verdict, output) = if let Some(carried) = Carried::read(env)? {
        // An approval of another head reviewed no draft and has no result.
        ensure!(
            !classifier,
            "A draft classifier review carries no earlier approval"
        );
        (Some(Verdict::Approve), carried.output())
    } else {
        // apply-partial is false for a review (`review task`): a run
        // stopped at a limit is not applied, so it is not submitted either.
        let checked = env("VERDICT");
        if env("CHECK_RESULT") != "success"
            || env("AGENT_EXIT") != "0"
            || !matches!(checked.as_str(), "APPROVE" | "CHANGES")
        {
            return Ok(String::new());
        }
        let output = output.context("Review submission requires check's accepted output")?;
        let labels = super::review_label_bound(env)?;
        let budget = classifier
            .then(|| {
                ensure!(
                    job.as_ref()
                        .is_none_or(|job| job.len() <= MAX_AGENT_JOB.len()),
                    "The draft classifier review's agent job ID is too long"
                );
                classifier_budget(env, &run, provenance_footer)
            })
            .transpose()?;
        let verdict =
            verdict::check_scoped(output, &run.pull.to_string(), budget, &run.repo, &labels)?;
        ensure!(
            Verdict::word(verdict) == checked,
            "Checked output does not match the checked verdict"
        );
        (verdict, output.clone())
    };
    let trailer = Trailer::read(env, &run, provenance_footer, job.as_deref())?;
    let run_id = trailer.run_id.as_str();
    let (repo, pull) = (&run.repo, run.pull);
    let current = api.get(&format!("repos/{repo}/pulls/{pull}"))?;
    if current["state"] != "open" || current["head"]["sha"] != run.head.as_str() {
        annotate(
            "notice",
            "No review submitted: the reviewed head is no longer current",
        );
        return Ok(String::new());
    }
    // Read again before publishing: the result names the title and
    // description check held it to, and the draft is to be on its base
    // still. An edit after this read and before the submission is not
    // seen here; the pass compares them again when it reads the review.
    if classifier {
        let fresh = classifier::Bound::of_pull(&current)
            .ok()
            .filter(|b| b.base == base && &b.repository == repo && b.pr == pull);
        if fresh.is_none_or(|b| classifier::bound_result(&output, &b).is_err()) {
            annotate(
                "notice",
                "No review submitted: the pull request is no longer the draft on its base with the title and description the classifier result names",
            );
            return Ok(String::new());
        }
    }
    let server = &trailer.server;
    // Inline findings go in the same review, as its comments, where their
    // lines are in the diff of the head just read, and the rest in its
    // body, so a bad anchor loses nothing and fails nothing. The files are
    // read only to place comments, never to decide whether to approve
    // (#540). At the same head the split, and so the body, is the same on
    // a re-run.
    let items = output["items"].as_array().map_or(&[][..], Vec::as_slice);
    let inline: Vec<&Value> = items
        .iter()
        .filter(|i| i["type"] == REVIEW_COMMENT)
        .collect();
    let lines = if inline.is_empty() {
        HashMap::new()
    } else {
        diff_lines(&api.list(&format!("repos/{repo}/pulls/{pull}/files"))?)
    };
    let mut placed: Vec<Option<Comment>> =
        inline.iter().map(|i| review_comment(&lines, i)).collect();
    // Each comment reads on its own in the diff: the policy's footer ends
    // it too.
    if trailer.configured {
        for comment in placed.iter_mut().flatten() {
            comment.body = format!("{}\n\n{}", comment.body, trailer.footer);
        }
    }
    let unplaced = inline
        .iter()
        .zip(&placed)
        .filter(|(_, p)| p.is_none())
        .map(|(i, _)| *i);
    let anchored: Vec<&Comment> = placed.iter().flatten().collect();
    let text = items
        .iter()
        .find(|i| i["type"] == "add_comment")
        .and_then(|i| i["body"].as_str())
        .context("the checked output has no verdict comment")?;
    // The anchored comments are not in the body text, so their digest is,
    // to make them part of the review's identity below: a re-run at this
    // head whose verdict is the same but whose inline findings differ is
    // another review, not the earlier one found again with these lost.
    let digest = if anchored.is_empty() {
        String::new()
    } else {
        let comments = serde_json::to_string(&anchored)?;
        format!(
            "<!-- agentic-job-review-comments: {} -->\n\n",
            sha256_hex(&comments)
        )
    };
    let body = format!(
        "{text}{}{}",
        inline_section(unplaced),
        trailer.suffix(&digest),
    );
    // The pass reads a larger body as no result; enforce the exact cap too.
    ensure!(
        !classifier || body.len() <= classifier::MAX_BODY_BYTES,
        "A draft classifier review's body, with its footer and run marker, must be at most {} bytes",
        classifier::MAX_BODY_BYTES
    );
    let (event, state) = match verdict {
        Some(Verdict::Approve) => ("APPROVE", "APPROVED"),
        _ => ("REQUEST_CHANGES", "CHANGES_REQUESTED"),
    };
    // A re-run of failed jobs after a failed submission, whose verdict
    // apply then posted as the comment, must not post it again as the
    // review. Apply names each comment it posts by run, last in the body
    // (its `agentic-job-applied` name, which check refuses in agent
    // output). Only a comment by the job token's bot or someone with write
    // access counts, as with the PAT: a commenter quoting the name must not
    // turn the review back into a comment.
    let comments = api.list(&format!("repos/{repo}/issues/{pull}/comments"))?;
    let applied = comments.iter().any(|c| {
        (c["user"]["login"] == BOT || WRITERS.iter().any(|w| c["author_association"] == *w))
            && c["body"]
                .as_str()
                .and_then(|body| APPLIED.captures_iter(body).last())
                .is_some_and(|name| &name[1] == run_id)
    });
    if applied {
        annotate(
            "notice",
            "No review submitted: an earlier attempt of this run posted the verdict as a comment",
        );
        return Ok(String::new());
    }
    // Nor is a review submitted twice: after a re-run, or a submission
    // whose response was lost. Only the same review counts, at this head
    // with this verdict and body; a re-run of all jobs submits its own,
    // whose footer or job marker names its own agent job, and pollers take
    // it as the latest.
    let review_url = |data: &Value| {
        posted_url(server, data, |id| {
            format!("{server}/{repo}/pull/{pull}#pullrequestreview-{id}")
        })
    };
    let earlier = || -> Result<Option<String>> {
        let reviews = api.list(&format!("repos/{repo}/pulls/{pull}/reviews"))?;
        reviews
            .iter()
            .find(|r| {
                r["user"]["login"] == BOT
                    && r["commit_id"] == run.head.as_str()
                    && r["state"] == state
                    && r["body"] == body.as_str()
            })
            .map(review_url)
            .transpose()
    };
    if let Some(found) = earlier()? {
        return Ok(found);
    }
    // commit_id prevents a racing push from making this an approval of new
    // code; stale-review dismissal in the branch ruleset is also required.
    // An APPROVE is submitted whatever files the pull request changes, the
    // workflows and this review's own files included (#540): whether it
    // suffices to merge is the merge policy and GitHub's code-owner rule
    // (docs/review.md), and the required ci and workflow-ingress checks
    // stay its deterministic guard.
    let mut review = json!({"commit_id": run.head, "event": event, "body": body});
    if !anchored.is_empty() {
        review["comments"] = serde_json::to_value(&anchored)?;
    }
    let workflow_run = env("GITHUB_EVENT_NAME") == super::workflow_run::EVENT;
    if workflow_run {
        run.require_current(api, &base)?;
    }
    let error = match api.post(&format!("repos/{repo}/pulls/{pull}/reviews"), &review) {
        Ok(data) => return review_url(&data),
        Err(error) => error,
    };
    // Posted all the same, the review is not to be posted again as the
    // comment.
    if let Ok(Some(posted)) = earlier() {
        return Ok(posted);
    }
    let Some(refused) = error.downcast_ref::<Refused>() else {
        return Err(error);
    };
    annotate("error", &format!("Submitting the review failed: {refused}"));
    if refused.status != 422 {
        return Err(error);
    }
    // GitHub refused the submission (a locked conversation, for example):
    // the verdict is posted as the plain comment apply would otherwise
    // post, saying the review could not be submitted and why, so the pull
    // request does not sit blocked with no explanation. Its URL counts as
    // posted for the status, and apply posts nothing beside it.
    let why = match &refused.why {
        Some((message, _)) if !message.is_empty() => format!(" ({})", escape(message)),
        _ => String::new(),
    };
    let reviewed = if workflow_run {
        run.require_current(api, &base)?;
        super::verdict::reviewed_sha(&run.head)
    } else {
        String::new()
    };
    let comment = format!(
        "{text}{}{reviewed}\n\nThe review could not be submitted: GitHub refused it with status 422{why}.\n\n{}\n\n{}",
        inline_section(inline),
        trailer.footer,
        trailer.run_marker,
    );
    let data = api.post(
        &format!("repos/{repo}/issues/{pull}/comments"),
        &json!({"body": comment}),
    )?;
    posted_url(server, &data, |id| {
        format!("{server}/{repo}/pull/{pull}#issuecomment-{id}")
    })
}

/// Appends `review-url=URL` to the step's $GITHUB_OUTPUT.
pub fn write_output(path: &Path, url: &str) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    writeln!(file, "review-url={url}").with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RUN: &str = "https://github.com/owner/repo/actions/runs/77";
    const MARKER: &str = "<!-- gh-aw-agentic-workflow: review, id: 77, workflow_id: agentic-job, run: https://github.com/owner/repo/actions/runs/77 -->";
    const REVIEW_URL: &str = "https://github.com/owner/repo/pull/12#pullrequestreview-5";
    const COMMENT_URL: &str = "https://github.com/owner/repo/issues/12#issuecomment-9";

    fn footer() -> String {
        format!("> Generated by [review]({RUN}/job/91) for #12 at {HEAD}")
    }

    fn trailer() -> String {
        format!("{}\n\n{MARKER}", footer())
    }

    fn environment(changes: &[(&str, &str)]) -> HashMap<String, String> {
        let mut env: HashMap<String, String> = [
            ("REAL_REVIEWS", "true"),
            ("PULL", "12"),
            ("HEAD_SHA", HEAD),
            ("CHECK_RESULT", "success"),
            ("AGENT_EXIT", "0"),
            ("VERDICT", "APPROVE"),
            ("GITHUB_REPOSITORY", "owner/repo"),
            ("GITHUB_RUN_ID", "77"),
            ("GITHUB_WORKFLOW", "review"),
            ("AGENT_JOB", "91"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (key, value) in changes {
            env.insert((*key).to_owned(), (*value).to_owned());
        }
        env
    }

    fn checked(body: &str) -> Value {
        json!({"items": [{"type": "add_comment", "body": body}], "errors": []})
    }

    /// GitHub as the tests need it: what it lists, and what was posted.
    #[derive(Default)]
    struct Fake {
        sha: Option<&'static str>,
        closed: bool,
        /// Other changes to the pull request, a draft with a title and body.
        edits: Vec<(&'static str, Value)>,
        comments: Vec<Value>,
        reviews: RefCell<Vec<Value>>,
        files: Vec<Value>,
        pulls: Vec<Value>,
        /// The head's statuses, newest first.
        statuses: Vec<Value>,
        /// What the review submission fails with, and whether it posted.
        refuse: Option<(u16, &'static str, bool)>,
        posted: RefCell<Vec<(String, Value)>>,
    }

    impl Api for Fake {
        fn get(&self, path: &str) -> Result<Value> {
            let path = path.split('?').next().unwrap();
            Ok(match path {
                "repos/owner/repo/pulls/12" => {
                    let mut pull = classifier::tests::draft("owner/repo", 12);
                    pull["state"] = json!(if self.closed { "closed" } else { "open" });
                    pull["head"]["sha"] = json!(self.sha.unwrap_or(HEAD));
                    for (pointer, value) in &self.edits {
                        *pull.pointer_mut(pointer).unwrap() = value.clone();
                    }
                    pull
                }
                "repos/owner/repo/issues/12/comments" => json!(self.comments),
                "repos/owner/repo/pulls/12/reviews" => json!(*self.reviews.borrow()),
                "repos/owner/repo/pulls/12/files" => json!(self.files),
                "repos/owner/repo/pulls" | "repos/o/r/pulls" => json!(self.pulls),
                p if p == format!("repos/o/r/commits/{HEAD}/statuses") => json!(self.statuses),
                _ => panic!("unexpected GET {path}"),
            })
        }

        fn post(&self, path: &str, body: &Value) -> Result<Value> {
            if path.ends_with("/reviews")
                && let Some((status, data, posted)) = self.refuse
            {
                if posted {
                    self.reviews
                        .borrow_mut()
                        .push(json!({"user": {"login": BOT},
                        "html_url": "https://github.com/owner/repo/pull/12#pullrequestreview-6",
                        "commit_id": HEAD, "state": "APPROVED", "body": body["body"]}));
                }
                return Err(anyhow::Error::new(Refused::new(status, data)))
                    .context(format!("POST {path}"));
            }
            self.posted
                .borrow_mut()
                .push((path.to_owned(), body.clone()));
            Ok(if path.ends_with("/reviews") {
                json!({"id": 5, "html_url": REVIEW_URL})
            } else {
                json!({"id": 9, "html_url": COMMENT_URL})
            })
        }
    }

    fn run_submit(fake: &Fake, changes: &[(&str, &str)], output: &Value) -> Result<String> {
        let env = environment(changes);
        submit(
            &|key| env.get(key).cloned().unwrap_or_default(),
            Some(output),
            output["provenance_footer"].as_str(),
            fake,
        )
    }

    #[test]
    fn workflow_run_refuses_a_head_that_moves_before_a_write() {
        struct MovingHead {
            forge: Fake,
            live_reads: std::cell::Cell<usize>,
            move_on_read: usize,
        }

        impl Api for MovingHead {
            fn get(&self, path: &str) -> Result<Value> {
                let mut response = self.forge.get(path)?;
                if path == "repos/owner/repo/pulls/12" {
                    let read = self.live_reads.get() + 1;
                    self.live_reads.set(read);
                    if read >= self.move_on_read {
                        response["head"]["sha"] = json!("b".repeat(40));
                    }
                }
                Ok(response)
            }

            fn post(&self, path: &str, body: &Value) -> Result<Value> {
                self.forge.post(path, body)
            }
        }

        for move_on_read in [1, 2, 3, usize::MAX] {
            let api = MovingHead {
                forge: Fake {
                    edits: vec![("/draft", json!(false)), ("/base/ref", json!("main"))],
                    pulls: vec![json!({"number": 12, "head": {"sha": HEAD}})],
                    refuse: Some((422, r#"{"message":"Review refused"}"#, false)),
                    ..Fake::default()
                },
                live_reads: std::cell::Cell::new(0),
                move_on_read,
            };
            let values = environment(&[
                ("GITHUB_EVENT_NAME", "workflow_run"),
                ("BASE", "main"),
                ("APPLY_RESULT", "success"),
                ("RESULT_URL", COMMENT_URL),
            ]);
            let env = |key: &str| values.get(key).cloned().unwrap_or_default();
            let result = submit(&env, Some(&checked("VERDICT: APPROVE")), None, &api);
            if move_on_read == usize::MAX {
                assert_eq!(result.unwrap(), COMMENT_URL);
                assert!(
                    api.forge.posted.borrow()[0].1["body"]
                        .as_str()
                        .unwrap()
                        .contains(&verdict::reviewed_sha(HEAD))
                );
                report_status(&env, &api).unwrap();
                assert_eq!(
                    api.forge.posted.borrow()[1].0,
                    format!("repos/owner/repo/statuses/{HEAD}")
                );
            } else {
                if move_on_read == 1 {
                    assert_eq!(result.unwrap(), "");
                } else {
                    assert!(result.is_err());
                }
                assert!(report_status(&env, &api).is_err());
                assert!(api.forge.posted.borrow().is_empty());
            }
        }
    }

    // A carried approval is submitted with our body, without check's
    // output or the agent, and without real reviews nothing is submitted.
    #[test]
    fn a_carried_approval_is_submitted_with_its_own_body() {
        let before = "b".repeat(40);
        let carried = [
            ("CARRIED_FROM", before.as_str()),
            ("CARRIED_WHY", "rebase"),
            ("CHECK_RESULT", "skipped"),
            ("AGENT_EXIT", ""),
            ("VERDICT", ""),
            ("AGENT_JOB", ""),
        ];
        let fake = Fake::default();
        let env = environment(&carried);
        let env = |key: &str| env.get(key).cloned().unwrap_or_default();
        assert_eq!(submit(&env, None, None, &fake).unwrap(), REVIEW_URL);
        let body = format!(
            "VERDICT: APPROVE\n\nNo new review ran: this head is the same changes rebased onto the base branch of {before}, which the review approved.\n\n> Generated by [review]({RUN}) for #12 at {HEAD}\n\n{MARKER}"
        );
        assert_eq!(
            reviews(&fake),
            [json!({"commit_id": HEAD, "event": "APPROVE", "body": body})]
        );
        let fake = Fake::default();
        assert_eq!(
            submit(&env, None, Some("> Example [run]({run_url})"), &fake).unwrap(),
            REVIEW_URL
        );
        let configured = body.split_once("\n\n> Generated by").unwrap().0;
        assert_eq!(
            reviews(&fake)[0]["body"],
            format!("{configured}\n\n> Example [run]({RUN})\n\n{MARKER}")
        );

        let off = Fake::default();
        let env = environment(&[carried.as_slice(), &[("REAL_REVIEWS", "")]].concat());
        let env = |key: &str| env.get(key).cloned().unwrap_or_default();
        assert_eq!(submit(&env, None, None, &off).unwrap(), "");
        assert!(reviews(&off).is_empty());

        let bad = environment(&[carried.as_slice(), &[("CARRIED_WHY", "squash")]].concat());
        let bad = |key: &str| bad.get(key).cloned().unwrap_or_default();
        assert!(submit(&bad, None, None, &Fake::default()).is_err());
        // Not carried, a review needs check's output.
        let env = environment(&[]);
        let env = |key: &str| env.get(key).cloned().unwrap_or_default();
        assert!(submit(&env, None, None, &Fake::default()).is_err());
    }

    fn reviews(fake: &Fake) -> Vec<Value> {
        let posted = fake.posted.borrow();
        posted
            .iter()
            .filter(|(path, _)| path.ends_with("/reviews"))
            .map(|(_, body)| body.clone())
            .collect()
    }

    #[test]
    fn submit_cli_uses_the_staged_checked_or_carried_policy() {
        use std::fs;

        use crate::policy::{Bounds, Compile, Kind, Request, tests::BOUNDS};
        use crate::review::Exit;
        use clap::Parser;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let checked_dir = root.join("checked");
        let job = root.join("job");
        let raw = job.join("safe-outputs");
        fs::create_dir(&checked_dir).unwrap();
        fs::create_dir_all(&raw).unwrap();
        let accepted = checked_dir.join("agent_output.json");
        let carried_policy = root.join("carried-policy.json");
        let step_output = root.join("step-output");
        let input_policy = job.join("policy.json");
        let footer = format!("> Checked policy: {} [run]({{run_url}})", "界".repeat(450));
        let bounds: Bounds = toml::from_str(&format!(
            "native_handlers = [\"add_comment\"]\n{}\n[provenance]\nfooter = {footer:?}\n",
            BOUNDS.replace("example-org/*", "owner/repo")
        ))
        .unwrap();
        let mut policy = bounds
            .compile(&Request {
                repo: "owner/repo",
                clone_url: "https://github.com/owner/repo",
                base: "main",
                kind: Kind::Analysis,
                outputs: "add_comment",
                max_outputs: "1",
                job_token: false,
                pull_request: None,
                pull_author: None,
                output_repo: None,
                item_repo: None,
                private: false,
            })
            .unwrap();
        fs::write(&input_policy, serde_json::to_vec(&policy).unwrap()).unwrap();
        let checked_trailer = format!(
            "\n\n{}\n\n<!-- agentic-job-review-job: {MAX_AGENT_JOB} -->\n\n{MARKER}",
            footer.replace("{run_url}", RUN)
        );
        for (path, label) in [
            (carried_policy.clone(), "Carried policy"),
            (root.join("policy.json"), "Wrong policy"),
        ] {
            policy.provenance_footer = Some(format!("> {label}: [run]({{run_url}})"));
            fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
        }
        let result = classified("APPROVE");
        let text = result["items"][0]["body"].as_str().unwrap();
        let text = format!(
            "{text}{}",
            "x".repeat(classifier::MAX_BODY_BYTES - checked_trailer.len() - text.len())
        );
        fs::write(
            raw.join(crate::check::OUTPUTS_FILE),
            format!("{}\n", json!({"type":"add_comment", "body":text})),
        )
        .unwrap();
        let collected = crate::collect::collect_dir(&raw, &policy).unwrap();
        assert!(collected.errors.is_empty(), "{:?}", collected.errors);
        fs::write(&accepted, serde_json::to_vec(&collected).unwrap()).unwrap();
        let report = checked_dir.join("report.json");
        assert_eq!(
            crate::check::run(&crate::check::Args {
                policy: input_policy,
                outputs: raw,
                collected: accepted.clone(),
                report: Some(report),
                stage: Some(checked_dir.clone()),
                comment_repo: Some("owner/repo".into()),
                comment_target: Some(12),
                run_id: Some("77".into()),
                review_head: None,
                continuation_context: None,
                run_attempt: None,
                base_secret_evidence: None,
                run_summary: None,
                stopped: false,
            })
            .unwrap(),
            Exit::Success
        );

        // Run check's actual upload assembly: it replaces the collector's
        // file with the report's accepted items and puts their policy beside it.
        fs::remove_file(&accepted).unwrap();
        let workflow =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/check.yml");
        let yaml =
            yaml_rust2::YamlLoader::load_from_str(&fs::read_to_string(workflow).unwrap()).unwrap();
        let stage = yaml[0]["jobs"]["check"]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .find(|step| step["name"].as_str() == Some("Put the patch beside the ingested outputs"))
            .unwrap()["run"]
            .as_str()
            .unwrap();
        let got = std::process::Command::new("bash")
            .args(["-eo", "pipefail", "-c", stage])
            .envs([
                ("JOB_DIR", job.as_path()),
                ("GH_AW_TMP", &checked_dir),
                ("RUNNER_TEMP", root),
            ])
            .output()
            .unwrap();
        assert!(got.status.success(), "{got:?}");

        let before = "b".repeat(40);
        let carried = [("CARRIED_FROM", before.as_str()), ("CARRIED_WHY", "rebase")];
        let classified = [CLASSIFIER.as_slice(), &[("AGENT_JOB", MAX_AGENT_JOB)]].concat();
        let submit = |flag, path: &Path, changes: &[(&str, &str)], fixture: &Fake| {
            let cli = crate::cli::Cli::try_parse_from([
                "agentic-job",
                "review",
                "submit",
                flag,
                path.to_str().unwrap(),
                "--output",
                step_output.to_str().unwrap(),
            ])
            .unwrap();
            let crate::cli::Command::Review(command) = cli.command else {
                panic!("expected review command")
            };
            let env = environment(changes);
            command.run_with_api(
                &|key| env.get(key).cloned().unwrap_or_default(),
                Some(fixture),
                &mut std::io::sink(),
            )
        };
        let expected = format!("{text}{checked_trailer}");
        assert_eq!(expected.len(), classifier::MAX_BODY_BYTES);
        for (flag, path, changes, footer) in [
            (
                "--accepted",
                &accepted,
                classified.as_slice(),
                expected.as_str(),
            ),
            (
                "--policy",
                &carried_policy,
                &carried[..],
                &format!("\n\n> Carried policy: [run]({RUN})\n\n"),
            ),
        ] {
            fs::write(&step_output, "").unwrap();
            let fixture = Fake::default();
            submit(flag, path, changes, &fixture).unwrap();
            let posted = reviews(&fixture);
            let [review] = posted.as_slice() else {
                panic!("expected one review: {posted:?}")
            };
            assert_eq!(review["event"], "APPROVE");
            assert_eq!(review["commit_id"], HEAD);
            let body = review["body"].as_str().unwrap();
            if flag == "--accepted" {
                assert_eq!(body, footer);
            } else {
                assert!(body.contains(footer), "{body}");
            }
            assert!(!body.contains("Wrong policy"));
            assert_eq!(
                fs::read_to_string(&step_output).unwrap(),
                format!("review-url={REVIEW_URL}\n")
            );
        }
        fs::remove_file(checked_dir.join("policy.json")).unwrap();
        let fixture = Fake::default();
        let err = submit("--accepted", &accepted, &CLASSIFIER, &fixture).unwrap_err();
        assert!(format!("{err:#}").contains("policy.json"));
        assert!(fixture.posted.borrow().is_empty());
    }

    #[test]
    fn escalation_is_not_submitted_as_a_second_review_or_lost_from_checked_output() {
        let label = json!({"type":"add_labels","repo":"owner/repo","item_number":12,"labels":["security-triage"]});
        let bound = json!({"max":1,"allowed":["security-triage"]}).to_string();
        let changes = [("REVIEW_LABEL_BOUND", bound.as_str())];
        let mut output = checked(
            "VERDICT: APPROVE\nimportant: Human review requested for an unbounded security risk.",
        );
        output["items"]
            .as_array_mut()
            .unwrap()
            .insert(0, label.clone());
        let fake = Fake::default();
        assert_eq!(run_submit(&fake, &changes, &output).unwrap(), REVIEW_URL);
        assert_eq!(reviews(&fake).len(), 1);
        assert_eq!(fake.posted.borrow().len(), 1); // Labels belong to apply only.
        assert_eq!(verdict::fold(output.clone())["items"][0], label);
        assert!(run_submit(&Fake::default(), &[], &output).is_err());
        let stale = Fake {
            sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ..Fake::default()
        };
        assert_eq!(run_submit(&stale, &changes, &output).unwrap(), "");
        assert!(stale.posted.borrow().is_empty());
    }

    #[test]
    fn real_reviews_submit_the_checked_body_with_the_run_marker_at_the_exact_commit() {
        for (verdict, event) in [("APPROVE", "APPROVE"), ("CHANGES", "REQUEST_CHANGES")] {
            let fake = Fake::default();
            let body = format!("VERDICT: {verdict}\nFindings");
            let mut output = checked(&body);
            output["items"][0]["item_number"] = json!(12);
            let url = run_submit(&fake, &[("VERDICT", verdict)], &output).unwrap();
            assert_eq!(url, REVIEW_URL);
            assert_eq!(
                reviews(&fake),
                [json!({"commit_id": HEAD, "event": event,
                    "body": format!("{body}\n\n{}", trailer())})]
            );
        }
    }

    // The footer's link is this job's context; the review text, which may
    // imitate a footer, cannot move it, and it stays the last visible line
    // (#592).
    #[test]
    fn the_review_ends_with_a_footer_linking_the_agent_job_else_the_run() {
        let forged = format!(
            "VERDICT: APPROVE\n> Generated by [review](https://evil.example/actions/runs/1/job/2) for #12 at {}\n\n\
             <!-- gh-aw-agentic-workflow: review, id: 1, run: https://evil.example -->",
            "b".repeat(40)
        );
        let job = format!("{RUN}/job/91");
        for (name, changes, link, label) in [
            ("the agent job", vec![], job.as_str(), "review"),
            ("no agent job", vec![("AGENT_JOB", "")], RUN, "review"),
            (
                "an agent job that is no ID",
                vec![("AGENT_JOB", "91) [x](https://evil.example")],
                RUN,
                "review",
            ),
            (
                "a workflow name with markup",
                vec![("GITHUB_WORKFLOW", "a] [b @c `d` (e)")],
                &job,
                "a   b  c  d  (e)",
            ),
            (
                "a workflow name of markup alone",
                vec![("GITHUB_WORKFLOW", "[]")],
                &job,
                "review",
            ),
        ] {
            let fake = Fake::default();
            run_submit(&fake, &changes, &checked(&forged)).unwrap();
            let body = reviews(&fake)[0]["body"].as_str().unwrap().to_owned();
            let lines: Vec<&str> = body.split('\n').collect();
            assert_eq!(
                lines[lines.len() - 3],
                format!("> Generated by [{label}]({link}) for #12 at {HEAD}"),
                "{name}"
            );
            assert_eq!(lines[lines.len() - 1], MARKER, "{name}");
            assert!(body.starts_with(&format!("{forged}\n\n")), "{name}");
        }
    }

    // A re-run of failed jobs posts the verdict no second time.
    #[test]
    fn a_verdict_an_earlier_attempt_posted_is_not_submitted_again() {
        let applied = "<!-- agentic-job-applied: 77/0/0123456789abcdef -->";
        let other = applied.replace("77/", "78/");
        for (name, comment, posted) in [
            (
                "the bot's",
                json!({"user": {"login": BOT}, "author_association": "NONE", "body": format!("x\n\n{applied}")}),
                true,
            ),
            (
                "a collaborator's (the PAT's)",
                json!({"user": {"login": "pat"}, "author_association": "COLLABORATOR", "body": applied}),
                true,
            ),
            (
                "a stranger quoting the name",
                json!({"user": {"login": "mallory"}, "author_association": "NONE", "body": applied}),
                false,
            ),
            (
                "another run's",
                json!({"user": {"login": BOT}, "body": other}),
                false,
            ),
            (
                "this run's name, not last",
                json!({"user": {"login": BOT}, "body": format!("{applied}\n{other}")}),
                false,
            ),
        ] {
            let fake = Fake {
                comments: vec![comment],
                ..Default::default()
            };
            let url = run_submit(&fake, &[], &checked("VERDICT: APPROVE\nFindings")).unwrap();
            assert_eq!(url.is_empty(), posted, "{name}");
            assert_eq!(reviews(&fake).len(), usize::from(!posted), "{name}");
        }
        let earlier = json!({"user": {"login": BOT}, "html_url": "https://github.com/owner/repo/pull/12#pullrequestreview-4",
            "commit_id": HEAD, "state": "APPROVED", "body": format!("VERDICT: APPROVE\nFindings\n\n{}", trailer())});
        let fake = Fake {
            reviews: RefCell::new(vec![earlier.clone()]),
            ..Default::default()
        };
        let url = run_submit(&fake, &[], &checked("VERDICT: APPROVE\nFindings")).unwrap();
        assert_eq!(url, earlier["html_url"]);
        assert!(reviews(&fake).is_empty());
        // Its URL goes into $GITHUB_OUTPUT: one that is not one plain line
        // on the server is made from its ID instead.
        let mut odd = earlier.clone();
        odd["html_url"] = json!("https://github.com/x\nreview-url=https://evil.example");
        odd["id"] = json!(4);
        let fake = Fake {
            reviews: RefCell::new(vec![odd]),
            ..Default::default()
        };
        let url = run_submit(&fake, &[], &checked("VERDICT: APPROVE\nFindings")).unwrap();
        assert_eq!(url, earlier["html_url"]);
        // Only the same review: another author, head, verdict or body is
        // another review, which is submitted.
        for (key, value) in [
            ("user", json!({"login": "mallory"})),
            ("commit_id", json!("b".repeat(40))),
            ("state", json!("CHANGES_REQUESTED")),
            ("body", json!("VERDICT: APPROVE\nOther findings")),
        ] {
            let mut other = earlier.clone();
            other[key] = value;
            let fake = Fake {
                reviews: RefCell::new(vec![other]),
                ..Default::default()
            };
            let url = run_submit(&fake, &[], &checked("VERDICT: APPROVE\nFindings")).unwrap();
            assert_eq!(url, REVIEW_URL, "{key}");
        }
    }

    // A submission whose response was lost is not posted again as the
    // comment; a 422 refusal (a locked conversation, for example) is posted
    // as the comment, saying why (#1287); other failures fail the run.
    #[test]
    fn a_failed_submission_counts_if_posted_else_a_422_is_the_comment() {
        let output = checked("VERDICT: APPROVE\nFindings");
        let lost = Fake {
            refuse: Some((502, "", true)),
            ..Default::default()
        };
        let url = run_submit(&lost, &[], &output).unwrap();
        assert_eq!(
            url,
            "https://github.com/owner/repo/pull/12#pullrequestreview-6"
        );
        assert!(lost.posted.borrow().is_empty());

        let errors = r#"{"message": "lock prevents review", "errors": [{"code": "custom"}]}"#;
        for (data, why) in [
            (errors, " (lock prevents review)"),
            ("{}", ""),
            ("lock prevents review", ""),
            (
                r#"{"message": "a [link](x) @user"}"#,
                r" (a \[link\]\(x\) \@user)",
            ),
        ] {
            let fake = Fake {
                refuse: Some((422, data, false)),
                ..Default::default()
            };
            assert_eq!(run_submit(&fake, &[], &output).unwrap(), COMMENT_URL);
            let posted = fake.posted.borrow();
            assert_eq!(posted.len(), 1);
            assert_eq!(posted[0].0, "repos/owner/repo/issues/12/comments");
            assert_eq!(
                posted[0].1["body"],
                format!(
                    "VERDICT: APPROVE\nFindings\n\nThe review could not be submitted: GitHub refused it with status 422{why}.\n\n{}",
                    trailer()
                )
            );
        }
        assert_eq!(
            Refused::new(422, errors).to_string(),
            r#"status 422 (lock prevents review; errors: [{"code":"custom"}])"#
        );

        let denied = Fake {
            refuse: Some((
                403,
                r#"{"message": "Resource not accessible by integration"}"#,
                false,
            )),
            ..Default::default()
        };
        let err = run_submit(&denied, &[], &output).unwrap_err();
        assert!(
            format!("{err:#}").contains("status 403 (Resource not accessible by integration)"),
            "{err:#}"
        );
        assert!(denied.posted.borrow().is_empty());
    }

    // An empty result is what lets apply post the comment instead.
    #[test]
    fn off_incomplete_runs_noops_and_stale_heads_submit_nothing() {
        let output = checked("VERDICT: APPROVE\nFindings");
        for changes in [
            ("REAL_REVIEWS", ""),
            ("REAL_REVIEWS", "false"),
            ("CHECK_RESULT", "failure"),
            ("AGENT_EXIT", "3"),
            ("AGENT_EXIT", "124"),
            ("AGENT_EXIT", ""),
            ("VERDICT", ""),
        ] {
            let fake = Fake::default();
            assert_eq!(
                run_submit(&fake, &[changes], &output).unwrap(),
                "",
                "{changes:?}"
            );
            assert!(fake.posted.borrow().is_empty());
        }
        for fake in [
            Fake {
                sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                ..Default::default()
            },
            Fake {
                closed: true,
                ..Default::default()
            },
        ] {
            assert_eq!(run_submit(&fake, &[], &output).unwrap(), "");
            assert!(fake.posted.borrow().is_empty());
        }
    }

    #[test]
    fn the_checked_output_must_match_the_checked_verdict_and_pull_request() {
        for (output, error) in [
            (checked("VERDICT: CHANGES"), "does not match"),
            (checked("Findings only"), "must start with VERDICT"),
            (
                json!({"items": [{"type": "add_comment", "body": "VERDICT: APPROVE", "item_number": 13}]}),
                "triggering pull request",
            ),
            (json!({"items": [{"type": "noop"}]}), "does not match"),
            (json!({"items": []}), "exactly one"),
        ] {
            let fake = Fake::default();
            let err = run_submit(&fake, &[], &output).unwrap_err().to_string();
            assert!(err.contains(error), "{err}");
            assert!(fake.posted.borrow().is_empty());
        }
        for changes in [
            ("HEAD_SHA", "main"),
            ("PULL", "0"),
            ("GITHUB_RUN_ID", "7 -->"),
            ("GITHUB_RUN_ID", ""),
            ("GITHUB_REPOSITORY", "owner/repo/../x"),
        ] {
            let fake = Fake::default();
            assert!(
                run_submit(&fake, &[changes], &checked("VERDICT: APPROVE")).is_err(),
                "{changes:?}"
            );
            assert!(fake.posted.borrow().is_empty());
        }
    }

    // The policy's provenance footer, which check's report carries, takes
    // the place of this job's line under the review and ends each of its
    // comments; the run marker stays last.
    #[test]
    fn a_configured_provenance_footer_ends_the_review_and_its_comments() {
        let files = vec![json!({"filename": "src/a.rs", "patch": "@@ -1,1 +1,2 @@\n one\n+two"})];
        let output = json!({
            "items": [
                {"type": REVIEW_COMMENT, "path": "src/a.rs", "line": 2, "body": "finding"},
                {"type": "add_comment", "body": "VERDICT: APPROVE\nFine."},
            ],
            "errors": [],
            "provenance_footer": "> Example footer, [run]({run_url})",
        });
        let fake = Fake {
            files,
            ..Default::default()
        };
        run_submit(&fake, &[], &output).unwrap();
        let review = &reviews(&fake)[0];
        let footer = format!("> Example footer, [run]({RUN})");
        let body = review["body"].as_str().unwrap();
        assert!(body.starts_with(&format!(
            "VERDICT: APPROVE\nFine.\n\n{footer}\n\n<!-- agentic-job-review-job: 91 -->\n\n"
        )));
        assert!(body.ends_with(MARKER), "{body}");
        assert!(!body.contains("Generated by"), "{body}");
        assert_eq!(
            review["comments"][0]["body"],
            format!("finding\n\n{footer}")
        );

        // A footer check would not have accepted is no footer.
        let mut bad = output.clone();
        bad["provenance_footer"] = json!("/merge");
        assert!(run_submit(&Fake::default(), &[], &bad).is_err());
    }

    // Under the policy's footer a re-run of all jobs, with its own agent
    // job, still submits its verdict when an earlier attempt's same text
    // was superseded; a retry of the same agent job finds its review.
    #[test]
    fn a_configured_provenance_footer_keeps_reruns_apart() {
        let mut output = checked("VERDICT: CHANGES\nNo.");
        output["provenance_footer"] = json!("> Example footer, [run]({run_url})");
        let changes = [("VERDICT", "CHANGES")];
        let first = Fake::default();
        run_submit(&first, &changes, &output).unwrap();
        let earlier = &reviews(&first)[0];
        let fake = Fake {
            reviews: RefCell::new(vec![
                json!({"user": {"login": BOT}, "id": 4, "commit_id": HEAD,
                    "state": "CHANGES_REQUESTED", "body": earlier["body"]}),
                json!({"user": {"login": BOT}, "id": 5, "commit_id": HEAD,
                    "state": "APPROVED", "body": "VERDICT: APPROVE"}),
            ]),
            ..Default::default()
        };
        run_submit(&fake, &[changes[0], ("AGENT_JOB", "93")], &output).unwrap();
        let rerun = reviews(&fake);
        assert_eq!(rerun.len(), 1);
        assert_eq!(
            rerun[0]["body"],
            earlier["body"].as_str().unwrap().replace(
                "<!-- agentic-job-review-job: 91 -->",
                "<!-- agentic-job-review-job: 93 -->"
            )
        );
        let retry = Fake {
            reviews: fake.reviews.clone(),
            ..Default::default()
        };
        assert_eq!(
            run_submit(&retry, &changes, &output).unwrap(),
            "https://github.com/owner/repo/pull/12#pullrequestreview-4"
        );
        assert!(reviews(&retry).is_empty());
    }

    // Inline findings are the review's own comments where GitHub can anchor
    // them, and its body's otherwise, so no anchor fails the submission
    // (#516).
    #[test]
    fn inline_comments_are_placed_where_the_diff_has_their_lines_else_in_the_body() {
        let files = vec![
            json!({"filename": "src/a.rs", "patch": "@@ -1,3 +1,4 @@\n one\n-two\n+TWO\n+three\n four\n@@ -20,2 +21,2 @@ fn x()\n x\n-y\n+Y\n\\ No newline at end of file"}),
            json!({"filename": "bin.png"}),
        ];
        let inline = |fields: Value| {
            let mut item = json!({"type": REVIEW_COMMENT, "body": format!("finding {}", fields["line"].as_str().map_or_else(|| fields["line"].to_string(), str::to_owned))});
            item.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            item
        };
        let items = vec![
            inline(json!({"path": "src/a.rs", "line": 3})),
            json!({"type": "add_comment", "body": "VERDICT: CHANGES\nFindings"}),
            inline(
                json!({"path": "src/a.rs", "line": 2, "side": "LEFT", "pull_request_number": 12}),
            ),
            inline(json!({"path": "src/a.rs", "line": "4", "start_line": "2"})),
            inline(json!({"path": "src/a.rs", "line": 21, "start_line": 21})),
            inline(json!({"path": "src/a.rs", "line": 22, "start_line": 4})), // across hunks
            inline(json!({"path": "src/a.rs", "line": 5})),                   // outside the diff
            // The base's line 3 is "four", line 4 of the head.
            inline(json!({"path": "src/a.rs", "line": 3, "side": "LEFT"})),
            inline(json!({"path": "src/a.rs", "line": 22, "side": "LEFT"})),
            inline(json!({"path": "other.rs", "line": 1})),
            inline(json!({"path": "bin.png", "line": 1})),
        ];
        let text = "VERDICT: CHANGES\nFindings\n\n### Inline findings\n\
            \n**src/a.rs, lines 4-22**\n\nfinding 22\n\
            \n**src/a.rs, line 5**\n\nfinding 5\n\
            \n**src/a.rs, line 22 of the base**\n\nfinding 22\n\
            \n**other.rs, line 1**\n\nfinding 1\n\
            \n**bin.png, line 1**\n\nfinding 1\n";
        let comments = json!([
            {"path": "src/a.rs", "line": 3, "side": "RIGHT", "body": "finding 3"},
            {"path": "src/a.rs", "line": 2, "side": "LEFT", "body": "finding 2"},
            {"path": "src/a.rs", "line": 4, "side": "RIGHT", "start_line": 2, "start_side": "RIGHT", "body": "finding 4"},
            {"path": "src/a.rs", "line": 21, "side": "RIGHT", "body": "finding 21"},
            {"path": "src/a.rs", "line": 3, "side": "LEFT", "body": "finding 3"},
        ]);
        // The digest is of the comments' JSON as the JavaScript this
        // replaces wrote it, keys in this order, so a re-run across the
        // port finds the same review.
        let ordered = r#"[{"path":"src/a.rs","line":3,"side":"RIGHT","body":"finding 3"},{"path":"src/a.rs","line":2,"side":"LEFT","body":"finding 2"},{"path":"src/a.rs","line":4,"side":"RIGHT","start_line":2,"start_side":"RIGHT","body":"finding 4"},{"path":"src/a.rs","line":21,"side":"RIGHT","body":"finding 21"},{"path":"src/a.rs","line":3,"side":"LEFT","body":"finding 3"}]"#;
        let digest = format!(
            "<!-- agentic-job-review-comments: {} -->",
            sha256_hex(ordered)
        );
        let body = format!("{text}\n\n{}\n\n{digest}\n\n{MARKER}", footer());
        let output = json!({"items": items, "errors": []});
        let changes = [("VERDICT", "CHANGES")];
        let fake = Fake {
            files: files.clone(),
            ..Default::default()
        };
        run_submit(&fake, &changes, &output).unwrap();
        assert_eq!(
            reviews(&fake),
            [
                json!({"commit_id": HEAD, "event": "REQUEST_CHANGES", "body": body, "comments": comments})
            ]
        );
        // The same split on a re-run: the review it submitted is the one found.
        let earlier = json!({"user": {"login": BOT}, "html_url": "https://github.com/owner/repo/pull/12#pullrequestreview-4",
            "commit_id": HEAD, "state": "CHANGES_REQUESTED", "body": body});
        let again = Fake {
            files: files.clone(),
            reviews: RefCell::new(vec![earlier.clone()]),
            ..Default::default()
        };
        assert_eq!(
            run_submit(&again, &changes, &output).unwrap(),
            earlier["html_url"]
        );
        // But the same text with other anchored findings is another review.
        let mut moved = output.clone();
        moved["items"][4]["body"] = json!("other finding");
        let other = Fake {
            files: files.clone(),
            reviews: RefCell::new(vec![earlier]),
            ..Default::default()
        };
        assert_eq!(run_submit(&other, &changes, &moved).unwrap(), REVIEW_URL);
        assert_eq!(reviews(&other)[0]["comments"][3]["body"], "other finding");
        // A patch's trailing newline is no line to comment on.
        let trailing = Fake {
            files: vec![json!({"filename": "src/a.rs", "patch": "@@ -1 +1,2 @@\n-a\n+b\n+c\n"})],
            ..Default::default()
        };
        let output = json!({"items": [items[1].clone(), inline(json!({"path": "src/a.rs", "line": 3})), inline(json!({"path": "src/a.rs", "line": 2}))]});
        run_submit(&trailing, &changes, &output).unwrap();
        let review = &reviews(&trailing)[0];
        assert_eq!(
            review["comments"],
            json!([{"path": "src/a.rs", "line": 2, "side": "RIGHT", "body": "finding 2"}])
        );
        assert!(
            review["body"]
                .as_str()
                .unwrap()
                .contains("**src/a.rs, line 3**")
        );
        // Should GitHub still refuse an anchor, the verdict is posted as the
        // comment with every finding folded in: nothing is lost.
        let refused = Fake {
            files,
            refuse: Some((422, r#"{"message": "Line could not be resolved"}"#, false)),
            ..Default::default()
        };
        let output = json!({"items": items});
        assert_eq!(
            run_submit(&refused, &changes, &output).unwrap(),
            COMMENT_URL
        );
        let posted = refused.posted.borrow();
        let comment = posted[0].1["body"].as_str().unwrap();
        assert!(comment.starts_with("VERDICT: CHANGES\nFindings\n\n### Inline findings\n"));
        for finding in [
            "finding 3",
            "finding 2",
            "finding 4",
            "finding 21",
            "finding 22",
            "finding 5",
            "finding 1",
        ] {
            assert!(comment.contains(finding), "{finding}");
        }
        assert!(
            comment.contains("GitHub refused it with status 422 (Line could not be resolved).")
        );
        assert!(comment.ends_with(&format!("\n\n{}", trailer())));
    }

    /// A draft classifier review's result for the fake's pull request.
    fn classified(verdict: &str) -> Value {
        let fields = classifier::tests::fields("owner/repo", 12);
        checked(&classifier::tests::body(verdict, &fields.to_string()))
    }

    const CLASSIFIER: [(&str, &str); 2] = [("REVIEW_DRAFT_CLASSIFIER", "true"), ("BASE", "main")];

    // Only a checked verdict is published, as the review's own state, and
    // only while the draft is still the one its result names.
    #[test]
    fn a_draft_classifier_result_is_published_only_as_checked_and_still_current() {
        for (verdict, event) in [("APPROVE", "APPROVE"), ("CHANGES", "REQUEST_CHANGES")] {
            let fake = Fake::default();
            let output = classified(verdict);
            let changes = [CLASSIFIER.as_slice(), &[("VERDICT", verdict)]].concat();
            assert_eq!(run_submit(&fake, &changes, &output).unwrap(), REVIEW_URL);
            let text = output["items"][0]["body"].as_str().unwrap();
            let body = format!("{text}\n\n{}", trailer());
            assert!(body.len() <= classifier::MAX_BODY_BYTES);
            assert_eq!(body.matches("<!--").count(), 1);
            assert_eq!(
                reviews(&fake),
                [json!({"commit_id": HEAD, "event": event, "body": body})]
            );
            // A re-run, or a lost response, posts it no second time.
            let again = Fake {
                reviews: RefCell::new(vec![json!({"user": {"login": BOT},
                    "html_url": "https://github.com/owner/repo/pull/12#pullrequestreview-4",
                    "commit_id": HEAD, "state": if verdict == "APPROVE" { "APPROVED" } else { "CHANGES_REQUESTED" },
                    "body": body})]),
                ..Default::default()
            };
            assert!(
                run_submit(&again, &changes, &output)
                    .unwrap()
                    .ends_with("review-4")
            );
            assert!(reviews(&again).is_empty());
        }

        // The result carries the caller's footer and still fits the reader's budget.
        let mut output = classified("APPROVE");
        let text = output["items"][0]["body"].as_str().unwrap().to_owned();
        let footer = "> Example [run]({run_url})";
        output["provenance_footer"] = json!(footer);
        let fake = Fake::default();
        let changes = [CLASSIFIER.as_slice(), &[("VERDICT", "APPROVE")]].concat();
        assert_eq!(run_submit(&fake, &changes, &output).unwrap(), REVIEW_URL);
        let body = format!(
            "{text}\n\n> Example [run]({RUN})\n\n<!-- agentic-job-review-job: 91 -->\n\n{MARKER}"
        );
        assert_eq!(reviews(&fake)[0]["body"], body);
        assert!(body.len() <= classifier::MAX_BODY_BYTES);

        // A short footer leaves the existing comment cap unchanged. A
        // larger trailer lowers that cap; a footer adding a block is invalid.
        let max = classifier::MAX_COMMENT_BYTES;
        output["items"][0]["body"] = json!(format!("{text}{}", "x".repeat(max - text.len())));
        let fake = Fake::default();
        assert_eq!(run_submit(&fake, &changes, &output).unwrap(), REVIEW_URL);
        for (footer, why) in [
            (
                format!("> {}", "[run]({run_url}) ".repeat(28)),
                "comment must be at most",
            ),
            (
                "> Example\n```\nblock\n```".to_owned(),
                "preserve the draft classifier result format",
            ),
        ] {
            output["provenance_footer"] = json!(footer);
            let fake = Fake::default();
            let err = run_submit(&fake, &changes, &output).unwrap_err();
            assert!(format!("{err:#}").contains(why), "{err:#}");
            assert!(reviews(&fake).is_empty());
        }

        let output = classified("APPROVE");
        let lost = Fake {
            refuse: Some((502, "", true)),
            ..Default::default()
        };
        assert!(
            run_submit(&lost, &CLASSIFIER, &output)
                .unwrap()
                .ends_with("review-6")
        );

        // Edited, retargeted, marked ready, closed or moved since: nothing.
        for (name, fake) in [
            ("an edited title", ("/title", json!("docs: Fix spelling"))),
            ("an edited body", ("/body", json!("Correct spelling."))),
            ("a removed body", ("/body", Value::Null)),
            ("another base", ("/base/ref", json!("release"))),
            ("marked ready", ("/draft", json!(false))),
            (
                "another repository",
                ("/base/repo/full_name", json!("owner/other")),
            ),
        ]
        .map(|(name, edit)| {
            let fake = Fake {
                edits: vec![edit],
                ..Default::default()
            };
            (name, fake)
        })
        .into_iter()
        .chain([
            (
                "a moved head",
                Fake {
                    sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                    ..Default::default()
                },
            ),
            (
                "a closed pull request",
                Fake {
                    closed: true,
                    ..Default::default()
                },
            ),
        ]) {
            assert_eq!(
                run_submit(&fake, &CLASSIFIER, &output).unwrap(),
                "",
                "{name}"
            );
            assert!(fake.posted.borrow().is_empty(), "{name}");
        }

        // A failed, cancelled or stopped run, or a noop, submits nothing.
        for changes in [
            ("CHECK_RESULT", "failure"),
            ("CHECK_RESULT", "cancelled"),
            ("AGENT_EXIT", ""),
            ("AGENT_EXIT", "124"),
            ("VERDICT", ""),
        ] {
            let fake = Fake::default();
            let changes = [CLASSIFIER.as_slice(), &[changes]].concat();
            assert_eq!(run_submit(&fake, &changes, &output).unwrap(), "");
            assert!(fake.posted.borrow().is_empty());
        }
    }

    // What check refuses, submit refuses too, before it reads the forge
    // for the target's sake or posts anything.
    #[test]
    fn a_draft_classifier_submission_refuses_what_is_no_checked_result() {
        let mut other = classifier::tests::fields("owner/repo", 13);
        other["reviewed_head"] = json!(HEAD);
        let mut long = classifier::tests::fields("owner/repo", 12);
        long["evidence"] = json!("x".repeat(1000));
        long["reason"] = json!("y".repeat(1000));
        long["architecture_findings"] = json!(vec!["z".repeat(1000); 4]);
        let long = checked(&classifier::tests::body("APPROVE", &long.to_string()));
        let carried = "b".repeat(40);
        for (name, changes, output, want) in [
            (
                "an ordinary verdict",
                CLASSIFIER.to_vec(),
                checked("VERDICT: APPROVE\nLooks right."),
                "exactly one",
            ),
            (
                "a result without the opt-in",
                vec![],
                classified("APPROVE"),
                "Only a draft classifier review",
            ),
            (
                "no base",
                vec![CLASSIFIER[0]],
                classified("APPROVE"),
                "configured BASE",
            ),
            (
                "a carried approval",
                [
                    CLASSIFIER.as_slice(),
                    &[
                        ("CARRIED_FROM", carried.as_str()),
                        ("CARRIED_WHY", "rebase"),
                    ],
                ]
                .concat(),
                classified("APPROVE"),
                "carries no earlier approval",
            ),
            (
                "a verdict check did not set",
                [CLASSIFIER.as_slice(), &[("VERDICT", "CHANGES")]].concat(),
                classified("APPROVE"),
                "does not match",
            ),
            (
                "a footer past the bound",
                [
                    CLASSIFIER.as_slice(),
                    &[("GITHUB_WORKFLOW", &"w".repeat(4000))],
                ]
                .concat(),
                long,
                "comment must be at most",
            ),
        ] {
            let fake = Fake::default();
            let err = run_submit(&fake, &changes, &output).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{name}: {err:#}");
            assert!(fake.posted.borrow().is_empty(), "{name}");
        }
        // Another pull request's result is checked, then found stale.
        let fake = Fake::default();
        let output = checked(&classifier::tests::body("APPROVE", &other.to_string()));
        assert_eq!(run_submit(&fake, &CLASSIFIER, &output).unwrap(), "");
        assert!(fake.posted.borrow().is_empty());
    }

    #[test]
    fn the_review_status_maps_each_run_to_one_state_only_for_the_one_open_pull_request() {
        let approved = [
            ("PULL", "147"),
            ("HEAD_SHA", HEAD),
            ("GITHUB_REPOSITORY", "o/r"),
            ("CHECK_RESULT", "success"),
            ("VERDICT", "APPROVE"),
            ("APPLY_RESULT", "success"),
            (
                "RESULT_URL",
                "https://github.com/o/r/pull/147#issuecomment-1",
            ),
            ("REVIEW_URL", ""),
        ];
        let set = |state, description: &str| Status::Set {
            state,
            description: description.to_owned(),
        };
        let carried = "c".repeat(40);
        let carried = [
            ("CARRIED_FROM", carried.as_str()),
            ("CARRIED_WHY", "format"),
            ("CHECK_RESULT", "skipped"),
            ("APPLY_RESULT", "skipped"),
            ("RESULT_URL", ""),
            ("VERDICT", ""),
        ];
        let carried_status = set(
            "success",
            "Approval of cccccccccccc carried forward: format",
        );
        let approve = set("success", "The review approved this commit");
        let not_posted = set("failure", "The review did not post; see the workflow run");
        let skip = |open: &str| {
            Status::Skip(format!(
                "No review status on {HEAD}: its open pull requests are {open}, not only #147"
            ))
        };
        for (name, changes, open, expected) in [
            ("approved", vec![], vec![147], approve),
            (
                "changes",
                vec![("VERDICT", "CHANGES")],
                vec![147],
                set("failure", "The review asked for changes"),
            ),
            (
                "noop",
                vec![("VERDICT", "")],
                vec![147],
                set("failure", "The review did not approve this commit"),
            ),
            (
                "check failed",
                vec![("CHECK_RESULT", "failure")],
                vec![147],
                not_posted,
            ),
            (
                "check skipped",
                vec![("CHECK_RESULT", "skipped"), ("VERDICT", "")],
                vec![147],
                set("failure", "The review did not post; see the workflow run"),
            ),
            (
                "apply failed",
                vec![("APPLY_RESULT", "failure")],
                vec![147],
                set("failure", "The review did not post; see the workflow run"),
            ),
            (
                "no comment posted",
                vec![("RESULT_URL", "")],
                vec![147],
                set("failure", "The review did not post; see the workflow run"),
            ),
            (
                "submitted as the review, apply skipped",
                vec![
                    ("APPLY_RESULT", "skipped"),
                    ("RESULT_URL", ""),
                    ("REVIEW_URL", "https://x/1"),
                ],
                vec![147],
                set("success", "The review approved this commit"),
            ),
            (
                "submitted, check failed",
                vec![("CHECK_RESULT", "failure"), ("REVIEW_URL", "https://x/1")],
                vec![147],
                set("failure", "The review did not post; see the workflow run"),
            ),
            (
                "carried",
                carried.to_vec(),
                vec![147],
                carried_status.clone(),
            ),
            (
                "carried and submitted as the review",
                [
                    carried.as_slice(),
                    &[("REAL_REVIEWS", "true"), ("REVIEW_URL", "https://x/1")],
                ]
                .concat(),
                vec![147],
                carried_status,
            ),
            (
                "carried, not submitted",
                [carried.as_slice(), &[("REAL_REVIEWS", "true")]].concat(),
                vec![147],
                set(
                    "failure",
                    "The carried approval did not post; see the workflow run",
                ),
            ),
            (
                "carried to a head another pull request has",
                carried.to_vec(),
                vec![147, 148],
                skip("147, 148"),
            ),
            ("no open pull request", vec![], vec![], skip("none")),
            (
                "two open pull requests",
                vec![],
                vec![147, 148],
                skip("147, 148"),
            ),
            ("another pull request", vec![], vec![148], skip("148")),
        ] {
            let env: HashMap<&str, &str> = approved.iter().copied().chain(changes).collect();
            let env = |key: &str| env.get(key).copied().unwrap_or_default().to_owned();
            let run = Run::read(&env).unwrap();
            assert_eq!(
                review_status(&env, &run, &open).unwrap(),
                expected,
                "{name}"
            );
        }
        for (key, value) in [
            ("HEAD_SHA", "A".repeat(40)),
            ("HEAD_SHA", format!("{HEAD}\n")),
            ("HEAD_SHA", String::new()),
            ("PULL", "0".into()),
            ("PULL", "01".into()),
            ("PULL", "147;".into()),
            ("PULL", "9007199254740992".into()),
        ] {
            let env: HashMap<&str, &str> = approved
                .iter()
                .copied()
                .chain([(key, value.as_str())])
                .collect();
            let env = |key: &str| env.get(key).copied().unwrap_or_default().to_owned();
            let fake = Fake::default();
            let err = report_status(&env, &fake).unwrap_err().to_string();
            assert!(err.contains("exact head SHA"), "{key}={value:?}: {err}");
        }
    }

    #[test]
    fn the_review_status_is_posted_only_after_the_open_pull_requests_are_listed() {
        let env: HashMap<&str, &str> = [
            ("GITHUB_REPOSITORY", "o/r"),
            ("PULL", "147"),
            ("HEAD_SHA", HEAD),
            ("CHECK_RESULT", "success"),
            ("VERDICT", "APPROVE"),
            ("APPLY_RESULT", "success"),
            ("RESULT_URL", "https://x/1"),
            ("RUN_URL", "https://x/run"),
        ]
        .into();
        let env = |key: &str| env.get(key).copied().unwrap_or_default().to_owned();
        let pull = |number: u64, sha: &str| json!({"number": number, "head": {"sha": sha}});
        let fake = Fake {
            pulls: vec![pull(147, HEAD), pull(150, &"b".repeat(40))],
            ..Default::default()
        };
        report_status(&env, &fake).unwrap();
        assert_eq!(
            *fake.posted.borrow(),
            [(
                format!("repos/o/r/statuses/{HEAD}"),
                json!({"context": "review", "state": "success",
                "description": "The review approved this commit", "target_url": "https://x/run"})
            )]
        );
        let fake = Fake {
            pulls: vec![pull(147, HEAD), pull(148, HEAD)],
            ..Default::default()
        };
        report_status(&env, &fake).unwrap();
        assert!(fake.posted.borrow().is_empty());
    }

    /// The record job: pending, no verdict, whatever the other jobs left,
    /// and never over a status the head has already.
    #[test]
    fn a_record_is_pending_and_replaces_no_status() {
        let env: HashMap<&str, &str> = [
            ("GITHUB_REPOSITORY", "o/r"),
            ("PULL", "147"),
            ("HEAD_SHA", HEAD),
            ("RECORD", "true"),
            ("RUN_URL", "https://x/run"),
        ]
        .into();
        let env = |key: &str| env.get(key).copied().unwrap_or_default().to_owned();
        let pull = json!({"number": 147, "head": {"sha": HEAD}});
        let other = json!({"context": "ci", "state": "success"});
        let fake = Fake {
            pulls: vec![pull.clone()],
            statuses: vec![other.clone()],
            ..Default::default()
        };
        report_status(&env, &fake).unwrap();
        assert_eq!(
            *fake.posted.borrow(),
            [(
                format!("repos/o/r/statuses/{HEAD}"),
                json!({"context": "review", "state": "pending",
                "description": RECORDED, "target_url": "https://x/run"})
            )]
        );
        assert!(RECORDED.len() <= 140);
        for state in ["success", "failure", "pending"] {
            let fake = Fake {
                pulls: vec![pull.clone()],
                statuses: vec![
                    other.clone(),
                    json!({"context": "review", "state": state,
                    "creator": {"login": BOT}}),
                ],
                ..Default::default()
            };
            report_status(&env, &fake).unwrap();
            assert!(fake.posted.borrow().is_empty(), "{state}");
        }
    }

    #[test]
    fn lists_are_read_to_their_last_page_and_bounded() {
        struct Pages(usize);
        impl Api for Pages {
            fn get(&self, path: &str) -> Result<Value> {
                let page: usize = path.rsplit("page=").next().unwrap().parse().unwrap();
                let size = if page < self.0 { PER_PAGE } else { 1 };
                Ok(json!(vec![page; size]))
            }
            fn post(&self, _: &str, _: &Value) -> Result<Value> {
                unreachable!()
            }
        }
        assert_eq!(
            Pages(3).list("x?state=open").unwrap().len(),
            2 * PER_PAGE + 1
        );
        assert!(Pages(MAX_PAGES + 1).list("x").is_err());
    }
}
