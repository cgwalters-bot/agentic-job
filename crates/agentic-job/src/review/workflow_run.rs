//! Prefer GitHub's run-to-PR association. A fork's claim is only a lookup key.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::submit::{Api, PER_PAGE};
use super::{MAX_PULL_BYTES, MAX_SAFE_INTEGER, REPO, SHA};
use crate::event::{LOGIN_RE, Permission, REF_RE};
use crate::files;

pub(crate) const EVENT: &str = "workflow_run";
pub(crate) const ACTION: &str = "completed";

/// Policy-local handoff, written by the trusted resolver, never downloaded.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ResolvedReview {
    run: u64,
    attempt: u64,
    pub(crate) actor: String,
    pub(crate) bot: bool,
    pub(crate) permission: Option<Permission>,
    pub(crate) pull: Value,
}

impl ResolvedReview {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let bytes = files::read_regular(path, MAX_PULL_BYTES).context("reading resolved review")?;
        serde_json::from_slice(&bytes).context("parsing resolved review")
    }

    pub(crate) fn matches_event(&self, payload: &Value) -> bool {
        payload["action"] == ACTION
            && payload["workflow_run"]["id"] == self.run
            && payload["workflow_run"]["run_attempt"] == self.attempt
            && payload["repository"]["id"] == self.pull["base"]["repo"]["id"]
    }

    pub(crate) fn matches_decision(&self, decision: &Value) -> bool {
        decision["action"] == ACTION
            && decision["actor"] == self.actor
            && decision["item"]["number"] == self.pull["number"]
            && decision["head"]["sha"] == self.pull["head"]["sha"]
            && decision["base"] == self.pull["base"]["ref"]
    }
}

fn id(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))
}

pub(super) fn resolve(
    env: &dyn Fn(&str) -> String,
    notifier: &str,
    base: &str,
    api: &dyn Api,
) -> Result<Option<ResolvedReview>> {
    let path = env("GITHUB_EVENT_PATH");
    let payload = files::read_regular(Path::new(&path), crate::event::MAX_EVENT_BYTES)?;
    let payload = serde_json::from_slice(&payload).context("parsing workflow_run event")?;
    ensure!(
        env("GITHUB_EVENT_NAME") == EVENT,
        "expected a workflow_run event"
    );
    resolve_event(
        &payload,
        &env("GITHUB_REPOSITORY"),
        &env("GITHUB_REF"),
        notifier,
        base,
        api,
    )
}

fn resolve_event(
    payload: &Value,
    repo: &str,
    git_ref: &str,
    notifier: &str,
    base: &str,
    api: &dyn Api,
) -> Result<Option<ResolvedReview>> {
    let repository = &payload["repository"];
    let repo_id = id(&repository["id"]).context("workflow_run event names no repository ID")?;
    let default = repository["default_branch"].as_str().unwrap_or_default();
    ensure!(
        REPO.is_match(repo)
            && repository["full_name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(repo))
            && REF_RE.is_match(default)
            && git_ref.strip_prefix("refs/heads/") == Some(default),
        "workflow_run review must run on the calling repository's default branch"
    );
    let filename = notifier
        .strip_suffix(".yml")
        .or_else(|| notifier.strip_suffix(".yaml"));
    ensure!(
        filename.is_some_and(|name| !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))),
        "workflow_run review requires a notifier filename under .github/workflows"
    );
    ensure!(
        REF_RE.is_match(base),
        "workflow_run review requires a configured base branch"
    );
    let signal = &payload["workflow_run"];
    let run_id = id(&signal["id"]).context("workflow_run event names no run ID")?;
    let attempt = id(&signal["run_attempt"]).context("workflow_run event names no run attempt")?;
    ensure!(
        payload["action"] == ACTION && signal["conclusion"] == "success",
        "workflow_run review requires a successful completion"
    );

    let run = api.get(&format!("repos/{repo}/actions/runs/{run_id}"))?;
    let workflow = api.get(&format!("repos/{repo}/actions/workflows/{notifier}"))?;
    let workflow_id = id(&workflow["id"]).context("notifier workflow has no ID")?;
    let path = format!(".github/workflows/{notifier}");
    // Other runs in this repository must not be able to request a review,
    // nor may a delivery for an earlier attempt stand in for a later one.
    ensure!(
        run["id"] == run_id
            && run["run_attempt"] == attempt
            && run["repository"]["id"] == repo_id
            && run["workflow_id"] == workflow_id
            && workflow["path"] == path
            && run["path"] == path
            && run["event"] == "pull_request"
            && run["status"] == ACTION
            && run["conclusion"] == "success",
        "upstream run is not a successful pull_request run of the configured notifier in this repository"
    );
    let pull = match run["pull_requests"].as_array().map(Vec::as_slice) {
        Some([]) => match claimed_pull(api, repo, repo_id, base, &run, run_id, attempt) {
            Ok(pull) => pull,
            Err(e) if e.is::<ClaimUnavailable>() => return Err(e),
            Err(_) => return Ok(None),
        },
        Some([recorded]) => recorded_pull(api, repo, repo_id, base, &run, recorded)?,
        _ => anyhow::bail!("notifier run must identify exactly one pull request"),
    };

    let actor = run["actor"]["login"]
        .as_str()
        .filter(|a| LOGIN_RE.is_match(a))
        .context("upstream run names no valid actor")?;
    let bot = match run["actor"]["type"].as_str() {
        Some("Bot") => true,
        Some("User") => actor.ends_with("[bot]"),
        _ => anyhow::bail!("upstream run names no valid actor type"),
    };
    let permission = if bot {
        None
    } else {
        api.get(&format!("repos/{repo}/collaborators/{actor}/permission"))
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
    };
    Ok(Some(ResolvedReview {
        run: run_id,
        attempt,
        actor: actor.into(),
        bot,
        permission,
        pull,
    }))
}

fn recorded_pull(
    api: &dyn Api,
    repo: &str,
    repo_id: u64,
    base: &str,
    run: &Value,
    recorded: &Value,
) -> Result<Value> {
    let head_repo =
        id(&run["head_repository"]["id"]).context("upstream run names no head repository")?;
    let branch = run["head_branch"]
        .as_str()
        .filter(|r| REF_RE.is_match(r))
        .context("upstream run names no valid head branch")?;
    let sha = run["head_sha"]
        .as_str()
        .filter(|s| SHA.is_match(s))
        .context("upstream run names no exact head SHA")?;
    let matches_run = |pull: &Value| {
        pull["base"]["repo"]["id"] == repo_id
            && pull["base"]["ref"] == base
            && pull["head"]["repo"]["id"] == head_repo
            && pull["head"]["ref"] == branch
            && pull["head"]["sha"] == sha
    };
    ensure!(
        matches_run(recorded),
        "recorded PR does not match notifier head and configured base"
    );
    let number = id(&recorded["number"]).context("recorded pull request has no valid number")?;
    let pull = api.get(&format!("repos/{repo}/pulls/{number}"))?;
    ensure!(
        pull["number"] == number
            && matches_run(&pull)
            && pull["state"] == "open"
            && pull["draft"] == false,
        "the recorded pull request is not ready at the notifier head and configured base"
    );

    Ok(pull)
}

const CLAIM_BYTES: u64 = MAX_SAFE_INTEGER.ilog10() as u64 + 1;

#[derive(Debug)]
struct ClaimUnavailable(&'static str, Option<u16>);

impl std::fmt::Display for ClaimUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not {}", self.0)?;
        if let Some(status) = self.1 {
            write!(f, " (HTTP {status})")?;
        }
        write!(
            f,
            "; check actions: read, API rate limits and service availability"
        )
    }
}

impl std::error::Error for ClaimUnavailable {}

fn claimed_pull(
    api: &dyn Api,
    repo: &str,
    repo_id: u64,
    base: &str,
    run: &Value,
    run_id: u64,
    attempt: u64,
) -> Result<Value> {
    let name = format!("review-pr-{attempt}");
    // Drop raw error bodies and transport errors: they may contain signed URLs.
    let get = |path: String, operation, missing_pr: bool| {
        api.get(&path).map_err(|e| {
            let status = e.downcast_ref::<super::submit::Refused>().map(|e| e.status);
            if missing_pr && status == Some(404) {
                anyhow::anyhow!("no such PR")
            } else {
                ClaimUnavailable(operation, status).into()
            }
        })
    };
    let list = get(
        format!("repos/{repo}/actions/runs/{run_id}/artifacts?name={name}"),
        "list notifier artifacts",
        false,
    )?;
    let Some([artifact]) = list["artifacts"].as_array().map(Vec::as_slice) else {
        anyhow::bail!("missing or duplicate claim")
    };
    let size = artifact["size_in_bytes"]
        .as_u64()
        .context("missing claim size")?;
    ensure!(
        list["total_count"] == 1
            && artifact["name"] == name
            && artifact["expired"] == false
            && (1..=CLAIM_BYTES).contains(&size),
        "invalid claim metadata"
    );
    // Run artifact lists span attempts. A filename alone cannot exclude an
    // earlier attempt that uploaded a future attempt's name.
    let timestamp =
        |v: &Value| chrono::DateTime::parse_from_rfc3339(v.as_str().unwrap_or_default());
    let created = timestamp(&artifact["created_at"])?;
    ensure!(
        created <= timestamp(&run["updated_at"])?
            && (attempt == 1 || created > timestamp(&run["run_started_at"])?),
        "claim outside notifier attempt"
    );
    let artifact_id = id(&artifact["id"]).context("missing claim ID")?;
    let bytes = api
        .artifact(
            &format!("repos/{repo}/actions/artifacts/{artifact_id}/zip"),
            size,
        )
        .map_err(|e| {
            let status = e
                .downcast_ref::<crate::external::ArtifactStatus>()
                .map(|e| e.0);
            if matches!(
                e.downcast_ref::<ureq::Error>(),
                Some(ureq::Error::BodyExceedsLimit(_))
            ) {
                anyhow::anyhow!("claim exceeds advertised size")
            } else if matches!(status, Some(404 | 410)) {
                anyhow::anyhow!("claim artifact disappeared")
            } else {
                ClaimUnavailable("download notifier artifact", status).into()
            }
        })?;
    ensure!(
        bytes.len() as u64 == size
            && !bytes.starts_with(b"0")
            && bytes.iter().all(u8::is_ascii_digit),
        "invalid claim"
    );
    let number: u64 = std::str::from_utf8(&bytes)?.parse()?;
    ensure!(number <= MAX_SAFE_INTEGER, "invalid PR number");
    let pull = get(
        format!("repos/{repo}/pulls/{number}"),
        "look up claimed PR",
        true,
    )?;
    // The fork supplied the number. Don't lend a collaborator's role to
    // someone else's PR just because it shares the notifier's head.
    let author = pull["user"]["login"]
        .as_str()
        .context("missing PR author")?;
    ensure!(
        run["actor"]["login"]
            .as_str()
            .is_some_and(|actor| actor.eq_ignore_ascii_case(author)),
        "notifier actor is not the claimed PR's author"
    );
    let head = &run["head_repository"];
    let sha = run["head_sha"]
        .as_str()
        .filter(|s| SHA.is_match(s))
        .context("invalid run SHA")?;
    ensure!(
        pull["number"] == number
            && pull["state"] == "open"
            && pull["draft"] == false
            && pull["base"]["repo"]["id"] == repo_id
            && pull["base"]["ref"] == base
            && id(&head["id"]).is_some()
            && pull["head"]["repo"]["id"] == head["id"]
            && head["full_name"].as_str().is_some_and(|s| REPO.is_match(s))
            && pull["head"]["repo"]["full_name"] == head["full_name"]
            && pull["head"]["sha"] == sha,
        "claim does not match live PR"
    );
    // Numbered pages are not a snapshot: a concurrent close can move a
    // matching PR behind our cursor. Require a provably complete single page.
    let page = get(
        format!("repos/{repo}/pulls?state=open&per_page={PER_PAGE}&page=1"),
        "list open PRs",
        false,
    )?;
    let open = page
        .as_array()
        .filter(|items| items.len() < PER_PAGE)
        .context("incomplete open PR list")?;
    ensure!(
        open.iter().all(|p| id(&p["number"]).is_some()
            && p["head"]["sha"].as_str().is_some_and(|s| SHA.is_match(s))),
        "incomplete open PR list"
    );
    let mut matches = open.iter().filter(|p| p["head"]["sha"] == sha);
    ensure!(
        matches.next().is_some_and(|p| p["number"] == number) && matches.next().is_none(),
        "head is not unique"
    );
    Ok(pull)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::event::{self, Input, Trigger};

    const REPOSITORY: &str = "example-org/example";
    const NOTIFIER: &str = "review-signal.yml";
    const DEFAULT_REF: &str = "refs/heads/main";
    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

    fn delivery() -> Value {
        json!({"action": "completed", "repository": {"id": 1, "full_name": REPOSITORY, "default_branch": "main"},
            "workflow_run": {"id": 42, "run_attempt": 1, "conclusion": "success", "pull_requests": []}})
    }

    struct Forge {
        run: Value,
        workflow: Value,
        live: Value,
        artifacts: Value,
        claim: Vec<u8>,
        download_status: Option<u16>,
        open: Value,
    }

    impl Default for Forge {
        fn default() -> Self {
            let live = json!({"number": 7, "state": "open", "draft": false, "title": "Example change",
                "base": {"repo": {"id": 1}, "ref": "stable", "sha": "b".repeat(40)},
                "head": {"repo": {"id": 2}, "ref": "fix", "sha": HEAD}});
            Self {
                run: json!({"id": 42, "run_attempt": 1, "repository": {"id": 1}, "workflow_id": 9,
                    "path": ".github/workflows/review-signal.yml", "event": "pull_request", "status": "completed",
                    "conclusion": "success",
                    "head_repository": {"id": 2, "owner": {"login": "contributor"}}, "head_branch": "fix", "head_sha": HEAD,
                    "actor": {"login": "contributor", "type": "User"},
                    "pull_requests": [{"number": 7, "head": live["head"], "base": live["base"]}]}),
                workflow: json!({"id": 9, "path": ".github/workflows/review-signal.yml"}),
                artifacts: json!({"artifacts": []}),
                claim: Vec::new(),
                download_status: None,
                open: json!([live]),
                live,
            }
        }
    }

    impl Api for Forge {
        fn get(&self, path: &str) -> Result<Value> {
            let path = path
                .strip_prefix("repos/example-org/example/")
                .expect("same repo");
            Ok(match path {
                "actions/runs/42" => self.run.clone(),
                "actions/runs/42/artifacts?name=review-pr-2"
                | "actions/runs/42/artifacts?name=review-pr-1" => self.artifacts.clone(),
                path if path.starts_with("pulls?state=open&per_page=")
                    && path.ends_with("&page=1") =>
                {
                    self.open.clone()
                }
                "actions/workflows/review-signal.yml" => self.workflow.clone(),
                "pulls/7" => self.live.clone(),
                "collaborators/contributor/permission" => {
                    json!({"permission": "write", "user": {"login": "contributor"}})
                }
                _ => panic!("unexpected GET {path}"),
            })
        }

        fn post(&self, _: &str, _: &Value) -> Result<Value> {
            panic!("resolution must not write to GitHub")
        }

        fn artifact(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
            assert_eq!(path, "repos/example-org/example/actions/artifacts/17/zip");
            if let Some(status) = self.download_status {
                return Err(crate::external::ArtifactStatus(status).into());
            }
            if self.claim.is_empty() {
                anyhow::bail!("storage URL with sensitive query");
            }
            ensure!(
                self.claim.len() as u64 <= limit,
                "body exceeds advertised size"
            );
            Ok(self.claim.clone())
        }
    }

    fn resolve(forge: &Forge) -> Result<ResolvedReview> {
        resolve_event(
            &delivery(),
            REPOSITORY,
            DEFAULT_REF,
            NOTIFIER,
            "stable",
            forge,
        )?
        .context("no resolved review")
    }

    fn claiming_forge() -> Forge {
        let mut forge = Forge::default();
        forge.run["pull_requests"] = json!([]);
        forge.run["run_attempt"] = json!(2);
        forge.run["run_started_at"] = json!("2026-01-01T10:00:00Z");
        forge.run["updated_at"] = json!("2026-01-01T10:01:00Z");
        forge.live["head"]["repo"]["full_name"] = json!("author/example");
        forge.run["head_repository"]["full_name"] = json!("author/example");
        forge.live["user"] = json!({"login":"contributor"});
        forge.artifacts = json!({"total_count":1,"artifacts":[{"id":17,"name":"review-pr-2","expired":false,"size_in_bytes":1,"created_at":"2026-01-01T10:00:30Z"}]});
        forge.claim = b"7".to_vec();
        forge
    }

    // Exercise the CLI parser and handlers, substituting only the forge and
    // the job environment; resolved JSON is the ordinary stdout handoff.
    fn cli(
        args: &[&str],
        forge: &Forge,
        event: &str,
        stdout: &mut Vec<u8>,
    ) -> Result<crate::exit::Exit> {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from(
            std::iter::once("agentic-job").chain(args.iter().copied()),
        )?;
        match cli.command {
            crate::cli::Command::Review(command) => command.run_with_api(
                &|key| {
                    match key {
                        "GITHUB_EVENT_NAME" => EVENT,
                        "GITHUB_EVENT_PATH" => event,
                        "GITHUB_REPOSITORY" => REPOSITORY,
                        "GITHUB_REF" => DEFAULT_REF,
                        "PULL" => "7",
                        "HEAD_SHA" => HEAD,
                        "BASE" => "stable",
                        _ => "",
                    }
                    .into()
                },
                Some(forge),
                stdout,
            ),
            command => command.run(),
        }
    }

    #[test]
    fn fork_claim_cli() {
        use crate::exit::Exit;
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let path = |s| dir.path().join(s).to_str().unwrap().to_owned();
        let event = path("delivery.json");
        let mut payload = delivery();
        payload["workflow_run"]["run_attempt"] = json!(2);
        fs::write(&event, payload.to_string()).unwrap();
        let resolve = [
            "review",
            "resolve-workflow-run",
            "--notifier",
            NOTIFIER,
            "--base",
            "stable",
        ];
        let refuse = |forge: Forge| {
            let mut stdout = Vec::new();
            assert_eq!(
                cli(&resolve, &forge, &event, &mut stdout).unwrap(),
                Exit::Failure
            );
            assert!(stdout.is_empty());
        };
        for (field, value) in [
            ("/state", json!("closed")),
            ("/draft", json!(true)),
            ("/user/login", json!("other-author")),
            ("/user/login", Value::Null),
            ("/base/ref", json!("other")),
            ("/base/repo/id", json!(9)),
            ("/head/sha", json!("f".repeat(40))),
            ("/head/repo", Value::Null),
            ("/head/repo/full_name", json!("other/example")),
            ("/head/repo/id", json!(3)),
        ] {
            let mut forge = claiming_forge();
            *forge.live.pointer_mut(field).unwrap() = value;
            refuse(forge);
        }
        let mut forge = claiming_forge();
        // The original PR against main has closed. Its sibling is the only
        // open PR at this fork head, but the run carries the original actor.
        let mut original = forge.live.clone();
        original["number"] = json!(6);
        original["base"]["ref"] = json!("main");
        original["state"] = json!("closed");
        forge.live["user"]["login"] = json!("sibling-author");
        forge.open = Value::Array(
            [original, forge.live.clone()]
                .into_iter()
                .filter(|pr| pr["state"] == "open")
                .collect(),
        );
        refuse(forge);
        let mut forge = claiming_forge();
        forge.run["head_repository"] = Value::Null;
        refuse(forge);
        let mut forge = claiming_forge();
        forge
            .open
            .as_array_mut()
            .unwrap()
            .push(json!({"number":8,"head":{"sha":HEAD}}));
        refuse(forge);
        let mut forge = claiming_forge();
        for n in 1..PER_PAGE {
            forge
                .open
                .as_array_mut()
                .unwrap()
                .push(json!({"number": 7+n, "head":{"sha":"b".repeat(40)}}));
        }
        refuse(forge);
        for claim in [
            b"7\n".to_vec(),
            b"+7".to_vec(),
            b"07".to_vec(),
            b"0".to_vec(),
            b"7 8".to_vec(),
            vec![b'9'; CLAIM_BYTES as usize + 1],
            (MAX_SAFE_INTEGER + 1).to_string().into_bytes(),
        ] {
            let mut forge = claiming_forge();
            forge.artifacts["artifacts"][0]["size_in_bytes"] = json!(claim.len());
            forge.claim = claim;
            refuse(forge);
        }
        for (field, value) in [
            ("/artifacts", json!([])),
            ("/artifacts", json!([{}, {}])),
            ("/total_count", json!(2)),
            ("/artifacts/0/expired", json!(true)),
            ("/artifacts/0/name", json!("review-pr-1")),
            ("/artifacts/0/created_at", json!("2025-12-31T10:00:00Z")),
        ] {
            let mut forge = claiming_forge();
            *forge.artifacts.pointer_mut(field).unwrap() = value;
            refuse(forge);
        }
        let mut gone = claiming_forge();
        gone.download_status = Some(410);
        refuse(gone);
        for status in [403, 429, 503] {
            let mut forge = claiming_forge();
            forge.download_status = Some(status);
            let error = cli(&resolve, &forge, &event, &mut Vec::new()).unwrap_err();
            assert_eq!(
                error.downcast_ref::<ClaimUnavailable>().unwrap().1,
                Some(status)
            );
        }
        let mut unavailable = claiming_forge();
        unavailable.claim.clear();
        let error = cli(&resolve, &unavailable, &event, &mut Vec::new()).unwrap_err();
        assert!(error.is::<ClaimUnavailable>());
        assert!(!format!("{error:#}").contains("sensitive query"));
        let mut forge = claiming_forge();
        let mut stdout = Vec::new();
        assert_eq!(
            cli(&resolve, &forge, &event, &mut stdout).unwrap(),
            Exit::Success
        );
        let context = path("resolved.json");
        fs::write(&context, &stdout).unwrap();
        let allow = "tests/data/event/allow-notifier.toml";
        assert_eq!(
            cli(
                &[
                    "event",
                    "--allow",
                    allow,
                    "--event-name",
                    EVENT,
                    "--event",
                    &event,
                    "--actor",
                    "downstream",
                    "--repository",
                    REPOSITORY,
                    "--resolved-review",
                    &context,
                    "--out",
                    dir.path().to_str().unwrap()
                ],
                &forge,
                &event,
                &mut stdout
            )
            .unwrap(),
            Exit::Success
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout).unwrap()["pull"]["user"]["login"],
            "contributor"
        );
        let decision = path("event.json");
        let routing = path("routing");
        fs::write(&routing, "").unwrap();
        assert_eq!(
            cli(
                &[
                    "review",
                    "admit",
                    "--base",
                    "stable",
                    "--decision",
                    &decision,
                    "--resolved-review",
                    &context,
                    "--output",
                    &routing
                ],
                &forge,
                &event,
                &mut stdout
            )
            .unwrap(),
            Exit::Success
        );
        let decision: Value = serde_json::from_slice(&fs::read(decision).unwrap()).unwrap();
        assert_eq!(decision["actor"], "contributor");
        assert_eq!(decision["base"], "stable");
        let routing = fs::read_to_string(routing).unwrap();
        for line in ["admitted=true", "item=7", &format!("review-head={HEAD}")] {
            assert!(routing.lines().any(|s| s == line));
        }
        forge.live["head"]["sha"] = json!("f".repeat(40));
        assert!(
            cli(
                &["review", "require-current-head"],
                &forge,
                &event,
                &mut stdout
            )
            .is_err()
        );
    }

    #[test]
    fn only_a_resolved_fork_review_at_the_exact_head_can_be_admitted() {
        let mut forge = Forge::default();
        let context = resolve(&forge).unwrap();
        let mut trigger: Trigger =
            serde_json::from_value(json!({"events": [EVENT], "forks": true})).unwrap();
        let raw = delivery();
        let decide = |trigger, payload, review| {
            event::decide(&Input {
                trigger,
                event_name: EVENT,
                payload,
                actor: "downstream",
                repository: REPOSITORY,
                permission: None,
                pull_request: None,
                resolved_review: review,
            })
        };
        let outcome = decide(&trigger, &raw, Some(&context));
        assert!(outcome.decision.admitted, "{}", outcome.decision.reason);
        assert_eq!(outcome.text.title.as_deref(), Some("Example change"));
        let decision = json!(outcome.decision);
        assert_eq!(decision["event"], EVENT);
        assert_eq!(decision["actor"], "contributor");
        assert_eq!(decision["item"]["number"], 7);
        assert_eq!(decision["head"], json!({"sha": HEAD}));
        let publication = super::super::submit::Run::read(&|key| match key {
            "GITHUB_REPOSITORY" => REPOSITORY.into(),
            "PULL" => decision["item"]["number"].to_string(),
            "HEAD_SHA" => decision["head"]["sha"].as_str().unwrap().into(),
            _ => String::new(),
        })
        .unwrap();
        let base = decision["base"].as_str().unwrap();
        publication.require_current(&forge, base).unwrap();
        forge.live["head"]["sha"] = json!("f".repeat(40));
        assert!(publication.require_current(&forge, base).is_err());
        assert_eq!(
            super::super::admit(decision.clone(), "stable", Some(&context)),
            decision
        );
        for (base, review) in [("stable", None), ("main", Some(&context))] {
            assert_eq!(
                super::super::admit(decision.clone(), base, review)["admitted"],
                false
            );
        }
        let mut wrong = decision;
        wrong["item"]["number"] = json!(8);
        assert_eq!(
            super::super::admit(wrong, "stable", Some(&context))["admitted"],
            false
        );
        assert!(!decide(&trigger, &raw, None).decision.admitted);
        let mut wrong = delivery();
        wrong["workflow_run"]["id"] = json!(99);
        assert!(!decide(&trigger, &wrong, Some(&context)).decision.admitted);
        let mut no_forks = trigger.clone();
        no_forks.forks = false;
        assert!(!decide(&no_forks, &raw, Some(&context)).decision.admitted);
        let mut admin_only = trigger.clone();
        admin_only.roles = vec!["admin".into()];
        assert!(!decide(&admin_only, &raw, Some(&context)).decision.admitted);
        trigger.events.clear();
        assert!(
            !event::decide(&Input {
                trigger: &trigger,
                event_name: EVENT,
                payload: &raw,
                actor: "downstream",
                repository: REPOSITORY,
                permission: None,
                pull_request: None,
                resolved_review: Some(&context),
            })
            .decision
            .admitted
        );
    }

    #[test]
    fn refuses_other_deliveries_and_upstream_runs() {
        let forge = Forge::default();
        for (git_ref, notifier) in [
            ("refs/pull/7/merge", NOTIFIER),
            ("refs/heads/stable", NOTIFIER),
            (DEFAULT_REF, ""),
            (DEFAULT_REF, "../other.yml"),
        ] {
            assert!(
                resolve_event(&delivery(), REPOSITORY, git_ref, notifier, "stable", &forge)
                    .is_err()
            );
        }
        for (field, value) in [
            ("/action", json!("requested")),
            ("/workflow_run/conclusion", json!("failure")),
            ("/repository/id", json!(99)),
        ] {
            let mut event = delivery();
            *event.pointer_mut(field).unwrap() = value;
            assert!(
                resolve_event(&event, REPOSITORY, DEFAULT_REF, NOTIFIER, "stable", &forge).is_err(),
                "{field}"
            );
        }
        for (field, value) in [
            ("/repository/id", json!(99)),
            ("/workflow_id", json!(99)),
            ("/path", json!(".github/workflows/other.yml")),
            ("/event", json!("push")),
            ("/status", json!("in_progress")),
            ("/conclusion", json!("cancelled")),
            ("/run_attempt", json!(2)),
            ("/head_repository", Value::Null),
            ("/head_sha", json!("main")),
        ] {
            let mut forge = Forge::default();
            *forge.run.pointer_mut(field).unwrap() = value;
            assert!(resolve(&forge).is_err(), "{field}");
        }
    }

    #[test]
    fn refuses_a_live_pr_different_from_the_recorded_pr() {
        for (field, value) in [
            ("/number", json!(8)),
            ("/state", json!("closed")),
            ("/draft", json!(true)),
            ("/draft", Value::Null),
            ("/base/ref", json!("main")),
            ("/base/repo/id", json!(99)),
            ("/head/repo/id", json!(99)),
            ("/head/ref", json!("other")),
            ("/head/sha", json!("a".repeat(40))),
        ] {
            let mut forge = Forge::default();
            *forge.live.pointer_mut(field).unwrap() = value;
            assert!(resolve(&forge).is_err(), "{field}");
        }
    }

    #[test]
    fn refuses_missing_ambiguous_or_mismatched_run_associations() {
        let mut forge = Forge::default();
        let recorded = forge.run["pull_requests"][0].clone();
        for entries in [Value::Null, json!([]), json!([recorded, recorded])] {
            forge.run["pull_requests"] = entries;
            assert!(resolve(&forge).is_err());
        }
        for (field, value) in [
            ("/base/ref", json!("main")),
            ("/base/repo/id", json!(2)),
            ("/head/repo/id", json!(1)),
            ("/head/ref", json!("other")),
            ("/head/sha", json!("b".repeat(40))),
            ("/number", Value::Null),
        ] {
            forge.run["pull_requests"] = json!([recorded]);
            *forge.run["pull_requests"][0].pointer_mut(field).unwrap() = value;
            assert!(resolve(&forge).is_err(), "{field}");
        }
    }
}
