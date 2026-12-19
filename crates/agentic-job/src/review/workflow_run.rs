//! Resolve a notifier completion from GitHub's run-to-PR association.
//! A run with no recorded PR cannot authorize a review.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::submit::Api;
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
) -> Result<ResolvedReview> {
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
) -> Result<ResolvedReview> {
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
    let Some([recorded]) = run["pull_requests"].as_array().map(Vec::as_slice) else {
        anyhow::bail!("notifier run must identify exactly one pull request");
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
    Ok(ResolvedReview {
        run: run_id,
        attempt,
        actor: actor.into(),
        bot,
        permission,
        pull,
    })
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
    }

    fn resolve(forge: &Forge) -> Result<ResolvedReview> {
        resolve_event(
            &delivery(),
            REPOSITORY,
            DEFAULT_REF,
            NOTIFIER,
            "stable",
            forge,
        )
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
