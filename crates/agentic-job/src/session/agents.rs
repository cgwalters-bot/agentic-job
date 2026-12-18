//! The registry of ACP agents (`agents.toml`, built in): how to start each
//! one's ACP server on stdio, and how to tell it the model. To the session
//! an agent is no more than its entry.
//!
//! ```toml
//! [claude]
//! command = ["claude-agent-acp"]
//! model-env = "ANTHROPIC_MODEL"
//!
//! [opencode]
//! command = ["opencode", "acp"]
//! notices = true
//! ```
//!
//! An agent without `model-env` gets its model through its `model`
//! session config option (ACP's `session/set_config_option`). One with
//! `notices = true` is sent the budget's notices during its turn, and one
//! with `steering = true` the run's item's updates by `_session/steering`.
//! One with `stall-timeout` (seconds) has a turn in which it says nothing
//! for that long cancelled and sent again, once (`driver`). One with
//! `rate-limit-code` has a turn answered with that error sent again after
//! a wait, a few times.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;

/// The agents this binary knows.
const BUILTIN: &str = include_str!("agents.toml");
/// Sets the wrapped command's environment: a wrapper passes none on.
const ENV: &str = "env";
/// The longest `stall-timeout`, in seconds: a day, longer than any run.
const MAX_STALL_TIMEOUT: u64 = 24 * 60 * 60;
/// The error codes JSON-RPC reserves for itself and its servers' own
/// errors, which ACP's are among.
const RESERVED_CODES: std::ops::RangeInclusive<i32> = -32768..=-32000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AgentSpec {
    pub command: Vec<String>,
    /// Environment variables for the agent; never secrets, which behind a
    /// wrapper would be on the command line.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The environment variable that selects the agent's model.
    pub model_env: Option<String>,
    /// Whether the agent takes the budget's notices during a turn: as a
    /// `session/prompt` for the model's next step of that turn, or by
    /// steering (`steering`). Off unless the agent is known to: one
    /// that makes it a turn of its own answers the running turn as ended
    /// (claude-agent-acp does, with `end_turn`), and the run would stop
    /// there as if the task were done.
    #[serde(default)]
    pub notices: bool,
    /// Whether the agent takes ACP's `_session/steering` request, which
    /// puts a message into the running turn without ending it, as
    /// claude-agent-acp does: how the run's item's updates reach it
    /// (`steer`), and the budget's notices where `notices` is set too.
    /// An agent that says at `initialize` that it takes it (opencode 2.x)
    /// is steered without it.
    #[serde(default)]
    pub steering: bool,
    /// What the agent's last message of a turn starts with when it gave up
    /// on a model request the provider refused, for an agent that says so
    /// in text and answers the turn as done (Claude Code's "API Error: ..."
    /// with `end_turn`): the session takes that turn as one that failed.
    /// One that answers such a turn with an error, as opencode and Vibe
    /// do, needs none.
    pub provider_error: Option<String>,
    /// How long, in seconds, the agent may send nothing during its task's
    /// turn, with no tool call running, before the session takes the turn
    /// for stalled: for an agent whose model request can hang on a
    /// connection that went quiet, with no read timeout of its own (Vibe
    /// 2.26.1 waited six minutes on one). None to wait for the turn.
    pub stall_timeout: Option<u64>,
    /// The JSON-RPC error code with which the agent answers a turn whose
    /// model request the provider rate-limited after the agent's own
    /// retries (Vibe's `RateLimitError`, -31001): the session waits and
    /// sends the task again a few times before asking for a hand-back
    /// (`driver`). None to take it as any other error.
    pub rate_limit_code: Option<i32>,
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parses a registry and returns the entry NAME.
pub fn parse(text: &str, name: &str) -> Result<AgentSpec> {
    let mut agents: BTreeMap<String, AgentSpec> = toml::from_str(text)?;
    let known = agents.keys().cloned().collect::<Vec<_>>().join(", ");
    let spec = agents
        .remove(name)
        .ok_or_else(|| anyhow!("no agent '{name}' (known: {known})"))?;
    if spec.command.is_empty() {
        bail!("agent '{name}' has an empty command");
    }
    // An empty one would take every message for a refusal.
    if spec
        .provider_error
        .as_deref()
        .is_some_and(|p| p.trim().is_empty())
    {
        bail!("agent '{name}' has an empty provider-error");
    }
    // Zero would take every turn for stalled before it began.
    if let Some(secs) = spec.stall_timeout
        && !(1..=MAX_STALL_TIMEOUT).contains(&secs)
    {
        bail!("agent '{name}' has a stall-timeout of {secs}s, not 1 to {MAX_STALL_TIMEOUT}");
    }
    // A code JSON-RPC or ACP reserves (internal error, say) would have
    // every failed turn waited on and sent again, not only a rate limit.
    if let Some(code) = spec.rate_limit_code
        && RESERVED_CODES.contains(&code)
    {
        bail!("agent '{name}' has a rate-limit-code of {code}, which JSON-RPC reserves");
    }
    for var in spec.env.keys().chain(&spec.model_env) {
        if !valid_env_name(var) {
            bail!("agent '{name}': '{var}' is not a valid environment variable name");
        }
    }
    Ok(spec)
}

/// The entry NAME of the built-in registry.
pub fn builtin(name: &str) -> Result<AgentSpec> {
    parse(BUILTIN, name).context("in the built-in agent registry")
}

impl AgentSpec {
    /// The argv to spawn, and the environment to add to the spawner's
    /// own. Behind a WRAPPER (a command such as `sudo run0 ... --` that
    /// runs its arguments elsewhere, and doesn't pass the environment on),
    /// env(1) sets the environment instead, and looks the command up in
    /// the wrapped PATH (run0 searches only its own).
    pub fn command(
        &self,
        wrapper: &[String],
        model: Option<&str>,
    ) -> (Vec<String>, BTreeMap<String, String>) {
        let mut env = self.env.clone();
        if let (Some(var), Some(model)) = (&self.model_env, model) {
            env.insert(var.clone(), model.to_owned());
        }
        if wrapper.is_empty() {
            return (self.command.clone(), env);
        }
        let mut argv = wrapper.to_vec();
        argv.push(ENV.to_owned());
        argv.extend(env.iter().map(|(k, v)| format!("{k}={v}")));
        argv.extend(self.command.iter().cloned());
        (argv, BTreeMap::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = r#"
[claude]
command = ["claude-agent-acp"]
model-env = "ANTHROPIC_MODEL"
env = { DISABLE_AUTOUPDATER = "1" }

[opencode]
command = ["opencode", "acp"]
"#;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn commands() {
        let claude = parse(REGISTRY, "claude").unwrap();
        let opencode = parse(REGISTRY, "opencode").unwrap();
        let wrap = strings(&["sudo", "run0", "--"]);
        // (agent, wrapper, model, argv, environment)
        type Case<'a> = (
            &'a AgentSpec,
            &'a [String],
            Option<&'a str>,
            &'a [&'a str],
            &'a [(&'a str, &'a str)],
        );
        let cases: [Case; 5] = [
            (
                &claude,
                &[],
                None,
                &["claude-agent-acp"],
                &[("DISABLE_AUTOUPDATER", "1")],
            ),
            (
                &claude,
                &[],
                Some("m"),
                &["claude-agent-acp"],
                &[("ANTHROPIC_MODEL", "m"), ("DISABLE_AUTOUPDATER", "1")],
            ),
            (
                &claude,
                &wrap,
                Some("m"),
                &[
                    "sudo",
                    "run0",
                    "--",
                    "env",
                    "ANTHROPIC_MODEL=m",
                    "DISABLE_AUTOUPDATER=1",
                    "claude-agent-acp",
                ],
                &[],
            ),
            // The model is a session option: not in the environment.
            (&opencode, &[], Some("m"), &["opencode", "acp"], &[]),
            (
                &opencode,
                &wrap,
                None,
                &["sudo", "run0", "--", "env", "opencode", "acp"],
                &[],
            ),
        ];
        for (spec, wrapper, model, argv, env) in cases {
            let (a, e) = spec.command(wrapper, model);
            assert_eq!(a, strings(argv));
            let e: Vec<_> = e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            assert_eq!(e, env);
        }
    }

    /// Only the agents known to queue a prompt behind the step they are on
    /// are sent notices, and only claude-agent-acp is steered.
    #[test]
    fn notices() {
        for (agent, want, steering) in [
            ("opencode", true, false),
            ("fake", true, false),
            ("claude", false, true),
            ("vibe", false, false),
        ] {
            let spec = builtin(agent).unwrap();
            assert_eq!(spec.notices, want, "{agent}");
            assert_eq!(spec.steering, steering, "{agent}");
            // Only Claude Code answers a turn it gave up on as done.
            assert_eq!(spec.provider_error.is_some(), agent == "claude", "{agent}");
            // Every built-in agent with a model request to stall in has one.
            let stall = match agent {
                "vibe" => Some(120),
                "opencode" | "claude" => Some(600),
                _ => None,
            };
            assert_eq!(spec.stall_timeout, stall, "{agent}");
            // Only Vibe's rate-limit error is known by its code.
            let code = (agent == "vibe").then_some(-31001);
            assert_eq!(spec.rate_limit_code, code, "{agent}");
        }
        assert!(!parse(REGISTRY, "opencode").unwrap().notices);
    }

    /// Claude Code runs Opus unless the run names a model; opencode's is
    /// a session option, so its command never carries one.
    #[test]
    fn builtin_models() {
        let wrapper = strings(&["sudo", "run0", "--"]);
        let cases: [(&str, Option<&str>, &[&str]); 3] = [
            ("opencode", Some("provider/m"), &["env", "opencode", "acp"]),
            (
                "claude",
                None,
                &["env", "ANTHROPIC_MODEL=opus", "claude-agent-acp"],
            ),
            (
                "claude",
                Some("sonnet"),
                &["env", "ANTHROPIC_MODEL=sonnet", "claude-agent-acp"],
            ),
        ];
        for (agent, model, wrapped) in cases {
            let (argv, env) = builtin(agent).unwrap().command(&wrapper, model);
            assert_eq!(argv[wrapper.len()..], strings(wrapped), "{agent}");
            assert!(env.is_empty(), "{agent}");
        }
    }

    #[test]
    fn bad_registries() {
        let cases = [
            (
                REGISTRY,
                "codex",
                "no agent 'codex' (known: claude, opencode)",
            ),
            ("[a]\ncommand = []", "a", "empty command"),
            (
                "[a]\ncommand = [\"x\"]\nmodel-env = \"A=B\"",
                "a",
                "not a valid environment variable",
            ),
            (
                "[a]\ncommand = [\"x\"]\nenv = { \"1X\" = \"y\" }",
                "a",
                "not a valid environment variable",
            ),
            ("[a]\ncmd = [\"x\"]", "a", "unknown field"),
            (
                "[a]\ncommand = [\"x\"]\nprovider-error = \" \"",
                "a",
                "empty provider-error",
            ),
            (
                "[a]\ncommand = [\"x\"]\nstall-timeout = 0",
                "a",
                "stall-timeout of 0s",
            ),
            (
                "[a]\ncommand = [\"x\"]\nstall-timeout = 86401",
                "a",
                "stall-timeout of 86401s",
            ),
            (
                "[a]\ncommand = [\"x\"]\nrate-limit-code = -32603",
                "a",
                "rate-limit-code of -32603",
            ),
            (
                "[a]\ncommand = [\"x\"]\nrate-limit-code = -32000",
                "a",
                "rate-limit-code of -32000",
            ),
            (
                "[a]\ncommand = [\"x\"]\nstall-timeout = -1",
                "a",
                "invalid value",
            ),
        ];
        for (text, name, want) in cases {
            let err = format!("{:#}", parse(text, name).unwrap_err());
            assert!(err.contains(want), "{text:?}: {err}");
        }
    }
}
