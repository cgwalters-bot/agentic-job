//! The one check of a configuration, for every command that reads one.
//!
//! `sandbox setup` and `run` each refuse a configuration they cannot
//! use, and `agentic-job config`, which writes the file both read, has
//! to refuse it first: `run` starts minutes after the machine was set
//! up, which is late to learn of a missing key. So that the three cannot
//! drift, none of them checks a table itself. [`Config::check_host`] is
//! what `sandbox setup` needs to hold, and what every entry into the
//! sandbox holds again (`sandbox::enter`); [`Config::check`] is that
//! and what `run` needs. Each takes its checked values from here.
//!
//! Only what the file alone decides is checked here. What depends on the
//! machine (that the sandbox user exists, that a path of the file is
//! there) or on the run (the task, `--meta`, the policy) stays with the
//! command that meets it.

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use super::{Config, Limits as LimitsTable, Prepared, Provider, Refusal};
use crate::run::agent::{self, Kind};
use crate::run::handback;
use crate::run::inference::{Endpoint, Mode};
use crate::run::mcp::Server;
use crate::sandbox::network::{self, Direct};
use crate::session::Limits;
use crate::session::bridge::{self, Listen};
use crate::session::steer;

/// What `sandbox setup` takes from a configuration it may act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// Install the pinned Vibe runtime once, for either or both agents.
    pub install_vibe: bool,
    /// Where the sandbox user connects without the egress proxy.
    pub direct: Vec<Direct>,
    /// The hosts and ports the egress proxy refuses the sandbox user
    /// whatever its policy says, and that the policy may not name: under
    /// `inference.front`, the broker's.
    pub refused: Vec<(String, u16)>,
    /// `None` for a task run, which no client attaches to; otherwise
    /// setup serves the bridge's port on the tailnet.
    pub session: Option<Listen>,
}

/// What `run` takes from a configuration it may act on.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub host: Host,
    pub kind: Kind,
    /// `None` for a run with no inference proxy.
    pub endpoint: Option<Endpoint>,
    pub limits: Limits,
    /// The model of the run's child agent, Vibe, if it has one.
    pub child: Option<String>,
    /// The remote MCP server `run` serves the agent, if any.
    pub mcp: Option<Server>,
    /// How often the run's item is polled for the agent; `None` when it
    /// is not watched.
    pub watch: Option<Duration>,
    /// Whether the agent is nudged on the clock (`[session] nudges`).
    pub nudges: bool,
    /// Whether the session samples resources (`[session] sample-resources`).
    pub sample_resources: bool,
    /// Whether `run` uploads evidence while the agent runs
    /// (`[session] upload-evidence`).
    pub upload_evidence: bool,
}

/// What a spec of opencode 2.x's package starts with, in `setup.agents` or
/// `setup.npm`.
const OPENCODE_2: &str = "@opencode/cli@";

/// The limits, with the proxy's part in them checked: a cap on model
/// requests binds only where the proxy counts them.
fn limits(table: &LimitsTable, endpoint: Option<&Endpoint>) -> Result<Limits> {
    let limits = Limits::from_config(table)?;
    let uncounted = match endpoint {
        None => Some("the run has no inference proxy".to_owned()),
        Some(endpoint) if !endpoint.mode.has_run_api() => Some(format!(
            "register = {:?} has no run API",
            endpoint.mode.register().as_str()
        )),
        Some(_) => None,
    };
    if let (Some(cap), Some(why)) = (limits.max_requests, uncounted) {
        bail!(
            "limits.max-requests = {cap} would not bind: nothing counts this run's model \
             requests ({why}). Remove it and cap the run with limits.budget, or say \
             limits.uncapped = true; from the reusable workflow, whose max-requests input \
             defaults to 150, pass max-requests: \"0\" with budget instead"
        );
    }
    Ok(limits)
}

impl Config {
    /// Whether the agent KIND can reach the inference proxy at ENDPOINT.
    /// Behind the egress proxy the sandbox user reaches the tailnet only
    /// where `egress.direct` lists it, and the egress proxy itself not at
    /// all, so an address there that is not listed fails at the agent's
    /// first request, the run already paid for. Only the address the
    /// agent itself uses is held to this: `run` registers from outside
    /// the sandbox. A name cannot be judged here, since only what it
    /// resolves to on the machine is on the tailnet or not.
    ///
    /// Under `api-key` the agent uses the proxy `run` serves on loopback,
    /// and the provider at `url` is reached by `run` alone: that proxy
    /// speaks one provider's API, which has to be the agent's.
    ///
    /// Under `inference.front` the agent uses that proxy too, and the
    /// broker must be what the sandbox user cannot reach: one that
    /// `egress.direct` opens to it is refused. A name is probed by `run`
    /// instead, once it resolves.
    fn check_reachable(&self, kind: Kind, endpoint: &Endpoint, direct: &[Direct]) -> Result<()> {
        if endpoint.front {
            ensure!(
                self.egress.proxy,
                "inference.front keeps the sandbox user from the broker by the egress filter, \
                 which egress.proxy = false turns off"
            );
            ensure!(
                self.egress.rust_proxy,
                "inference.front needs egress.rust-proxy: the Rust egress proxy refuses the \
                 sandbox user the broker whatever its policy says, and mitmproxy does not"
            );
            // There `run`'s own requests to a broker on 80 or 443 would be
            // held to the policy, which may not name it.
            ensure!(
                !self.egress.write_policy,
                "inference.front does not go with egress.write-policy: run's own requests to \
                 the broker would need a write rule for the broker's host, which front refuses"
            );
            for url in [&endpoint.url, &endpoint.anthropic_url, &endpoint.openai_url] {
                let opened = Direct::parse(url)
                    .ok()
                    .filter(|address| direct.contains(address));
                if let Some(Direct { host, port }) = opened {
                    bail!(
                        "inference.front keeps the sandbox user from the broker, which \
                         egress.direct opens to it at {host}:{port}: remove that entry"
                    );
                }
            }
            return Ok(());
        }
        if let Mode::ApiKey { provider } = endpoint.mode {
            let serves: &[Kind] = match provider {
                Provider::Anthropic => &[Kind::Claude],
                Provider::Openai => &[Kind::Opencode],
                Provider::Github => &[Kind::Claude, Kind::Opencode],
            };
            ensure!(
                serves.contains(&kind) || kind == Kind::Fake,
                "inference.provider = {:?} serves the agent {}, not {}: register = \"api-key\" \
                 forwards one provider's API",
                provider.as_str(),
                serves
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(" or "),
                kind.as_str()
            );
            return Ok(());
        }
        let Some(url) = kind
            .api_url(endpoint)
            .filter(|_| self.egress.proxy && self.sandbox.isolation != super::Isolation::External)
        else {
            return Ok(());
        };
        let unlisted = Direct::parse(url)
            .ok()
            .filter(|address| !direct.contains(address));
        if let Some(Direct { host, port }) = unlisted {
            let scheme = url.split_once("://").map_or("http", |(scheme, _)| scheme);
            bail!(
                "the inference proxy at {url} is on the tailnet, which the sandbox user \
                 reaches only where egress.direct lists it: add \"{scheme}://{host}:{port}\" to \
                 egress.direct"
            );
        }
        Ok(())
    }

    /// The run's child agent, if `[child-agent]` names one: Vibe, with a
    /// model, behind the run's proxy, which it can reach, and under a cap
    /// on model requests. The cap is the bound: the session's budget reads
    /// only the cost the main agent reports, while the proxy counts every
    /// request made with the run's token, the child's too, so a run
    /// capped only by its budget could spend without bound through the
    /// child.
    fn check_child(
        &self,
        endpoint: Option<&Endpoint>,
        direct: &[Direct],
        limits: &Limits,
    ) -> Result<Option<String>> {
        let child = &self.child_agent;
        let model = child.model.as_deref().filter(|m| !m.is_empty());
        if child.name.is_empty() {
            ensure!(
                model.is_none(),
                "child-agent.model means nothing without child-agent.name"
            );
            return Ok(None);
        }
        let model =
            model.context("child-agent.model is not set: vibe needs a Mistral model name")?;
        let endpoint = endpoint.context(
            "child-agent needs inference: set [inference] url and register (workflow inputs \
             inference-url and inference-register)",
        )?;
        self.check_reachable(Kind::Vibe, endpoint, direct)?;
        ensure!(
            limits.max_requests.is_some(),
            "child-agent needs limits.max-requests: the budget reads only the cost the main agent \
             reports, and the proxy's count of requests is what covers the child's"
        );
        Ok(Some(model.to_owned()))
    }

    /// The tables that say how the machine is set up, checked, and
    /// `[host.prepared]` with them: it is what secure-host's setup
    /// holds the host's rules to in place of the run's tables, which it
    /// does not read, so it must say what they do ([`Self::prepared`]),
    /// or the agent would reach a broker this file means to close.
    pub fn check_host(&self) -> Result<Host> {
        let host = self.host_tables()?;
        if let Some(said) = &self.sandbox.prepared {
            let sorted = |prepared: &Prepared| {
                let mut refused = prepared.refused();
                refused.sort();
                (refused, prepared.serve_port)
            };
            ensure!(
                sorted(said) == sorted(&Self::prepared_for(&host)),
                "host.prepared does not say what inference.front and session.listen ask of \
                 the host: write it with `agentic-job config --host --prepared`"
            );
        }
        Ok(host)
    }

    /// `[host.prepared]` for this file's run tables, as `config
    /// --prepared` writes it: the broker under `inference.front`, and the
    /// bridge's port with `session.listen`.
    pub fn prepared(&self) -> Result<Prepared> {
        Ok(Self::prepared_for(&self.host_tables()?))
    }

    fn prepared_for(host: &Host) -> Prepared {
        Prepared {
            refuse: host
                .refused
                .iter()
                .map(|(host, port)| Refusal {
                    host: host.clone(),
                    port: *port,
                })
                .collect(),
            serve_port: host
                .session
                .as_ref()
                .is_some_and(Listen::on_tailnet)
                .then_some(bridge::PORT),
        }
    }

    fn host_tables(&self) -> Result<Host> {
        self.sandbox.validate()?;
        self.setup.validate()?;
        // Keep setup's closed installer set and run's child set together:
        // accepting a child whose runtime is absent fails only after setup.
        ensure!(
            self.child_agent.name.is_empty() || self.child_agent.name == Kind::Vibe.as_str(),
            "child-agent.name: {:?} cannot be a child agent, only \"vibe\" has a pinned installer",
            self.child_agent.name
        );
        // Setup would serve the bridge's port on the tailnet, with the
        // operator's login on what it passes on, for any later step that
        // listens there: only a run's bridge checks it.
        ensure!(
            !self.session.listen || !self.agent.name.is_empty(),
            "session.listen needs agent.name: only `run` holds the port setup serves"
        );
        self.egress.validate(self.sandbox.lock_runner)?;
        // Setup starts the egress proxy with them.
        let refused = match self.inference.front {
            true => Endpoint::from_config(&self.inference)?
                .map(|endpoint| endpoint.hosts())
                .transpose()?
                .unwrap_or_default(),
            false => Vec::new(),
        };
        Ok(Host {
            install_vibe: self.agent.name == Kind::Vibe.as_str()
                || self.child_agent.name == Kind::Vibe.as_str(),
            direct: network::direct(&self.egress)?,
            refused,
            session: Listen::from_config(&self.session)?,
        })
    }

    /// That the egress proxy holds the agent, the runner's user since
    /// #2989: only the write policy puts that user's connections through
    /// it, and without it the proxy's rules would bound nothing the agent
    /// does. `config` turns it on for a run's file that leaves it unset;
    /// `run` and `config` refuse it off.
    pub fn check_held(&self) -> Result<()> {
        // External network policy belongs to the runner host, not our local
        // proxy. This declaration proves no enforcement inside the container.
        if self.sandbox.isolation == super::Isolation::External {
            return Ok(());
        }
        ensure!(
            self.agent.name.is_empty() || !self.egress.proxy || self.egress.write_policy,
            "egress.proxy needs egress.write-policy for an agent: it runs as the runner's \
             user, which the proxy holds only under it; set egress.proxy = false for an agent \
             with the runner's open network"
        );
        Ok(())
    }

    /// The whole configuration, checked: [`Config::check_host`], and
    /// that it names an agent `run` can configure, an inference proxy if
    /// that agent has a model behind it, limits that bind, a commit git
    /// will take, and at most one MCP server, which `run` can serve.
    pub fn check(&self) -> Result<Checked> {
        let host = self.check_host()?;
        let kind = Kind::parse(&self.agent.name)?;
        agent::check(kind, &self.agent)?;
        let endpoint = Endpoint::from_config(&self.inference)?;
        ensure!(
            endpoint.is_some() || !kind.needs_inference(),
            "the agent {} needs inference: set [inference] url and register (workflow inputs inference-url and inference-register)",
            kind.as_str()
        );
        if let Some(endpoint) = &endpoint {
            self.check_reachable(kind, endpoint, &host.direct)?;
        }
        let mut limits = limits(&self.limits, endpoint.as_ref())?;
        if !self.agent.subagents.is_empty() {
            ensure!(
                !matches!(
                    endpoint.as_ref().map(|e| &e.mode),
                    Some(crate::run::inference::Mode::ApiKey { .. })
                ),
                "agent.subagents needs broker per-model token accounting: register = \"api-key\" records requests only"
            );
            ensure!(
                limits.max_requests.is_some(),
                "agent.subagents needs limits.max-requests: the lead's budget may omit worker usage"
            );
            ensure!(
                limits.max_worker_tasks.is_some(),
                "agent.subagents needs limits.max-worker-tasks"
            );
            limits.worker_subagents = self
                .agent
                .subagents
                .iter()
                .map(|w| w.name.clone())
                .collect();
        } else {
            ensure!(
                limits.max_worker_tasks.is_none(),
                "limits.max-worker-tasks needs agent.subagents"
            );
        }
        // Vibe cannot price an arbitrary broker model. A caller's budget
        // alone would appear capped but never bind, so require counted requests.
        if kind == Kind::Vibe {
            ensure!(
                limits.max_requests.is_some(),
                "vibe needs limits.max-requests: its model has no authoritative local price"
            );
        }
        // opencode 2.x runs its subagents in the background and reports
        // what they spent only as a prompt of the session's ends, so a
        // budget alone may see a subagent's spending past it only then.
        // The proxy counts each model request as it is made.
        let opencode_2 = (self.setup.agents.iter())
            .chain(&self.setup.npm)
            .any(|spec| spec.starts_with(OPENCODE_2));
        if kind == Kind::Opencode && opencode_2 && limits.budget_aic.is_some() {
            ensure!(
                limits.max_requests.is_some(),
                "opencode 2.x needs limits.max-requests with limits.budget: its background \
                 subagents' cost is reported only when a turn ends, too late to stop at the budget"
            );
        }
        let child = self.check_child(endpoint.as_ref(), &host.direct, &limits)?;
        handback::author(&self.commit)?;
        handback::check_trailers(&self.commit)?;
        let mcp = Server::from_config(&self.mcp)?;
        Ok(Checked {
            host,
            kind,
            endpoint,
            limits,
            child,
            mcp,
            watch: steer::interval(&self.session)?,
            nudges: self.session.nudges,
            sample_resources: self.session.sample_resources,
            upload_evidence: self.session.upload_evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::inference::Mode;

    const FAKE: &str = "[agent]\nname = \"fake\"\n";
    const CLAUDE: &str = "[agent]\nname = \"claude\"\n";
    const CAPPED: &str = "[limits]\ntimeout-minutes = 10\nbudget = 100\n";
    const PROXY: &str = "[inference]\nurl = \"http://100.64.0.1:18080\"\n";
    const OIDC: &str = "register = \"github-oidc\"\naudience = \"proxy\"\n";
    const DIRECT: &str = "[egress]\ndirect = [\"http://100.64.0.1:18080\"]\n";
    const CHILD: &str = "[child-agent]\nname = \"vibe\"\nmodel = \"glm\"\n";
    const REQUESTS: &str = "[limits]\ntimeout-minutes = 10\nmax-requests = 50\n";
    const GITHUB: &str = "[inference]\nurl = \"https://api.github.example\"\n\
                          register = \"api-key\"\nprovider = \"github\"\n";
    const API_KEY: &str = "[inference]\nurl = \"https://api.anthropic.example\"\n\
                           register = \"api-key\"\nprovider = \"anthropic\"\n";

    #[test]
    fn external_isolation_is_explicit_and_only_delegates_host_controls() {
        for (setting, isolation, held) in [
            ("", super::super::Isolation::Managed, false),
            (
                "[host]\nisolation = 'managed'\n",
                super::super::Isolation::Managed,
                false,
            ),
            (
                "[host]\nisolation = 'external'\n",
                super::super::Isolation::External,
                true,
            ),
        ] {
            let config = Config::parse(&format!("{setting}{FAKE}{CAPPED}")).unwrap();
            assert_eq!(config.sandbox.isolation, isolation);
            assert_eq!(config.check_held().is_ok(), held);
            assert!(config.check().is_ok());
        }
        for value in ["auto", "container", "", "EXTERNAL"] {
            assert!(Config::parse(&format!("[host]\nisolation = '{value}'\n")).is_err());
        }
    }

    #[test]
    fn worker_configuration_is_explicit_and_bounded() {
        let worker = "[[agent.subagents]]\nname = 'worker'\nmodel = 'example/fast'\ndescription = 'Delegate tests'\n";
        let base = format!(
            "{CLAUDE}{worker}{PROXY}{OIDC}{DIRECT}{REQUESTS}max-tasks = 4\nmax-worker-tasks = 12\n"
        );
        let config = Config::parse(&base).unwrap();
        let checked = config.check().unwrap();
        assert_eq!(checked.limits.max_tasks, Some(4));
        assert_eq!(checked.limits.max_worker_tasks, Some(12));
        assert_eq!(checked.limits.worker_subagents, ["worker"]);
        for (from, to, want) in [
            ("name = 'worker'", "name = '../worker'", "worker name"),
            ("name = 'worker'", "name = 'diff-reviewer'", "worker name"),
            ("model = 'example/fast'", "model = ''", "needs a model"),
            (
                "max-requests = 50",
                "budget = 100",
                "needs limits.max-requests",
            ),
            (
                "max-worker-tasks = 12",
                "max-worker-tasks = 0",
                "needs limits.max-worker-tasks",
            ),
        ] {
            let config = Config::parse(&base.replace(from, to)).unwrap();
            let error = format!("{:#}", config.check().unwrap_err());
            assert!(error.contains(want), "{error}");
        }
        let duplicate = base.replace(worker, &format!("{worker}{worker}"));
        assert!(Config::parse(&duplicate).unwrap().check().is_err());
        let api_key = base.replace(&format!("{PROXY}{OIDC}{DIRECT}"), GITHUB);
        let error = Config::parse(&api_key)
            .unwrap()
            .check()
            .unwrap_err()
            .to_string();
        assert!(error.contains("per-model token accounting"), "{error}");
    }

    /// `[mcp.NAME]` with URL, the secret's name SECRET and the tools
    /// ALLOWED, as TOML values.
    fn mcp(name: &str, url: &str, secret: &str, allowed: &str) -> String {
        format!("[mcp.{name}]\nurl = {url:?}\nsecret = {secret:?}\nallowed = {allowed}\n")
    }

    fn direct(url: &str) -> String {
        format!("[egress]\ndirect = [{url:?}]\n")
    }

    fn checked(text: &str) -> Result<Checked> {
        Config::parse(text)?.check()
    }

    #[test]
    fn setup_installs_vibe_for_either_agent() {
        for (main, child, install) in [
            ("fake", "", false),
            ("fake", CHILD, true),
            ("claude", CHILD, true),
            ("opencode", CHILD, true),
            ("vibe", "", true),
            ("vibe", CHILD, true),
        ] {
            let config = Config::parse(&format!("[agent]\nname = {main:?}\n{child}")).unwrap();
            assert_eq!(
                config.check_host().unwrap().install_vibe,
                install,
                "{main}/{child}"
            );
        }
        let run = checked(&format!("{FAKE}{PROXY}{OIDC}{REQUESTS}{DIRECT}{CHILD}")).unwrap();
        assert!(run.host.install_vibe);
        assert_eq!(run.child.as_deref(), Some("glm"));
        for child in ["claude", "opencode", "fake", "unknown"] {
            let config = Config::parse(&format!(
                "{FAKE}[child-agent]\nname = {child:?}\nmodel = \"glm\"\n"
            ))
            .unwrap();
            assert!(
                config
                    .check_host()
                    .unwrap_err()
                    .to_string()
                    .contains("pinned installer")
            );
            assert!(config.check().is_err());
        }
    }

    #[test]
    fn what_a_run_can_use() {
        let fake = checked(&format!("{FAKE}{CAPPED}")).unwrap();
        assert_eq!((fake.kind, fake.endpoint), (Kind::Fake, None));
        assert_eq!(
            (fake.limits.timeout_s, fake.limits.budget_aic),
            (600, Some(100.0))
        );
        assert_eq!(fake.host.session, None);
        assert_eq!(fake.watch, None);
        assert!(!fake.nudges && !fake.sample_resources && !fake.upload_evidence);
        let nudged = checked(&format!("{FAKE}{CAPPED}[session]\nnudges = true\n")).unwrap();
        assert!(nudged.nudges);
        let sampled = checked(&format!(
            "{FAKE}{CAPPED}[session]\nsample-resources = true\n"
        ))
        .unwrap();
        assert!(sampled.sample_resources && !sampled.nudges);
        let uploading = checked(&format!(
            "{FAKE}{CAPPED}[session]\nupload-evidence = true\n"
        ))
        .unwrap();
        assert!(uploading.upload_evidence && !uploading.sample_resources);
        // The bounds themselves are steer's to test.
        let watched = checked(&format!(
            "{FAKE}{CAPPED}[session]\nwatch-item = true\nwatch-seconds = 30\n"
        ))
        .unwrap();
        assert_eq!(watched.watch, Some(std::time::Duration::from_secs(30)));
        assert!(checked(&format!("{FAKE}{CAPPED}[session]\nwatch-seconds = 30\n")).is_err());
        let session = checked(&format!(
            "{FAKE}{CAPPED}[session]\nlisten = true\noperators = [\"op@github\"]\n\
             origins = [\"https://review.example.ts.net\"]\n"
        ))
        .unwrap();
        assert_eq!(
            session.host.session.map(|listen| listen.operators),
            Some(vec!["op@github".to_owned()])
        );
        // A capability in place of operators; its bounds are the bridge's
        // to test.
        let tagged = checked(&format!(
            "{FAKE}{CAPPED}[session]\nlisten = true\n\
             capability = \"example.com/cap/agentic-job-session\"\n\
             origins = [\"https://review.example.ts.net\"]\n"
        ))
        .unwrap()
        .host
        .session
        .unwrap();
        assert_eq!(
            (tagged.operators.len(), tagged.capability.as_deref()),
            (0, Some("example.com/cap/agentic-job-session"))
        );

        let text = format!(
            "{CLAUDE}skills = true\n{PROXY}{OIDC}[limits]\ntimeout-minutes = 10\nmax-requests = 150\n\
             {DIRECT}[commit]\nauthor = \"A Bot <bot@example.org>\"\ntrailers = [\"Generated-by: AI\"]\n"
        );
        let claude = checked(&text).unwrap();
        assert_eq!(claude.kind, Kind::Claude);
        assert_eq!(claude.limits.max_requests, Some(150));
        assert_eq!(claude.host.direct.len(), 1);
        let endpoint = claude.endpoint.unwrap();
        assert_eq!(
            endpoint.mode,
            Mode::GithubOidc {
                audience: "proxy".into(),
                identity_proxy: None,
            }
        );

        // A provider's key: the proxy is `run`'s own, on loopback, so no
        // direct endpoint, and it counts requests, so a cap on them binds.
        let keyed = checked(&format!("{CLAUDE}{API_KEY}{REQUESTS}")).unwrap();
        assert_eq!(keyed.limits.max_requests, Some(50));
        assert!(keyed.host.direct.is_empty());
        assert_eq!(
            keyed.endpoint.unwrap().mode,
            Mode::ApiKey {
                provider: Provider::Anthropic
            }
        );

        // GitHub's API serves both agents' APIs.
        for agent in [CLAUDE, "[agent]\nname = \"opencode\"\nmodel = \"m\"\n"] {
            let github = checked(&format!("{agent}{GITHUB}{REQUESTS}")).unwrap();
            assert_eq!(
                github.endpoint.unwrap().mode,
                Mode::ApiKey {
                    provider: Provider::Github
                }
            );
        }

        // Claude Code may fall back to another model on overload.
        let text = format!(
            "[agent]\nname = \"claude\"\nmodel = \"fable\"\nfallback-model = \"opus\"\n{PROXY}{OIDC}{CAPPED}{DIRECT}"
        );
        checked(&text).unwrap();

        let text = format!(
            "[agent]\nname = \"opencode\"\nmodel = \"m\"\nskills = true\n{PROXY}{OIDC}{CAPPED}{DIRECT}"
        );
        let opencode = checked(&text).unwrap();
        assert_eq!((opencode.kind, opencode.child), (Kind::Opencode, None));

        let text = format!(
            "[agent]\nname = \"opencode\"\nmodel = \"m\"\n{CHILD}{PROXY}{OIDC}{REQUESTS}{DIRECT}"
        );
        assert_eq!(checked(&text).unwrap().child.as_deref(), Some("glm"));

        // A remote MCP server, at most one, held to its bounds.
        assert_eq!(fake.mcp, None);
        let longest = format!("https://mcp.example/{}", "x".repeat(2048 - 20));
        let tools = format!(
            "[{}]",
            (0..64)
                .map(|n| format!("\"t{n}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        for (name, url, allowed, want) in [
            (
                "github",
                "https://mcp.example/mcp",
                "[\"get_issue\", \"search\"]",
                2,
            ),
            ("a", "https://127.0.0.1:8080/mcp", "[\"x\"]", 1),
            (&"a".repeat(32), longest.as_str(), "[\"x\"]", 1),
            (
                "a-b_1",
                "https://mcp.example/mcp?x=1",
                &format!("[{:?}, \"A.b-c_9\"]", "x".repeat(64)),
                2,
            ),
            ("a", "https://mcp.example", &tools, 64),
        ] {
            let text = format!("{FAKE}{CAPPED}{}", mcp(name, url, "MCP_TOKEN", allowed));
            let server = checked(&text).unwrap().mcp.unwrap();
            assert_eq!((server.name.as_str(), server.url.as_str()), (name, url));
            assert_eq!(server.allowed.len(), want, "{text}");
        }
    }

    /// One row for each table a command used to check by itself: the
    /// agent's and the inference proxy's, the limits, what crosses two of
    /// them, the commit, and the machine's.
    #[test]
    fn what_is_refused() {
        let token_file = "register = \"token-file\"\ntoken-file = \"/run/token\"\n";
        let cases = [
            (CAPPED.to_owned(), "agent.name is not set"),
            (
                format!("[agent]\nname = \"gemini\"\n{CAPPED}"),
                "no agent \"gemini\"",
            ),
            (
                format!("{FAKE}config-repo = \"https://example.org/x\"\n{CAPPED}"),
                "the fake agent has no configuration",
            ),
            (
                format!("{FAKE}skills = true\n{CAPPED}"),
                "agent.skills is not supported for fake",
            ),
            (
                format!(
                    "[agent]\nname = \"opencode\"\nmodel = \"m\"\nfallback-model = \"n\"\n{PROXY}{OIDC}{CAPPED}"
                ),
                "agent.fallback-model is not supported for opencode",
            ),
            (
                format!("{FAKE}model = \"m\"\nfallback-model = \"m\"\n{CAPPED}"),
                "agent.fallback-model must name a model other than agent.model",
            ),
            (
                format!("{FAKE}fallback-model = \"\"\n{CAPPED}"),
                "agent.fallback-model must name a model other than agent.model",
            ),
            (
                format!("{FAKE}config-ref = \"main\"\n{CAPPED}"),
                "mean nothing without agent.config-repo",
            ),
            (
                format!("{CLAUDE}config-repo = \"ssh://example.org/x\"\n{PROXY}{OIDC}{CAPPED}"),
                "agent.config-repo: \"ssh://example.org/x\" is not an https or file URL",
            ),
            (
                format!("[agent]\nname = \"opencode\"\n{PROXY}{OIDC}{CAPPED}"),
                "agent.model is not set",
            ),
            (
                format!("{CLAUDE}{CAPPED}"),
                "the agent claude needs inference: set [inference] url and register (workflow inputs inference-url and inference-register)",
            ),
            (
                format!("{CLAUDE}{PROXY}{CAPPED}"),
                "inference.register is not set",
            ),
            (
                format!("{CLAUDE}{PROXY}register = \"github-oidc\"\n{CAPPED}"),
                "needs the audience",
            ),
            (
                format!("{CLAUDE}{PROXY}register = \"plain\"\naudience = \"x\"\n{CAPPED}"),
                "inference.audience is set",
            ),
            (
                format!("{CLAUDE}{PROXY}register = \"token-file\"\n{CAPPED}"),
                "needs the absolute path",
            ),
            (
                format!("{FAKE}[inference]\nregister = \"plain\"\n{CAPPED}"),
                "inference.url is not set",
            ),
            (
                format!("{FAKE}[inference]\nurl = \"proxy:18080\"\nregister = \"plain\"\n{CAPPED}"),
                "is not an http or https URL",
            ),
            (FAKE.to_owned(), "limits.timeout-minutes is not set"),
            (
                format!("{FAKE}{CAPPED}[session]\nlisten = true\noperators = [\"op@github\"]\n"),
                "session.origins needs 1 to",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}[session]\nlisten = true\n\
                     capability = \"agentic-job-session\"\n\
                     origins = [\"https://review.example.ts.net\"]\n"
                ),
                "is not a Tailscale app capability",
            ),
            (
                format!("{FAKE}{CAPPED}[session]\nrelay = \"relay:7000\"\n"),
                "unknown field `relay`",
            ),
            (
                format!("{FAKE}[limits]\nbudget = 100\n"),
                "limits.timeout-minutes is not set",
            ),
            (
                format!("{FAKE}[limits]\ntimeout-minutes = 10\n"),
                "neither max-requests nor budget",
            ),
            (
                format!("{FAKE}{CAPPED}uncapped = true\n"),
                "limits.uncapped is set together",
            ),
            (
                format!("{FAKE}[limits]\ntimeout-minutes = 10\nmax-requests = 50\n"),
                "would not bind: nothing counts this run's model requests (the run has no \
                 inference proxy)",
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{token_file}[limits]\ntimeout-minutes = 10\n\
                     max-requests = 50\n{DIRECT}"
                ),
                "register = \"token-file\" has no run API",
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}{CAPPED}"),
                "add \"http://100.64.0.1:18080\" to egress.direct",
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{CAPPED}{}",
                    direct("http://100.64.0.1:18081")
                ),
                "is on the tailnet",
            ),
            (
                format!(
                    "[agent]
name = \"opencode\"
model = \"m\"
{PROXY}{OIDC}\
                     openai-url = \"https://100.64.0.2/v1\"
{CAPPED}{DIRECT}"
                ),
                "add \"https://100.64.0.2:443\" to egress.direct",
            ),
            (
                format!("[agent]\nname = \"opencode\"\nmodel = \"m\"\n{API_KEY}{CAPPED}"),
                "inference.provider = \"anthropic\" serves the agent claude, not opencode",
            ),
            (
                format!(
                    "{CLAUDE}[inference]\nurl = \"https://api.openai.example/v1\"\n\
                     register = \"api-key\"\nprovider = \"openai\"\n{CAPPED}"
                ),
                "serves the agent opencode, not claude",
            ),
            (
                format!("{CLAUDE}{API_KEY}{REQUESTS}{CHILD}"),
                "serves the agent claude, not vibe",
            ),
            (
                format!("{CLAUDE}{GITHUB}{REQUESTS}{CHILD}"),
                "serves the agent claude or opencode, not vibe",
            ),
            (
                format!(
                    "{CLAUDE}[inference]\nurl = \"https://api.anthropic.example\"\n\
                     register = \"api-key\"\n{CAPPED}"
                ),
                "inference.provider: register = \"api-key\" needs the API",
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}provider = \"anthropic\"\n{CAPPED}{DIRECT}"),
                "inference.provider is set, which register = \"github-oidc\" does not use",
            ),
            (
                format!("{CLAUDE}{API_KEY}audience = \"x\"\n{CAPPED}"),
                "inference.audience is set",
            ),
            (
                format!("{CLAUDE}{API_KEY}anthropic-url = \"https://x.example\"\n{CAPPED}"),
                "inference.anthropic-url is set",
            ),
            (
                format!("{FAKE}[inference]\nprovider = \"anthropic\"\n{CAPPED}"),
                "inference.url is not set",
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{REQUESTS}{DIRECT}{CHILD}\
                     [agent.context-windows]\nglm = 1048577\n"
                ),
                "agent.context-windows: \"glm\" = 1048577, not a number from 1 to 1048576",
            ),
            (
                format!("{FAKE}{CAPPED}[child-agent]\nmodel = \"glm\"\n"),
                "child-agent.model means nothing without child-agent.name",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}{}",
                    mcp("a", "https://a.example", "MCP_TOKEN", "[\"x\"]"),
                    mcp("b", "https://b.example", "MCP_TOKEN", "[\"x\"]")
                ),
                "2 servers are configured, and a run serves at most 1 for now",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example", "OTHER_TOKEN", "[\"x\"]")
                ),
                "mcp.a.secret: \"OTHER_TOKEN\" is not a secret the workflow passes on",
            ),
            (
                format!("{FAKE}{CAPPED}[mcp.a]\nurl = \"https://a.example\"\nallowed = [\"x\"]\n"),
                "mcp.a.secret: \"\" is not a secret",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("A", "https://a.example", "MCP_TOKEN", "[\"x\"]")
                ),
                "a server's name is a lower-case letter",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("1a", "https://a.example", "MCP_TOKEN", "[\"x\"]")
                ),
                "a server's name is a lower-case letter",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp(&"a".repeat(33), "https://a.example", "MCP_TOKEN", "[\"x\"]")
                ),
                "a server's name is a lower-case letter",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "http://mcp.example/mcp", "MCP_TOKEN", "[\"x\"]")
                ),
                "would carry MCP_TOKEN in the clear",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "http://127.0.0.1.example/", "MCP_TOKEN", "[\"x\"]")
                ),
                "would carry MCP_TOKEN in the clear",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "http://127.0.0.1:8080/mcp", "MCP_TOKEN", "[\"x\"]")
                ),
                "would carry MCP_TOKEN in the clear",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "http://localhost:8080", "MCP_TOKEN", "[\"x\"]")
                ),
                "would carry MCP_TOKEN in the clear",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "http://[::1]:8080/", "MCP_TOKEN", "[\"x\"]")
                ),
                "would carry MCP_TOKEN in the clear",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "ftp://a.example", "MCP_TOKEN", "[\"x\"]")
                ),
                "is not an https URL",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://", "MCP_TOKEN", "[\"x\"]")
                ),
                "has no host",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://u:p@a.example/", "MCP_TOKEN", "[\"x\"]")
                ),
                "names a user",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example/#x", "MCP_TOKEN", "[\"x\"]")
                ),
                "has a fragment",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example/ x", "MCP_TOKEN", "[\"x\"]")
                ),
                "has a space",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp(
                        "a",
                        &format!("https://mcp.example/{}", "x".repeat(2048 - 19)),
                        "MCP_TOKEN",
                        "[\"x\"]"
                    )
                ),
                "is over 2048 bytes",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example", "MCP_TOKEN", "[]")
                ),
                "mcp.a.allowed is empty",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp(
                        "a",
                        "https://a.example",
                        "MCP_TOKEN",
                        &format!(
                            "[{}]",
                            (0..65)
                                .map(|n| format!("\"t{n}\""))
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    )
                ),
                "names 65 tools, over 64",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example", "MCP_TOKEN", "[\"*\"]")
                ),
                "is not a tool's name",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example", "MCP_TOKEN", "[\"\"]")
                ),
                "is not a tool's name",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp(
                        "a",
                        "https://a.example",
                        "MCP_TOKEN",
                        &format!("[{:?}]", "x".repeat(65))
                    )
                ),
                "is not a tool's name",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}{}",
                    mcp("a", "https://a.example", "MCP_TOKEN", "[\"x\", \"x\"]")
                ),
                "\"x\" is named twice",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}[mcp.a]\nurl = \"https://a.example\"\nsecret = \"MCP_TOKEN\"\nallowed = [\"x\"]\ncommand = \"npx server\"\n"
                ),
                "unknown field `command`",
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{REQUESTS}{DIRECT}[child-agent]\nname = \"opencode\"\nmodel = \"m\"\n"
                ),
                "cannot be a child agent, only \"vibe\"",
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}{REQUESTS}{DIRECT}[child-agent]\nname = \"vibe\"\n"),
                "child-agent.model is not set",
            ),
            (
                format!("{FAKE}{CAPPED}{CHILD}"),
                "child-agent needs inference",
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}{CAPPED}{DIRECT}{CHILD}"),
                "child-agent needs limits.max-requests",
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}[limits]\ntimeout-minutes = 10\nuncapped = true\n\
                     {DIRECT}{CHILD}"
                ),
                "child-agent needs limits.max-requests",
            ),
            (
                format!("{FAKE}{CAPPED}[commit]\nauthor = \"nobody\"\n"),
                "commit.author: \"nobody\" is not `Name <address>`",
            ),
            (
                format!("{FAKE}{CAPPED}[commit]\ntrailers = [\"no colon\"]\n"),
                "commit.trailers: \"no colon\" is not one line",
            ),
            (
                format!(
                    "{FAKE}{CAPPED}[commit]\ntrailers = [\"A: b\"]\ndrop-trailers = [\"A b\"]\n"
                ),
                "commit.drop-trailers: \"A b\" is not a trailer key",
            ),
            (
                format!("{FAKE}{CAPPED}[commit]\ndrop-trailers = [\"Generated-by\"]\n"),
                "commit.drop-trailers: needs commit.trailers",
            ),
            (
                format!("{FAKE}{CAPPED}[host]\nrunner-user = \"root\"\n"),
                "host.runner-user: \"root\" is not a user name",
            ),
            (
                format!("{FAKE}{CAPPED}[sandbox]\nrunner-user = \"root\"\n"),
                "host.runner-user: \"root\" is not a user name",
            ),
            (
                format!("{FAKE}{CAPPED}[setup]\nnpm = [\"opencode-ai\"]\n"),
                "setup.npm: \"opencode-ai\" is not NAME@VERSION",
            ),
            (
                format!("{FAKE}{CAPPED}[egress]\ndirect = [\"http://proxy.example:18080\"]\n"),
                "egress.direct: 'proxy.example' is not a tailnet IPv4 address",
            ),
        ];
        for (text, names) in cases {
            let err = checked(&text).expect_err(&text);
            assert!(format!("{err:#}").contains(names), "{text}: {err:#}");
        }
    }

    /// The agent's own address is held to `egress.direct`, and only
    /// where that is what decides whether it is reached.
    #[test]
    fn an_inference_proxy_the_agent_can_reach() {
        let opencode = "[agent]\nname = \"opencode\"\nmodel = \"m\"\n";
        let at = |url: &str| format!("[inference]\nurl = {url:?}\n{OIDC}");
        let cases = [
            // Listed, by another spelling of the same address and port.
            format!(
                "{CLAUDE}{PROXY}{OIDC}{CAPPED}{}",
                direct("http://100.64.0.1:18080/v1")
            ),
            format!(
                "{CLAUDE}{}{CAPPED}{}",
                at("https://100.64.0.1"),
                direct("https://100.64.0.1:443")
            ),
            // No egress proxy: the tailnet is open unless something is listed.
            format!("{CLAUDE}{PROXY}{OIDC}{CAPPED}[egress]\nproxy = false\n"),
            // Not on the tailnet, or not known to be.
            format!("{CLAUDE}{}{CAPPED}", at("http://127.0.0.1:18080")),
            format!("{CLAUDE}{}{CAPPED}", at("https://proxy.example")),
            format!(
                "{CLAUDE}{}{CAPPED}",
                at("http://proxy.tailnet.ts.net:18080")
            ),
            format!("{CLAUDE}{}{CAPPED}", at("http://192.0.2.1:18080")),
            // The address the agent does not use, and an agent that uses none.
            format!(
                "{CLAUDE}{PROXY}{OIDC}openai-url = \"http://100.64.0.2:1/v1\"\n{CAPPED}{DIRECT}"
            ),
            format!(
                "{opencode}{PROXY}{OIDC}anthropic-url = \"http://100.64.0.2:1\"\n{CAPPED}{DIRECT}"
            ),
            format!("{FAKE}{PROXY}register = \"plain\"\n{CAPPED}"),
        ];
        for text in cases {
            checked(&text).unwrap_or_else(|err| panic!("{text}: {err:#}"));
        }
    }

    /// Under `inference.front` the agent needs no way to the broker, and
    /// is given none: `egress.direct` may not open any of its addresses.
    #[test]
    fn a_fronted_broker_is_not_opened_to_the_agent() {
        const FRONT: &str = "front = true\n";
        let cases = [
            (format!("{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}"), None),
            (
                format!("{CLAUDE}{PROXY}register = \"plain\"\n{FRONT}{CAPPED}"),
                None,
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}{}",
                    direct("http://100.64.0.9:1")
                ),
                None,
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}{DIRECT}"),
                Some("egress.direct opens to it at 100.64.0.1:18080"),
            ),
            (
                format!("{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}[egress]\nproxy = false\n"),
                Some("egress.proxy = false"),
            ),
            // mitmproxy would not refuse the broker itself.
            (
                format!("{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}[egress]\nrust-proxy = false\n"),
                Some("inference.front needs egress.rust-proxy"),
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}[egress]\nwrite-policy = true\n\
                     [host]\nlock-runner = true\n"
                ),
                Some("does not go with egress.write-policy"),
            ),
            (
                format!(
                    "{CLAUDE}{PROXY}{OIDC}{FRONT}openai-url = \"http://100.64.0.2:1/v1\"\n\
                     {CAPPED}{}",
                    direct("http://100.64.0.2:1")
                ),
                Some("100.64.0.2:1"),
            ),
        ];
        for (text, want) in cases {
            match (checked(&text), want) {
                (Ok(_), None) => {}
                (Err(err), Some(want)) => assert!(format!("{err:#}").contains(want), "{err:#}"),
                (got, want) => panic!("{text}: got {got:?}, wanted {want:?}"),
            }
        }
        // Setup has the egress proxy refuse the broker, at each of its
        // URLs' hosts and ports; without `front` it refuses nothing.
        let hosts = |text: &str| Config::parse(text).unwrap().check_host().unwrap().refused;
        assert_eq!(
            hosts(&format!(
                "{CLAUDE}[inference]\nurl = \"https://broker.example\"\n{OIDC}{FRONT}\
                 openai-url = \"http://[fd7a:115c:a1e0::1]:8080/v1\"\n{CAPPED}"
            )),
            [
                ("broker.example".to_owned(), 443),
                ("fd7a:115c:a1e0::1".to_owned(), 8080),
            ]
        );
        assert_eq!(
            hosts(&format!("{CLAUDE}{PROXY}{OIDC}{FRONT}{CAPPED}")),
            [("100.64.0.1".to_owned(), 18080)]
        );
        assert!(hosts(&format!("{CLAUDE}{PROXY}{OIDC}{CAPPED}{DIRECT}")).is_empty());
    }

    /// An agent is held to the egress proxy or has none; a host's file
    /// names no agent, and its proxy is the host's business.
    #[test]
    fn an_agent_is_held_to_the_proxy_or_has_none() {
        for (text, held) in [
            (format!("{FAKE}{CAPPED}"), false),
            (
                format!("{FAKE}{CAPPED}[egress]\nwrite-policy = false\n"),
                false,
            ),
            (
                format!("{FAKE}{CAPPED}[egress]\nwrite-policy = true\n"),
                true,
            ),
            (format!("{FAKE}{CAPPED}[egress]\nproxy = false\n"), true),
            ("[egress]\nwrite-policy = false\n".to_owned(), true),
        ] {
            let config = Config::parse(&text).unwrap();
            match config.check_held() {
                Ok(()) => assert!(held, "{text}"),
                Err(err) => {
                    assert!(!held, "{text}");
                    assert!(
                        err.to_string()
                            .contains("needs egress.write-policy for an agent")
                    );
                }
            }
        }
    }

    /// `sandbox setup` holds a file to the machine's tables alone: it is
    /// also run by itself, on a file that describes no run.
    #[test]
    fn the_host_check_is_the_machines_part() {
        let host_only = "[host]\nstop-services = [\"docker.service\"]\n";
        let config = Config::parse(host_only).unwrap();
        assert_eq!(
            config.check_host().unwrap(),
            Host {
                install_vibe: false,
                direct: vec![],
                refused: vec![],
                session: None
            }
        );
        assert!(config.check().is_err());
        let write_policy = Config::parse("[egress]\nwrite-policy = true\n").unwrap();
        assert!(write_policy.check_host().is_ok());
        assert!(!Config::default().egress.write_policy);
        // The runner's user is the agent's: a script and an agent need no
        // second user.
        let hardened =
            "[host]\nclose-resolved = true\n[egress]\nproxy = true\nwrite-policy = true\n";
        let script = "[setup]\nscript = \"/tmp/setup.sh\"\n";
        for more in [script, FAKE] {
            let config = Config::parse(&format!("{hardened}{more}")).unwrap();
            assert!(config.check_host().is_ok(), "{more}");
        }
        for bad in [
            "[host]\nrunner-user = \"root\"\n",
            "[setup]\npackages = [\"--installroot=/\"]\n",
            "[egress]\ndirect = [\"http://proxy.example:18080\"]\n",
            "[egress]\nwrite-policy = true\nproxy = false\n",
            "[egress]\nwrite-policy = true\nrust-proxy = false\n",
            "[host]\nlock-runner = false\n[egress]\nwrite-policy = true\n",
            "[sandbox]\nlock-runner = false\n[egress]\nwrite-policy = true\n",
        ] {
            let config = Config::parse(bad).unwrap();
            assert!(config.check_host().is_err(), "{bad}");
            assert!(config.check().is_err(), "{bad}");
        }
    }

    /// A cap on model requests is kept where the proxy counts them, and
    /// is never dropped where nothing does: such a configuration is
    /// refused, so that a run is uncapped only by saying so.
    #[test]
    fn a_request_cap_nothing_counts_is_refused() {
        let endpoint = |mode| Endpoint {
            url: "http://proxy".into(),
            mode,
            anthropic_url: "http://proxy/anthropic".into(),
            openai_url: "http://proxy/v1".into(),
            mistral_url: "http://proxy/mistral/v1".into(),
            front: false,
        };
        let table = |text: &str| {
            Config::parse(&format!("[limits]\ntimeout-minutes = 10\n{text}"))
                .unwrap()
                .limits
        };
        let given = endpoint(Mode::TokenFile {
            path: "/run/token".into(),
        });
        let counted = endpoint(Mode::Plain);
        let external = endpoint(Mode::External);
        // (limits, endpoint, the cap kept or the refusal)
        type Case<'a> = (&'a str, Option<&'a Endpoint>, Result<Option<u64>, &'a str>);
        let cases: [Case; 11] = [
            (
                "max-requests = 150\nbudget = 500",
                Some(&external),
                Err("register = \"external\" has no run API"),
            ),
            ("budget = 500", Some(&external), Ok(None)),
            ("max-requests = 150", Some(&counted), Ok(Some(150))),
            (
                "max-requests = 150\nbudget = 500",
                Some(&counted),
                Ok(Some(150)),
            ),
            ("max-requests = 150", Some(&given), Err("would not bind")),
            (
                "max-requests = 150\nbudget = 500",
                Some(&given),
                Err("register = \"token-file\" has no run API"),
            ),
            ("max-requests = 150", None, Err("no inference proxy")),
            (
                "max-requests = 150",
                None,
                Err("max-requests input \
                 defaults to 150, pass max-requests: \"0\" with budget"),
            ),
            ("budget = 500", Some(&given), Ok(None)),
            ("uncapped = true", Some(&given), Ok(None)),
            ("", Some(&given), Err("neither max-requests nor budget")),
        ];
        for (text, endpoint, want) in cases {
            match (limits(&table(text), endpoint), want) {
                (Ok(limits), Ok(cap)) => assert_eq!(limits.max_requests, cap, "{text}"),
                (Err(err), Err(want)) => {
                    assert!(format!("{err:#}").contains(want), "{text}: {err:#}");
                }
                (got, want) => panic!("{text}: got {got:?}, wanted {want:?}"),
            }
        }
    }

    #[test]
    fn opencode_2_with_a_budget_requires_a_counted_request_cap() {
        let agent = "[agent]\nname = \"opencode\"\nmodel = \"m\"\n";
        let error = Some("opencode 2.x needs limits.max-requests with limits.budget");
        for (setup, limits, want) in [
            ("agents = [\"@opencode/cli@2.6.4\"]", "budget = 500", error),
            ("npm = [\"@opencode/cli@2.7.0\"]", "budget = 500", error),
            (
                "agents = [\"@opencode/cli@2.6.4\"]",
                "budget = 500\nmax-requests = 100",
                None,
            ),
            (
                "agents = [\"@opencode/cli@2.6.4\"]",
                "max-requests = 100",
                None,
            ),
            ("agents = [\"opencode-ai@1.18.35\"]", "budget = 500", None),
        ] {
            let text = format!(
                "{agent}{PROXY}{OIDC}[limits]\ntimeout-minutes = 10\n{limits}\n{DIRECT}\
                 [setup]\n{setup}\n"
            );
            match (checked(&text), want) {
                (Ok(_), None) => {}
                (Err(err), Some(want)) => assert!(format!("{err:#}").contains(want), "{err:#}"),
                (got, want) => panic!("{text}: got {got:?}, wanted {want:?}"),
            }
        }
    }

    #[test]
    fn vibe_requires_a_counted_request_cap() {
        let agent = "[agent]\nname = \"vibe\"\nmodel = \"devstral-small-latest\"\n";
        for (limits, error) in [
            ("max-requests = 100", None),
            ("budget = 500", Some("vibe needs limits.max-requests")),
            ("uncapped = true", Some("vibe needs limits.max-requests")),
        ] {
            let text =
                format!("{agent}{PROXY}{OIDC}[limits]\ntimeout-minutes = 10\n{limits}\n{DIRECT}");
            match (checked(&text), error) {
                (Ok(_), None) => {}
                (Err(err), Some(want)) => assert!(format!("{err:#}").contains(want), "{err:#}"),
                (got, want) => panic!("{text}: got {got:?}, wanted {want:?}"),
            }
        }
        // Nothing counts an external run's requests, so vibe has no cap.
        let text = format!(
            "{agent}{PROXY}register = \"external\"\n[limits]\ntimeout-minutes = 10\n\
             max-requests = 100\n{DIRECT}"
        );
        let err = format!("{:#}", checked(&text).unwrap_err());
        assert!(
            err.contains("register = \"external\" has no run API"),
            "{err}"
        );
    }
}
