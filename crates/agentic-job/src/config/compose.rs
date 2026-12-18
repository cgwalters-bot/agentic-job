//! `agentic-job config`: write a run's `--config` file from a caller's
//! file and from settings given one at a time.
//!
//! It is for a job that gets its settings as strings from someone else,
//! the inputs of a workflow for one. Such a string is only ever a value
//! here: it is never read as TOML, so whatever it holds (a quote, a
//! newline, a table header) it sets the one key it was given for and no
//! other. A job that pasted its inputs into a file could not say that.
//!
//! The result is parsed as `sandbox setup` and `run` will parse it, and
//! held to everything either checks of the file alone
//! ([`super::checked`]): a key that does not exist, a value of the wrong
//! type, a run with no timeout or cap, an agent with no inference proxy,
//! `github-oidc` with no audience. Each stops the job here, before a
//! machine is set up for it. With `--host` it is held only to what
//! `sandbox setup` checks: the file of a job that secures its host and
//! runs no agent names none, and no limits.
//!
//! `setup.repo-packages` in the caller's file is a package list per
//! target repository, `OWNER/NAME = [...]`, with `default` for any other:
//! the entry for `--repo` (or `default`) is added to `setup.packages` and
//! the table left out of what is written. It is the caller's choice of a
//! target's toolchain; nothing is read from the target's own contents.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

pub use ::secure_host::compose::Setting;
use ::secure_host::compose::{Kind, set};
use anyhow::{Context, Result, ensure};
use toml::{Table, Value};

use super::{Config, HOST_TABLE, LEGACY_HOST_TABLE, Register};
use crate::exit::Exit;
use crate::run::inference::with_address;
use crate::sandbox::network::Direct;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// The configuration to start from (TOML); none is an empty one
    #[arg(long, value_name = "FILE")]
    pub from: Option<PathBuf>,
    /// Set a string, as TABLE.KEY=VALUE; an empty VALUE sets nothing
    #[arg(long, value_name = "KEY=VALUE", value_parser = Setting::parse, allow_hyphen_values = true)]
    pub string: Vec<Setting>,
    /// Set a whole number likewise
    #[arg(long, value_name = "KEY=VALUE", value_parser = Setting::parse, allow_hyphen_values = true)]
    pub integer: Vec<Setting>,
    /// Workflow budget in dollars, converted down to whole AIC (cents).
    /// Empty leaves limits.budget unchanged; zero removes that cap.
    #[arg(long, allow_hyphen_values = true)]
    pub budget_usd: Option<String>,
    /// Set a list of strings likewise, from words with spaces or newlines between them
    #[arg(long, value_name = "KEY=VALUE", value_parser = Setting::parse, allow_hyphen_values = true)]
    pub list: Vec<Setting>,
    /// `setup.agents`, from words as `--list` takes them, in place of the
    /// list so far where the run has no request cap: the reusable
    /// workflow's opencode 1.x, since 2.x's background subagents need one
    /// beside a budget. Empty changes nothing
    #[arg(long, value_name = "SPECS", allow_hyphen_values = true)]
    pub uncapped_agents: Option<String>,
    /// Set `true` or `false` likewise
    #[arg(long, value_name = "KEY=VALUE", value_parser = Setting::parse, allow_hyphen_values = true)]
    pub boolean: Vec<Setting>,
    /// Check only what `sandbox setup` reads: for a job that runs no agent
    #[arg(long)]
    pub host: bool,
    /// Leave `setup.script` out, as `--host` always does: the runner's
    /// user runs it after setup, which runs none
    #[arg(long)]
    pub no_script: bool,
    /// Refuse an effective listening session, including one enabled in the file
    #[arg(long)]
    pub no_session: bool,
    /// A dispatched review's explicit override; an empty value requires native model selection
    #[arg(long, value_name = "MODEL", allow_hyphen_values = true)]
    pub pool_model: Option<String>,
    /// Write `[host.prepared]` from the run's tables: for an agent job
    /// whose `sandbox prepare` runs before the secure-host image, whose
    /// setup reads none of them
    #[arg(long, requires = "host")]
    pub prepared: bool,
    /// The repository the run works on, OWNER/NAME: chooses its entry of
    /// `setup.repo-packages`
    #[arg(long, value_name = "OWNER/NAME")]
    pub repo: Option<String>,
    /// Replace the host of `inference.url`, a name, with this tailnet
    /// IPv4 address: for an agent job whose step on the tailnet resolved
    /// the name
    #[arg(long, value_name = "ADDRESS")]
    pub inference_address: Option<String>,
    /// For an agent job on a GitHub-hosted runner: `egress.proxy = false`
    /// unless the file or a setting sets egress.proxy, egress.write-policy
    /// or egress.policy
    #[arg(long)]
    pub github_hosted: bool,
}

/// The key of `setup.repo-packages` for a repository that has none.
const DEFAULT_PACKAGES: &str = "default";

/// Whether NAME is `OWNER/NAME` in the characters GitHub allows.
fn is_repo(name: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    name.split_once('/')
        .is_some_and(|(owner, repo)| part(owner) && part(repo))
}

/// Takes `setup.repo-packages` out of TABLE and adds the list of REPO, or
/// else of `default`, to `setup.packages`. The names are checked with
/// the rest of `setup.packages` when the result is parsed.
fn repo_packages(table: &mut Table, repo: Option<&str>) -> Result<()> {
    if let Some(repo) = repo {
        ensure!(is_repo(repo), "--repo: {repo:?} is not OWNER/NAME");
    }
    let Some(setup) = table.get_mut("setup").and_then(Value::as_table_mut) else {
        return Ok(());
    };
    let Some(sets) = setup.remove("repo-packages") else {
        return Ok(());
    };
    let sets: BTreeMap<String, Vec<String>> = sets
        .try_into()
        .context("setup.repo-packages: expected OWNER/NAME = [package, ...]")?;
    let mut seen = std::collections::BTreeSet::new();
    for key in sets.keys() {
        ensure!(
            key == DEFAULT_PACKAGES || is_repo(key),
            "setup.repo-packages: {key:?} is neither OWNER/NAME nor {DEFAULT_PACKAGES}"
        );
        ensure!(
            seen.insert(key.to_ascii_lowercase()),
            "setup.repo-packages: {key:?} is named twice"
        );
    }
    // GitHub's names, and so the bounds, ignore case.
    let chosen = repo
        .and_then(|repo| {
            sets.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(repo))
                .map(|(_, list)| list)
        })
        .or_else(|| sets.get(DEFAULT_PACKAGES));
    if let Some(chosen) = chosen {
        setup
            .entry("packages")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .context("setup.packages is not a list")?
            .extend(chosen.iter().cloned().map(Value::String));
    }
    Ok(())
}

/// Convert decimal dollars without floating-point rounding increasing the cap.
/// The configuration and broker protocol still use whole AIC (one cent).
fn dollar_budget(text: &str) -> Result<u32> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    ensure!(
        !whole.is_empty()
            && whole.bytes().all(|c| c.is_ascii_digit())
            && fraction.bytes().all(|c| c.is_ascii_digit()),
        "budget: {text:?} is not nonnegative decimal dollars"
    );
    let whole: u32 = whole
        .parse()
        .context("budget: dollar amount is too large")?;
    let cents = fraction.bytes().take(2).enumerate().fold(0, |sum, (i, c)| {
        sum + u32::from(c - b'0') * if i == 0 { 10 } else { 1 }
    });
    let aic = whole
        .checked_mul(100)
        .and_then(|n| n.checked_add(cents))
        .context("budget: dollar amount is too large")?;
    ensure!(
        aic != 0 || fraction.bytes().all(|c| c == b'0'),
        "budget: a positive amount must be at least $0.01"
    );
    Ok(aic)
}

/// `--inference-address`: the broker's URL with ADDRESS for its name
/// ([`with_address`]). Only under
/// `github-oidc`, the broker that admits a run by the job's identity, not
/// by a token or key that `url` alone would have to be trusted with; and
/// not with `anthropic-url` or `openai-url`, which would keep the name.
fn inference_address(table: &mut Table, address: &str) -> Result<()> {
    let inference = table
        .get_mut("inference")
        .and_then(Value::as_table_mut)
        .context("--inference-address: the configuration has no [inference]")?;
    let get = |key: &str| inference.get(key).and_then(Value::as_str);
    ensure!(
        get("register") == Some(Register::GithubOidc.as_str()),
        "--inference-address needs inference.register = \"github-oidc\", not {:?}",
        get("register").unwrap_or_default()
    );
    for key in ["anthropic-url", "openai-url"] {
        ensure!(
            !inference.contains_key(key),
            "--inference-address: inference.{key} is set, and would not be replaced"
        );
    }
    let url = get("url")
        .context("--inference-address: inference.url is not set")?
        .to_owned();
    inference.insert("url".into(), Value::String(with_address(&url, address)?));
    Ok(())
}

/// Turns `egress.write-policy` on for a run whose file leaves it unset
/// and keeps the proxy: the agent is the runner's user (#2989), whom
/// only the write policy holds to the proxy. Written out, so that the
/// secure-host action, which reads the file for it, passes it on.
fn hold_the_agent(table: &mut Table) -> Result<()> {
    if table
        .get(HOST_TABLE)
        .and_then(Value::as_table)
        .and_then(|host| host.get("isolation"))
        .and_then(Value::as_str)
        == Some("external")
    {
        return Ok(());
    }
    let named = table
        .get("agent")
        .and_then(Value::as_table)
        .and_then(|agent| agent.get("name"))
        .and_then(Value::as_str)
        .is_some_and(|name| !name.is_empty());
    let egress = table.get("egress").and_then(Value::as_table);
    let proxy = egress.and_then(|egress| egress.get("proxy"));
    let unset = egress.is_none_or(|egress| !egress.contains_key("write-policy"));
    if named && unset && proxy.and_then(Value::as_bool) != Some(false) {
        set(
            table,
            &["egress".into(), "write-policy".into()],
            Value::Boolean(true),
        )?;
    }
    Ok(())
}

/// `--github-hosted`: the reusable workflows' agent job on a GitHub-hosted
/// runner leaves the egress proxy off, as `egress.proxy = false`, unless
/// TABLE asks for it: by the proxy itself, its write policy or its
/// policy file. Everywhere else an unset proxy keeps its default.
fn proxy_off_unless_asked(table: &mut Table) -> Result<()> {
    const ASKS: [&str; 3] = ["proxy", "write-policy", "policy"];
    let egress = table.get("egress").and_then(Value::as_table);
    if egress.is_none_or(|egress| ASKS.iter().all(|key| !egress.contains_key(*key))) {
        set(
            table,
            &["egress".into(), "proxy".into()],
            Value::Boolean(false),
        )?;
    }
    Ok(())
}

/// `--prepared`: `[host.prepared]` in TABLE, in place of any there,
/// from its run tables ([`Config::prepared`]).
fn prepared(table: &mut Table) -> Result<()> {
    if let Some(host) = table.get_mut(HOST_TABLE).and_then(Value::as_table_mut) {
        host.remove("prepared");
    }
    let text = toml::to_string(&table).context("writing the configuration")?;
    let prepared = Config::parse(&text)?.prepared()?;
    let mut out = Table::new();
    if !prepared.refuse.is_empty() {
        let refuse = prepared.refuse.into_iter().map(|refusal| {
            Value::Table(Table::from_iter([
                ("host".to_owned(), Value::String(refusal.host)),
                ("port".to_owned(), Value::Integer(refusal.port.into())),
            ]))
        });
        out.insert("refuse".into(), Value::Array(refuse.collect()));
    }
    if let Some(port) = prepared.serve_port {
        out.insert("serve-port".into(), Value::Integer(port.into()));
    }
    set(
        table,
        &[HOST_TABLE.into(), "prepared".into()],
        Value::Table(out),
    )
}

/// `--uncapped-agents`: AGENTS as TABLE's `setup.agents` where its
/// `limits.max-requests`, as a run reads it, sets no cap.
fn uncapped_agents(table: &mut Table, agents: &str) -> Result<()> {
    let text = toml::to_string(&table).context("writing the configuration")?;
    if Config::parse(&text)?.limits.max_requests == 0 {
        let agents = agents
            .split_whitespace()
            .map(|word| Value::String(word.to_owned()));
        set(
            table,
            &["setup".into(), "agents".into()],
            Value::Array(agents.collect()),
        )?;
    }
    Ok(())
}

/// The configuration of ARGS as TOML, checked.
fn compose(args: &Args) -> Result<String> {
    let mut table = ::secure_host::compose::table(
        args.from.as_deref(),
        [
            (Kind::String, &args.string),
            (Kind::Integer, &args.integer),
            (Kind::List, &args.list),
            (Kind::Boolean, &args.boolean),
        ],
    )?;
    if let Some(model) = &args.pool_model {
        if model.trim().is_empty() {
            ensure!(
                table
                    .get("agent")
                    .and_then(Value::as_table)
                    .is_none_or(|agent| !agent.contains_key("model")),
                "Remove agent.model from the runner configuration to use a native model, or set a pool model override"
            );
        } else {
            set(
                &mut table,
                &["agent".into(), "model".into()],
                Value::String(model.clone()),
            )?;
        }
        set(
            &mut table,
            &["agent".into(), "require-model".into()],
            Value::Boolean(true),
        )?;
    }
    repo_packages(&mut table, args.repo.as_deref())?;
    if let Some(usd) = args.budget_usd.as_deref().filter(|s| !s.trim().is_empty()) {
        set(
            &mut table,
            &["limits".into(), "budget".into()],
            Value::Integer(dollar_budget(usd)?.into()),
        )?;
    }
    if let Some(agents) = args.uncapped_agents.as_deref()
        && !agents.trim().is_empty()
    {
        uncapped_agents(&mut table, agents)?;
    }
    // Before `egress.direct` is defaulted, which then opens the address.
    if let Some(address) = &args.inference_address {
        inference_address(&mut table, address)?;
    }
    // Setup runs no script (agentic-job#2989): the runner's user runs it
    // after setup, so a host's file never has one.
    if (args.no_script || args.host)
        && let Some(setup) = table.get_mut("setup").and_then(Value::as_table_mut)
    {
        setup.remove("script");
    }
    // Default only an absent key: an explicit list (even an empty one)
    // is the caller's network policy, not ours to expand.
    let direct_is_set = table
        .get("egress")
        .and_then(Value::as_table)
        .is_some_and(|egress| egress.contains_key("direct"));
    if !direct_is_set {
        let url = table
            .get("inference")
            .and_then(Value::as_table)
            // Under `api-key` only `run` reaches the provider, and under
            // `front` only `run` the broker; the agent reaches `run`'s
            // proxy on loopback.
            .filter(|inference| {
                inference.get("register").and_then(Value::as_str) != Some("api-key")
                    && inference.get("front").and_then(Value::as_bool) != Some(true)
            })
            .and_then(|inference| inference.get("url"))
            .and_then(Value::as_str)
            .filter(|url| Direct::parse(url).is_ok())
            .map(str::to_owned);
        if let Some(url) = url {
            set(
                &mut table,
                &["egress".into(), "direct".into()],
                Value::Array(vec![Value::String(url)]),
            )?;
        }
    }
    if args.github_hosted {
        proxy_off_unless_asked(&mut table)?;
    }
    hold_the_agent(&mut table)?;
    if args.prepared {
        prepared(&mut table)?;
    }
    let text = toml::to_string(&table).context("writing the configuration")?;
    // As its readers will see it: parsed from the text that is printed.
    let config = Config::parse(&text)?;
    ensure!(
        !args.no_session || !config.session.listen,
        "A review cannot be a session: its verdict is a merge gate (session.listen must be false)"
    );
    config.check_held()?;
    if args.host {
        config.check_host()?;
        // These settings belong to `run`, not host setup. The released
        // secure-host image parses these tables strictly and does not know
        // these run-only keys.
        // Validate first so an invalid setting is not silently discarded.
        if let Some(agent) = table.get_mut("agent").and_then(Value::as_table_mut) {
            agent.remove("require-model");
        }
        if let Some(commit) = table.get_mut("commit").and_then(Value::as_table_mut) {
            commit.remove("format");
            commit.remove("refuse-build-caches");
            commit.remove("allow-base-secret-lines");
            commit.remove("replay-redacted-endpoints");
            commit.remove("drop-trailers");
        }
        if let Some(inference) = table.get_mut("inference").and_then(Value::as_table_mut) {
            inference.remove("allow-base-address-lines");
        }
        // The runner's user runs the preflight from the run's file, after
        // secure-host and before the setup script.
        table.remove("preflight");
        // Images before v0.6.13 read the host's table only by its old name
        // and refuse [host], [host.prepared] included; a prepared file is
        // for a later image. Only an unprepared file keeps the old name,
        // for callers that still pin such an image (#2656).
        if config.sandbox.prepared.is_none()
            && let Some(host) = table.remove(HOST_TABLE)
        {
            table.insert(LEGACY_HOST_TABLE.to_owned(), host);
        }
        return toml::to_string(&table).context("writing the host configuration");
    } else {
        config.check()?;
    }
    Ok(text)
}

pub fn run(args: &Args) -> Result<Exit> {
    let text = compose(args)?;
    std::io::stdout()
        .write_all(text.as_bytes())
        .context("writing the configuration to standard output")?;
    Ok(Exit::Success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Register;

    fn settings(list: &[&str]) -> Vec<Setting> {
        list.iter()
            .map(|text| Setting::parse(text).unwrap_or_else(|err| panic!("{text:?}: {err:#}")))
            .collect()
    }

    fn args(from: Option<&str>, string: &[&str], integer: &[&str], list: &[&str]) -> Args {
        Args {
            from: from.map(PathBuf::from),
            string: settings(string),
            integer: settings(integer),
            budget_usd: None,
            list: settings(list),
            uncapped_agents: None,
            boolean: Vec::new(),
            host: false,
            no_script: false,
            no_session: false,
            pool_model: None,
            prepared: false,
            repo: None,
            inference_address: None,
            github_hosted: false,
        }
    }

    /// The file of a job that secures its host and runs no agent.
    fn host_args(boolean: &[&str], list: &[&str]) -> Args {
        Args {
            boolean: settings(boolean),
            host: true,
            ..args(None, &[], &[], list)
        }
    }

    /// The least a run's configuration says: an agent, and limits.
    const RUN: &[&str] = &["agent.name=fake"];
    const LIMITS: &[&str] = &["limits.timeout-minutes=10", "limits.budget=100"];

    fn composed(args: &Args) -> Config {
        let text = compose(args).unwrap_or_else(|err| panic!("{args:?}: {err:#}"));
        Config::parse(&text).unwrap()
    }

    /// The workflow's opencode pin follows the request cap the run reads,
    /// however the input spelled it or wherever it came from.
    #[test]
    fn uncapped_agents_replace_the_list_without_a_request_cap() {
        const CAPPED: &str = "@opencode/cli@2.6.4";
        const UNCAPPED: &str = "opencode-ai@1.18.35";
        const OPENCODE: &[&str] = &[
            "agent.name=opencode",
            "agent.model=m",
            "inference.url=http://broker:18080",
            "inference.register=github-oidc",
            "inference.audience=a",
        ];
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"[limits]\nmax-requests = 150\n").unwrap();
        let from = file.path().to_str();
        for (from, cap, agents) in [
            (None, "", UNCAPPED),
            (None, "0", UNCAPPED),
            (None, "00", UNCAPPED),
            (None, " 0 ", UNCAPPED),
            (None, "150", CAPPED),
            (from, "", CAPPED),
            (from, "0", UNCAPPED),
        ] {
            let cap = format!("limits.max-requests={cap}");
            let list = format!("setup.agents={CAPPED}");
            let args = Args {
                uncapped_agents: Some(UNCAPPED.into()),
                ..args(from, OPENCODE, &[LIMITS, &[&cap]].concat(), &[&list])
            };
            assert_eq!(composed(&args).setup.agents, [agents], "{from:?} {cap:?}");
        }
        // Empty, as the workflow passes it for another agent, it is not used.
        let args = Args {
            uncapped_agents: Some(" ".into()),
            ..args(None, OPENCODE, LIMITS, &[&format!("setup.agents={CAPPED}")])
        };
        assert_eq!(composed(&args).setup.agents, [CAPPED]);
    }

    #[test]
    fn workflow_budget_is_decimal_dollars() {
        for (text, expected) in [
            ("5", 500),
            ("1.23", 123),
            ("1.2399", 123),
            ("0", 0),
            ("0.00", 0),
            ("0.01", 1),
            (" 2.5 ", 250),
            ("42949672.95", u32::MAX),
        ] {
            assert_eq!(dollar_budget(text).unwrap(), expected, "{text}");
            let mut args = args(None, RUN, LIMITS, &[]);
            if expected == 0 {
                args.boolean = settings(&["limits.uncapped=true"]);
            }
            args.budget_usd = Some(text.into());
            let table: Table = toml::from_str(&compose(&args).unwrap()).unwrap();
            assert_eq!(
                table["limits"]["budget"].as_integer(),
                Some(expected.into())
            );
        }
        for text in [
            "-1",
            "NaN",
            "inf",
            "1e2",
            "1\n2",
            ".5",
            "1.2.3",
            "0.001",
            "42949672.96",
        ] {
            assert!(dollar_budget(text).is_err(), "{text}");
        }
        let mut args = args(None, RUN, LIMITS, &[]);
        args.budget_usd = Some(String::new());
        assert!(compose(&args).unwrap().contains("budget = 100"));
        // The transition workflow forwards an unchanged legacy budget as
        // --integer, with no dollar override: 500 AIC must still cap at $5.
        args.integer = settings(&["limits.timeout-minutes=10", "limits.budget=500"]);
        assert!(compose(&args).unwrap().contains("budget = 500"));
    }

    #[test]
    fn settings_fill_their_tables() {
        let config = composed(&args(
            None,
            &[
                "inference.url=http://100.64.0.1:18080",
                "inference.register=github-oidc",
                "inference.audience=proxy",
                "agent.name=fake",
                "host.check.container-image=quay.io/example/curl",
            ],
            &["limits.timeout-minutes= 75 ", "limits.budget=500"],
            &[
                "setup.packages=just  gcc-c++\njq",
                "egress.direct=http://100.64.0.1:18080",
            ],
        ));
        assert_eq!(config.egress.direct, ["http://100.64.0.1:18080"]);
        assert_eq!(config.inference.url, "http://100.64.0.1:18080");
        assert_eq!(config.inference.register, Some(Register::GithubOidc));
        assert_eq!(config.agent.name, "fake");
        assert_eq!(config.sandbox.check.container_image, "quay.io/example/curl");
        assert_eq!(config.limits.timeout_minutes, 75);
        assert_eq!(config.limits.budget, 500);
        assert_eq!(config.setup.packages, ["just", "gcc-c++", "jq"]);
    }

    /// Only an address `egress.direct` takes is implied: the edges of
    /// the tailnet's range, and nothing outside it or by name.
    #[test]
    fn tailnet_inference_defaults_to_direct() {
        for (url, direct) in [
            ("http://100.64.0.0:18080/v1", true),
            ("https://100.127.255.255", true),
            ("https://proxy.example", false),
            ("http://100.63.255.255:18080", false),
            ("http://100.128.0.0:18080", false),
            ("http://127.0.0.1:18080", false),
            ("http://[fd7a:115c:a1e0::1]:18080", false),
        ] {
            let setting = format!("inference.url={url}");
            let config = composed(&args(
                None,
                &[RUN[0], &setting, "inference.register=plain"],
                LIMITS,
                &[],
            ));
            let expected: &[&str] = if direct { &[url] } else { &[] };
            assert_eq!(config.egress.direct, expected, "{url}");
        }
        // Under `api-key` the agent never reaches `url` itself.
        let config = composed(&args(
            None,
            &[
                RUN[0],
                "inference.url=https://100.64.0.1",
                "inference.register=api-key",
                "inference.provider=anthropic",
            ],
            LIMITS,
            &[],
        ));
        assert!(config.egress.direct.is_empty());
    }

    /// The agent job's `--inference-address` gives a named `github-oidc`
    /// broker its address, which `egress.direct` then opens; anything
    /// else is refused.
    #[test]
    fn an_inference_address_for_a_named_broker() {
        const OIDC: &[&str] = &[
            "agent.name=fake",
            "inference.url=http://broker:18080",
            "inference.register=github-oidc",
            "inference.audience=a",
        ];
        let with = |string: &[&str], address: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            // As the policy job wrote it.
            let policy = compose(&args(None, string, LIMITS, &[])).unwrap();
            file.write_all(policy.as_bytes()).unwrap();
            compose(&Args {
                inference_address: Some(address.to_owned()),
                ..args(file.path().to_str(), &[], &[], &[])
            })
        };
        let config = Config::parse(&with(OIDC, "100.100.1.2").unwrap()).unwrap();
        assert_eq!(config.inference.url, "http://100.100.1.2:18080");
        assert_eq!(config.egress.direct, ["http://100.100.1.2:18080"]);
        // The policy's own file, with no address yet, opens nothing.
        let policy = composed(&args(None, OIDC, LIMITS, &[]));
        assert!(policy.egress.direct.is_empty());

        let with_key = |key: &'static str| [OIDC, &[key]].concat();
        let cases = [
            (
                vec![
                    "agent.name=fake",
                    "inference.url=http://broker:18080",
                    "inference.register=plain",
                ],
                "100.64.0.1",
                "needs inference.register = \"github-oidc\", not \"plain\"",
            ),
            (
                vec![
                    "agent.name=fake",
                    "inference.url=http://100.64.0.1:18080",
                    "inference.register=github-oidc",
                    "inference.audience=a",
                ],
                "100.64.0.2",
                "gives an address, not a name",
            ),
            (OIDC.to_vec(), "192.0.2.1", "not a tailnet IPv4 address"),
            (
                with_key("inference.anthropic-url=http://broker:1"),
                "100.64.0.1",
                "inference.anthropic-url is set",
            ),
            (
                with_key("inference.openai-url=http://broker:1/v1"),
                "100.64.0.1",
                "inference.openai-url is set",
            ),
            (vec!["agent.name=fake"], "100.64.0.1", "has no [inference]"),
        ];
        for (string, address, want) in cases {
            let err = with(&string, address).expect_err(want);
            assert!(format!("{err:#}").contains(want), "{string:?}: {err:#}");
        }
    }

    #[test]
    fn explicit_direct_policy_is_preserved() {
        for policy in ["[]", "[\"http://100.64.0.2:18080\"]"] {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            write!(
                file,
                "[egress]\ndirect = {policy}\n[inference]\nurl = \"http://100.64.0.1:18080\"\nregister = \"plain\"\n"
            )
            .unwrap();
            let config = composed(&args(file.path().to_str(), RUN, LIMITS, &[]));
            assert!(!config.egress.direct.contains(&config.inference.url));
            let config = composed(&args(
                file.path().to_str(),
                RUN,
                LIMITS,
                &["egress.direct=http://100.64.0.3:18080"],
            ));
            assert_eq!(config.egress.direct, ["http://100.64.0.3:18080"]);
        }
    }

    #[test]
    fn file_inference_defaults_to_direct() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(
            file,
            "[inference]\nurl = \"http://100.64.0.1:18080\"\nregister = \"plain\"\n"
        )
        .unwrap();
        let config = composed(&args(file.path().to_str(), RUN, LIMITS, &[]));
        assert_eq!(config.egress.direct, ["http://100.64.0.1:18080"]);
        // Under `front` only `run` would reach the broker, which the
        // proxy holding the runner's user refuses.
        writeln!(file, "front = true").unwrap();
        let err = compose(&args(file.path().to_str(), RUN, LIMITS, &[])).unwrap_err();
        assert!(
            format!("{err:#}").contains("does not go with egress.write-policy"),
            "{err:#}"
        );
    }

    #[test]
    fn real_agent_can_reach_default_but_not_override_explicit_policy() {
        let strings = [
            "agent.name=claude",
            "inference.url=http://100.64.0.1:18080",
            "inference.register=plain",
        ];
        let config = composed(&args(None, &strings, LIMITS, &[]));
        assert_eq!(config.egress.direct, ["http://100.64.0.1:18080"]);
        let err = compose(&args(
            None,
            &strings,
            LIMITS,
            &["egress.direct=http://100.64.0.2:18080"],
        ))
        .unwrap_err();
        assert!(format!("{err:#}").contains("add \"http://100.64.0.1:18080\""));
    }

    /// A setting replaces the file's key and leaves the rest; an empty
    /// one leaves the key too.
    #[test]
    fn settings_go_over_the_file() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(
            file,
            "[host]\nstop-services = [\"docker.service\"]\n[agent]\nname = \"claude\"\n\
             model = \"opus\"\n[limits]\ntimeout-minutes = 30\nbudget = 100\n\
             [setup]\npackages = [\"jq\"]\n"
        )
        .unwrap();
        let from = file.path().to_str().unwrap();
        let config = composed(&args(
            Some(from),
            &["agent.name=fake", "agent.model=", "inference.url= "],
            &["limits.timeout-minutes=5", "limits.budget="],
            &["setup.packages="],
        ));
        assert_eq!(config.sandbox.stop_services, ["docker.service"]);
        assert_eq!(config.agent.name, "fake");
        assert_eq!(config.agent.model.as_deref(), Some("opus"));
        assert_eq!(config.inference.url, "");
        assert_eq!(
            (config.limits.timeout_minutes, config.limits.budget),
            (5, 100)
        );
        assert_eq!(config.setup.packages, ["jq"]);
    }

    /// A target's own list, or else `default`'s, goes after the file's
    /// packages and any setting; the table itself is not written.
    #[test]
    fn repo_packages_follow_the_target() {
        let file_text = "[setup]\npackages = [\"jq\"]\n[setup.repo-packages]\n\
                         default = [\"make\"]\n\"o/rust\" = [\"cargo\", \"gcc\"]\n\"o/none\" = []\n";
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(file, "{file_text}").unwrap();
        let mut bare = tempfile::NamedTempFile::new().unwrap();
        write!(bare, "[setup.repo-packages]\n\"o/rust\" = [\"cargo\"]\n").unwrap();
        let cases: &[(&tempfile::NamedTempFile, Option<&str>, &str, &[&str])] = &[
            (
                &file,
                Some("o/rust"),
                "setup.packages=",
                &["jq", "cargo", "gcc"],
            ),
            (&file, Some("o/none"), "setup.packages=", &["jq"]),
            (&file, Some("o/other"), "setup.packages=", &["jq", "make"]),
            // Names ignore case, as in the bounds.
            (
                &file,
                Some("O/Rust"),
                "setup.packages=",
                &["jq", "cargo", "gcc"],
            ),
            (&file, None, "setup.packages=", &["jq", "make"]),
            (
                &file,
                Some("o/rust"),
                "setup.packages=just",
                &["just", "cargo", "gcc"],
            ),
            (&bare, Some("o/rust"), "setup.packages=", &["cargo"]),
            (&bare, Some("o/other"), "setup.packages=", &[]),
        ];
        for (from, repo, list, packages) in cases {
            let args = Args {
                repo: repo.map(str::to_owned),
                ..args(from.path().to_str(), RUN, LIMITS, &[list])
            };
            let text = compose(&args).unwrap();
            assert!(!text.contains("repo-packages"), "{args:?}: {text}");
            assert_eq!(
                Config::parse(&text).unwrap().setup.packages,
                *packages,
                "{args:?}"
            );
        }
        let refused = [
            (
                "\"o/r\" = [\"--installroot=/\"]",
                "o/r",
                "is not a package name",
            ),
            (
                "\"o/r\" = \"cargo\"",
                "o/r",
                "expected OWNER/NAME = [package, ...]",
            ),
            ("\"o/r/x\" = []", "o/r", "is neither OWNER/NAME nor default"),
            ("\"*\" = []", "o/r", "is neither OWNER/NAME nor default"),
            ("default = []", "o/r --x", "is not OWNER/NAME"),
            ("\"o/r\" = []\n\"O/r\" = []", "o/r", "is named twice"),
        ];
        for (table, repo, names) in refused {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            write!(file, "[setup.repo-packages]\n{table}\n").unwrap();
            let args = Args {
                repo: Some(repo.to_owned()),
                ..args(file.path().to_str(), RUN, LIMITS, &[])
            };
            let err = compose(&args).expect_err("a bad table was taken");
            assert!(format!("{err:#}").contains(names), "{table}: {err:#}");
        }
    }

    /// The policy job's build prepares the managed settings before the
    /// secure-host image takes away root. In both modes, the host file
    /// must produce the same bytes that `run` expects (#2194).
    #[test]
    fn claude_prepared_settings_match_run_mode() {
        let hosted = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../.github/agentic-job/hosted.toml"
        );
        let review = [
            "agent.name=claude",
            "inference.url=http://broker.example:8080",
            "inference.register=github-oidc",
            "inference.audience=broker",
        ];
        for (listen, goal) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut run = args(Some(hosted), &review, LIMITS, &[]);
            let mut boolean = Vec::new();
            if listen {
                boolean.push("session.listen=true");
                run.list = settings(&[
                    "session.operators=op@github",
                    "session.origins=https://review.example.ts.net",
                ]);
            }
            if goal {
                boolean.push("session.goal=true");
            }
            run.boolean = settings(&boolean);
            let full = compose(&run).unwrap();
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(full.as_bytes()).unwrap();
            let host = Args {
                host: true,
                prepared: true,
                ..args(file.path().to_str(), &[], &[], &[])
            };
            let host = Config::parse(&compose(&host).unwrap()).unwrap();
            let written = crate::sandbox::setup::managed_settings(&host).unwrap();
            let checked = Config::parse(&full).unwrap().check().unwrap();
            let token = crate::run::inference::Token::new(&"t".repeat(64)).unwrap();
            let expected = crate::run::agent::generate(
                checked.kind,
                checked.host.session.is_none(),
                checked.goal,
                checked.endpoint.as_ref(),
                Some(&token),
                None,
                &crate::run::agent::Source::default(),
                &BTreeMap::new(),
            )
            .unwrap()
            .managed;
            assert_eq!(written, expected);
            assert_eq!(checked.goal, goal);

            let (path, content) = written.unwrap();
            assert_eq!(path, "/etc/claude-code/managed-settings.json");
            let value: serde_json::Value = serde_json::from_str(&content).unwrap();
            assert_eq!(value["allowManagedHooksOnly"], true);
            assert_eq!(value["allowManagedPermissionRulesOnly"], true);
            assert_eq!(
                value["permissions"]["disableBypassPermissionsMode"],
                "disable"
            );
            assert_eq!(
                value["env"]["ANTHROPIC_BASE_URL"],
                "http://broker.example:8080/anthropic"
            );
            for name in [
                "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
                "CLAUDE_CODE_DISABLE_CRON",
            ] {
                assert_eq!(
                    value["env"][name].as_str(),
                    (!listen).then_some("1"),
                    "{name}, listen={listen}"
                );
            }
            let deny = if listen {
                serde_json::Value::Null
            } else {
                serde_json::json!(["ScheduleWakeup", "Monitor"])
            };
            assert_eq!(value["permissions"]["deny"], deny);
            // A task run's goal is a managed Stop hook; a conversation has none.
            let hook = &value["hooks"]["Stop"][0]["hooks"][0]["command"];
            assert_eq!(
                hook.as_str(),
                (goal && !listen).then_some(crate::run::agent::STOP_HOOK_COMMAND),
                "listen={listen}, goal={goal}"
            );
        }
    }

    /// The shipped runner configuration commits as GitHub's Actions bot,
    /// whose noreply address GitHub attributes to it, for any caller:
    /// an address of an unregistered login is attributed to no one.
    #[test]
    fn shipped_hosted_config_commits_as_an_attributed_author() {
        let hosted = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../.github/agentic-job/hosted.toml"
        );
        let config = composed(&args(Some(hosted), RUN, LIMITS, &[]));
        let (name, address) = crate::run::handback::author(&config.commit).unwrap();
        assert_eq!(
            (name.as_str(), address.as_str()),
            (
                "github-actions[bot]",
                "41898282+github-actions[bot]@users.noreply.github.com"
            )
        );
    }

    #[test]
    fn host_config_omits_the_review_model_requirement() {
        let run = Args {
            boolean: settings(&["agent.require-model=true"]),
            ..args(None, RUN, LIMITS, &[])
        };
        assert!(composed(&run).agent.require_model);
        let text = compose(&Args { host: true, ..run }).unwrap();
        let table: Table = toml::from_str(&text).unwrap();
        assert!(table["agent"].get("require-model").is_none(), "{text}");
    }

    #[test]
    fn host_config_omits_run_only_commit_settings_for_the_released_image() {
        for key in [
            "format",
            "refuse-build-caches",
            "allow-base-secret-lines",
            "replay-redacted-endpoints",
        ] {
            for enabled in [false, true] {
                let run = Args {
                    boolean: settings(&[&format!("commit.{key}={enabled}")]),
                    ..args(None, RUN, LIMITS, &[])
                };
                let commit = composed(&run).commit;
                assert_eq!(
                    match key {
                        "format" => commit.format,
                        "refuse-build-caches" => commit.refuse_build_caches,
                        "allow-base-secret-lines" => commit.allow_base_secret_lines,
                        _ => commit.replay_redacted_endpoints,
                    },
                    enabled
                );
                let host = Args { host: true, ..run };
                let text = compose(&host).unwrap();
                let table: Table = toml::from_str(&text).unwrap();
                assert!(table["commit"].get(key).is_none(), "{text}");
            }
            // Do not hide invalid run settings while making a host file.
            assert!(compose(&host_args(&[&format!("commit.{key}=not-a-boolean")], &[])).is_err());
        }
        let host = host_args(&[], &["commit.drop-trailers=Generated-by"]);
        let text = compose(&host).unwrap();
        let table: Table = toml::from_str(&text).unwrap();
        assert!(table["commit"].get("drop-trailers").is_none(), "{text}");
    }

    #[test]
    fn host_config_omits_run_only_address_reuse_for_the_released_image() {
        for enabled in [false, true] {
            let run = Args {
                boolean: settings(&[&format!("inference.allow-base-address-lines={enabled}")]),
                ..args(
                    None,
                    &[
                        "agent.name=fake",
                        "inference.url=http://127.0.0.1:9999",
                        "inference.register=plain",
                    ],
                    LIMITS,
                    &[],
                )
            };
            assert_eq!(composed(&run).inference.allow_base_address_lines, enabled);
            let host = Args { host: true, ..run };
            let text = compose(&host).unwrap();
            let table: Table = toml::from_str(&text).unwrap();
            assert!(
                table["inference"].get("allow-base-address-lines").is_none(),
                "{text}"
            );
            assert_eq!(
                table["inference"]["url"].as_str(),
                Some("http://127.0.0.1:9999")
            );
        }
        assert!(
            compose(&host_args(
                &["inference.allow-base-address-lines=not-a-boolean"],
                &[]
            ))
            .is_err()
        );
    }

    /// `[preflight]` stays in a run's file for `sandbox preflight`, and a
    /// host's file, which the released image parses strictly, leaves it
    /// out once it is checked.
    #[test]
    fn host_config_omits_the_preflight() {
        let run = Args {
            boolean: settings(&["preflight.kvm=true"]),
            ..args(None, RUN, LIMITS, &[])
        };
        assert!(composed(&run).preflight.kvm);
        let text = compose(&Args { host: true, ..run }).unwrap();
        let table: Table = toml::from_str(&text).unwrap();
        assert!(table.get("preflight").is_none(), "{text}");
        let bad = Args {
            string: settings(&["preflight.libvirt=session"]),
            ..host_args(&[], &[])
        };
        let err = format!("{:#}", compose(&bad).unwrap_err());
        assert!(
            err.contains("preflight.libvirt needs preflight.kvm"),
            "{err}"
        );
    }

    /// A host's file needs no agent and no limits, which a run's does;
    /// what `sandbox setup` would refuse is refused for it all the same.
    #[test]
    fn a_host_is_configured_without_an_agent() {
        let config = composed(&host_args(
            &[
                "host.lock-runner= false ",
                "egress.proxy=false",
                "host.deny-runner-metadata=",
            ],
            &["host.stop-services=docker.socket docker.service"],
        ));
        assert!(!config.sandbox.lock_runner);
        assert!(!config.sandbox.deny_runner_metadata());
        assert!(!config.egress.proxy);
        assert_eq!(
            config.sandbox.stop_services,
            ["docker.socket", "docker.service"]
        );
        assert_eq!(config.agent.name, "");
        // A locked host has the runner's rules with nothing set; a false
        // one is the file's to say.
        let locked = composed(&host_args(&[], &[]));
        assert!(locked.sandbox.lock_runner);
        assert!(locked.sandbox.runner_rules().iter().all(|(_, on, _)| *on));
        for name in [HOST_TABLE, LEGACY_HOST_TABLE] {
            let opted_out = composed(&host_args(
                &[&format!("{name}.deny-runner-reads=false")],
                &[],
            ));
            assert!(
                opted_out.sandbox.deny_runner_metadata() && !opted_out.sandbox.deny_runner_reads()
            );
        }
        // A run's file keeps its script, which the runner's user runs
        // after setup; a host's file never has one, `--no-script` or not,
        // and has all else.
        let run = args(None, &["setup.script=setup.sh", RUN[0]], LIMITS, &[]);
        assert_eq!(
            composed(&run).setup.script.as_deref(),
            Some(std::path::Path::new("setup.sh"))
        );
        for no_script in [false, true] {
            let image = composed(&Args {
                host: true,
                no_script,
                ..args(None, &["setup.script=/etc/setup.sh", RUN[0]], LIMITS, &[])
            });
            assert_eq!(image.setup.script, None);
            assert_eq!(image.agent.name, "fake");
            assert_eq!(image.limits.budget, 100);
        }
        // The same file, as a run's: `run` could not use it.
        let run = Args {
            host: false,
            ..host_args(&["egress.proxy=false"], &[])
        };
        assert!(compose(&run).is_err());
        let cases = [
            (
                vec!["host.lock-runner=yes"],
                vec![],
                "host.lock-runner: \"yes\" is neither true nor false",
            ),
            (
                vec!["sandbox.lock-runner=yes"],
                vec![],
                "host.lock-runner: \"yes\" is neither true nor false",
            ),
            (
                vec!["host.runner-user=true"],
                vec![],
                "invalid type: boolean",
            ),
            (
                vec!["sandbox.create-user=false"],
                vec![],
                "host.create-user was removed with the sandbox user",
            ),
            (
                vec!["host.lock-runner=false", "host.deny-runner-metadata=true"],
                vec![],
                "host.deny-runner-metadata needs host.lock-runner",
            ),
            (
                vec!["sandbox.lock-runner=false", "host.deny-runner-reads=true"],
                vec![],
                "host.deny-runner-reads needs host.lock-runner",
            ),
            (
                vec![],
                vec!["host.stop-services=docker"],
                "host.stop-services: \"docker\" is not a unit name",
            ),
            (
                vec!["session.listen=true"],
                vec![
                    "session.operators=op@github",
                    "session.origins=https://review.example",
                ],
                "session.listen needs agent.name",
            ),
        ];
        for (boolean, list, names) in cases {
            let args = host_args(&boolean, &list);
            let err = compose(&args).expect_err("a bad setting was taken");
            assert!(format!("{err:#}").contains(names), "{args:?}: {err:#}");
        }
    }

    /// A run's file holds its agent, the runner's user, to the egress
    /// proxy unless it has none, in the text the secure-host action
    /// reads for `egress: write-policy`; a host's file is left alone.
    #[test]
    fn a_run_holds_its_agent_to_the_proxy() {
        const HELD: &str = "write-policy = true";
        for (host, run, boolean, want) in [
            (false, true, &[][..], Ok(true)),
            (true, true, &[], Ok(true)),
            (false, true, &["egress.proxy=false"], Ok(false)),
            (true, false, &[], Ok(false)),
            (
                false,
                true,
                &["egress.write-policy=false"],
                Err("needs egress.write-policy for an agent"),
            ),
            (
                true,
                true,
                &["host.lock-runner=false"],
                Err("needs egress.proxy, egress.rust-proxy and host.lock-runner"),
            ),
            (
                false,
                true,
                &["egress.rust-proxy=false"],
                Err("needs egress.proxy, egress.rust-proxy and host.lock-runner"),
            ),
        ] {
            let args = Args {
                host,
                boolean: settings(boolean),
                ..args(None, if run { RUN } else { &[] }, LIMITS, &[])
            };
            match (compose(&args), want) {
                (Ok(text), Ok(held)) => {
                    assert_eq!(text.contains(HELD), held, "{args:?}: {text}");
                    assert_eq!(Config::parse(&text).unwrap().egress.write_policy, held);
                }
                (Err(err), Err(want)) => assert!(format!("{err:#}").contains(want), "{err:#}"),
                (got, want) => panic!("{args:?}: got {got:?}, wanted {want:?}"),
            }
        }
    }

    /// What the agent job on a GitHub-hosted runner gets of the shipped
    /// hosted file: the proxy off unless the write-policy input or the
    /// file asks for it, and as before without `--github-hosted`.
    #[test]
    fn a_github_hosted_run_leaves_the_proxy_off_unless_asked() {
        let hosted = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../.github/agentic-job/hosted.toml"
        );
        let asks = tempfile::NamedTempFile::new().unwrap();
        let text = std::fs::read_to_string(hosted).unwrap();
        std::fs::write(asks.path(), format!("{text}\n[egress]\nproxy = true\n")).unwrap();
        let asks = asks.path().to_str().unwrap();
        for (from, github_hosted, boolean, proxy) in [
            (hosted, true, &[][..], false),
            (hosted, false, &[], true),
            (hosted, true, &["egress.write-policy="], false),
            (hosted, true, &["egress.write-policy=true"], true),
            (hosted, true, &["egress.proxy=true"], true),
            (asks, true, &[], true),
        ] {
            let args = Args {
                github_hosted,
                boolean: settings(boolean),
                ..args(Some(from), RUN, LIMITS, &[])
            };
            let config = composed(&args);
            assert_eq!(config.egress.proxy, proxy, "{args:?}");
            assert_eq!(config.egress.write_policy, proxy, "{args:?}");
            assert!(config.sandbox.deny_runner_metadata(), "{args:?}");
        }
    }

    /// `--prepared` writes what secure-host's setup must hold the host to
    /// for the run's tables, which it does not read, and secure-host's
    /// reading of the file takes the same back; one that no longer says
    /// what the run's tables do is refused by agentic-job's readers.
    #[test]
    fn the_prepared_table_says_what_the_run_asks_of_the_host() {
        let session = "[session]\nlisten = true\noperators = [\"op@github\"]\n\
                       origins = [\"https://review.example.ts.net\"]\n";
        // A gateway reaches it without serve.
        let gateway = "[session]\nlisten = true\nbind = \"0.0.0.0:7790\"\n";
        let front = "[inference]\nurl = \"http://100.64.0.1:18080\"\nregister = \"plain\"\n\
                     front = true\n";
        let host = |from: &std::path::Path, prepared: bool| Args {
            from: Some(from.to_owned()),
            string: settings(RUN),
            prepared,
            ..host_args(&[], &[])
        };
        for (file, refused, port) in [
            ("", &[][..], None),
            (session, &[][..], Some(crate::session::bridge::PORT)),
            (gateway, &[][..], None),
            (front, &[("100.64.0.1", 18080)][..], None),
        ] {
            let mut from = tempfile::NamedTempFile::new().unwrap();
            write!(from, "{file}").unwrap();
            let text =
                compose(&host(from.path(), true)).unwrap_or_else(|err| panic!("{file:?}: {err:#}"));
            let config = Config::parse(&text).unwrap();
            let prepared = config.sandbox.prepared.as_ref().unwrap();
            assert_eq!(prepared.serve_port, port, "{file:?}");
            let want: Vec<(String, u16)> = refused
                .iter()
                .map(|&(host, port)| (host.to_owned(), port))
                .collect();
            assert_eq!(prepared.refused(), want, "{file:?}");
            let read = ::secure_host::config::Host::parse(&text).unwrap();
            read.check().unwrap();
            assert_eq!(read.sandbox.prepared.as_ref(), Some(prepared));
            // Composed again, from what it wrote, the file stays as it is.
            std::fs::write(from.path(), &text).unwrap();
            assert_eq!(compose(&host(from.path(), true)).unwrap(), text);
            // Without the flag, a table that still matches passes as it is.
            assert_eq!(compose(&host(from.path(), false)).unwrap(), text);
        }
        // A session's file whose table predates its `session.listen`.
        let stale = format!("[agent]\nname = \"fake\"\n{session}[sandbox.prepared]\n");
        let err = Config::parse(&stale).unwrap().check_host().unwrap_err();
        assert!(
            format!("{err:#}").contains("config --host --prepared"),
            "{err:#}"
        );
        let mut from = tempfile::NamedTempFile::new().unwrap();
        write!(from, "{stale}").unwrap();
        let err = compose(&host(from.path(), false)).unwrap_err();
        assert!(format!("{err:#}").contains("host.prepared"), "{err:#}");
        // `--prepared` writes the table for a host's file alone.
        assert!(
            <crate::cli::Cli as clap::Parser>::try_parse_from([
                "agentic-job",
                "config",
                "--prepared"
            ])
            .is_err()
        );
    }

    /// The host's table, by either name in the file or a setting, is
    /// written as `[host]`, but in a host's file for an image before v0.6.13,
    /// which reads only `[sandbox]`: one with no `[host.prepared]`. Both
    /// names in one file are refused.
    #[test]
    fn the_host_table_is_written_by_its_new_name() {
        let from_text = |name: &str| {
            format!(
                "[{name}]\nlock-runner = true\ndeny-runner-reads = false\n\
                 [{name}.check]\ncontainers = false\n"
            )
        };
        let mut outputs = Vec::new();
        for file in [HOST_TABLE, LEGACY_HOST_TABLE] {
            for setting in [HOST_TABLE, LEGACY_HOST_TABLE] {
                let mut from = tempfile::NamedTempFile::new().unwrap();
                write!(from, "{}", from_text(file)).unwrap();
                let close = format!("{setting}.close-resolved=true");
                let path = from.path().to_str().unwrap();
                for (host, prepared, name) in [
                    (false, false, HOST_TABLE),
                    (true, false, LEGACY_HOST_TABLE),
                    (true, true, HOST_TABLE),
                ] {
                    let args = Args {
                        host,
                        prepared,
                        boolean: settings(&[&close]),
                        ..args(Some(path), RUN, LIMITS, &[])
                    };
                    let text = compose(&args).unwrap();
                    let table: Table = toml::from_str(&text).unwrap();
                    let other = if name == HOST_TABLE {
                        LEGACY_HOST_TABLE
                    } else {
                        HOST_TABLE
                    };
                    assert!(!table.contains_key(other), "{file} {setting}: {text}");
                    let config = Config::parse(&text).unwrap();
                    assert!(config.sandbox.close_resolved && !config.sandbox.deny_runner_reads());
                    assert!(!config.sandbox.check.containers);
                    outputs.push(config);
                }
            }
        }
        // Whatever the names given, each mode writes the same configuration.
        for (i, config) in outputs.iter().enumerate() {
            assert_eq!(config, &outputs[i % 3], "{i}");
        }
        let mut both = tempfile::NamedTempFile::new().unwrap();
        write!(both, "[host]\n[sandbox]\n").unwrap();
        let err = compose(&Args {
            from: Some(both.path().to_owned()),
            ..host_args(&[], &[])
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("both set"), "{err:#}");
    }

    /// Text that would add keys if it were pasted into a file is the
    /// value of its one key, to the character.
    #[test]
    fn a_value_is_never_read_as_toml() {
        let hostile = [
            "opus\"\n[sandbox]\nuser = \"root",
            "x\"\nallow-existing-user = true\ny = \"",
            "'''\n[limits]\nuncapped = true\n'''",
            "a = b = c",
            "\\\" \\u0000 \u{7f} \t",
        ];
        let plain = composed(&args(None, RUN, LIMITS, &[]));
        for text in hostile {
            let model = format!("agent.model={text}");
            let config = composed(&args(None, &[RUN[0], &model], LIMITS, &[]));
            assert_eq!(config.agent.model.as_deref(), Some(text));
            let mut rest = config;
            rest.agent.model = None;
            assert_eq!(rest, plain, "{text:?} set another key");
        }
    }

    #[test]
    fn what_is_refused() {
        let key = |text: &str| Setting::parse(text).is_err();
        for text in [
            "no-equals",
            "=x",
            "model=x",
            "agent.=x",
            ".model=x",
            "agent.mo del=x",
            "agent.\"model\"=x",
            "agent.model\n[sandbox]=x",
        ] {
            assert!(key(text), "{text:?} was taken as a setting");
        }
        let cases = [
            // (strings, integers, lists, what the error says)
            (vec!["agent.nam=x"], vec![], vec![], "try the key `name`"),
            (vec!["agents.name=x"], vec![], vec![], "try the key `agent`"),
            (
                vec!["limits.budget=5"],
                vec![],
                vec![],
                "try a TOML integer such as `5` (without quotes)",
            ),
            (
                vec!["inference.register=oidc"],
                vec![],
                vec![],
                "unknown variant `oidc`",
            ),
            (
                vec!["agent.name=y", "agent.name.first=x"],
                vec![],
                vec![],
                "setting agent.name.first: name is not a table",
            ),
            (
                vec!["sandbox.runner-user=root"],
                vec![],
                vec![],
                "host.runner-user: \"root\"",
            ),
            (
                vec![],
                vec!["limits.budget=-1"],
                vec![],
                "limits.budget: \"-1\" is not a whole number",
            ),
            (
                vec![],
                vec!["limits.budget=1.5"],
                vec![],
                "limits.budget: \"1.5\" is not a whole number",
            ),
            (
                vec![],
                vec!["limits.budget=ten"],
                vec![],
                "limits.budget: \"ten\" is not a whole number",
            ),
            (
                vec![],
                vec![],
                vec!["setup.packages=jq --installroot=/"],
                "setup.packages: \"--installroot=/\" is not a package name",
            ),
            (
                vec![],
                vec![],
                vec!["agent.name=fake"],
                "try a TOML string such as `\"text\"`",
            ),
            // What `run` would refuse, minutes later.
            (
                vec!["agent.name=fake"],
                vec![],
                vec![],
                "limits.timeout-minutes is not set",
            ),
            (
                vec!["agent.name=fake"],
                vec!["limits.timeout-minutes=5", "limits.max-requests=50"],
                vec![],
                "limits.max-requests = 50 would not bind",
            ),
            (
                vec!["agent.name=claude"],
                LIMITS.to_vec(),
                vec![],
                "the agent claude needs inference",
            ),
            (
                vec![
                    "agent.name=claude",
                    "inference.url=http://127.0.0.1:18080",
                    "inference.register=github-oidc",
                ],
                LIMITS.to_vec(),
                vec![],
                "needs the audience",
            ),
        ];
        for (string, integer, list, names) in cases {
            let args = args(None, &string, &integer, &list);
            let err = compose(&args).expect_err("a bad setting was taken");
            assert!(format!("{err:#}").contains(names), "{args:?}: {err:#}");
        }
    }
}
