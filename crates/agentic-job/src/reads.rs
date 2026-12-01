//! Reads a job declares on other systems: the proposed contract and its
//! offline validator ([declared reads](../../../docs/workflow.md#declared-reads-proposed)).
//!
//! A trusted job file lists, under `[[reads]]`, a target the caller's
//! [`ReadBounds`] register, the exact private resources it may read there
//! (none: public content only) and typed read [`Capability`]s. It holds no
//! secret, scope string or URL. [`resolve`] turns it into a [`Plan`] from
//! the declaration and the bounds alone, and [`compare`] holds evidence of
//! what a target actually granted, which trusted code reads from the
//! target and never takes from the agent, to that plan. Both are pure, so
//! that policy and check can share them.
//!
//! Nothing mints or delivers a token yet, and a run's configuration
//! refuses `[[reads]]`: a declaration no run enforces would read as a
//! guarantee.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

/// The most `[[reads]]` entries, and grants, one job may have.
pub const MAX_READS: usize = 16;

/// The most private resources one entry, or one target's bounds, may name.
pub const MAX_RESOURCES: usize = 64;

/// The longest a grant may live from the time it is compared: a GitHub
/// Actions job's own limit, so that a token the agent leaks cannot
/// outlive the longest job it was minted for.
pub const MAX_GRANT_SECONDS: u64 = 6 * 60 * 60;

/// The longest owner or name of a resource.
const MAX_NAME_LEN: usize = 100;

/// The providers a target may be on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    Forgejo,
    Github,
}

/// What a job may read at a target. There is no write capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// Contents: files, commits and branches.
    Repository,
    /// Issues and pull requests, with their comments.
    Issues,
}

/// Each capability's name in a declaration.
const CAPABILITY_NAMES: [(&str, Capability); 2] = [
    ("repository", Capability::Repository),
    ("issues", Capability::Issues),
];

/// The scopes each provider reports in its grants, and the capability each
/// gives; none for a read scope every grant carries and nothing adds to.
/// Any other scope, a write scope above all, refuses the grant.
const SCOPES: [(Provider, &str, Option<Capability>); 6] = [
    (
        Provider::Forgejo,
        "read:repository",
        Some(Capability::Repository),
    ),
    (Provider::Forgejo, "read:issue", Some(Capability::Issues)),
    (
        Provider::Github,
        "contents:read",
        Some(Capability::Repository),
    ),
    (Provider::Github, "issues:read", Some(Capability::Issues)),
    (
        Provider::Github,
        "pull_requests:read",
        Some(Capability::Issues),
    ),
    (Provider::Github, "metadata:read", None),
];

impl Capability {
    fn parse(name: &str) -> Result<Self> {
        CAPABILITY_NAMES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, capability)| capability)
            .with_context(|| {
                format!(
                    "`{name}` is not a read capability: name one of {}; \
                     raw and write scopes are refused",
                    CAPABILITY_NAMES.map(|(known, _)| known).join(", ")
                )
            })
    }
}

impl Provider {
    fn capability(self, scope: &str) -> Result<Option<Capability>> {
        SCOPES
            .iter()
            .find(|&&(provider, name, _)| provider == self && name == scope)
            .map(|&(_, _, capability)| capability)
            .with_context(|| format!("scope `{scope}` is not a read scope this plan can hold"))
    }
}

/// The `[[reads]]` entries of a trusted job file.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Declaration {
    pub reads: Vec<Read>,
}

impl Declaration {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).context("parsing the read declaration")
    }
}

/// One target a job reads.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Read {
    /// A target the bounds register, by name.
    pub target: String,
    /// The private resources, as `owner/name`, to read besides public
    /// content. Empty, the default: public content only.
    #[serde(default)]
    pub private: Vec<String>,
    /// What to read, by [`CAPABILITY_NAMES`].
    pub capabilities: Vec<String>,
}

/// The caller's read bounds: the targets a job may name, and the private
/// resources it may name at each.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReadBounds {
    pub targets: BTreeMap<String, Target>,
}

/// A registered target.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub provider: Provider,
    /// The host that serves the target's API and its grants, as
    /// `host[:port]`: a name, not a URL a job could point elsewhere.
    pub host: String,
    /// The private resources a job may name here, exactly.
    #[serde(default)]
    pub private: Vec<String>,
}

impl ReadBounds {
    pub fn parse(text: &str) -> Result<Self> {
        let bounds: Self = toml::from_str(text).context("parsing the read bounds")?;
        bounds.validate()?;
        Ok(bounds)
    }

    fn validate(&self) -> Result<()> {
        for (name, target) in &self.targets {
            ensure!(
                is_host(&target.host),
                "target `{name}`: host `{}` is not a lowercase host[:port]",
                target.host
            );
            ensure!(
                target.private.len() <= MAX_RESOURCES,
                "target `{name}` allows more than {MAX_RESOURCES} private resources"
            );
            for resource in &target.private {
                canonical(resource).with_context(|| format!("target `{name}`"))?;
            }
        }
        Ok(())
    }
}

/// Whether TEXT is `host[:port]`: dot-separated lowercase labels that
/// neither start nor end with `-`, and an optional numeric port.
fn is_host(text: &str) -> bool {
    let (name, port) = text.split_once(':').unwrap_or((text, "1"));
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.split('.').all(label_ok) && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// Checks that ITEMS name nothing twice, which would hide a typo.
fn unique(items: &[String], what: &str) -> Result<()> {
    let set: BTreeSet<&String> = items.iter().collect();
    ensure!(set.len() == items.len(), "{what} names one twice");
    Ok(())
}

/// Checks that RESOURCE is one exact `owner/name`, lowercase as the
/// providers compare them, so that one resource has one spelling.
fn canonical(resource: &str) -> Result<()> {
    let parts: Vec<&str> = resource.split('/').collect();
    ensure!(
        !resource.contains(['*', '?', '[']),
        "`{resource}` is a pattern: name each private resource exactly"
    );
    ensure!(
        parts.len() == 2,
        "`{resource}` is not one `owner/name` resource"
    );
    for part in parts {
        let valid = !part.is_empty()
            && part.len() <= MAX_NAME_LEN
            && !part.starts_with(['.', '-'])
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        ensure!(
            valid,
            "`{resource}` is not a canonical `owner/name`: lowercase letters, digits, `.`, `_` and `-`"
        );
    }
    Ok(())
}

/// What one target must grant: read CAPABILITIES on public content and,
/// if any, on exactly PRIVATE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub target: String,
    pub provider: Provider,
    pub host: String,
    pub private: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
}

/// The reads a job may make, one entry a target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub targets: Vec<Planned>,
}

/// Resolves DECLARATION against BOUNDS alone, refusing a target the bounds
/// do not register, a capability that is not a read one and a private
/// resource the bounds do not name exactly.
pub fn resolve(declaration: &Declaration, bounds: &ReadBounds) -> Result<Plan> {
    bounds.validate()?;
    ensure!(
        declaration.reads.len() <= MAX_READS,
        "more than {MAX_READS} reads are declared"
    );
    let mut plan = Plan::default();
    for read in &declaration.reads {
        let name = &read.target;
        let Some(target) = bounds.targets.get(name) else {
            bail!("target `{name}` is not one the bounds register");
        };
        ensure!(
            plan.targets.iter().all(|planned| planned.target != *name),
            "target `{name}` is declared twice"
        );
        ensure!(
            !read.capabilities.is_empty(),
            "target `{name}`: no capabilities are declared"
        );
        let capabilities = read
            .capabilities
            .iter()
            .map(|capability| Capability::parse(capability))
            .collect::<Result<BTreeSet<_>>>()
            .with_context(|| format!("target `{name}`"))?;
        unique(
            &read.capabilities,
            &format!("target `{name}`: capabilities"),
        )?;
        unique(&read.private, &format!("target `{name}`: private"))?;
        ensure!(
            read.private.len() <= MAX_RESOURCES,
            "target `{name}`: more than {MAX_RESOURCES} private resources are declared"
        );
        for resource in &read.private {
            canonical(resource).with_context(|| format!("target `{name}`"))?;
            ensure!(
                target.private.contains(resource),
                "target `{name}`: `{resource}` is not among the private resources the bounds allow"
            );
        }
        plan.targets.push(Planned {
            target: name.clone(),
            provider: target.provider,
            host: target.host.clone(),
            private: read.private.iter().cloned().collect(),
            capabilities,
        });
    }
    Ok(plan)
}

/// Which resources a grant reaches. A grant that reaches everything its
/// account can read has no value here, and is refused: neither provider
/// limits a token to public content unless asked to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reach {
    /// Public content only.
    Public,
    /// Exactly the grant's `private` resources, and public content.
    Selected,
}

/// What a target granted, as trusted code read it from the target. It
/// holds no token. That trusted code, not the agent, wrote it is the
/// caller's to guarantee; [`compare`] checks only what it says.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub target: String,
    /// The host this evidence was read from. Only the target's own host
    /// can vouch for its grant.
    pub source: Option<String>,
    pub reach: Reach,
    /// For a `selected` reach, the private resources.
    #[serde(default)]
    pub private: Vec<String>,
    /// The scopes, as the provider names them.
    pub scopes: Vec<String>,
    /// When the grant ends, in seconds since the epoch.
    pub expires_at: Option<u64>,
}

/// Checks that GRANTS are exactly PLAN at NOW, in seconds since the epoch:
/// one grant for each planned target, from that target, expiring within
/// [`MAX_GRANT_SECONDS`], with the planned capabilities and private
/// resources, no more and no fewer.
pub fn compare(plan: &Plan, grants: &[Grant], now: u64) -> Result<()> {
    ensure!(
        grants.len() <= MAX_READS,
        "more than {MAX_READS} grants are given"
    );
    let mut seen = BTreeSet::new();
    for grant in grants {
        let name = &grant.target;
        let Some(planned) = plan.targets.iter().find(|planned| planned.target == *name) else {
            bail!("a grant for target `{name}` is not in the plan");
        };
        ensure!(seen.insert(name.as_str()), "target `{name}` has two grants");
        match &grant.source {
            Some(source) if *source == planned.host => {}
            Some(source) => bail!(
                "target `{name}`: the grant was read from `{source}`, not from `{}`, so it cannot be verified",
                planned.host
            ),
            None => bail!("target `{name}`: the grant names no source, so it cannot be verified"),
        }
        let Some(expires_at) = grant.expires_at else {
            bail!("target `{name}`: the grant does not expire");
        };
        ensure!(expires_at > now, "target `{name}`: the grant has expired");
        ensure!(
            expires_at - now <= MAX_GRANT_SECONDS,
            "target `{name}`: the grant lives longer than {MAX_GRANT_SECONDS} seconds"
        );
        let capabilities = grant
            .scopes
            .iter()
            .map(|scope| planned.provider.capability(scope))
            .filter_map(Result::transpose)
            .collect::<Result<BTreeSet<_>>>()
            .with_context(|| format!("target `{name}`"))?;
        ensure!(
            capabilities == planned.capabilities,
            "target `{name}`: the grant's capabilities {capabilities:?} are not the plan's {:?}",
            planned.capabilities
        );
        let reach = if planned.private.is_empty() {
            Reach::Public
        } else {
            Reach::Selected
        };
        ensure!(
            grant.reach == reach,
            "target `{name}`: the grant's reach is {:?}, not the plan's {reach:?}",
            grant.reach
        );
        let private: BTreeSet<String> = grant.private.iter().cloned().collect();
        ensure!(
            private == planned.private,
            "target `{name}`: the grant reaches private resources {private:?}, not the plan's {:?}",
            planned.private
        );
    }
    if let Some(missing) = plan
        .targets
        .iter()
        .find(|planned| !seen.contains(planned.target.as_str()))
    {
        bail!("target `{}` has no grant", missing.target);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trusted bounds: two registered targets, one private resource.
    const BOUNDS: &str = r#"
[targets.forge]
provider = "forgejo"
host = "forge.example.org"
private = ["example-org/private"]

[targets.github]
provider = "github"
host = "api.github.com"
"#;

    const NOW: u64 = 1_000_000;

    fn plan(declaration: &str) -> Result<Plan> {
        let bounds = ReadBounds::parse(BOUNDS).unwrap();
        resolve(&Declaration::parse(declaration)?, &bounds)
    }

    fn grants(text: &str) -> Vec<Grant> {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn public_and_exact_private_reads_resolve() {
        let got = plan(
            r#"
[[reads]]
target = "github"
capabilities = ["repository", "issues"]

[[reads]]
target = "forge"
private = ["example-org/private"]
capabilities = ["repository"]
"#,
        )
        .unwrap();
        let [github, forge] = got.targets.as_slice() else {
            panic!("{got:?}");
        };
        assert!(github.private.is_empty(), "public only by default");
        assert_eq!(github.provider, Provider::Github);
        assert_eq!(
            github.capabilities,
            BTreeSet::from([Capability::Repository, Capability::Issues])
        );
        assert_eq!(forge.host, "forge.example.org");
        assert_eq!(
            forge.private,
            BTreeSet::from(["example-org/private".into()])
        );
        assert_eq!(Declaration::parse("").unwrap().reads.len(), 0);
    }

    #[test]
    fn declarations_outside_the_bounds_are_refused() {
        let cases = [
            (
                "target = \"elsewhere\"\ncapabilities = [\"repository\"]",
                "not one the bounds register",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"read:repository\"]",
                "not a read capability",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"write\"]",
                "not a read capability",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"repository\", \"admin\"]",
                "not a read capability",
            ),
            ("target = \"forge\"\ncapabilities = []", "no capabilities"),
            (
                "target = \"forge\"\nprivate = [\"example-org/*\"]\ncapabilities = [\"repository\"]",
                "is a pattern",
            ),
            (
                "target = \"forge\"\nprivate = [\"example-org\"]\ncapabilities = [\"repository\"]",
                "not one `owner/name`",
            ),
            (
                "target = \"forge\"\nprivate = [\"Example-Org/private\"]\ncapabilities = [\"repository\"]",
                "not a canonical",
            ),
            (
                "target = \"forge\"\nprivate = [\"example-org/other\"]\ncapabilities = [\"repository\"]",
                "not among the private resources",
            ),
            (
                "target = \"github\"\nprivate = [\"example-org/private\"]\ncapabilities = [\"repository\"]",
                "not among the private resources",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"repository\", \"repository\"]",
                "capabilities names one twice",
            ),
            (
                "target = \"forge\"\nprivate = [\"example-org/private\", \"example-org/private\"]\ncapabilities = [\"repository\"]",
                "private names one twice",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"repository\"]\ntoken = \"x\"",
                "unknown field",
            ),
            (
                "target = \"forge\"\ncapabilities = [\"repository\"]\nurl = \"https://x\"",
                "unknown field",
            ),
        ];
        for (read, want) in cases {
            let err = format!("{:#}", plan(&format!("[[reads]]\n{read}")).unwrap_err());
            assert!(err.contains(want), "{read:?}: {err}");
        }
        let twice = "[[reads]]\ntarget = \"forge\"\ncapabilities = [\"repository\"]\n";
        let err = format!("{:#}", plan(&twice.repeat(2)).unwrap_err());
        assert!(err.contains("declared twice"), "{err}");
        let err = format!("{:#}", plan(&twice.repeat(MAX_READS + 1)).unwrap_err());
        assert!(err.contains("more than"), "{err}");
    }

    #[test]
    fn bounds_name_hosts_and_exact_resources() {
        let cases = [
            ("provider = \"gitlab\"\nhost = \"h\"", "unknown variant"),
            (
                "provider = \"forgejo\"\nhost = \"https://h/exchange\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"a..b\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"-h\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"h:1:2\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"H\"",
                "not a lowercase host",
            ),
            (
                "provider = \"forgejo\"\nhost = \"h\"\nprivate = [\"o/*\"]",
                "is a pattern",
            ),
            (
                "provider = \"forgejo\"\nhost = \"h\"\nsecret = \"x\"",
                "unknown field",
            ),
        ];
        for (target, want) in cases {
            let text = format!("[targets.t]\n{target}");
            let err = format!("{:#}", ReadBounds::parse(&text).unwrap_err());
            assert!(err.contains(want), "{target:?}: {err}");
        }
        for host in ["forge.example.org", "localhost:3000"] {
            let text = format!("[targets.t]\nprovider = \"forgejo\"\nhost = \"{host}\"");
            ReadBounds::parse(&text).unwrap();
        }
    }

    /// A plan for public reads at github and one private repository at forge.
    fn both() -> Plan {
        plan(
            r#"
[[reads]]
target = "github"
capabilities = ["repository", "issues"]

[[reads]]
target = "forge"
private = ["example-org/private"]
capabilities = ["repository"]
"#,
        )
        .unwrap()
    }

    const GITHUB_GRANT: &str = r#"{"target": "github", "source": "api.github.com",
        "reach": "public", "scopes": ["contents:read", "issues:read", "metadata:read"],
        "expires_at": 1003600}"#;

    const FORGE_GRANT: &str = r#"{"target": "forge", "source": "forge.example.org",
        "reach": "selected", "private": ["example-org/private"],
        "scopes": ["read:repository"], "expires_at": 1003600}"#;

    #[test]
    fn grants_that_match_the_plan_are_accepted() {
        let longest = FORGE_GRANT.replace("1003600", &(NOW + MAX_GRANT_SECONDS).to_string());
        let pulls =
            GITHUB_GRANT.replace("\"issues:read\"", "\"issues:read\", \"pull_requests:read\"");
        for (github, forge) in [(GITHUB_GRANT, FORGE_GRANT), (&pulls, &longest)] {
            let all = grants(&format!("[{github}, {forge}]"));
            compare(&both(), &all, NOW).unwrap();
        }
        compare(&Plan::default(), &[], NOW).unwrap();
    }

    #[test]
    fn grants_that_differ_from_the_plan_are_refused() {
        // The github grant's cases, each in place of GITHUB_GRANT.
        let github = [
            (
                GITHUB_GRANT.replace("\"reach\": \"public\", ", ""),
                "missing field `reach`",
            ),
            (
                GITHUB_GRANT.replace("\"public\"", "\"all\""),
                "unknown variant `all`",
            ),
            (
                GITHUB_GRANT.replace("\"public\"", "\"selected\""),
                "reach is Selected",
            ),
            (
                GITHUB_GRANT.replace("contents:read", "contents:write"),
                "`contents:write` is not a read scope",
            ),
            (
                GITHUB_GRANT.replace("\"issues:read\", ", ""),
                "capabilities",
            ),
        ];
        let refusal = |text: &str| match serde_json::from_str::<Vec<Grant>>(text) {
            Ok(all) => format!("{:#}", compare(&both(), &all, NOW).unwrap_err()),
            Err(err) => err.to_string(),
        };
        for (github, want) in github {
            let text = format!("[{github}, {FORGE_GRANT}]");
            let err = refusal(&text);
            assert!(err.contains(want), "{text}: {err}");
        }
        // The forge grant's cases, each in place of FORGE_GRANT.
        let cases = [
            ("".into(), "`forge` has no grant"),
            (format!("{FORGE_GRANT}, {FORGE_GRANT}"), "two grants"),
            (
                FORGE_GRANT.replace("\"forge\"", "\"other\""),
                "not in the plan",
            ),
            (
                FORGE_GRANT.replace("\"target\"", "\"token\": \"x\", \"target\""),
                "unknown field",
            ),
            (
                FORGE_GRANT.replace("forge.example.org", "agent.example"),
                "cannot be verified",
            ),
            (
                FORGE_GRANT.replace("\"source\": \"forge.example.org\",", ""),
                "names no source",
            ),
            (
                FORGE_GRANT.replace(", \"expires_at\": 1003600", ""),
                "does not expire",
            ),
            (
                FORGE_GRANT.replace("\"selected\"", "\"public\""),
                "reach is Public",
            ),
            (FORGE_GRANT.replace("1003600", "1000000"), "has expired"),
            (
                FORGE_GRANT.replace("1003600", "1021601"),
                "lives longer than",
            ),
            (
                FORGE_GRANT.replace("\"read:repository\"", "\"write:repository\""),
                "`write:repository` is not a read scope",
            ),
            (
                FORGE_GRANT.replace(
                    "\"read:repository\"",
                    "\"read:repository\", \"write:issue\"",
                ),
                "`write:issue` is not a read scope",
            ),
            (
                FORGE_GRANT.replace("\"read:repository\"", "\"contents:read\""),
                "`contents:read` is not a read scope",
            ),
            (
                FORGE_GRANT.replace("\"read:repository\"", "\"read:repository\", \"read:issue\""),
                "capabilities",
            ),
            (
                FORGE_GRANT.replace("[\"example-org/private\"]", "[]"),
                "private resources",
            ),
            (
                FORGE_GRANT.replace(
                    "[\"example-org/private\"]",
                    "[\"example-org/private\", \"example-org/other\"]",
                ),
                "private resources",
            ),
        ];
        for (forge, want) in cases {
            let text = format!(
                "[{GITHUB_GRANT}{}{forge}]",
                if forge.is_empty() { "" } else { ", " }
            );
            let err = refusal(&text);
            assert!(err.contains(want), "{text}: {err}");
        }
    }
}
