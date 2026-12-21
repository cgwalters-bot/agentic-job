//! Repository differences can select shared permissions but cannot create
//! them. An explicit delta schema keeps new `Bounds` fields shared-only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::{Bounds, Forge, OutputLimit, dotted, read_bounds};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RepositoryOptions {
    max_outputs: Option<u32>,
    extra_repos: Vec<String>,
    extra_outputs: BTreeMap<String, OutputLimit>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Differences {
    max_outputs: Option<u32>,
    max_patch_bytes: Option<u64>,
    max_patch_files: Option<u32>,
    extra_repos: Vec<String>,
    extra_outputs: Vec<String>,
    trigger_bots: Option<Vec<String>>,
}

pub(super) fn load(
    shared: &Path,
    sha256: Option<&str>,
    read_only: bool,
    repository: Option<&Path>,
    calling_repo: &str,
    tighten_only: bool,
) -> Result<Bounds> {
    let shared_text = read_bounds(shared, sha256, read_only, true)?;
    let (bounds, options) = defaults(&shared_text, calling_repo)
        .with_context(|| format!("in shared bounds {}", shared.display()))?;
    if let Some(path) = repository {
        let text = read_bounds(path, None, read_only, true)?;
        let table: toml::Table = toml::from_str(&text)
            .with_context(|| format!("parsing repository bounds {}", path.display()))?;
        if ["hosts", "repos", "bases"]
            .iter()
            .any(|key| table.contains_key(*key))
        {
            check_full(&shared_text, table)
                .with_context(|| format!("in full repository bounds {}", path.display()))?;
            return Ok(bounds);
        }
        let differences: Differences = toml::Value::Table(table)
            .try_into()
            .with_context(|| format!("parsing repository differences {}", path.display()))?;
        let options = if tighten_only {
            ensure!(
                differences.extra_repos.is_empty() && differences.extra_outputs.is_empty(),
                "repository differences {} cannot add extra_repos or extra_outputs with --tighten-only",
                path.display()
            );
            RepositoryOptions::default()
        } else {
            options
        };
        merge(bounds, options, differences)
            .with_context(|| format!("in repository differences {}", path.display()))
    } else {
        Ok(bounds)
    }
}

fn exact_repo(forge: Forge, repo: &str) -> bool {
    forge.is_repo(repo) && !dotted(repo)
}

fn check_full(shared_text: &str, caller: toml::Table) -> Result<()> {
    // Compare typed TOML values before deserialization can fill in defaults.
    // Shared-only overlay options are not part of the standalone policy.
    let mut shared: toml::Table = toml::from_str(shared_text)?;
    shared.remove("repository_options");
    let mut keys = Vec::new();
    differing_keys("", &shared, &caller, &mut keys);
    ensure!(
        keys.is_empty(),
        "full file differs from shared bounds on {}; move to a slim overlay",
        keys.join(", ")
    );
    // The shared file was validated, but the caller must also be standalone
    // (in particular it cannot rely on shared mode to supply `repos`).
    let _: Bounds = toml::Value::Table(caller).try_into()?;
    Ok(())
}

fn differing_keys(path: &str, a: &toml::Table, b: &toml::Table, keys: &mut Vec<String>) {
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let next = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        match (a.get(key), b.get(key)) {
            (Some(toml::Value::Table(a)), Some(toml::Value::Table(b))) => {
                differing_keys(&next, a, b, keys)
            }
            (a, b) if a != b => keys.push(next),
            _ => {}
        }
    }
}

fn defaults(text: &str, calling_repo: &str) -> Result<(Bounds, RepositoryOptions)> {
    let mut table: toml::Table = toml::from_str(text)?;
    let options: RepositoryOptions = table
        .remove("repository_options")
        .map(toml::Value::try_into)
        .transpose()?
        .unwrap_or_default();
    table
        .entry("repos")
        .or_insert_with(|| toml::Value::Array(vec![toml::Value::String(calling_repo.to_owned())]));
    let bounds: Bounds = toml::Value::Table(table).try_into()?;
    bounds.validate()?;
    if let Some(trigger) = bounds.trigger() {
        trigger.validate()?;
    }
    ensure!(
        exact_repo(bounds.forge(), calling_repo),
        "calling repository must be an exact repository name: {calling_repo:?}"
    );
    for repo in &options.extra_repos {
        ensure!(
            exact_repo(bounds.forge(), repo),
            "repository_options.extra_repos requires exact repository names: {repo:?}"
        );
    }
    if let Some(max) = options.max_outputs {
        ensure!(
            max >= bounds.max_outputs,
            "repository_options.max_outputs cannot be below the shared max_outputs"
        );
    }
    if !options.extra_outputs.is_empty() {
        let mut all = bounds.clone();
        let outputs = all.outputs_mut().context("shared bounds have no forge")?;
        for (name, limit) in &options.extra_outputs {
            ensure!(
                outputs.insert(name.clone(), limit.clone()).is_none(),
                "repository_options.extra_outputs cannot redefine shared output {name:?}"
            );
        }
        all.validate()
            .context("validating optional shared outputs")?;
    }
    Ok((bounds, options))
}

fn narrow<T: Copy + Ord + std::fmt::Display>(
    key: &str,
    limit: &mut Option<T>,
    requested: Option<T>,
) -> Result<()> {
    if let Some(value) = requested {
        if let Some(ceiling) = *limit {
            ensure!(
                value <= ceiling,
                "{key} {value} exceeds the shared limit {ceiling}"
            );
        }
        *limit = Some(value);
    }
    Ok(())
}

fn merge(mut bounds: Bounds, mut options: RepositoryOptions, diff: Differences) -> Result<Bounds> {
    if let Some(max) = diff.max_outputs {
        let ceiling = options.max_outputs.unwrap_or(bounds.max_outputs);
        ensure!(
            max <= ceiling,
            "max_outputs {max} exceeds the shared limit {ceiling}"
        );
        bounds.max_outputs = max;
    }
    narrow(
        "max_patch_bytes",
        &mut bounds.max_patch_bytes,
        diff.max_patch_bytes,
    )?;
    narrow(
        "max_patch_files",
        &mut bounds.max_patch_files,
        diff.max_patch_files,
    )?;
    for repo in diff.extra_repos {
        ensure!(
            options.extra_repos.contains(&repo),
            "extra_repos entry {repo:?} is not listed in shared repository_options.extra_repos"
        );
        bounds.repos.push(repo.into());
    }
    if !diff.extra_outputs.is_empty() {
        let outputs = bounds
            .outputs_mut()
            .context("shared bounds have no forge")?;
        for name in diff.extra_outputs {
            let limit = options.extra_outputs.remove(&name).with_context(|| {
                format!("extra_outputs entry {name:?} is not an unused shared optional output")
            })?;
            outputs.insert(name, limit);
        }
    }
    if let Some(bots) = diff.trigger_bots {
        let trigger = bounds
            .github
            .as_mut()
            .and_then(|g| g.trigger.as_mut())
            .context("trigger_bots requires a shared [github.trigger]")?;
        ensure!(
            bots.iter().all(|bot| trigger.bots.contains(bot)),
            "trigger_bots may only remove bots from the shared trigger"
        );
        trigger.bots = bots;
        trigger.validate()?;
    }
    bounds.validate()?;
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: &str = "example/caller";
    const SHARED: &str = r#"
        hosts = ["github.com"]
        bases = ["main"]
        max_outputs = 11
        max_patch_bytes = 4096
        protected = ["policy/**"]

        [github.outputs]
        add_comment = { max = 1 }

        [github.trigger]
        events = ["pull_request_target"]
        bots = ["dependabot[bot]"]

        [repository_options]
        max_outputs = 12
        extra_repos = ["example/extra"]

        [repository_options.extra_outputs]
        add_labels = { max = 1, allowed = ["needs-human"] }
    "#;

    fn merged(text: &str) -> Result<Bounds> {
        let (bounds, options) = defaults(SHARED, CALLER)?;
        merge(bounds, options, toml::from_str(text)?)
    }

    #[test]
    fn shared_bounds_inherit_and_select_only_approved_extras() {
        let bounds = merged("").unwrap();
        assert_eq!(bounds.repos[0].to_string(), CALLER);
        assert_eq!(bounds.repos.len(), 1);
        assert_eq!(bounds.max_outputs, 11);
        assert!(!bounds.outputs().contains_key("add_labels"));
        assert_eq!(bounds.trigger().unwrap().bots, ["dependabot[bot]"]);

        let bounds = merged(
            r#"
            max_outputs = 12
            max_patch_bytes = 1024
            max_patch_files = 1
            extra_repos = ["example/extra"]
            extra_outputs = ["add_labels"]
            trigger_bots = []
            "#,
        )
        .unwrap();
        assert_eq!(bounds.hosts, ["github.com"]);
        assert_eq!(bounds.bases, ["main"]);
        assert_eq!(bounds.protected, ["policy/**"]);
        assert_eq!(bounds.repos[0].to_string(), CALLER);
        assert_eq!(bounds.repos[1].to_string(), "example/extra");
        assert_eq!(bounds.max_outputs, 12);
        assert_eq!(bounds.max_patch_bytes, Some(1024));
        assert_eq!(bounds.max_patch_files, Some(1));
        assert_eq!(bounds.outputs()["add_comment"].max, 1);
        assert_eq!(
            bounds.outputs()["add_labels"].allowed.as_deref().unwrap(),
            ["needs-human"]
        );
        let trigger = bounds.trigger().unwrap();
        assert_eq!(trigger.events, ["pull_request_target"]);
        assert!(trigger.bots.is_empty());
    }

    #[test]
    fn shared_bounds_refuse_widening() {
        for (text, reason) in [
            ("hosts = ['other.example']", "unknown field `hosts`"),
            ("bases = ['**']", "unknown field `bases`"),
            ("private = true", "unknown field `private`"),
            ("protected = []", "unknown field `protected`"),
            ("extra_repos = ['example/**']", "not listed"),
            ("extra_repos = ['example/other']", "not listed"),
            ("max_outputs = 13", "exceeds the shared limit 12"),
            ("max_patch_bytes = 8192", "exceeds the shared limit 4096"),
            (
                "extra_outputs = ['create_pull_request']",
                "not an unused shared optional output",
            ),
            (
                "[github.outputs.add_labels]\nmax = 2",
                "unknown field `github`",
            ),
            ("trigger_bots = ['other[bot]']", "may only remove bots"),
        ] {
            let error = format!("{:#}", merged(text).unwrap_err());
            assert!(error.contains(reason), "{text:?}: {error}");
        }
        assert!(defaults(SHARED, "example/*").is_err());
        assert!(defaults(&SHARED.replace("example/extra", "example/**"), CALLER).is_err());
        assert!(merged("max_outputs = 0").is_err());
    }

    #[test]
    fn shared_bounds_keep_explicit_repos_and_require_named_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.toml");
        let text = format!("repos = ['example/explicit']\n{SHARED}");
        std::fs::write(&path, &text).unwrap();
        let bounds = load(&path, None, false, None, CALLER, false).unwrap();
        assert_eq!(bounds.repos[0].to_string(), "example/explicit");
        let diff = dir.path().join("repo.toml");
        assert!(load(&path, None, false, Some(&diff), CALLER, false).is_err());
        std::os::unix::fs::symlink(&path, &diff).unwrap();
        assert!(load(&path, None, false, Some(&diff), CALLER, false).is_err());
    }

    #[test]
    fn shared_bounds_read_large_trusted_files() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared.toml");
        let diff = dir.path().join("repo.toml");
        // Pad both valid TOML files past the former 64 KiB cutoff.
        let comment = format!("# {}\n", "padding ".repeat(9_000));
        std::fs::write(&shared, format!("{comment}{SHARED}")).unwrap();
        std::fs::write(&diff, format!("{comment}max_outputs = 12\n")).unwrap();
        assert_eq!(
            load(&shared, None, false, None, CALLER, false)
                .unwrap()
                .max_outputs,
            11
        );
        assert_eq!(
            load(&shared, None, false, Some(&diff), CALLER, false)
                .unwrap()
                .max_outputs,
            12
        );
    }
}
