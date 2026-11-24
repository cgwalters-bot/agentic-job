//! Runtime layout is a build-time contract, not a path supplied by a job.
//!
//! Standalone builds use secure-host names. Consumers pinned to an older
//! deployed image can opt into its complete layout until they migrate that
//! image and their readers together. Never mix layouts on a running host:
//! in particular a check record or a BPF pin from one is not proof for another.

use anyhow::{Context, Result, bail};

/// Each layout's setup marker, neutral then legacy: root's configuration
/// directory, which setup creates.
pub(crate) const CONFIG_DIRS: [&str; 2] = ["/etc/secure-host", "/etc/agentic-job"];

/// Each layout's world-write policy pins, neutral then legacy.
pub(crate) const PIN_DIRS: [&str; 2] = [
    "/sys/fs/bpf/secure-host-world-write",
    "/sys/fs/bpf/agentic-job-world-write",
];

/// Select a fixed name for the layout this binary was built to use.
pub(crate) const fn name(neutral: &'static str, legacy: &'static str) -> &'static str {
    if cfg!(feature = "legacy-runtime") {
        legacy
    } else {
        neutral
    }
}

/// Every layout's setup marker and policy pins. A fresh host has none of
/// them, and what runs before both the loader and setup finds none.
pub(crate) fn markers() -> impl Iterator<Item = &'static str> {
    CONFIG_DIRS.into_iter().chain(PIN_DIRS)
}

/// Why a host on which PATH exists is refused.
pub(crate) fn refusal(path: &str) -> String {
    format!(
        "{path} already exists: this host was prepared before, by this build or one of another runtime layout, and needs to be a fresh one"
    )
}

/// Refuse a host on which any of PATHS exists: a host a run of either
/// layout already prepared, which a build of the other would otherwise
/// take for a fresh one. Configuration and pins are still read only from
/// this build's own layout. Only a lookup that finds no entry, not even a
/// dangling symbolic link, counts as absence; any other error refuses.
pub(crate) fn refuse_prepared<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => bail!(refusal(path)),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("inspecting {path}: cannot tell that this host is a fresh one")
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prior_layout_marker_is_refused_and_a_fresh_host_is_not() {
        let host = tempfile::tempdir().unwrap();
        let [neutral, legacy] = ["secure-host", "agentic-job"].map(|name| {
            host.path()
                .join(name)
                .into_os_string()
                .into_string()
                .unwrap()
        });
        // The control: nothing of either layout is there.
        refuse_prepared([neutral.as_str(), legacy.as_str()]).unwrap();
        for (prior, other) in [(&neutral, &legacy), (&legacy, &neutral)] {
            std::fs::create_dir(prior).unwrap();
            let err = refuse_prepared([other.as_str(), prior.as_str()]).unwrap_err();
            assert!(
                err.to_string()
                    .starts_with(&format!("{prior} already exists"))
            );
            std::fs::remove_dir(prior).unwrap();
        }
    }

    #[test]
    fn a_dangling_or_uninspectable_marker_is_refused() {
        let host = tempfile::tempdir().unwrap();
        let link = host.path().join("link");
        std::os::unix::fs::symlink(host.path().join("nowhere"), &link).unwrap();
        let link = link.to_str().unwrap();
        let err = refuse_prepared([link]).unwrap_err();
        assert!(
            err.to_string()
                .starts_with(&format!("{link} already exists"))
        );
        // A symbolic link among its parents is resolved: the image's check
        // on a host whose configuration directory's parent is one.
        let parent = host.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        std::fs::create_dir(parent.join("marker")).unwrap();
        std::os::unix::fs::symlink(&parent, host.path().join("linked")).unwrap();
        let linked = host.path().join("linked/marker");
        let linked = linked.to_str().unwrap();
        let err = refuse_prepared([linked]).unwrap_err();
        assert!(
            err.to_string()
                .starts_with(&format!("{linked} already exists"))
        );
        // Under a file, the lookup fails with something other than absence.
        let file = host.path().join("file");
        std::fs::write(&file, "").unwrap();
        let under = file.join("marker");
        let under = under.to_str().unwrap();
        let err = refuse_prepared([under]).unwrap_err();
        assert!(
            err.to_string().starts_with(&format!("inspecting {under}")),
            "{err:#}"
        );
    }

    #[test]
    fn privileged_paths_use_one_layout() {
        let prefix = if cfg!(feature = "legacy-runtime") {
            "agentic-job"
        } else {
            "secure-host"
        };
        assert_eq!(crate::setup::CONFIG_DIR, format!("/etc/{prefix}"));
        assert_eq!(
            crate::config::ROOT_COPY,
            format!("/etc/{prefix}/config.toml")
        );
        assert_eq!(
            crate::network::RULES_FILE,
            format!("/etc/{prefix}/rules.nft")
        );
        assert_eq!(
            crate::helper::SELF_COPY,
            format!("/usr/local/libexec/{prefix}")
        );
        assert_eq!(
            crate::world_write::WORLD_WRITE_PIN,
            format!("/sys/fs/bpf/{prefix}-world-write")
        );
        assert_eq!(
            crate::setup::WORLD_WRITE_PROBE_FILE,
            format!("/etc/{prefix}/world-write-probe/file")
        );
        assert_eq!(
            crate::setup::SERVE_ENDPOINT,
            format!("/etc/{prefix}/session-endpoint")
        );
    }
}
