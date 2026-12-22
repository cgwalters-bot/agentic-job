//! `sandbox setup` refuses what it cannot do as asked, and has changed
//! nothing when it does: the removed sandbox user's keys
//! (agentic-job#2989), a setup script, and a host whose world-write
//! policy is not loaded. `sandbox prepare` installs pins unless the
//! caller opts into supplying the runtime on PATH.
//!
//! This runs setup as root through sudo: it is for a machine that is
//! thrown away, BEFORE `sandbox setup` has run there. CI's `sandbox` job
//! runs it:
//!
//! ```text
//! cargo test --test sandbox_fresh -- --ignored --nocapture
//! ```

// Helpers outside a #[test] function are still test code.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Stdio};

use agentic_job::sandbox::setup::agents;

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

/// What setup makes first, and so must not exist after a refusal.
const CONFIG_DIR: &str = "/etc/agentic-job";

/// The second user's name before agentic-job#2989.
const REMOVED_USER: &str = "runner-sandbox";

/// What `exit::ERROR` is.
const ERROR: i32 = 2;

/// Runs a `sandbox` subcommand with `config` as root; its exit code and
/// what it wrote to standard error.
fn sandbox(subcommand: &str, config: &str) -> (Option<i32>, String) {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), config).unwrap();
    let output = Command::new("sudo")
        .args(["-n", "--", BIN, "sandbox", subcommand, "--config"])
        .arg(file.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
#[ignore = "runs setup as root; CI's sandbox job runs it before `sandbox setup`"]
fn setup_refuses_what_it_cannot_do_and_changes_nothing() {
    assert!(
        !Path::new(CONFIG_DIR).exists(),
        "`sandbox setup` already ran here"
    );
    // A fresh host that loaded the policy would be set up by the last case.
    let loaded = Command::new("sudo")
        .args([
            "-n",
            "--",
            "test",
            "-e",
            "/sys/fs/bpf/agentic-job-world-write",
        ])
        .status()
        .unwrap();
    assert!(!loaded.success(), "the world-write policy is loaded here");

    // The configuration, and what the refusal must say.
    let removed = "was removed with the sandbox user (agentic-job#2989)";
    let cases = [
        ("[sandbox]\ncreate-user = true\n", removed),
        ("[sandbox]\ncreate-user = false\n", removed),
        ("[sandbox]\nuser = \"aj-test-new\"\n", removed),
        ("[sandbox]\ngroups = [\"kvm\"]\n", removed),
        ("[setup]\nscript = \"/bin/true\"\n", "setup runs no script"),
        // Fresh, but the world-write policy is not loaded yet: CI runs
        // this before its loader.
        ("", "the world-write policy is not loaded"),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(config, want)| {
            let (code, stderr) = sandbox("setup", config);
            let refused = code == Some(ERROR) && stderr.contains(want);
            let untouched = !Path::new(CONFIG_DIR).exists();
            (!refused || !untouched)
                .then(|| format!("{config:?}: exit {code:?}, untouched {untouched}: {stderr}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let made = Command::new("id")
        .args(["-u", "--", REMOVED_USER])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!made.success(), "a refused setup made {REMOVED_USER}");
}

#[test]
#[ignore = "runs preparation as root with registry access on CI's disposable sandbox host"]
fn prepare_installs_pins_unless_the_caller_prefers_path() {
    let root = Path::new(agents::ROOT);
    assert!(!root.exists(), "managed agents already installed here");
    let spec = agents::pinned()
        .unwrap()
        .into_iter()
        .find(|spec| spec.starts_with("opencode-ai@"))
        .expect("the native OpenCode pin");

    // Run the skipped installation first, while the install tree is empty.
    // Omit [agent]: there are no settings to write, so the tests in this
    // harness can run independently of one another before sandbox setup.
    let config = format!("[host.prepared]\n[setup]\nagents = [{spec:?}]\n");
    let (code, stderr) = sandbox("prepare", &format!("{config}prefer-path = true\n"));
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!root.exists(), "prepare installed a managed runtime");

    let (code, stderr) = sandbox("prepare", &config);
    assert_eq!(code, Some(0), "{stderr}");
    let installed = Path::new(agents::BIN_DIR)
        .join("opencode")
        .canonicalize()
        .unwrap();
    assert!(
        installed.is_file() && installed.starts_with(root.join(&spec)),
        "{} is not in the managed install for {spec}",
        installed.display()
    );
}
