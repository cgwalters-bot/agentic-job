//! `agentic-job sandbox limit` with fake harnesses, on a host where the
//! runner's user has a systemd manager with the memory controller, as the
//! hosted runners do: ignored, for CI's `limit` job (`just limit-test`).
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Output;

/// A small filesystem the test may fill, which CI mounts: a tmpfs of a
/// few MiB the test's user can write.
const SMALL_FS: &str = "AGENTIC_JOB_TEST_SMALL_FS";

/// `sandbox limit` with 10% of the host's memory, watching DISK as
/// `small`, running HARNESS with `sh -c`.
fn limit(dir: &Path, disk: &Path, harness: &str) -> (Output, String) {
    let samples = dir.join("samples.tsv");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_agentic-job"))
        .args(["sandbox", "limit", "--memory-max", "10", "--every", "10"])
        .arg("--samples")
        .arg(&samples)
        .arg(format!("--disk=small={}", disk.display()))
        .args(["--", "sh", "-c", harness, "harness"])
        .arg(disk)
        .env("KEPT", "yes")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap();
    (output, std::fs::read_to_string(&samples).unwrap())
}

fn check_samples(samples: &str) {
    let mut lines = samples.lines();
    assert_eq!(
        lines.next(),
        Some("time\tmem_available_mib\tswap_free_mib\tload1\tload5\tload15\tsmall_free_mib")
    );
    let rows: Vec<_> = lines.collect();
    assert!(!rows.is_empty(), "{samples}");
    for row in rows {
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 7, "{row}");
        assert!(
            fields[1..]
                .iter()
                .all(|field| field.chars().all(|c| c.is_ascii_digit() || c == '.')),
            "{row}"
        );
    }
}

#[test]
#[ignore = "needs a systemd manager for this user; CI's limit job"]
fn a_harness_that_allocates_past_the_limit_is_killed_and_named() {
    let dir = tempfile::tempdir().unwrap();
    // Touched pages, 64 MiB at a time, until the kernel kills it.
    let (output, samples) = limit(
        dir.path(),
        dir.path(),
        "exec python3 -c 'k = []\nwhile True: k.append(b\"x\" * (64 << 20))'",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(137), "{stdout}\n{stderr}");
    assert!(
        stdout.lines().any(|line| line
            .starts_with("::error::the agent's processes reached their memory limit of ")
            && line.contains("(10% of the host's memory): the kernel killed 1 of them")),
        "{stdout}\n{stderr}"
    );
    assert!(stderr.contains("limit: "), "{stderr}");
    check_samples(&samples);
}

#[test]
#[ignore = "needs a systemd manager for this user and AGENTIC_JOB_TEST_SMALL_FS; CI's limit job"]
fn a_harness_that_fills_a_filesystem_is_named() {
    let small = std::env::var_os(SMALL_FS).expect("AGENTIC_JOB_TEST_SMALL_FS names a small tmpfs");
    let dir = tempfile::tempdir().unwrap();
    // `cat` fails when nothing more fits; the file stays.
    let (output, samples) = limit(dir.path(), Path::new(&small), "cat /dev/zero > \"$1/fill\"");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["::error::the small filesystem filled up while the agent ran (0 MiB free at the least)"],
        "{stderr}"
    );
    check_samples(&samples);
    std::fs::remove_file(Path::new(&small).join("fill")).unwrap();
}

/// What a harness that ends well leaves: no annotation, its own status.
#[test]
#[ignore = "needs a systemd manager for this user; CI's limit job"]
fn a_harness_within_its_limits_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    // The step's environment reaches the harness; `limit` finds the user
    // manager without XDG_RUNTIME_DIR, as after secure-host, and does
    // not add it.
    let (output, samples) = limit(
        dir.path(),
        dir.path(),
        "[ \"$KEPT\" = yes ] && [ -z \"${XDG_RUNTIME_DIR+set}\" ] && exit 3",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    check_samples(&samples);
}
