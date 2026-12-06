//! Trusted-record CLI adapters. Fetch/API and raw patch/staged apply fixtures
//! live beside the correlation implementation; no external dispatch is made.
#![allow(clippy::unwrap_used)]

#[path = "support/doc.rs"]
mod doc;

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_agentic-job");

fn caller_command(program: &str, dir: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(dir)
        .env("GITHUB_REPOSITORY", "owner/caller")
        .env("GITHUB_RUN_ID", "90")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env_remove("GH_TOKEN");
    command
}

fn command(dir: &Path, args: &[&str]) -> Output {
    caller_command(BIN, dir).args(args).output().unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    let hex: String = ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn status(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const BOUNDS: &str = "hosts = ['github.com']\nrepos = ['owner/target']\nbases = ['main']\nmax_outputs = 2\nmax_patch_bytes = 1048576\nmax_patch_files = 50\n[github.outputs]\ncreate_pull_request = { max = 1 }\nnoop = { max = 1 }\n";

/// The base commit the receipt records.
const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const POLICY_ARGS: [&str; 19] = [
    "policy",
    "--allow",
    "bounds.toml",
    "--repo",
    "owner/target",
    "--clone-url",
    "https://github.com/owner/target",
    "--base",
    "main",
    "--kind",
    "branch",
    "--outputs",
    "create_pull_request,noop",
    "--max-outputs",
    "2",
    "--external-receipt",
    "receipt.json",
    "--output-repo",
    "owner/target",
];

fn check_args<'a>(report: &'a str, run_id: &'a str) -> [&'a str; 11] {
    [
        "check",
        "--policy",
        "policy.json",
        "--outputs",
        "raw",
        "--collected",
        "collected.json",
        "--report",
        report,
        "--run-id",
        run_id,
    ]
}

/// A receipt of external run 7, dispatched from caller run 90, for the
/// raw files named in `files` with their digests.
fn receipt(files: Value) -> Value {
    json!({
        "record": {
            "dispatch_id":"0123456789abcdef0123456789abcdef", "caller_repository":"owner/caller", "caller_run_id":90,"caller_attempt":1,
            "profile_commit":"a".repeat(40), "target_repository":"owner/target", "target_branch":"main", "base_commit":BASE,"item":42,"kind":"implement",
            "repository":"owner/external","repository_id":123,"workflow":".github/workflows/agent.yml","reference":"main","commit":"c".repeat(40),"triggering_actor_id":456,
            "agentic_job":"d".repeat(40),"actions":"e".repeat(40),"artifact_prefix":"external-","check_job":"check","detect_job":"detect",
            "actions_workflow":"example-org/wrapper/.github/workflows/run.yml",
            "policy_workflow":"example-org/tool/.github/workflows/policy.yml",
            "check_workflow":"example-org/tool/.github/workflows/check.yml",
            "dispatched_at":"2026-11-09T12:00:00Z","deadline":"2026-11-09T13:00:00Z","returned_run_id":null
        },
        "run_id":7,"attempt":1,"checked":{"id":10,"digest":format!("sha256:{}","a".repeat(64))},"raw":{"id":11,"digest":format!("sha256:{}","b".repeat(64))},
        "files":files
    })
}

#[test]
fn receipt_is_caller_owned_and_does_not_bypass_policy_check_or_detection() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join("bounds.toml"), BOUNDS).unwrap();
    let outputs = "{\"type\":\"noop\",\"message\":\"No change\"}\n";
    let receipt = receipt(json!({"outputs.jsonl":sha256(outputs.as_bytes())}));
    std::fs::write(dir.join("receipt.json"), receipt.to_string()).unwrap();
    let policy_args = POLICY_ARGS;
    let compiled = command(dir, &policy_args);
    status(&compiled, 0);
    std::fs::write(dir.join("policy.json"), &compiled.stdout).unwrap();
    let policy: Value = serde_json::from_slice(&compiled.stdout).unwrap();
    assert_eq!(policy["external"]["base_commit"], BASE);
    assert_eq!(policy["external"]["run_id"], 7);
    assert_eq!(
        policy["safe_outputs"]["create_pull_request"]["ready_when_complete"],
        Value::Null
    );
    // External metadata cannot authorize another bounds target or base.
    let mut changed = policy_args.to_vec();
    changed[4] = "attacker/target";
    status(&command(dir, &changed), 1);
    changed = policy_args.to_vec();
    changed[8] = "other";
    status(&command(dir, &changed), 1);
    // Apply defaults an omitted output repository to the caller, so it
    // must be named, and be the target.
    status(&command(dir, &policy_args[..policy_args.len() - 2]), 2);
    changed = policy_args.to_vec();
    *changed.last_mut().unwrap() = "owner/caller";
    status(&command(dir, &changed), 2);
    let mut replay = receipt.clone();
    replay["record"]["caller_run_id"] = 89.into();
    std::fs::write(dir.join("receipt.json"), replay.to_string()).unwrap();
    status(&command(dir, &policy_args), 2);
    std::fs::create_dir(dir.join("raw")).unwrap();
    std::fs::write(dir.join("raw/outputs.jsonl"), outputs).unwrap();
    status(
        &command(
            dir,
            &[
                "collect",
                "--policy",
                "policy.json",
                "--outputs",
                "raw",
                "--collected",
                "collected.json",
            ],
        ),
        0,
    );
    let check = check_args("report.json", "90");
    status(&command(dir, &check), 0);
    for (result, expected) in [
        ("success", 0),
        ("", 2),
        ("skipped", 2),
        ("failure", 2),
        ("cancelled", 2),
    ] {
        status(
            &command(
                dir,
                &[
                    "external-release",
                    "--policy",
                    "policy.json",
                    "--report",
                    "report.json",
                    "--detection-result",
                    result,
                ],
            ),
            expected,
        );
    }
    // The checked files are the receipted ones: a request substituted
    // between fetch and check is refused, however well-formed.
    std::fs::write(
        dir.join("raw/outputs.jsonl"),
        "{\"type\":\"noop\",\"message\":\"Nothing to do\"}\n",
    )
    .unwrap();
    let refused = |reason: &str| {
        status(&command(dir, &check), 1);
        let report: Value =
            serde_json::from_slice(&std::fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert!(
            report["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().unwrap().contains(reason)),
            "{reason}: {report}"
        );
    };
    refused("differs from the external receipt");
    // Nor does the receipted directory lend its provenance to the
    // collector's result for other, valid outputs.
    std::fs::create_dir(dir.join("other")).unwrap();
    std::fs::rename(
        dir.join("raw/outputs.jsonl"),
        dir.join("other/outputs.jsonl"),
    )
    .unwrap();
    std::fs::write(dir.join("raw/outputs.jsonl"), outputs).unwrap();
    status(
        &command(
            dir,
            &[
                "collect",
                "--policy",
                "policy.json",
                "--outputs",
                "other",
                "--collected",
                "collected.json",
            ],
        ),
        0,
    );
    refused("the collector's result is not of the receipted outputs.jsonl");
    status(
        &command(
            dir,
            &[
                "collect",
                "--policy",
                "policy.json",
                "--outputs",
                "raw",
                "--collected",
                "collected.json",
            ],
        ),
        0,
    );
    status(&command(dir, &check), 0);
    // A file the receipt does not name is refused before its content counts.
    std::fs::write(
        dir.join("raw/base.json"),
        json!({"repo":"owner/target","ref":"main","commit":"f".repeat(40)}).to_string(),
    )
    .unwrap();
    refused("not in the external receipt");
    std::fs::remove_file(dir.join("raw/base.json")).unwrap();
    // Nor is one read: a large file the receipt never named spends none of
    // the read or scan budget, and is the one refusal, not a size refusal.
    let large = std::fs::File::create(dir.join("raw/test-evidence-1.log")).unwrap();
    large.set_len(1 << 33).unwrap();
    status(&command(dir, &check), 1);
    let report: Value =
        serde_json::from_slice(&std::fs::read(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(
        report["errors"],
        json!(["files not in the external receipt: test-evidence-1.log"])
    );
    std::fs::remove_file(dir.join("raw/test-evidence-1.log")).unwrap();
    status(&command(dir, &check), 0);
    // Apply-only retries keep the same run's idempotency keys; another run
    // cannot borrow the checked policy even with a successful detector flag.
    let mut retry = Command::new(BIN);
    retry
        .current_dir(dir)
        .args([
            "external-release",
            "--policy",
            "policy.json",
            "--report",
            "report.json",
            "--detection-result",
            "success",
        ])
        .env("GITHUB_REPOSITORY", "owner/caller")
        .env("GITHUB_RUN_ID", "91")
        .env("GITHUB_RUN_ATTEMPT", "1");
    status(&retry.output().unwrap(), 2);
}

fn mail_patch(base: &str) -> String {
    format!(
        "From 2222222222222222222222222222222222222222 Mon Sep 17 00:00:00 2001\n\
         X-GH-AW-Base-Commit: {base}\n\
         From: agent <agent@localhost>\n\
         Date: Tue, 6 Oct 2026 21:02:35 -0400\n\
         Subject: [PATCH] Change things\n\
         \n\
         ---\n \
         src/a.rs | 1 +\n\
         \n\
         diff --git a/src/a.rs b/src/a.rs\nnew file mode 100644\nindex 0000000..c600332\n\
         --- /dev/null\n+++ b/src/a.rs\n@@ -0,0 +1 @@\n+x\n"
    )
}

/// Run the workflow's check step with the real binary and a caller-owned
/// receipt. Staging must not depend on the workflow's external run ID.
/// At the CLI boundary, a staging error is distinct from a refusal.
#[test]
fn check_stages_a_receipted_patch_and_log_or_refuses() {
    const PATCH: &str = "aw-agent-run-7.patch";
    const LOG: &str = "test-evidence-1.log";
    const MANIFEST: &str = "test-evidence.json";
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(
        dir.join("bounds.toml"),
        format!("{BOUNDS}[github.test_evidence]\n"),
    )
    .unwrap();
    let item = json!({"type": "create_pull_request", "title": "Change", "body": "Why.", "branch": "agent-run-7"});
    let patch = mail_patch(BASE);
    let manifest = json!({
        "schema": "agentic-job/test-evidence/v1", "base": BASE, "head": BASE, "tree": "2".repeat(40),
        "image": "quay.io/example/image@sha256:abc", "test": "unit", "command": "cargo test",
        "profile": "small", "resources": {"cpus": 2, "memory_mib": 4096, "disk_gib": 10},
        "planned_attempts": 1,
        "attempts": [{"attempt": 1, "outcome": "pass", "duration_s": 60, "log": LOG}]
    })
    .to_string();
    let files = [
        ("outputs.jsonl", format!("{item}\n")),
        (PATCH, patch),
        (MANIFEST, manifest),
        (LOG, "ok\n".to_owned()),
        (
            "base.json",
            json!({"repo": "owner/target", "ref": "main", "commit": BASE}).to_string(),
        ),
    ];
    std::fs::create_dir(dir.join("raw")).unwrap();
    for (name, content) in &files {
        std::fs::write(dir.join("raw").join(name), content).unwrap();
    }
    let digests: serde_json::Map<_, _> = files
        .iter()
        .map(|(name, content)| (name.to_string(), json!(sha256(content.as_bytes()))))
        .collect();
    std::fs::write(
        dir.join("receipt.json"),
        receipt(digests.into()).to_string(),
    )
    .unwrap();
    let compiled = command(dir, &POLICY_ARGS);
    status(&compiled, 0);
    std::fs::write(dir.join("policy.json"), &compiled.stdout).unwrap();
    status(
        &command(
            dir,
            &[
                "collect",
                "--policy",
                "policy.json",
                "--outputs",
                "raw",
                "--collected",
                "collected.json",
            ],
        ),
        0,
    );
    let cli_stage = |stage: &str, expected: i32| {
        let args = [&check_args("report.json", "90")[..], &["--stage", stage]].concat();
        let output = command(dir, &args);
        status(&output, expected);
        let report: Value =
            serde_json::from_slice(&std::fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["ok"], true, "{stage}: {report}");
        assert_eq!(report["errors"], json!([]), "{stage}: {report}");
        String::from_utf8(output.stderr).unwrap()
    };
    std::fs::create_dir(dir.join("staged")).unwrap();
    cli_stage("staged", 0);
    for stage in ["staged", "missing"] {
        let stderr = cli_stage(stage, 2);
        assert!(
            stderr.contains(&format!("creating {stage}/secondary")),
            "{stage}: {stderr}"
        );
    }
    // In particular, a report written at a patch destination must not be
    // accepted as a successfully staged patch.
    std::fs::create_dir(dir.join("overlap")).unwrap();
    let report = format!("overlap/{PATCH}");
    let output = command(
        dir,
        &[&check_args(&report, "90")[..], &["--stage", "overlap"]].concat(),
    );
    status(&output, 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("staging {report}")));

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = std::fs::read_to_string(root.join(".github/workflows/check.yml")).unwrap();
    let doc = &yaml_rust2::YamlLoader::load_from_str(&workflow).unwrap()[0];
    let step = doc["jobs"]["check"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|step| step["id"].as_str() == Some("checked"))
        .unwrap();
    let script = step["run"].as_str().unwrap();
    std::fs::copy(BIN, dir.join("agentic-job")).unwrap();
    std::fs::write(dir.join("public-base.json"), r#"{"patches":{}}"#).unwrap();
    let raw = dir.join("safe-outputs");
    std::fs::rename(dir.join("raw"), &raw).unwrap();
    for external_run in ["", "7"] {
        for (case, error) in [
            ("accepted", None),
            ("changed-patch", Some("differs from the external receipt")),
            (
                "missing-log",
                Some("missing from the outputs: test-evidence-1.log"),
            ),
        ] {
            for (name, content) in &files[1..4] {
                std::fs::write(raw.join(name), content).unwrap();
            }
            match case {
                "changed-patch" => {
                    let changed = files[1].1.replace("\n+x\n", "\n+y\n");
                    assert_ne!(changed, files[1].1);
                    std::fs::write(raw.join(PATCH), changed).unwrap();
                }
                "missing-log" => std::fs::remove_file(raw.join(LOG)).unwrap(),
                _ => {}
            }
            let tmp = tempfile::tempdir_in(dir).unwrap();
            let tmp = tmp.path();
            let step_output = tmp.join("step-output");
            std::fs::copy(dir.join("collected.json"), tmp.join("agent_output.json")).unwrap();
            let output = caller_command("bash", dir)
                .args(["-e", "-c", script])
                .env("JOB_DIR", dir)
                .env("GH_AW_TMP", tmp)
                .env("GITHUB_OUTPUT", &step_output)
                .env("GITHUB_STEP_SUMMARY", tmp.join("summary"))
                .env("COMMENT_TARGET", "")
                .env("CONTINUATION", "")
                .env("EXTERNAL_RUN", external_run)
                .env("EXPECT_REFUSAL", if error.is_some() { "true" } else { "" })
                .output()
                .unwrap();
            status(&output, 0);
            let report: Value =
                serde_json::from_slice(&std::fs::read(tmp.join("report.json")).unwrap()).unwrap();
            let label = format!("{case}, external run {external_run:?}");
            assert_eq!(report["ok"], error.is_none(), "{label}: {report}");
            let step_output = std::fs::read_to_string(step_output).unwrap();
            if let Some(error) = error {
                assert!(
                    step_output.lines().any(|line| line == "refused=true"),
                    "{label}"
                );
                assert!(
                    report["errors"][0].as_str().unwrap().contains(error),
                    "{label}: {report}"
                );
                assert!(!tmp.join("secondary").exists(), "{label}");
            } else {
                assert_eq!(step_output, "has-patch=true\n", "{label}");
                assert!(tmp.join("secondary").is_dir(), "{label}");
            }
            for (name, content) in &files[1..4] {
                let file = tmp.join(name);
                if error.is_some() {
                    assert!(!file.exists(), "{label}: {name}");
                } else {
                    assert_eq!(
                        std::fs::read(file).unwrap(),
                        content.as_bytes(),
                        "{label}: {name}"
                    );
                }
            }
            for name in ["outputs.jsonl", "base.json"] {
                assert!(!tmp.join(name).exists(), "{label}: {name}");
            }
        }
    }
}

/// Run in GitLab caller pipeline PIPELINE, with no GitHub context.
fn gitlab_command(dir: &Path, pipeline: &str, args: &[&str]) -> Output {
    gitlab_caller(BIN, dir, pipeline)
        .args(args)
        .output()
        .unwrap()
}

/// Run PROGRAM in GitLab caller pipeline PIPELINE, with no GitHub context.
fn gitlab_caller(program: &str, dir: &Path, pipeline: &str) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(dir)
        .env_remove("GITHUB_REPOSITORY")
        .env_remove("GITHUB_RUN_ID")
        .env_remove("GITHUB_RUN_ATTEMPT")
        .env("CI_SERVER_URL", "https://gitlab.example.com")
        .env("CI_PROJECT_ID", "11")
        .env("CI_PIPELINE_ID", pipeline)
        .env_remove("GITLAB_READ_TOKEN")
        .env_remove("AGENTIC_JOB_GITLAB_CA_FILE")
        .env_remove("GITLAB_TOKEN")
        .env_remove("APPLY_ROLE_BINDINGS");
    command
}

const GITLAB_FETCH: [&str; 11] = [
    "external-fetch",
    "--forge",
    "gitlab",
    "--record",
    "record.json",
    "--archive",
    "raw.zip",
    "--outputs",
    "raw",
    "--receipt",
    "receipt.json",
];

/// Write `record.json` in DIR: caller pipeline 5001 of project 11 on
/// SERVER, dispatched now.
fn gitlab_record(dir: &Path, server: &str) {
    let now = chrono::Utc::now();
    let record = json!({
        "forge": "gitlab", "server": server,
        "caller_project": "group/caller", "caller_project_id": 11, "caller_pipeline_id": 5001, "caller_job_id": 90001,
        "profile_commit": "1".repeat(40), "kind": "implement", "target_repository": "group/sub/project",
        "target_branch": "main", "base_commit": "2".repeat(40), "item": 7,
        "project": "group/producer", "project_id": 12, "reference": "main", "commit": "3".repeat(40),
        "ci_config_path": "", "pipeline_id": 5002, "user_id": 42,
        "variables": {"AGENTIC_JOB_RELEASE": "v0.6.13", "AGENTIC_JOB_SHA256": "4".repeat(64)},
        "agentic_job": "5".repeat(40), "agent_job": "agent", "check_job": "check", "detect_job": "detect",
        "dispatched_at": now, "deadline": now + chrono::Duration::minutes(30)
    });
    std::fs::write(dir.join("record.json"), record.to_string()).unwrap();
}

#[test]
fn gitlab_fetch_refuses_another_caller_pipeline_and_a_missing_token_before_any_request() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    gitlab_record(dir, "https://gitlab.example.com");
    let fetch = GITLAB_FETCH;
    for (pipeline, reason) in [
        ("5002", "another caller pipeline"),
        ("5001", "GITLAB_READ_TOKEN is required"),
    ] {
        let output = gitlab_command(dir, pipeline, &fetch);
        status(&output, 2);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!dir.join("receipt.json").exists());
    }
    // A named authority file must hold a usable one; an empty file, or a
    // certificate block that is no valid DER, is no fallback to the
    // built-in roots.
    for (pem, reason) in [
        ("", "holds no certificate"),
        (
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "holds no usable certificate",
        ),
    ] {
        std::fs::write(dir.join("ca.pem"), pem).unwrap();
        let output = gitlab_caller(BIN, dir, "5001")
            .args(fetch)
            .env("GITLAB_READ_TOKEN", "read-only-fixture")
            .env("AGENTIC_JOB_GITLAB_CA_FILE", "ca.pem")
            .output()
            .unwrap();
        status(&output, 2);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("AGENTIC_JOB_GITLAB_CA_FILE {reason}")),
            "{stderr}"
        );
        assert!(!dir.join("receipt.json").exists());
    }
    // The GitHub default refuses a GitLab record.
    let github = [&fetch[..1], &fetch[3..]].concat();
    let output = command(dir, &github);
    status(&output, 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown field `forge`"), "{stderr}");
}

/// How long the loopback TLS server gives one client connection in all.
const TLS_CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How often the loopback TLS server checks whether it was dropped while
/// it waits to accept, read or write.
const TLS_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// A loopback GitLab API over HTTPS on one listener, whose self-signed
/// certificate is in `ca.pem`. It answers every request with an empty list
/// and sends its path to `requests`. Dropping it stops its thread within
/// [`TLS_POLL`], even mid-connection, and joins it, closing the port.
struct GitlabTls {
    server: String,
    address: std::net::SocketAddr,
    requests: std::sync::mpsc::Receiver<String>,
    /// Ready once a connection's read or write has waited a poll for its
    /// client.
    waiting: std::sync::mpsc::Receiver<()>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for GitlabTls {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
            && !std::thread::panicking()
        {
            panic!("the loopback GitLab TLS server panicked");
        }
    }
}

/// One accepted client of [`GitlabTls`]. Each read and write waits at most
/// [`TLS_POLL`] at a time and fails once the server is dropped or the
/// connection's deadline passes, so neither a stalled nor a trickling
/// client holds the thread.
struct BoundedTcp {
    tcp: std::net::TcpStream,
    deadline: std::time::Instant,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    waiting: std::sync::mpsc::SyncSender<()>,
}

impl BoundedTcp {
    fn io(
        &mut self,
        mut op: impl FnMut(&mut std::net::TcpStream, std::time::Duration) -> std::io::Result<usize>,
    ) -> std::io::Result<usize> {
        use std::io::ErrorKind;
        loop {
            if self.stop.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("the loopback server was dropped"));
            }
            let left = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            match op(&mut self.tcp, left.min(TLS_POLL)) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    // Already signalled, or nobody listening.
                    let _ = self.waiting.try_send(());
                }
                result => return result,
            }
        }
    }
}

impl std::io::Read for BoundedTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io(|tcp, wait| {
            tcp.set_read_timeout(Some(wait))?;
            std::io::Read::read(tcp, buf)
        })
    }
}

impl std::io::Write for BoundedTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io(|tcp, wait| {
            tcp.set_write_timeout(Some(wait))?;
            std::io::Write::write(tcp, buf)
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.tcp)
    }
}

/// The common name, and whole subject, of [`GitlabTls`]'s certificate:
/// already lowercase and without spaces, so its canonical form for
/// [`subject_hash`] is its own encoding.
const TLS_FIXTURE_CN: &str = "gitlab-fixture";

/// The name OpenSSL's `c_rehash` gives a certificate whose subject is CN
/// alone in a CA directory: the first four bytes, little-endian, of the
/// SHA-1 of the subject's RDNs as a canonical UTF8String, then `.0`.
fn subject_hash(cn: &str) -> String {
    const COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    const UTF8_STRING: u8 = 0x0c;
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    let der = |tag: u8, body: &[u8]| {
        let len = u8::try_from(body.len()).ok().filter(|len| *len < 0x80);
        let len = len.expect("a short-form DER length");
        [&[tag, len], body].concat()
    };
    let value = der(UTF8_STRING, cn.as_bytes());
    let rdn = der(SET, &der(SEQUENCE, &[&COMMON_NAME[..], &value].concat()));
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &rdn);
    let hash = u32::from_le_bytes(digest.as_ref()[..4].try_into().unwrap());
    format!("{hash:08x}.0")
}

/// Start [`GitlabTls`], writing its certificate to DIR.
fn gitlab_tls(dir: &Path) -> GitlabTls {
    gitlab_tls_within(dir, TLS_CLIENT_TIMEOUT)
}

/// Start [`GitlabTls`] giving each connection LIMIT in all.
fn gitlab_tls_within(dir: &Path, limit: std::time::Duration) -> GitlabTls {
    use std::io::{BufRead, Write};
    use tokio_rustls::rustls::{self, pki_types};
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, TLS_FIXTURE_CN);
    let signing_key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&signing_key).unwrap();
    std::fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
    let private = pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let config = std::sync::Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], private.into())
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Polled, so stopping needs no wake-up connection.
    listener.set_nonblocking(true).unwrap();
    let (send, requests) = std::sync::mpsc::channel();
    let (waited, waiting) = std::sync::mpsc::sync_channel(1);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::spawn(move || {
        while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
            let tcp = match listener.accept() {
                Ok((tcp, _)) => tcp,
                // Nothing to accept yet, or, as `incoming().flatten()`
                // would have it, a failed accept that is no reason to stop
                // serving.
                Err(_) => {
                    std::thread::sleep(TLS_POLL);
                    continue;
                }
            };
            tcp.set_nonblocking(false).unwrap();
            let tcp = BoundedTcp {
                tcp,
                deadline: std::time::Instant::now() + limit,
                stop: stopped.clone(),
                waiting: waited.clone(),
            };
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = std::io::BufReader::new(rustls::StreamOwned::new(connection, tcp));
            // A client that refuses the certificate ends the handshake here.
            let mut line = String::new();
            if stream.read_line(&mut line).is_err() {
                continue;
            }
            let mut header = line.clone();
            while header != "\r\n" {
                header.clear();
                if stream.read_line(&mut header).unwrap_or(0) == 0 {
                    break;
                }
            }
            // Sent before the reply, so it is there once the client exits.
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            if send.send(path).is_err() {
                return;
            }
            let stream = stream.get_mut();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                  Content-Length: 2\r\nConnection: close\r\n\r\n[]",
            );
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    });
    GitlabTls {
        server: format!("https://{address}"),
        requests,
        waiting,
        address,
        stop,
        thread: Some(thread),
    }
}

#[test]
fn gitlab_fetch_trusts_the_named_authority_file_and_without_it_refuses_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let tls = gitlab_tls(dir);
    let (server, requests) = (&tls.server, &tls.requests);
    gitlab_record(dir, server);
    // A CA directory as OpenSSL looks one up, by subject hash.
    let certs = dir.join("certs");
    std::fs::create_dir(&certs).unwrap();
    std::fs::copy(dir.join("ca.pem"), certs.join(subject_hash(TLS_FIXTURE_CN))).unwrap();
    let fetch = |env: &[(&str, &Path)]| {
        // `gitlab_caller` clears an inherited AGENTIC_JOB_GITLAB_CA_FILE,
        // and this an inherited bundle override, so only ENV sets them.
        let mut command = gitlab_caller(BIN, dir, "5001");
        for name in [
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            command.env_remove(name);
        }
        command.envs(env.iter().copied());
        command
            .args(GITLAB_FETCH)
            .env("CI_SERVER_URL", server)
            .env("GITLAB_READ_TOKEN", "read-only-fixture");
        let output = command.output().unwrap();
        status(&output, 2);
        assert!(!dir.join("receipt.json").exists());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    // Trusted: the API answers, and the empty job list is refused on its
    // merits, not for transport.
    let stderr = fetch(&[("AGENTIC_JOB_GITLAB_CA_FILE", Path::new("ca.pem"))]);
    assert!(
        stderr.contains("dispatch job is not in the caller pipeline"),
        "{stderr}"
    );
    let path = requests.try_recv().unwrap();
    assert!(
        path.starts_with("/api/v4/projects/11/pipelines/5001/jobs?"),
        "{path}"
    );
    // System-bundle overrides a job image may carry, each naming the
    // fixture's own authority. The built-in roots, not the ambient bundle,
    // decide: they do not trust the instance's own authority, and the
    // handshake fails for that cause, not because the server went away.
    for ambient in [
        ("SSL_CERT_FILE", Path::new("ca.pem")),
        ("SSL_CERT_DIR", &certs),
    ] {
        let stderr = fetch(&[ambient]);
        assert!(
            stderr.contains("reading external GitLab API"),
            "{ambient:?}: {stderr}"
        );
        assert!(stderr.contains("UnknownIssuer"), "{ambient:?}: {stderr}");
        assert!(requests.try_recv().is_err(), "{ambient:?}");
    }
}

/// The start of a TLS handshake record announcing almost 16 KiB, so the
/// server keeps waiting for the rest.
const TLS_RECORD_HEADER: [u8; 5] = [0x16, 0x03, 0x01, 0x3f, 0xff];

/// The most a bounded fixture step may take here, far below a trickling
/// client's 16 KiB at one byte per poll.
const TLS_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

const _: () = assert!(TLS_BOUND.as_millis() < TLS_CLIENT_TIMEOUT.as_millis());

/// Drop TLS on another thread, failing rather than hanging if that takes
/// longer than [`TLS_BOUND`].
fn drop_within_bound(tls: GitlabTls) {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(tls);
        let _ = done.send(());
    });
    finished
        .recv_timeout(TLS_BOUND)
        .expect("stopping the loopback GitLab TLS server within its bound");
}

#[test]
fn gitlab_tls_fixture_bounds_each_connection_and_its_teardown() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    // A client that never stops sending is cut off at the connection's
    // deadline, though each read succeeds.
    let limit = Duration::from_millis(300);
    let tls = gitlab_tls_within(dir, limit);
    let mut client = std::net::TcpStream::connect(tls.address).unwrap();
    client.set_read_timeout(Some(TLS_POLL)).unwrap();
    client.write_all(&TLS_RECORD_HEADER).unwrap();
    let start = Instant::now();
    let mut sent = 0;
    loop {
        assert!(
            start.elapsed() < TLS_BOUND,
            "a trickling client held the fixture"
        );
        if client.write_all(&[0]).is_err() {
            break;
        }
        sent += 1;
        match client.read(&mut [0; 64]) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    // Cut off by the deadline after taking bytes, not refused at once.
    assert!(
        start.elapsed() >= limit / 2 && sent >= 3,
        "{:?}, {sent} bytes",
        start.elapsed()
    );
    // Waiting to accept, it stops without a wake-up connection.
    drop_within_bound(tls);
    // Mid-connection, waiting on a stalled client, it stops well before
    // the connection's deadline.
    let tls = gitlab_tls(dir);
    let mut client = std::net::TcpStream::connect(tls.address).unwrap();
    client.write_all(&TLS_RECORD_HEADER).unwrap();
    tls.waiting
        .recv_timeout(TLS_BOUND)
        .expect("the loopback GitLab TLS server waiting on the stalled client");
    drop_within_bound(tls);
}

#[test]
fn gitlab_receipt_binds_the_caller_pipeline_and_producer_branch_and_releases_on_detection() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (server, requests) = safe_outputs::apply::testing::mock(vec![(403, "{}".into())]);
    let host = server.strip_prefix("http://").unwrap();
    std::fs::write(dir.join("bounds.toml"), format!("hosts = ['gitlab.example.com', '{host}']\nallow_http = ['{host}']\nrepos = ['group/sub/project']\nbases = ['main', 'other']\nmax_outputs = 2\nmax_patch_bytes = 1048576\nmax_patch_files = 50\n[gitlab]\npush_repo = 'bot/project'\n[gitlab.outputs]\ncreate_pull_request = {{ max = 1 }}\nnoop = {{ max = 1 }}\n")).unwrap();
    let receipt = json!({
        "record": {
            "forge": "gitlab", "server": "https://gitlab.example.com",
            "caller_project": "group/caller", "caller_project_id": 11, "caller_pipeline_id": 5001, "caller_job_id": 90001,
            "profile_commit": "1".repeat(40), "kind": "implement", "target_repository": "group/sub/project",
            "target_branch": "main", "base_commit": "2".repeat(40), "item": 7,
            "project": "group/producer", "project_id": 12, "reference": "main", "commit": "3".repeat(40),
            "ci_config_path": "", "pipeline_id": 5002, "user_id": 42,
            "variables": {"AGENTIC_JOB_RELEASE": "v0.6.13", "AGENTIC_JOB_SHA256": "4".repeat(64)},
            "agentic_job": "5".repeat(40), "agent_job": "agent", "check_job": "check", "detect_job": "detect",
            "dispatched_at": "2026-11-13T10:00:00Z", "deadline": "2026-11-13T15:30:00Z"
        },
        "agent_job_id": 201, "check_job_id": 202, "detect_job_id": 203,
        "raw": {"size": 100, "digest": format!("sha256:{}", "6".repeat(64))}
    });
    const NOOP: &str = "{\"type\":\"noop\",\"message\":\"No change\"}\n";
    // The receipt fetch would write for raw FILES.
    let receipted = |files: &[(&str, &str)]| {
        let mut receipt = receipt.clone();
        receipt["files"] = files
            .iter()
            .map(|(name, content)| (name.to_string(), json!(sha256(content.as_bytes()))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        std::fs::write(dir.join("receipt.json"), receipt.to_string()).unwrap();
    };
    receipted(&[("outputs.jsonl", NOOP)]);
    let policy_args = [
        "policy",
        "--allow",
        "bounds.toml",
        "--repo",
        "group/sub/project",
        "--clone-url",
        "https://gitlab.example.com/group/sub/project",
        "--base",
        "main",
        "--kind",
        "branch",
        "--outputs",
        "create_pull_request,noop",
        "--max-outputs",
        "2",
        "--external-receipt",
        "receipt.json",
        "--output-repo",
        "group/sub/project",
    ];
    // Another caller pipeline, or a GitHub-only environment, cannot use it.
    for (output, reason) in [
        (
            gitlab_command(dir, "5002", &policy_args),
            "another caller pipeline",
        ),
        (command(dir, &policy_args), "missing CI_SERVER_URL"),
    ] {
        status(&output, 2);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(reason), "{stderr}");
    }
    let compiled = gitlab_command(dir, "5001", &policy_args);
    status(&compiled, 0);
    std::fs::write(dir.join("policy.json"), &compiled.stdout).unwrap();
    let policy: Value = serde_json::from_slice(&compiled.stdout).unwrap();
    assert_eq!(
        policy["external"],
        json!({
            "caller_repository": "group/caller", "caller_run_id": 5001, "caller_attempt": 1,
            "repository": "group/producer", "run_id": 5002, "base_commit": "2".repeat(40),
            "raw_digest": format!("sha256:{}", "6".repeat(64)),
            "files": {"outputs.jsonl": sha256(NOOP.as_bytes())},
            "gitlab": {"server": "https://gitlab.example.com", "caller_project_id": 11}
        })
    );
    assert_eq!(policy["safe_outputs"]["create_pull_request"]["draft"], true);
    // The receipt's target is the only one it admits, of those the bounds do.
    let mut changed = policy_args.to_vec();
    changed[8] = "other";
    let other = gitlab_command(dir, "5001", &changed);
    status(&other, 2);
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(stderr.contains("exact implement target/base"), "{stderr}");
    // Apply in caller PIPELINE, with the detection result FILE if any, in
    // the directory holding the checked report.
    let apply_in = |pipeline: &str, file: Option<&str>| {
        let mut args = vec![
            "apply",
            "--forge",
            "gitlab",
            "--server",
            "https://gitlab.example.com",
            "--repo",
            "group/sub/project",
            "--policy",
            "policy.json",
            "--checked",
            ".",
            "--run-url",
            "https://gitlab.example.com/group/caller/-/pipelines/5001",
        ];
        args.extend(file.iter().flat_map(|file| ["--detection-file", file]));
        gitlab_command(dir, pipeline, &args)
    };
    let apply = |file| apply_in("5001", file);
    // No publisher takes it without one, even if the caller leaves out
    // external-release.
    const NO_DETECTION: &str = "requires the GitLab caller's detection result";
    let output = apply(None);
    status(&output, 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(NO_DETECTION), "{stderr}");
    // Check raw FILES, fetched and receipted as they are.
    let check = |files: &[(&str, &str)], stage: bool| {
        let _ = std::fs::remove_dir_all(dir.join("raw"));
        std::fs::create_dir(dir.join("raw")).unwrap();
        for (name, content) in files {
            std::fs::write(dir.join("raw").join(name), content).unwrap();
        }
        receipted(files);
        let compiled = gitlab_command(dir, "5001", &policy_args);
        status(&compiled, 0);
        std::fs::write(dir.join("policy.json"), &compiled.stdout).unwrap();
        for file in ["collected.json", "report.json"] {
            let _ = std::fs::remove_file(dir.join(file));
        }
        status(
            &gitlab_command(
                dir,
                "5001",
                &[
                    "collect",
                    "--policy",
                    "policy.json",
                    "--outputs",
                    "raw",
                    "--collected",
                    "collected.json",
                ],
            ),
            0,
        );
        let report = if stage {
            "staged/report.json"
        } else {
            "report.json"
        };
        let mut args = check_args(report, "5001").to_vec();
        if stage {
            std::fs::create_dir(dir.join("staged")).unwrap();
            args.extend(["--stage", "staged"]);
        }
        let output = gitlab_command(dir, "5001", &args);
        let report: Value =
            serde_json::from_slice(&std::fs::read(dir.join(report)).unwrap()).unwrap();
        (output, report)
    };
    let (output, _) = check(&[("outputs.jsonl", NOOP)], false);
    status(&output, 0);
    // The producer pipeline names the branch, not the caller's.
    const BRANCH_ERROR: &str = "external request branch is not the trusted external run's";
    for (branch, refused) in [("agent-run-5001", true), ("agent-run-5002", false)] {
        let item = json!({"type": "create_pull_request", "title": "Change", "body": "Why.", "branch": branch});
        let (_, report) = check(&[("outputs.jsonl", &format!("{item}\n"))], false);
        assert_eq!(
            report["errors"].to_string().contains(BRANCH_ERROR),
            refused,
            "{branch}: {report}"
        );
    }
    let (output, _) = check(&[("outputs.jsonl", NOOP)], false);
    status(&output, 0);
    // The caller's detect job's result releases exactly this report in
    // this pipeline. GitHub's --detection-result string does not.
    let report = std::fs::read(dir.join("report.json")).unwrap();
    let result = |outcome: &str, pipeline: u64, report: &[u8]| json!({"outcome": outcome, "caller_pipeline_id": pipeline, "report": sha256(report)});
    for (detection, refusal) in [
        (None, NO_DETECTION),
        (Some(result("failure", 5001, &report)), "did not succeed"),
        (Some(result("skipped", 5001, &report)), "did not succeed"),
        (
            Some(result("success", 5002, &report)),
            "another caller pipeline",
        ),
        (
            Some(result("success", 5001, b"{}")),
            "another checked report",
        ),
        (Some(result("success", 5001, &report)), ""),
    ] {
        let _ = std::fs::remove_file(dir.join("detection.json"));
        let mut args = vec![
            "external-release",
            "--policy",
            "policy.json",
            "--report",
            "report.json",
            "--detection-result",
            "success",
        ];
        if let Some(detection) = &detection {
            std::fs::write(dir.join("detection.json"), detection.to_string()).unwrap();
            args.splice(5.., ["--detection-file", "detection.json"]);
        }
        let release = gitlab_command(dir, "5001", &args);
        let stderr = String::from_utf8_lossy(&release.stderr);
        status(&release, if refusal.is_empty() { 0 } else { 2 });
        assert!(stderr.contains(refusal), "{stderr}");
        // Apply holds itself to the same result, before reading a token.
        let output = apply(detection.is_some().then_some("detection.json"));
        status(&output, 2);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let refusal = if refusal.is_empty() {
            "GITLAB_TOKEN is not set"
        } else {
            refusal
        };
        assert!(stderr.contains(refusal), "{stderr}");
    }
    // That complete bundle (policy, report and successful result), which
    // this pipeline's apply takes up to the token, is refused in another
    // pipeline, as external-release refuses it, before reading a token.
    let output = apply_in("5009", Some("detection.json"));
    status(&output, 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("external policy belongs to another caller pipeline")
            && !stderr.contains("GITLAB_TOKEN"),
        "{stderr}"
    );
    let base =
        json!({"repo": "group/sub/project", "ref": "main", "commit": "f".repeat(40)}).to_string();
    let (output, report) = check(&[("outputs.jsonl", NOOP), ("base.json", &base)], false);
    status(&output, 1);
    assert!(
        report["errors"]
            .to_string()
            .contains("differs from the trusted dispatch base"),
        "{report}"
    );
    status(
        &gitlab_command(
            dir,
            "5009",
            &[
                "check",
                "--policy",
                "policy.json",
                "--outputs",
                "raw",
                "--collected",
                "collected.json",
                "--report",
                "other.json",
                "--run-id",
                "5009",
            ],
        ),
        2,
    );

    // Use the same checked report and detection result for both staged
    // patches. Only the bytes of the staged patch change.
    const PATCH: &str = "aw-agent-run-5002.patch";
    let item = json!({"type": "create_pull_request", "title": "Change", "body": "Why.", "branch": "agent-run-5002"});
    let commit = receipt["record"]["base_commit"].as_str().unwrap();
    let patch = mail_patch(commit);
    let base = json!({"repo": "group/sub/project", "ref": "main", "commit": commit});
    let (output, _) = check(
        &[
            ("outputs.jsonl", &format!("{item}\n")),
            (PATCH, &patch),
            ("base.json", &base.to_string()),
        ],
        true,
    );
    status(&output, 0);
    let report = std::fs::read(dir.join("staged/report.json")).unwrap();
    std::fs::write(
        dir.join("detection.json"),
        result("success", 5001, &report).to_string(),
    )
    .unwrap();
    let publish = || {
        gitlab_caller(BIN, dir, "5001")
            .args([
                "apply",
                "--forge",
                "gitlab",
                "--server",
                &server,
                "--repo",
                "group/sub/project",
                "--push-repo",
                "bot/project",
                "--policy",
                "policy.json",
                "--checked",
                "staged",
                "--run-url",
                "https://gitlab.example.com/group/caller/-/pipelines/5001",
                "--detection-file",
                "detection.json",
            ])
            .env("GITLAB_TOKEN", "fixture")
            .output()
            .unwrap()
    };
    let staged = dir.join("staged").join(PATCH);
    assert_eq!(std::fs::read_to_string(&staged).unwrap(), patch);
    let substitute = patch.replace("\n+x\n", "\n+y\n");
    assert_ne!(substitute, patch);
    assert_eq!(substitute.len(), patch.len());
    std::fs::write(&staged, substitute).unwrap();
    let output = publish();
    assert!(
        matches!(
            requests.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "a changed patch reached the publisher"
    );
    status(&output, 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("differs from the external receipt's digest"),
        "{stderr}"
    );

    // The receipted bytes get as far as the mock API, which refuses the
    // first call so the test never needs to push anything.
    std::fs::write(staged, patch).unwrap();
    let output = publish();
    status(&output, 2);
    assert!(
        requests.try_recv().is_ok(),
        "the original patch did not reach the publisher: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Run the spec's draft merge request commands, policy through staged
/// check, with its own bounds and record, a local receipt and a fixture
/// patch. The guide's comment-only bounds stay refused there.
#[test]
fn documented_gitlab_draft_example_stages_under_its_own_bounds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let spec = std::fs::read_to_string(root.join("specs/gitlab-caller.md")).unwrap();
    let guide = std::fs::read_to_string(root.join("docs/gitlab.md")).unwrap();
    let record = doc::example(&spec, "## The caller-owned record", "```json\n");
    let jobs = "## Where re-check and apply run";
    let bounds = doc::example(&spec, jobs, "```toml\n");
    let commands = doc::example(&spec, jobs, "```sh\n");
    let [_, comment_only, pipeline] =
        doc::GITLAB_GUIDE_EXAMPLES.map(|(heading, fence)| doc::example(&guide, heading, fence));
    let pipeline = &yaml_rust2::YamlLoader::load_from_str(pipeline).unwrap()[0];
    let guide_policy = pipeline[".agentic-job"]["before_script"]
        .as_vec()
        .unwrap()
        .iter()
        .filter_map(|line| line.as_str())
        .find(|line| line.contains("agentic-job\" policy "))
        .expect("the guide's jobs compile a policy");
    // The commands from the GROUP comment up to the next group's.
    let group = |name: &str| -> String {
        let start = commands
            .find(&format!("# {name}"))
            .unwrap_or_else(|| panic!("no {name} commands"));
        let rest = &commands[start..];
        let end = rest[1..].find("\n# ").map_or(rest.len(), |end| end + 2);
        rest[..end].to_owned()
    };

    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let aj = dir.join("aj");
    std::fs::create_dir(&aj).unwrap();
    std::fs::copy(BIN, aj.join("agentic-job")).unwrap();
    let record: Value = serde_json::from_str(record).unwrap();
    let target = record["target_repository"].as_str().unwrap();
    let base = record["target_branch"].as_str().unwrap();
    let commit = record["base_commit"].as_str().unwrap();
    let branch = format!("agent-run-{}", record["pipeline_id"]);
    let patch_name = format!("aw-{branch}.patch");
    let patch = mail_patch(commit);
    let item =
        json!({"type": "create_pull_request", "title": "Change", "body": "Why.", "branch": branch});
    let files = [
        ("outputs.jsonl", format!("{item}\n")),
        (patch_name.as_str(), patch.clone()),
        (
            "base.json",
            json!({"repo": target, "ref": base, "commit": commit}).to_string(),
        ),
    ];
    std::fs::create_dir(dir.join("raw")).unwrap();
    for (name, content) in &files {
        std::fs::write(dir.join("raw").join(name), content).unwrap();
    }
    let receipt = json!({
        "record": record, "agent_job_id": 201, "check_job_id": 202, "detect_job_id": 203,
        "raw": {"size": 100, "digest": format!("sha256:{}", "6".repeat(64))},
        "files": files
            .iter()
            .map(|(name, content)| (name.to_string(), json!(sha256(content.as_bytes()))))
            .collect::<serde_json::Map<_, _>>()
    });
    std::fs::write(dir.join("receipt.json"), receipt.to_string()).unwrap();
    let pipeline = record["caller_pipeline_id"].to_string();
    let run = |script: &str| {
        gitlab_caller("sh", dir, &pipeline)
            .args(["-eu", "-c", script])
            .env("AJ", &aj)
            .env("TARGET", target)
            .env("BASE", base)
            .output()
            .unwrap()
    };

    std::fs::write(aj.join("bounds.toml"), bounds).unwrap();
    let output = run(&format!("{}{}", group("policy"), group("check")));
    status(&output, 0);
    let policy: Value =
        serde_json::from_slice(&std::fs::read(aj.join("policy.json")).unwrap()).unwrap();
    assert_eq!(policy["max_outputs"], 1, "{policy}");
    assert_eq!(policy["safe_outputs"]["create_pull_request"]["draft"], true);
    let report: Value =
        serde_json::from_slice(&std::fs::read(dir.join("checked/report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        std::fs::read_to_string(dir.join("checked").join(&patch_name)).unwrap(),
        patch
    );

    // With the guide's output flags, which alone decide this refusal.
    const OUTPUT_FLAGS: [&str; 2] = ["--outputs", "--max-outputs"];
    let words = |command: &str| -> Vec<String> {
        command
            .lines()
            .filter(|line| !line.starts_with('#'))
            .flat_map(|line| line.trim_end_matches('\\').split_whitespace())
            .map(str::to_owned)
            .collect()
    };
    // Where the value of flag NAME is in WORDS.
    let value = |words: &[String], name: &str| -> usize {
        let at = words.iter().position(|word| word == name);
        at.unwrap_or_else(|| panic!("no {name} in {words:?}")) + 1
    };
    let guide_policy = words(guide_policy);
    let mut policy = words(&group("policy"));
    for name in OUTPUT_FLAGS {
        let at = value(&policy, name);
        policy[at] = guide_policy[value(&guide_policy, name)].clone();
    }
    std::fs::write(aj.join("bounds.toml"), comment_only).unwrap();
    let output = run(&policy.join(" "));
    status(&output, 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("one draft-only GitLab implement target"),
        "{stderr}"
    );
}
