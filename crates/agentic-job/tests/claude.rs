//! Opt-in, credentialless adapter evidence on a hosted runner: the real
//! pinned Claude Code ACP adapter, driven by `agentic-job run` against a
//! loopback stub of the Messages API. No forge writes or model key.
//!
//! It holds the agent to its native file tools (#853): a run whose agent
//! edited every file with `python3` heredocs raised the question whether
//! the session, which advertises no ACP `fs` capability, leaves Claude
//! Code without Read, Edit and Write. It does not; this keeps it so, and
//! keeps the session's working directory the one the run gives, where
//! Claude Code edits without asking.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentic_job::config::Config;
use agentic_job::run::{agent, inference::Endpoint};
use agentic_job::session::digest::Digest;
use agentic_job::session::{self, Record};
use serde_json::{Value, json};

const PACKAGE: &str = "@agentclientprotocol/claude-agent-acp";
/// Not a key: the stub takes anything.
const STUB_KEY: &str = "test-key-not-secret";
/// The largest request body the stub reads.
const MAX_BODY: usize = 8 << 20;
/// Claude Code's own file tools, which it must offer the model.
const FILE_TOOLS: &[&str] = &["Read", "Edit", "Write"];
const MODEL: &str = "claude-haiku-4-5-20251001";

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run_claude(root: &Path, package: &Path, home: &Path, url: &str) {
    let repo = root.join("repo");
    std::fs::create_dir_all(repo.join("native/.claude")).unwrap();
    std::fs::write(repo.join("native/CLAUDE.md"), "Keep the result short.\n").unwrap();
    std::fs::write(repo.join("native/.claude/settings.json"), json!({
        "model": MODEL,
        "env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:1", "ANTHROPIC_DEFAULT_HAIKU_MODEL": "not-imported"},
        "permissions": {"deny": ["Write"]},
    }).to_string()).unwrap();
    let git = |args: &[&str]| checked(Command::new("git").current_dir(&repo).args(args));
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "Fixture",
    ]);

    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    symlink(package.join("dist/index.js"), bin.join("claude-entry")).unwrap();
    let adapter = bin.join("claude-agent-acp");
    std::fs::write(
        &adapter,
        "#!/bin/sh\nexec node \"$(dirname \"$0\")/claude-entry\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o755)).unwrap();
    let repo_url = format!("file://{}", repo.display());
    let path = format!("{}:/usr/bin:/host-bin:/bin", bin.display());
    let token = root.join("token");
    let token = token.to_str().unwrap();
    let config = format!(
        "[agent]\nname = 'claude'\nconfig-repo = {repo_url:?}\nconfig-path = 'native'\nrequire-model = true\n\
         [host]\nenv = {{ PATH = {path:?} }}\n[limits]\ntimeout-minutes = 2\nuncapped = true\n\
         [egress]\nproxy = false\n[inference]\nurl = {url:?}\nanthropic-url = {url:?}\nregister = 'token-file'\ntoken-file = {token:?}\n"
    );
    let endpoint = Endpoint::from_config(&Config::parse(&config).unwrap().inference)
        .unwrap()
        .unwrap();
    let (managed, settings) =
        agent::managed_settings(agent::Kind::Claude, Some(&endpoint), true).unwrap();
    for (name, contents) in [
        ("config.toml", config),
        ("meta.json", json!({"run_id": "1"}).to_string()),
        (
            "policy.json",
            json!({"repo": "example-org/repo", "clone_url": repo_url,
            "base": "main", "kind": "analysis", "safe_outputs": {}, "max_outputs": 1})
            .to_string(),
        ),
        ("task.txt", "Write the requested file and stop.\n".into()),
        ("token", STUB_KEY.into()),
        ("managed-settings.json", settings),
    ] {
        std::fs::write(root.join(name), contents).unwrap();
    }
    // The fixture owns the private filesystem as namespace root, not host
    // root. Copy getent into that filesystem: run checks its ownership.
    let node = checked(Command::new("node").args(["-p", "process.execPath"]));
    let node = std::str::from_utf8(&node.stdout).unwrap().trim();
    let mut sandbox = Command::new("bwrap");
    sandbox
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::from(std::fs::File::open("/usr/bin/getent").unwrap()))
        .args([
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--die-with-parent",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
        ]);
    let modules = package.ancestors().nth(2).unwrap().to_str().unwrap();
    for (from, to) in [
        ("/usr/lib", "/usr/lib"),
        ("/usr/lib64", "/usr/lib64"),
        ("/usr/bin", "/host-bin"),
        ("/etc/passwd", "/etc/passwd"),
        (node, "/usr/bin/node"),
        (env!("CARGO_BIN_EXE_agentic-job"), "/agentic-job"),
        (modules, modules),
        (
            root.join("managed-settings.json").to_str().unwrap(),
            managed,
        ),
    ] {
        sandbox.args(["--ro-bind", from, to]);
    }
    let output = sandbox
        .args([
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "/host-bin/sh",
            "/usr/bin/sh",
            "--symlink",
            "/host-bin/bash",
            "/usr/bin/bash",
            "--symlink",
            "/host-bin/env",
            "/usr/bin/env",
            "--perms",
            "0755",
            "--file",
            "0",
            "/usr/bin/getent",
            "--bind",
        ])
        .arg(root)
        .arg(root)
        .arg("--chdir")
        .arg(root)
        .args([
            "--",
            "/agentic-job",
            "run",
            "--config",
            "config.toml",
            "--allow-writable-config",
            "--policy",
            "policy.json",
            "--meta",
            "meta.json",
            "--task",
            "task.txt",
            "--out",
            "out",
            "--runner-home",
        ])
        .arg(home)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        transcript(root, session::STDERR_LOG).unwrap_or_default()
    );
}

fn transcript(root: &Path, name: &str) -> std::io::Result<String> {
    let file = std::fs::File::open(root.join("out/transcript.tar.zst"))?;
    let mut archive = tar::Archive::new(zstd::Decoder::new(file)?);
    let mut text = String::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.ends_with(name) {
            entry.read_to_string(&mut text)?;
            break;
        }
    }
    Ok(text)
}

#[test]
fn pinned_claude_acp_offers_file_tools() {
    let Ok(package) = std::env::var("AGENTIC_JOB_TEST_CLAUDE_ACP") else {
        eprintln!(
            "skipped: set AGENTIC_JOB_TEST_CLAUDE_ACP to the pinned {PACKAGE} package's directory"
        );
        return;
    };
    let package = PathBuf::from(package);
    // The version runs install, from the reusable workflow at test time.
    let workflow = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/policy.yml");
    let workflow = std::fs::read_to_string(workflow).unwrap();
    let pinned = workflow
        .split(&format!("{PACKAGE}@"))
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .unwrap();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(package.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["version"], pinned, "{}", package.display());
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let home = root.join("home");
    let work = home.join("work/repo");
    let target = work.join("result.txt");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let stub = Stub {
        target: target.clone(),
        first: Mutex::new(None),
        written: AtomicBool::new(false),
    };
    let stub = Arc::new(stub);
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (stub, stop) = (stub.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let stub = stub.clone();
                        std::thread::spawn(move || stub.serve(stream));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
    };

    run_claude(root, &package, &home, &url);
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();

    let first = stub
        .first
        .lock()
        .unwrap()
        .take()
        .expect("request with tools");
    assert_eq!(first["model"], MODEL);
    let settings: Value =
        serde_json::from_slice(&std::fs::read(home.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(settings, agent::claude_user_settings());
    let offered: Vec<&str> = first["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for tool in FILE_TOOLS {
        assert!(offered.contains(tool), "{tool} is not in {offered:?}");
    }
    // Claude Code tells the model its working directory, in a message of
    // its environment: the session's, where it edits without asking.
    let cwd = format!("Primary working directory: {}", work.display());
    assert!(
        first["messages"].to_string().contains(&cwd),
        "the request does not say {cwd:?}"
    );
    // Write ran as Claude Code's own tool, allowed by the policy, and
    // the transcript records it as an edit.
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "adapter control\n"
    );
    let mut digest = Digest::new();
    for line in transcript(root, session::ACP_LOG).unwrap().lines() {
        let record: Record = serde_json::from_str(line).unwrap();
        if let Some(msg) = &record.msg {
            digest.feed(record.ts, record.dir, msg);
        }
    }
    digest.finish();
    assert!(
        digest.calls.iter().any(|call| call.kind == "edit"),
        "{:?}",
        digest.calls
    );
}

/// A stub of the Messages API: the first request that offers tools is
/// kept and answered with a Write of the target; every other one ends
/// its turn.
struct Stub {
    target: PathBuf,
    first: Mutex<Option<Value>>,
    written: AtomicBool,
}

impl Stub {
    fn serve(&self, mut stream: TcpStream) {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut length = 0;
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
        assert!(length <= MAX_BODY);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let (kind, response) = if path.starts_with("/v1/messages/count_tokens") {
            ("application/json", json!({"input_tokens": 1}).to_string())
        } else if path.starts_with("/v1/messages") {
            let body: Value = serde_json::from_slice(&body).unwrap();
            ("text/event-stream", self.reply(body))
        } else {
            let response =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
            return;
        };
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        );
    }

    /// The streamed reply to a Messages request BODY.
    fn reply(&self, body: Value) -> String {
        let offers_write = body["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == "Write"));
        let block = if offers_write && !self.written.swap(true, Ordering::SeqCst) {
            *self.first.lock().unwrap() = Some(body);
            let input = json!({"file_path": self.target, "content": "adapter control\n"});
            Some(input.to_string())
        } else {
            None
        };
        let event = |name: &str, data: Value| format!("event: {name}\ndata: {data}\n\n");
        let mut out = event(
            "message_start",
            json!({"type": "message_start", "message": {"id": "msg_stub", "type": "message",
                "role": "assistant", "model": "stub", "content": [], "stop_reason": null,
                "stop_sequence": null, "usage": {"input_tokens": 1, "output_tokens": 1}}}),
        );
        let stop_reason = match &block {
            Some(input) => {
                out += &event(
                    "content_block_start",
                    json!({"type": "content_block_start", "index": 0, "content_block":
                        {"type": "tool_use", "id": "toolu_stub", "name": "Write", "input": {}}}),
                );
                out += &event(
                    "content_block_delta",
                    json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "input_json_delta", "partial_json": input}}),
                );
                "tool_use"
            }
            None => {
                out += &event(
                    "content_block_start",
                    json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}),
                );
                out += &event(
                    "content_block_delta",
                    json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "Done."}}),
                );
                "end_turn"
            }
        };
        out += &event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        );
        out += &event(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": stop_reason,
                "stop_sequence": null}, "usage": {"output_tokens": 1}}),
        );
        out + &event("message_stop", json!({"type": "message_stop"}))
    }
}
