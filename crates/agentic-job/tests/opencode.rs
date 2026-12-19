//! Opt-in, credentialless adapter evidence: the real pinned opencode,
//! driven by `agentic-job run` without a listening session against a
//! loopback stub of the Responses API. No forge writes or model key.
//!
//! Such a run ends with the agent's turn, so the model must read how
//! each command ended within it (#5719). opencode 2.6.4 would move a
//! command still running at its timeout to the background, and run one
//! there that asked for it; the run's plugin keeps the first in the
//! foreground and refuses the second (`run/opencode-foreground.js`). A
//! 1-second timeout stands in for the 2-minute default: the same timer
//! moves either. A command that outlives the run's foreground limit, a
//! minute here, is stopped there and says so. 1.x, which the workflow
//! installs for a run without a request cap, must start as quickly with
//! the same configuration.
//!
//! Neither reaches npm's registry: a plugin opencode loads can make it
//! install a package first.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

/// Not a key: the stub takes anything.
const STUB_KEY: &str = "test-key-not-secret";
/// The largest request body the stub reads.
const MAX_BODY: usize = 8 << 20;

/// Where nothing listens: the agent's proxy, so that npm's registry is
/// out of its reach.
const DEAD_PROXY: &str = "http://127.0.0.1:1";

/// The run's `limits.foreground-minutes`.
const FOREGROUND_MINUTES: u64 = 1;

/// What the model asks for, one call a turn, the exit status each command
/// must hand back, and what its result must say: one that outlives its
/// timeout; one that asks for the background, is refused and never
/// creates MARKER; and one that outlives the foreground limit, which
/// coreutils' timeout ends, with a kill since it ignores SIGTERM.
fn calls(marker: &Path) -> [Call; 3] {
    let touch = format!("touch {}; exit 9", marker.display());
    [
        (
            json!({"command": "sleep 3; exit 7", "timeout": 1000}),
            Some(7),
            None,
        ),
        (
            json!({"command": touch, "background": true}),
            None,
            Some("Background commands are off"),
        ),
        (
            json!({"command": format!("trap '' TERM; exec sleep {}", FOREGROUND_MINUTES * 60 + 60)}),
            Some(137),
            Some("stopped this command at the run's foreground limit of 1 minute"),
        ),
    ]
}

/// A call's arguments, the exit status it must hand back, and text its
/// result must hold.
type Call = (Value, Option<i32>, Option<&'static str>);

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

fn run_opencode(root: &Path, prefix: &Path, home: &Path, url: &str) -> Output {
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "Fixture.\n").unwrap();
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
    let repo_url = format!("file://{}", repo.display());
    let path = format!("{}:/usr/bin:/host-bin:/bin", prefix.join("bin").display());
    let token = root.join("token");
    let token = token.to_str().unwrap();
    let config = format!(
        "[agent]\nname = 'opencode'\nmodel = 'stub'\n\
         [host]\nenv = {{ PATH = {path:?}, HTTPS_PROXY = {DEAD_PROXY:?}, HTTP_PROXY = {DEAD_PROXY:?}, \
         NO_PROXY = '127.0.0.1' }}\n[limits]\ntimeout-minutes = 3\nforeground-minutes = {FOREGROUND_MINUTES}\nuncapped = true\n\
         [egress]\nproxy = false\n[inference]\nurl = {url:?}\nregister = 'token-file'\ntoken-file = {token:?}\n"
    );
    for (name, contents) in [
        ("config.toml", config),
        ("meta.json", json!({"run_id": "1"}).to_string()),
        (
            "policy.json",
            json!({"repo": "example-org/repo", "clone_url": repo_url,
            "base": "main", "kind": "analysis", "safe_outputs": {}, "max_outputs": 1})
            .to_string(),
        ),
        ("task.txt", "Run the commands and stop.\n".into()),
        ("token", STUB_KEY.into()),
    ] {
        std::fs::write(root.join(name), contents).unwrap();
    }
    // As tests/claude.rs: the fixture owns the private filesystem as
    // namespace root, with getent copied in, since run checks its owner.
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
    let prefix = prefix.to_str().unwrap();
    for (from, to) in [
        ("/usr/lib", "/usr/lib"),
        ("/usr/lib64", "/usr/lib64"),
        ("/usr/bin", "/host-bin"),
        ("/etc/passwd", "/etc/passwd"),
        (env!("CARGO_BIN_EXE_agentic-job"), "/agentic-job"),
        (prefix, prefix),
    ] {
        sandbox.args(["--ro-bind", from, to]);
    }
    sandbox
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
            "--symlink",
            "/host-bin/sleep",
            "/usr/bin/sleep",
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
        .unwrap()
}

/// The version policy.yml installs of the package PREFIX names.
fn pinned(prefix: &str) -> String {
    let policy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/policy.yml");
    let policy = std::fs::read_to_string(policy).unwrap();
    let rest = policy.split(prefix).nth(1).unwrap();
    rest.split('\'').next().unwrap().to_owned()
}

/// The opencode that VAR names, if it is set, checked to be the version
/// policy.yml installs of the package PACKAGE names.
fn opencode(var: &str, package: &str) -> Option<String> {
    let Ok(opencode) = std::env::var(var) else {
        eprintln!("skipped: set {var} to the pinned opencode");
        return None;
    };
    let version = checked(Command::new(&opencode).arg("--version"));
    let version = String::from_utf8(version.stdout).unwrap();
    let pinned = pinned(package);
    assert!(
        version.trim().ends_with(&pinned),
        "{version} is not {pinned}"
    );
    Some(opencode)
}

#[test]
fn pinned_opencode_keeps_commands_in_the_foreground() {
    let Some(opencode) = opencode("AGENTIC_JOB_TEST_OPENCODE", "'@opencode/cli@") else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("background-ran");
    let calls = calls(&marker);
    let (output, turns) = session(&opencode, root.path(), &calls);
    let report = || {
        format!(
            "{}\n{}\n{turns:#?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    assert!(output.status.success(), "{}", report());
    // Each call's result reaches the model's next request, final: with
    // the command's exit status, or refused, and never with the shell ID
    // opencode gives a command it moved to the background.
    for (n, (_, exit, says)) in calls.iter().enumerate() {
        let result = turns
            .get(n + 1)
            .and_then(|input| {
                input.as_array()?.iter().find(|item| {
                    item["type"] == "function_call_output" && item["call_id"] == call_id(n)
                })
            })
            .unwrap_or_else(|| panic!("no result of call {n}: {}", report()));
        let text = result["output"].to_string();
        assert_eq!(
            text.contains("Exit code:"),
            exit.is_some(),
            "call {n}: {text}"
        );
        if let Some(exit) = exit {
            assert!(text.contains(&format!("Exit code: {exit}")), "{text}");
        }
        if let Some(says) = says {
            assert!(text.contains(says), "call {n}: {text}");
        }
        assert!(!text.contains("shell ID"), "{text}");
    }
    assert!(!marker.exists(), "the refused command ran");
}

/// The configuration that keeps 2.x in the foreground leaves the 1.x pin
/// as it was: it starts and ends its turn without npm's registry.
#[test]
fn pinned_opencode_1_starts_with_the_same_configuration() {
    let Some(opencode) = opencode("AGENTIC_JOB_TEST_OPENCODE_1", "'opencode-ai@") else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let (output, turns) = session(&opencode, root.path(), &[]);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // 1.x names its shell tool `bash`, which the stub does not call.
    assert!(turns.is_empty(), "{turns:#?}");
}

/// A run of OPENCODE in ROOT whose model makes CALLS: its output, and the
/// input of each of the model's turns.
fn session(opencode: &str, root: &Path, calls: &[Call]) -> (Output, Vec<Value>) {
    // pinned-agents installs PREFIX/bin/opencode, a link into PREFIX.
    let prefix = Path::new(opencode).parent().unwrap().parent().unwrap();
    let prefix = std::fs::canonicalize(prefix).unwrap();
    let home = root.join("home");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let stub = Arc::new(Stub {
        calls: calls.iter().map(|(input, ..)| input.to_string()).collect(),
        turns: Mutex::default(),
    });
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

    let output = run_opencode(root, &prefix, &home, &url);
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    let turns = stub.turns.lock().unwrap().clone();
    (output, turns)
}

fn call_id(n: usize) -> String {
    format!("call_{n}")
}

/// A stub of the Responses API: each request that offers the shell tool
/// is a turn of the model's, whose input it keeps; the first turns make
/// the calls, one each, and the rest end with text, as does every other
/// request (opencode names the session with one).
struct Stub {
    /// Each call's arguments, as JSON text.
    calls: Vec<String>,
    turns: Mutex<Vec<Value>>,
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
        if !path.ends_with("/responses") {
            let response =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
            return;
        }
        let response = self.reply(serde_json::from_slice(&body).unwrap());
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        );
    }

    /// The streamed reply to a Responses request BODY.
    fn reply(&self, body: Value) -> String {
        let offers_shell = body["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == "shell"));
        let call = offers_shell
            .then(|| {
                let mut turns = self.turns.lock().unwrap();
                turns.push(body["input"].clone());
                let n = turns.len() - 1;
                self.calls.get(n).map(|arguments| (n, arguments.clone()))
            })
            .flatten();
        let event = |data: Value| {
            format!(
                "event: {}\ndata: {data}\n\n",
                data["type"].as_str().unwrap()
            )
        };
        let response = json!({"id": "resp_stub", "created_at": 0, "model": "stub"});
        let mut out = event(json!({"type": "response.created", "response": response}));
        let item = match call {
            Some((n, arguments)) => {
                let item = json!({"type": "function_call", "id": format!("fc_{n}"),
                    "call_id": call_id(n), "name": "shell", "arguments": ""});
                out += &event(
                    json!({"type": "response.output_item.added", "output_index": 0, "item": item}),
                );
                out += &event(json!({"type": "response.function_call_arguments.delta",
                    "item_id": item["id"], "output_index": 0, "delta": arguments}));
                let mut done = item;
                done["arguments"] = json!(arguments);
                done["status"] = json!("completed");
                done
            }
            None => {
                let item = json!({"type": "message", "id": "msg_stub", "role": "assistant", "content": []});
                out += &event(
                    json!({"type": "response.output_item.added", "output_index": 0, "item": item}),
                );
                out += &event(
                    json!({"type": "response.output_text.delta", "item_id": "msg_stub",
                    "output_index": 0, "content_index": 0, "delta": "Done."}),
                );
                let mut done = item;
                done["status"] = json!("completed");
                done["content"] =
                    json!([{"type": "output_text", "text": "Done.", "annotations": []}]);
                done
            }
        };
        out +=
            &event(json!({"type": "response.output_item.done", "output_index": 0, "item": item}));
        let mut completed = response;
        completed["usage"] = json!({"input_tokens": 1, "output_tokens": 1,
            "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}});
        out + &event(json!({"type": "response.completed", "response": completed}))
    }
}
