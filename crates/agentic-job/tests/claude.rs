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
//! It also checks that Bash gives the model its foreground command's
//! real result before the turn can end (#5719).
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agentic_job::config::Config;
use agentic_job::run::{agent, inference::Endpoint};
use agentic_job::sandbox::setup::SELF_COPY;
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
const WAIT: Duration = Duration::from_secs(25);
const GATE_OBSERVATION: Duration = Duration::from_millis(750);
// Allow escalation, but fail well before the gate's failsafe can stop the script.
const TIMEOUT_CLEANUP_GRACE: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const BASH_TASK: &str = "Run the scripted Bash check for transcript marker bash-gate-fixture.";
const STARTED: &str = "check-started";
const RELEASE: &str = "release-check";
const FINISHED: &str = "check-finished";
const EXIT_CODE: i32 = 47;
const BACKGROUND: &str = "toolu_background";
const FOREGROUND: &str = "toolu_foreground";
const TIMED: &str = "toolu_timeout";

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

/// `agentic-job run` of Claude Code in a private mount namespace, against
/// the stub at URL; with GOAL, `[session] goal` and a run that requires a
/// hand-back, its managed Stop hook run by this build of the full CLI.
fn run_claude(
    root: &Path,
    package: &Path,
    home: &Path,
    url: &str,
    task: &str,
    listen: bool,
    goal: bool,
) {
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
    let mut config = format!(
        "[agent]\nname = 'claude'\nconfig-repo = {repo_url:?}\nconfig-path = 'native'\nrequire-model = true\n\
         [host]\nenv = {{ PATH = {path:?} }}\n[limits]\ntimeout-minutes = 2\nuncapped = true\n\
         [egress]\nproxy = false\n[inference]\nurl = {url:?}\nanthropic-url = {url:?}\nregister = 'token-file'\ntoken-file = {token:?}\n\
         [session]\ngoal = {goal}\n"
    );
    let socket = listen.then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    if let Some(socket) = &socket {
        config += &format!(
            "listen = true\nbind = {:?}\nidle-minutes = 1\n",
            socket.local_addr().unwrap().to_string()
        );
    }
    let endpoint = Endpoint::from_config(&Config::parse(&config).unwrap().inference)
        .unwrap()
        .unwrap();
    let (managed, settings) = agent::managed_settings(
        agent::Kind::Claude,
        Some(&endpoint),
        !listen,
        goal && !listen,
    )
    .unwrap();
    let outputs = if goal {
        json!({"noop": {"max": 1}})
    } else {
        json!({})
    };
    for (name, contents) in [
        ("config.toml", config),
        ("meta.json", json!({"run_id": "1"}).to_string()),
        (
            "policy.json",
            json!({"repo": "example-org/repo", "clone_url": repo_url,
            "base": "main", "kind": "analysis", "safe_outputs": outputs, "max_outputs": 1})
            .to_string(),
        ),
        ("task.txt", task.into()),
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
    if listen {
        sandbox.env(
            session::bridge::ATTACH_TOKEN_VAR,
            "test-attach-secret-for-localhost-only",
        );
    }
    let modules = package.ancestors().nth(2).unwrap().to_str().unwrap();
    for (from, to) in [
        ("/usr/lib", "/usr/lib"),
        ("/usr/lib64", "/usr/lib64"),
        ("/usr/bin", "/host-bin"),
        ("/etc/passwd", "/etc/passwd"),
        (node, "/usr/bin/node"),
        (env!("CARGO_BIN_EXE_agentic-job"), "/agentic-job"),
        // Where the managed Stop hook finds the full CLI.
        (env!("CARGO_BIN_EXE_agentic-job"), SELF_COPY),
        (modules, modules),
        (
            root.join("managed-settings.json").to_str().unwrap(),
            managed,
        ),
    ] {
        sandbox.args(["--ro-bind", from, to]);
    }
    drop(socket);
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

/// The pinned package's directory, which AGENTIC_JOB_TEST_CLAUDE_ACP
/// names; none to skip the test.
fn pinned_package() -> Option<PathBuf> {
    let Ok(package) = std::env::var("AGENTIC_JOB_TEST_CLAUDE_ACP") else {
        eprintln!(
            "skipped: set AGENTIC_JOB_TEST_CLAUDE_ACP to the pinned {PACKAGE} package's directory"
        );
        return None;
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
    Some(package)
}

#[test]
fn pinned_claude_acp_offers_file_tools() {
    let Some(package) = pinned_package() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let home = root.join("home");
    let work = home.join("work/repo");
    let target = work.join("result.txt");
    let first = Arc::new(Mutex::new(None));
    let server = Provider::start({
        let (first, target) = (first.clone(), target.clone());
        move |body| {
            let mut first = first.lock().unwrap();
            if tool(&body, "Write").is_some() && first.is_none() {
                *first = Some(body);
                Some(ToolUse {
                    name: "Write",
                    id: "toolu_write",
                    input: json!({"file_path": target, "content": "adapter control\n"}),
                })
            } else {
                None
            }
        }
    });
    run_claude(
        root,
        &package,
        &home,
        &server.url,
        "Write the requested file and stop.",
        false,
        false,
    );
    let first = first.lock().unwrap().take().expect("request with tools");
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

#[test]
fn pinned_claude_acp_waits_for_foreground_bash() {
    bash_transcript(false);
}

/// With `[session] goal`, Claude Code's managed Stop hook sends a model
/// that stops before handing back back to work, once, with the problems
/// `handback check` found; one that stops with a valid hand-back stops,
/// and neither run needs the session's reminder.
#[test]
fn pinned_claude_acp_runs_the_stop_hook() {
    let Some(package) = pinned_package() else {
        return;
    };
    for stop_first in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let home = root.join("home");
        let script = Script::new(
            stop_first,
            [
                (
                    home.join("out/outcome.json"),
                    "{\"summary\": \"Nothing to do.\", \"tests\": [], \"stopped_early\": null}\n",
                ),
                (
                    home.join("out/safe-outputs.jsonl"),
                    "{\"type\": \"noop\", \"message\": \"Nothing to do.\"}\n",
                ),
            ],
        );
        let script = Arc::new(Mutex::new(script));
        let server = Provider::start({
            let script = script.clone();
            move |body| {
                tool(&body, "Write")?;
                script.lock().unwrap().next(body)
            }
        });
        run_claude(
            root,
            &package,
            &home,
            &server.url,
            "Write the requested file and stop.\n",
            false,
            true,
        );
        let script = script.lock().unwrap();
        let log = transcript(root, session::ACP_LOG).unwrap_or_default();
        assert_eq!(
            script.sent_back, stop_first,
            "stop_first={stop_first}\n{log}"
        );
        assert!(script.writes.is_empty(), "stop_first={stop_first}");
        // No reminder, nor any other turn, after the model's last stop.
        assert_eq!(script.after_end, 0, "stop_first={stop_first}\n{log}");
    }
}

/// What Claude Code tells the model when the Stop hook sends it back:
/// words of the hook's own.
const SENT_BACK: &str = "found the problems above";

/// What the stub's model does, request by request.
struct Script {
    /// Whether it ends its first turn before writing anything.
    stop_first: bool,
    /// The files it writes, one a request, in order.
    writes: std::collections::VecDeque<(PathBuf, String)>,
    /// Whether a request has offered Write yet.
    started: bool,
    /// Whether a request carried the Stop hook's problems.
    sent_back: bool,
    /// Whether it ended its turn with nothing left to write.
    ended: bool,
    /// The requests with tools after that.
    after_end: usize,
}

impl Script {
    fn new<'a>(stop_first: bool, writes: impl IntoIterator<Item = (PathBuf, &'a str)>) -> Self {
        Self {
            stop_first,
            writes: writes
                .into_iter()
                .map(|(path, content)| (path, content.to_owned()))
                .collect(),
            started: false,
            sent_back: false,
            ended: false,
            after_end: 0,
        }
    }

    /// Answer a request offering Write with the next write or end the turn.
    fn next(&mut self, body: Value) -> Option<ToolUse> {
        if !self.started {
            self.started = true;
            if self.stop_first {
                return None;
            }
        }
        self.sent_back |= body["messages"].to_string().contains(SENT_BACK);
        if let Some((path, content)) = self.writes.pop_front() {
            return Some(ToolUse {
                name: "Write",
                id: if self.writes.is_empty() {
                    "toolu_stub2"
                } else {
                    "toolu_stub1"
                },
                input: json!({"file_path": path, "content": content}),
            });
        }
        self.after_end += usize::from(self.ended);
        self.ended = true;
        None
    }
}

#[test]
fn pinned_claude_acp_keeps_background_bash_when_listening() {
    bash_transcript(true);
}

type ModelRequest = (Value, SyncSender<Option<ToolUse>>, SystemTime);

fn next_request(requests: &Receiver<ModelRequest>) -> ModelRequest {
    requests.recv_timeout(WAIT).expect("next model request")
}

fn result<'a>(body: &'a Value, id: &str) -> &'a Value {
    conversation_blocks(body)
        .find(|block| block["type"] == "tool_result" && block["tool_use_id"] == id)
        .unwrap_or_else(|| panic!("model did not receive a result for {id}"))
}

fn bash(answer: SyncSender<Option<ToolUse>>, id: &'static str, input: Value) {
    answer
        .send(Some(ToolUse {
            name: "Bash",
            id,
            input,
        }))
        .unwrap();
}

/// A failsafe keeps the fixture bounded even if the test never opens the gate.
fn gated_check(prefix: &str) -> String {
    let started = if prefix.is_empty() {
        format!(": > {STARTED}")
    } else {
        // Exercise escalation: the model can get a timeout result before
        // the SIGKILL that follows an ignored SIGTERM. Read the group from
        // /proc/self/stat (after the command name: state, ppid, pgid).
        format!(
            "trap '' TERM; stat=$(< /proc/self/stat); read -r _ _ pgid _ <<< \"${{stat##*) }}\"; \
             printf '%s\\n' \"$pgid\" > {prefix}{STARTED}"
        )
    };
    format!(
        "{started}; for i in $(seq 300); do \
         if test -f {prefix}{RELEASE}; then : > {prefix}{FINISHED}; exit {EXIT_CODE}; fi; \
         sleep 0.1; done; exit 99"
    )
}

async fn group_has_live_members(pgid: &str, until: tokio::time::Instant) -> bool {
    // The fixture runs as this host user. Let ps skip other users' processes
    // when procfs restricts access, rather than requiring every stat file.
    let mut command = tokio::process::Command::new("ps");
    command
        .env_clear()
        .args(["-e", "-o", "pgid=,state="])
        .kill_on_drop(true);
    let processes = tokio::time::timeout_at(until, command.output())
        .await
        .expect("process group probe exceeded timeout cleanup grace")
        .expect("could not run ps");
    assert!(
        processes.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&processes.stderr)
    );
    std::str::from_utf8(&processes.stdout)
        .unwrap()
        .lines()
        .any(|line| {
            let mut fields = line.split_ascii_whitespace();
            let group = fields.next().unwrap();
            let state = fields.next().unwrap();
            // An unreaped zombie still belongs to its group but cannot run.
            group == pgid && !matches!(state, "Z" | "X")
        })
}

#[tokio::main(flavor = "current_thread")]
async fn wait_for_group_exit(pgid: i32) {
    let pgid = pgid.to_string();
    let until = tokio::time::Instant::now() + TIMEOUT_CLEANUP_GRACE;
    loop {
        // An empty walk may have missed a final `sleep` forked just before
        // the shell died. Once the shell is gone, its children cannot fork.
        let stopped = !group_has_live_members(&pgid, until).await
            && !group_has_live_members(&pgid, until).await;
        assert!(
            tokio::time::Instant::now() < until,
            "timed-out check kept running (process group {pgid})"
        );
        if stopped {
            return;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn wait_for(path: &Path) {
    let until = Instant::now() + WAIT;
    while !path.exists() {
        assert!(Instant::now() < until, "{} never appeared", path.display());
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn conversation_blocks(body: &Value) -> impl Iterator<Item = &Value> {
    body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|message| message["content"].as_array())
        .flatten()
}

fn bash_transcript(listen: bool) {
    let Some(package) = pinned_package() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let home = root.join("home");
    let work = home.join("work/repo");
    let (send, requests) = mpsc::channel();
    let server = Provider::start(move |body| {
        let received_at = SystemTime::now();
        let (answer, reply) = mpsc::sync_channel(1);
        // A continuation with missing tools or a missing result must still
        // reach the gate assertion. Match the task, not the offered tools.
        let tool_loop = body["messages"].as_array().is_some_and(|messages| {
            messages.iter().any(|message| {
                message["role"] == "user"
                    && (message["content"]
                        .as_str()
                        .is_some_and(|text| text.contains(BASH_TASK))
                        || message["content"].as_array().is_some_and(|blocks| {
                            blocks.iter().any(|block| {
                                block["type"] == "text"
                                    && block["text"]
                                        .as_str()
                                        .is_some_and(|text| text.contains(BASH_TASK))
                            })
                        }))
            })
        });
        if tool_loop && send.send((body, answer, received_at)).is_ok() {
            reply.recv_timeout(WAIT).unwrap_or(None)
        } else {
            None
        }
    });
    std::thread::scope(|scope| {
        let run = scope
            .spawn(|| run_claude(root, &package, &home, &server.url, BASH_TASK, listen, false));
        let (first, mut answer, _) = next_request(&requests);
        let background =
            &tool(&first, "Bash").unwrap()["input_schema"]["properties"]["run_in_background"];
        let release = || {
            let now = SystemTime::now();
            std::fs::write(work.join(RELEASE), "").unwrap();
            now
        };
        let mut released_at = None;
        if listen {
            assert!(
                background.is_object(),
                "listening Bash lost its background option"
            );
            bash(
                answer,
                BACKGROUND,
                json!({
                    "command": gated_check(""), "description": "Run gated background check", "run_in_background": true,
                }),
            );
            wait_for(&work.join(STARTED));
            let (next, answer, _) = next_request(&requests);
            let output = result(&next, BACKGROUND);
            assert!(
                output["content"]
                    .to_string()
                    .contains("running in background"),
                "{output}"
            );
            assert!(!work.join(FINISHED).exists());
            release();
            wait_for(&work.join(FINISHED));
            answer.send(None).unwrap();
        } else {
            if background.is_object() {
                bash(
                    answer,
                    BACKGROUND,
                    json!({
                        "command": "touch background-ran", "description": "Try background check", "run_in_background": true,
                    }),
                );
                let (next, reply, _) = next_request(&requests);
                let output = result(&next, BACKGROUND);
                assert_eq!(output["is_error"], true, "{output}");
                assert!(!work.join("background-ran").exists());
                answer = reply;
            }
            bash(
                answer,
                FOREGROUND,
                json!({
                    "command": gated_check(""), "description": "Run gated foreground check",
                }),
            );
            wait_for(&work.join(STARTED));
            assert!(
                matches!(
                    requests.recv_timeout(GATE_OBSERVATION),
                    Err(RecvTimeoutError::Timeout)
                ),
                "the model was called while the gate was closed"
            );
            let released = release();
            released_at = Some(released);
            let (next, answer, received_at) = next_request(&requests);
            assert!(received_at >= released, "early model request");
            let output = result(&next, FOREGROUND);
            assert!(work.join(FINISHED).exists());
            assert_eq!(output["is_error"], true, "{output}");
            assert!(
                output["content"]
                    .to_string()
                    .contains(&format!("Exit code {EXIT_CODE}")),
                "{output}"
            );

            let prefix = "timeout-";
            bash(
                answer,
                TIMED,
                json!({
                    "command": gated_check(prefix),
                    "description": "Run gated check without releasing it", "timeout": 1000,
                }),
            );
            let (next, answer, _) = next_request(&requests);
            let output = result(&next, TIMED);
            let pgid: i32 = std::fs::read_to_string(work.join(format!("{prefix}{STARTED}")))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(pgid > 0, "invalid process group {pgid}");
            assert_eq!(output["is_error"], true, "{output}");
            assert!(
                output["content"]
                    .to_string()
                    .to_lowercase()
                    .contains("timed out"),
                "{output}"
            );
            // Keep the gate closed until timeout cleanup stops the group, and
            // keep the turn open so run teardown cannot do that cleanup for it.
            wait_for_group_exit(pgid);
            assert!(
                !work.join(format!("{prefix}{FINISHED}")).exists(),
                "timed-out check kept running"
            );
            answer.send(None).unwrap();
        }
        run.join().unwrap();
        if let Some(released_at) = released_at {
            assert_acp_result_after_release(root, released_at);
        }
    });
}

fn assert_acp_result_after_release(root: &Path, released_at: SystemTime) {
    let released_at = released_at
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let acp = transcript(root, session::ACP_LOG).unwrap();
    let results: Vec<_> = acp
        .lines()
        .map(|line| serde_json::from_str::<Record>(line).unwrap())
        .filter(|record| {
            record.msg.as_ref().is_some_and(|msg| {
                let update = &msg["params"]["update"];
                update["toolCallId"] == FOREGROUND
                    && (matches!(update["status"].as_str(), Some("completed" | "failed"))
                        || !update["rawOutput"].is_null())
            })
        })
        .collect();
    assert!(!results.is_empty(), "missing ACP Bash result");
    assert!(
        results.iter().all(|record| record.ts >= released_at),
        "early ACP Bash result: {results:?}"
    );
}

struct Provider {
    url: String,
    stop: Arc<AtomicBool>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Provider {
    fn start(reply: impl Fn(Value) -> Option<ToolUse> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let server = std::thread::spawn({
            let (reply, stop) = (Arc::new(reply), stop.clone());
            move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let reply = reply.clone();
                            std::thread::spawn(move || serve(stream, &*reply));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            }
        });
        Self {
            url,
            stop,
            server: Some(server),
        }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.server.take().unwrap().join().unwrap();
    }
}

fn tool<'a>(body: &'a Value, name: &str) -> Option<&'a Value> {
    body["tools"]
        .as_array()?
        .iter()
        .find(|tool| tool["name"] == name)
}

struct ToolUse {
    name: &'static str,
    id: &'static str,
    input: Value,
}

fn serve(mut stream: TcpStream, reply: impl Fn(Value) -> Option<ToolUse>) {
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
        ("text/event-stream", message(reply(body)))
    } else {
        let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(response.as_bytes());
        return;
    };
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    );
}

/// A streamed Messages reply: invoke one tool or end the turn.
fn message(block: Option<ToolUse>) -> String {
    let event = |name: &str, data: Value| format!("event: {name}\ndata: {data}\n\n");
    let mut out = event(
        "message_start",
        json!({"type": "message_start", "message": {"id": "msg_stub", "type": "message",
                "role": "assistant", "model": "stub", "content": [], "stop_reason": null,
                "stop_sequence": null, "usage": {"input_tokens": 1, "output_tokens": 1}}}),
    );
    let stop_reason = match &block {
        Some(ToolUse { name, id, input }) => {
            out += &event(
                "content_block_start",
                json!({"type": "content_block_start", "index": 0, "content_block":
                        {"type": "tool_use", "id": id, "name": name, "input": {}}}),
            );
            out += &event(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "input_json_delta", "partial_json": input.to_string()}}),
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
