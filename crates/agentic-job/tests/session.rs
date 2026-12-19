//! The session against the scripted fake agent (src/bin/fake-agent.rs): a
//! whole session through the permission policy and into its transcript,
//! the limits, the exit states, and protocol behavior the real agents
//! don't readily show. The old tree's `harness/tests/fake_agent.rs`.

// clippy.toml lets test functions unwrap, but not the helpers they share,
// where a panic is just as much the test's failure.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentic_job::exit::Exit;
use agentic_job::session::bridge::{self, Bridge, Listen};
use agentic_job::session::digest::Digest;
use agentic_job::session::steer::Watch;
use agentic_job::session::{self, Clients, Launch, Limits, Options, Policy, Record};
use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{self, Message, WebSocket};

#[path = "fixtures/gitlab_notes.rs"]
mod gitlab_notes;

const FAKE_AGENT: &str = env!("CARGO_BIN_EXE_fake-agent");
/// How often the test stands in for the proxy's count of model requests.
const REQUESTS_POLL: Duration = Duration::from_millis(50);
const MAX_REQUESTS: u64 = 100;
/// The one operator, and the one page, a test's session lets in.
const OPERATOR: &str = "operator@github";
const ORIGIN: &str = "https://review.example.ts.net";
/// What `tailscale serve` passes on for the operator at that page.
const ADMITTED: Headers = &[(bridge::LOGIN_HEADER, OPERATOR), ("Origin", ORIGIN)];
/// The app capability a test's session also lets in, and what serve
/// passes on for a node the tailnet policy grants it.
const CAPABILITY: &str = "example.com/cap/agentic-job-session";
const GRANTED: &str = r#"{"example.com/cap/agentic-job-session":[{}]}"#;

/// Reusing an endpoint must not deliver an old run's input, or its EOF
/// close, to a replacement run, even when the pending prompt was refused.
#[test]
fn connect_refuses_a_replacement_session() {
    for (refused, replay_only) in [(true, false), (false, false), (false, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let accept = || {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                Client {
                    socket: tungstenite::accept(stream).unwrap(),
                    address: String::new(),
                    got: Vec::new(),
                }
            };
            let attach = |client: &mut Client, sid: &str| {
                let init = client.recv().unwrap();
                assert_eq!(init["method"], "initialize");
                client.send(json!({"jsonrpc": "2.0", "id": init["id"], "result": {}}));
                let new = client.recv().unwrap();
                assert_eq!(new["method"], "session/new");
                if replay_only && sid == "original" {
                    // Replay precedes the attach response. Losing that response
                    // must not leave the client's selected session unknown.
                    client.send(json!({"jsonrpc": "2.0", "method": "session/update",
                        "params": {"sessionId": sid,
                            "_meta": {"botHarness": {"cursor": 1}},
                            "update": {"sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": "original replay"}}}}));
                } else {
                    client.send(json!({"jsonrpc": "2.0", "id": new["id"],
                        "result": {"sessionId": sid}}));
                }
            };
            let mut original = accept();
            attach(&mut original, "original");
            if !replay_only {
                let prompt = original.recv().unwrap();
                assert_eq!(prompt["method"], "session/prompt");
                assert_eq!(prompt["params"]["prompt"][0]["text"], "edit the old run");
                if refused {
                    original.send(json!({"jsonrpc": "2.0", "id": prompt["id"],
                        "error": {"code": -32600,
                            "message": "a turn is running: cancel it or wait for its answer"}}));
                }
            }
            drop(original);
            let mut replacement = accept();
            attach(&mut replacement, "replacement");
            loop {
                match replacement.socket.read() {
                    Ok(Message::Close(frame)) => {
                        assert_ne!(frame.map(|f| f.code), Some(CloseCode::Normal));
                    }
                    Ok(msg) => panic!("sent to replacement session: {msg:?}"),
                    Err(tungstenite::Error::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        panic!("client did not detach from replacement session");
                    }
                    Err(_) => break,
                }
            }
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .args(["session", "connect", "--json", &endpoint])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"edit the old run\nqueued input\n")
            .unwrap();
        let result = child.wait_with_output().unwrap();
        peer.join().unwrap();
        assert!(!result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("attached to another session"),
            "{result:?}"
        );
    }
}

#[test]
fn connect_checks_transport_before_dialing() {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    let token = "0123456789abcdef".repeat(4);
    std::fs::File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(token.as_bytes())
        .unwrap();
    for mode in ["--json", "--stdio"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_agentic-job"))
            .args(["session", "connect", mode, "--token-file"])
            .arg(&path)
            .arg(endpoint)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{mode}");
        assert!(result.stdout.is_empty(), "{mode}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("--token-file requires a wss:// endpoint"),
            "{mode}"
        );
        assert!(
            !stderr.contains(&token),
            "unexpected diagnostic text for {mode}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

/// Where the condensed log of a session under test goes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a test asks of one session, beyond the agent's mode.
#[derive(Default)]
struct Setup<'a> {
    /// Whether the registry says the agent takes notices during a turn.
    no_notices: bool,
    /// Whether it says the agent takes `_session/steering`.
    steering: bool,
    /// The run's item, watched for the agent.
    watch: Option<Watch>,
    /// Whether the agent is nudged on the clock.
    nudges: bool,
    /// Whether budget notices are logged and resources sampled.
    sample_resources: bool,
    /// Notified as each budget notice falls due.
    on_notice: Option<Arc<tokio::sync::Notify>>,
    files: &'a [(&'a str, &'a str)],
    timeout_s: u64,
    budget_aic: Option<f64>,
    /// Cap the model requests at `MAX_REQUESTS`, counted in the file
    /// `requests`, which the agent's own script writes.
    count_requests: bool,
    /// Jump past the startup deadline after giving the scripted agent time to start.
    advance_startup_clock: bool,
    /// Replay upstream responses, then advance through one minute of silence.
    rate_responses: Option<&'a [(u16, Option<&'a str>)]>,
    observe_rate_limits: bool,
    /// A counter exists but cannot currently supply a reading; no request cap.
    unavailable_count: bool,
    max_tasks: Option<usize>,
    max_worker_tasks: Option<usize>,
    max_repeats: Option<usize>,
    permissions: Option<&'a str>,
    launch: Launch,
    /// The agent's program, where it isn't the one cargo built.
    agent: Option<String>,
    /// A client on loopback, played by this function on its end of the
    /// connection, and how long the session waits for it.
    client: Option<(Play, Duration)>,
    /// Handshakes that client's thread makes first, each to be refused.
    refused_first: &'static [Headers],
    /// Construct the bridge through the gateway's production bind path.
    gateway: bool,
    wait_for_client: bool,
    /// Standard input for `agentic-job session connect --json`, which
    /// then is the client in place of the one played, through a stand-in
    /// for serve that passes on `GRANTED`; what it prints is what the
    /// client was sent.
    connect: Option<&'static str>,
    /// Drop the CLI's first connection when the later turn starts.
    connect_drop: bool,
    /// Keep the dropped transport open but stop forwarding traffic.
    connect_blackhole: bool,
    /// Session config options set after the model.
    config_options: &'a [(&'a str, &'a str)],
    /// The model the session selects.
    model: Option<&'a str>,
    /// The model it switches to on a lasting overload.
    fallback_model: Option<&'a str>,
    /// The registry's `provider-error` for the agent.
    provider_error: Option<&'a str>,
    /// The file, under the test's directory, whose existence is the
    /// output the run requires; none for a run that requires none.
    output: Option<&'a str>,
    /// Whether the run sets the task as the agent's goal (`Options::goal`).
    goal: bool,
    /// What the session tells the agent after a compaction; none for
    /// nothing.
    restate: Option<&'a str>,
    /// The registry's `stall-timeout` for the agent, in seconds.
    stall_s: Option<u64>,
    /// The registry's `rate-limit-code` for the agent.
    rate_limit_code: Option<i32>,
}

/// What a test's client does on its end of the connection.
type Play = fn(&mut Client);

/// A handshake's headers, as `tailscale serve` would pass them on.
type Headers = &'static [(&'static str, &'static str)];

/// Why a handshake failed.
type Handshake = tungstenite::HandshakeError<tungstenite::ClientHandshake<TcpStream>>;

/// A client's end of the bridge: everything it was sent.
struct Client {
    socket: WebSocket<TcpStream>,
    /// Where the bridge listens.
    address: String,
    got: Vec<Value>,
}

impl Client {
    /// The handshake with the bridge at ADDRESS, with HEADERS.
    // The error's type is tungstenite's.
    #[allow(clippy::result_large_err)]
    fn handshake(address: &str, headers: Headers) -> Result<WebSocket<TcpStream>, Handshake> {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut request = format!("ws://{address}/").into_client_request().unwrap();
        for (name, value) in headers {
            // Bytes, so that a value need not be visible ASCII.
            let value = tungstenite::http::HeaderValue::from_bytes(value.as_bytes()).unwrap();
            request.headers_mut().append(*name, value);
        }
        tungstenite::client(request, stream).map(|(socket, _)| socket)
    }

    /// Connects to the bridge at ADDRESS with HEADERS; the HTTP status of
    /// the refusal otherwise.
    fn connect(address: &str, headers: Headers) -> Result<Self, u16> {
        match Self::handshake(address, headers) {
            Ok(socket) => Ok(Self {
                socket,
                address: address.to_owned(),
                got: Vec::new(),
            }),
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response))) => {
                Err(response.status().as_u16())
            }
            Err(e) => panic!("handshake: {e}"),
        }
    }

    /// Sends MSG; false once the session hung up.
    fn try_send(&mut self, msg: &Value) -> bool {
        self.socket.send(Message::text(msg.to_string())).is_ok()
    }

    fn send(&mut self, msg: Value) {
        assert!(self.try_send(&msg), "the session hung up");
    }

    /// The next message, or `None` once the session hung up.
    fn recv(&mut self) -> Option<Value> {
        loop {
            match self.socket.read() {
                Ok(Message::Text(text)) => {
                    let msg: Value = serde_json::from_str(&text).unwrap();
                    self.got.push(msg.clone());
                    return Some(msg);
                }
                Ok(Message::Close(_)) => return None,
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    panic!("nothing from the session within the read timeout")
                }
                Err(_) => return None,
            }
        }
    }

    /// Waits until the session SID takes a prompt: the task's turn may
    /// still run when the client attaches, and a prompt meanwhile is
    /// refused. A prompt that is no list of content blocks is refused
    /// without reaching the agent, as running or as malformed.
    fn wait_for_the_task(&mut self, sid: &Value) {
        let probe = json!({"sessionId": sid, "prompt": "not blocks"});
        for _ in 0..600 {
            let answer = self.request(u64::MAX, "session/prompt", probe.clone());
            let why = answer["error"]["message"].as_str().unwrap_or_default();
            if why.contains("content blocks") {
                return;
            }
            assert!(why.contains("a turn is running"), "{answer}");
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the task's turn did not end");
    }

    /// Sends a request and waits for its response, taking what comes
    /// before it.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let msg = self.recv().expect("the session hung up");
            if msg["id"] == id && msg["method"].is_null() {
                return msg;
            }
        }
    }

    /// Leaves on purpose, with a normal close, which ends the session;
    /// nothing, once the session hung up.
    fn leave(&mut self) {
        let frame = CloseFrame {
            code: CloseCode::Normal,
            reason: "done".into(),
        };
        let _ = self.socket.close(Some(frame));
        let _ = self.socket.flush();
    }

    /// Drops the connection without a close frame, as a lost network
    /// would, and connects again as the operator, keeping what was got.
    fn drop_and_come_back(&mut self) {
        let _ = self.socket.get_mut().shutdown(std::net::Shutdown::Both);
        // The bridge notices the drop a moment later: until then a
        // connection is closed unanswered, as `session connect` sees too.
        let deadline = Instant::now() + Duration::from_secs(10);
        let socket = loop {
            match Self::handshake(&self.address, ADMITTED) {
                Ok(socket) => break socket,
                Err(e) => {
                    assert!(
                        Instant::now() < deadline,
                        "the bridge did not listen again: {e}"
                    );
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        self.socket = socket;
    }

    /// The cursors of the notifications got so far, in order.
    fn cursors(got: &[Value]) -> Vec<u64> {
        got.iter()
            .filter_map(|m| m["params"]["_meta"][bridge::META_KEY]["cursor"].as_u64())
            .collect()
    }
}

/// A `session/new` that asks for the notifications after CURSOR.
fn attach_since(cursor: Value) -> Value {
    json!({"cwd": "/", "mcpServers": [], "_meta": {bridge::META_KEY: {"since": cursor}}})
}

/// A bridge on a free loopback port, and the thread that, once the
/// session listens, makes the REFUSED handshakes, each of which must be
/// refused, and then plays CLIENT as the operator; the thread returns
/// everything the client was sent.
fn bridge_and_client(
    play: Play,
    idle: Duration,
    refused: &'static [Headers],
    connect: Option<&'static str>,
    connect_drop: bool,
    connect_blackhole: bool,
    gateway: bool,
) -> (Bridge, std::thread::JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let mut bridge = Bridge {
        listen: Listen {
            operators: vec![OPERATOR.to_owned()],
            origins: vec![ORIGIN.to_owned()],
            capability: Some(CAPABILITY.to_owned()),
            bind: None,
            idle,
        },
        listener,
        secret: None,
        redact: Arc::new(|text: &str| text.replace(SECRET, "[REDACTED]")),
    };
    if gateway {
        let table = agentic_job::config::Session {
            listen: true,
            bind: address.clone(),
            ..Default::default()
        };
        let listen = Listen::from_config(&table).unwrap().unwrap();
        let redact = bridge.redact.clone();
        drop(bridge);
        bridge = Bridge::bind(listen, redact).unwrap();
        assert_eq!(bridge.listener.local_addr().unwrap().to_string(), address);
    }
    let thread = std::thread::spawn(move || {
        for headers in refused {
            assert_eq!(
                Client::connect(&address, headers).err(),
                Some(403),
                "{headers:?}"
            );
        }
        if let Some(stdin) = connect {
            return connect_through_serve(&address, stdin, connect_drop, connect_blackhole);
        }
        let headers = if gateway { GATEWAY_ADMITTED } else { ADMITTED };
        let mut client = Client::connect(&address, headers).unwrap();
        play(&mut client);
        client.leave();
        client.got
    });
    (bridge, thread)
}

/// Runs `session connect --json` with STDIN against the bridge at
/// ADDRESS, through a stand-in for `tailscale serve` that adds what serve
/// would for a node granted `CAPABILITY`; what it printed, which must be
/// one JSON message a line.
fn connect_through_serve(
    address: &str,
    stdin: &str,
    drop_turn: bool,
    blackhole: bool,
) -> Vec<Value> {
    use std::io::BufRead;

    let serve = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ws://{}/", serve.local_addr().unwrap());
    let address = address.to_owned();
    std::thread::spawn(move || {
        if drop_turn {
            return reconnecting_serve(serve, &address, blackhole);
        }
        let (client, _) = serve.accept().unwrap();
        let mut from_client = std::io::BufReader::new(client.try_clone().unwrap());
        let mut bridge = TcpStream::connect(address).unwrap();
        // The request's head, with the header before its blank line.
        loop {
            let mut line = String::new();
            from_client.read_line(&mut line).unwrap();
            if line == "\r\n" {
                let header = bridge::CAPABILITIES_HEADER;
                write!(bridge, "{header}: {GRANTED}\r\n\r\n").unwrap();
                break;
            }
            bridge.write_all(line.as_bytes()).unwrap();
        }
        let mut to_client = client;
        let mut from_bridge = bridge.try_clone().unwrap();
        std::thread::spawn(move || std::io::copy(&mut from_bridge, &mut to_client));
        let _ = std::io::copy(&mut from_client, &mut bridge);
        let _ = bridge.shutdown(std::net::Shutdown::Write);
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentic-job"))
        .args(["session", "connect", "--json", &endpoint])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    out.stdout
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

/// A WebSocket-level serve stand-in, so the test drops the transport at
/// an observed turn boundary rather than guessing when a prompt arrived.
fn reconnecting_serve(serve: TcpListener, address: &str, blackhole: bool) {
    use futures::{SinkExt, StreamExt};

    serve.set_nonblocking(true).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let serve = tokio::net::TcpListener::from_std(serve).unwrap();
            let mut held = Vec::new();
            for first in [true, false] {
                let (stream, _) = tokio::time::timeout(Duration::from_secs(90), serve.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut client = tokio_tungstenite::accept_async(stream).await.unwrap();
                let mut request = format!("ws://{address}/").into_client_request().unwrap();
                request
                    .headers_mut()
                    .insert(bridge::CAPABILITIES_HEADER, GRANTED.parse().unwrap());
                let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let (mut upstream, _) = tokio_tungstenite::client_async(request, stream)
                    .await
                    .unwrap();
                loop {
                    tokio::select! {
                        msg = client.next() => {
                            let Some(Ok(msg)) = msg else { break };
                            let closing = msg.is_close();
                            if upstream.send(msg).await.is_err() || closing { break; }
                        }
                        msg = upstream.next() => {
                            let Some(Ok(msg)) = msg else { break };
                            if first && let Message::Text(text) = &msg {
                                let value: Value = serde_json::from_str(text).unwrap();
                                if value["params"]["update"]["content"]["text"] == "Turn started." {
                                    break;
                                }
                            }
                            if client.send(msg).await.is_err() { break; }
                        }
                    }
                }
                if first && blackhole {
                    // Neither FIN/RST nor ping/pong crosses this lost path.
                    // Keep both sockets open until the client reconnects.
                    held.push((client, upstream));
                }
            }
        });
}

struct Run {
    exit: Exit,
    elapsed: Duration,
    /// The condensed log.
    log: String,
    /// What the client was sent.
    client: Vec<Value>,
    /// harness.json
    result: Value,
    /// acp.jsonl
    records: Vec<Value>,
    dir: tempfile::TempDir,
}

impl Run {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The first request of METHOD the agent sent.
    fn request(&self, method: &str) -> &Value {
        self.records
            .iter()
            .find(|r| r["dir"] == "recv" && r["msg"]["method"] == method)
            .unwrap_or_else(|| panic!("the agent sent no {method}"))
    }

    /// The session's response to the agent's request ID.
    fn response_to(&self, id: &Value) -> &Value {
        self.records
            .iter()
            .find(|r| r["dir"] == "send" && &r["msg"]["id"] == id && r["msg"]["method"].is_null())
            .unwrap_or_else(|| panic!("no response to request {id}"))
    }

    /// What the transcript adds up to: what the run's summary is made of.
    fn digest(&self) -> Digest {
        let mut digest = Digest::new();
        for record in &self.records {
            let record: Record = serde_json::from_value(record.clone()).unwrap();
            if let Some(msg) = &record.msg {
                digest.feed(record.ts, record.dir, msg);
            }
        }
        digest
    }

    /// The labels of the budget notices the session sent, in order.
    fn notices(&self) -> Vec<&str> {
        self.records
            .iter()
            .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
            .filter_map(|x| x["msg"]["params"]["_meta"]["botHarness"]["notice"].as_str())
            .collect()
    }

    fn position(&self, pred: impl Fn(&Value) -> bool) -> usize {
        self.records.iter().position(pred).unwrap()
    }
}

/// Keeps the count in FILE current for the session, as `run` does from
/// the inference proxy's.
async fn count_requests(
    file: PathBuf,
    count: watch::Sender<agentic_job::session::budget::RequestCount>,
) {
    loop {
        let read = std::fs::read_to_string(&file)
            .ok()
            .and_then(|text| text.trim().parse().ok());
        // The fake agent creates the file after startup; until then the
        // registered count remains zero, as during a short broker outage.
        if read.is_some() && count.send(read.into()).is_err() {
            return;
        }
        tokio::time::sleep(REQUESTS_POLL).await;
    }
}

/// Runs a session with the fake agent in MODE (its arguments), in a new
/// directory that holds `work/` (the agent's cwd), `out/` and the setup's
/// files. `{dir}` in any of them is that directory.
fn run(mode: &[&str], setup: Setup) -> Run {
    try_run(mode, setup, |_| {}).unwrap_or_else(|e| panic!("the session could not be run: {e:#}"))
}

fn try_run(
    mode: &[&str],
    setup: Setup,
    configure: impl FnOnce(&mut Options),
) -> anyhow::Result<Run> {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path().to_string_lossy().into_owned();
    let path = |name: &str| dir.path().join(name);
    let fill = |text: &str| text.replace("{dir}", &here);
    std::fs::create_dir(path("work")).unwrap();
    for (name, content) in setup.files {
        std::fs::write(path(name), fill(content)).unwrap();
    }
    let program = setup.agent.as_deref().unwrap_or(FAKE_AGENT);
    let command: Vec<String> = std::iter::once(program)
        .chain(mode.iter().copied())
        .map(fill)
        .collect();
    let mut registry = format!(
        "[fake]\ncommand = {}\nnotices = {}\nsteering = {}\n",
        json!(command),
        !setup.no_notices,
        setup.steering
    );
    if let Some(prefix) = setup.provider_error {
        registry.push_str(&format!("provider-error = {}\n", json!(prefix)));
    }
    if let Some(secs) = setup.stall_s {
        registry.push_str(&format!("stall-timeout = {secs}\n"));
    }
    if let Some(code) = setup.rate_limit_code {
        registry.push_str(&format!("rate-limit-code = {code}\n"));
    }
    let log = Captured::default();
    // As in run's registration, accounting starts at a known count.
    let (count, requests) = watch::channel((!setup.unavailable_count).then_some(0).into());
    let (rate_tx, rate_rx) = watch::channel(None);
    let rate_responses = setup.rate_responses.map(|responses| {
        responses
            .iter()
            .map(|(status, delay)| (*status, delay.map(str::to_owned)))
            .collect::<Vec<_>>()
    });
    let (bridge, client) = setup
        .client
        .map(|(client, idle)| {
            bridge_and_client(
                client,
                idle,
                setup.refused_first,
                setup.connect,
                setup.connect_drop,
                setup.connect_blackhole,
                setup.gateway,
            )
        })
        .unzip();
    let mut options = Options {
        name: "fake".to_owned(),
        agent: session::agents::parse(&registry, "fake").unwrap(),
        model: setup.model.map(str::to_owned),
        fallback_model: setup.fallback_model.map(str::to_owned),
        config_options: setup
            .config_options
            .iter()
            .map(|(id, value)| ((*id).to_owned(), (*value).to_owned()))
            .collect(),
        cwd: path("work"),
        prompt: "Do the fake task.\n".to_owned(),
        wait_for_client: setup.wait_for_client,
        out: path("out"),
        permissions: setup.permissions.map_or_else(Policy::allow_all, |text| {
            Policy::parse(&fill(text)).unwrap()
        }),
        limits: Limits {
            timeout_s: setup.timeout_s,
            budget_aic: setup.budget_aic,
            max_requests: setup.count_requests.then_some(MAX_REQUESTS),
            max_tasks: setup.max_tasks,
            max_worker_tasks: setup.max_worker_tasks,
            worker_subagents: if setup.max_worker_tasks.is_some() {
                vec!["worker".into()]
            } else {
                Vec::new()
            },
            max_repeats: setup.max_repeats,
            ..Limits::default()
        },
        requests: (setup.count_requests || setup.unavailable_count).then_some(requests),
        rate_limit: setup.observe_rate_limits.then_some(rate_rx),
        launch: setup.launch,
        clients: Clients::none(),
        bridge,
        log: Box::new(log.clone()),
        output: setup.output.map(|name| {
            let file = path(name);
            Arc::new(move |_: &std::sync::atomic::AtomicBool| {
                (!file.exists()).then(|| "No output was left.".to_owned())
            }) as session::OutputCheck
        }),
        goal: setup.goal,
        restate: setup.restate.map(|text| {
            let text = text.to_owned();
            Arc::new(move |_: &std::sync::atomic::AtomicBool| Some(text.clone()))
                as session::Restate
        }),
        mcp_servers: Vec::new(),
        watch: setup.watch,
        nudges: setup.nudges,
        sample_resources: setup
            .sample_resources
            .then(agentic_job::session::Samples::default),
        on_notice: setup.on_notice.clone(),
    };
    configure(&mut options);
    let mut builder = if setup.advance_startup_clock || rate_responses.is_some() {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    let runtime = builder.enable_all().build().unwrap();
    let start = Instant::now();
    let returned = runtime.block_on(async {
        let rate_clock = rate_responses.map(|responses| {
            let ready = path("work/partial.txt");
            tokio::spawn(async move {
                // Advance only after the real child has entered its turn.
                tokio::time::timeout(Duration::from_secs(10), async {
                    while !ready.exists() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                for (status, delay) in responses {
                    rate_tx.send_replace(session::provider::LongRateLimit::from_response(
                        status,
                        delay.as_deref(),
                    ));
                }
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                // Give a shorter stall watchdog a chance to fire first.
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                tokio::time::advance(Duration::from_secs(30)).await;
                tokio::time::resume();
            })
        });
        let clock = setup.advance_startup_clock.then(|| {
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(301)).await;
                tokio::time::resume();
            })
        });
        let counter = tokio::spawn(count_requests(path("requests"), count));
        let returned = session::run(options).await;
        counter.abort();
        if let Some(clock) = clock {
            clock.abort();
        }
        if let Some(clock) = rate_clock {
            clock.abort();
        }
        returned
    });
    let elapsed = start.elapsed();
    let returned = returned?;
    let read = |name: &str| std::fs::read_to_string(path("out").join(name)).unwrap();
    let result: Value = serde_json::from_str(&read(session::RESULT_FILE)).unwrap();
    assert_eq!(result["result"], returned.result.as_str());
    assert_eq!(result["schema"], session::RESULT_SCHEMA);
    let records = read(session::ACP_LOG)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let client = client.map_or_else(Vec::new, |thread| thread.join().unwrap());
    Ok(Run {
        exit: returned.result.exit(),
        elapsed,
        log,
        client,
        result,
        records,
        dir,
    })
}

#[test]
fn first_request_deadline() {
    for (mode, count_requests, requests, output, advance, expected) in [
        ("slow-init", true, "0", false, true, "no_requests"),
        ("script", true, "0", false, true, "no_requests"),
        ("script", true, "0", true, true, "no_requests"),
        ("script", true, "1", false, true, "success"),
        ("script", false, "0", false, true, "success"),
        ("script", false, "unavailable", false, true, "success"),
        ("script", true, "0", false, false, "success"),
    ] {
        let args = if mode == "script" {
            vec![mode, "{dir}/script.json"]
        } else {
            vec![mode]
        };
        let r = run(
            &args,
            Setup {
                count_requests,
                advance_startup_clock: advance,
                unavailable_count: requests == "unavailable",
                output: output.then_some("handback.json"),
                timeout_s: 900,
                files: &[
                    ("requests", requests),
                    ("script.json", r#"[{"sleep": 1}, {"stop": "end_turn"}]"#),
                    (
                        "handback.json",
                        r#"{"summary": "success", "stopped_early": null}"#,
                    ),
                ],
                ..Setup::default()
            },
        );
        assert_result(&r, if expected == "no_requests" { 4 } else { 0 }, expected);
        if expected == "no_requests" {
            assert!(r.log.contains("agent process state (pid"), "{}", r.log);
            assert!(r.log.contains("last agent stdout:"), "{}", r.log);
            assert!(r.log.contains("last agent stderr:"), "{}", r.log);
            assert!(
                r.result["message"]
                    .as_str()
                    .unwrap()
                    .contains("no model request")
            );
        }
    }
}

/// Why a session with a bridge ended, and the connections it accepted,
/// that dropped and that left, as its result has them.
fn ended(r: &Run) -> (&str, u64, u64, u64) {
    let session = &r.result["session"];
    let count = |key: &str| session["connections"][key].as_u64().unwrap();
    (
        session["end"]
            .as_str()
            .unwrap_or_else(|| panic!("{:#}", r.result)),
        count("accepted"),
        count("dropped"),
        count("left"),
    )
}

/// The connections a session with a bridge refused for REASON.
fn refused(r: &Run, reason: &str) -> u64 {
    r.result["session"]["connections"]["refused"][reason]
        .as_u64()
        .unwrap()
}

/// The exit status a run with this session ends with, and its result.
fn assert_result(r: &Run, status: u8, result: &str) {
    assert_eq!(
        (r.exit.code(), r.result["result"].as_str()),
        (status, Some(result)),
        "{:#}\n{}",
        r.result,
        r.log
    );
}

const SCRIPT_MODE: &[&str] = &["script", "{dir}/script.json"];
const SCRIPT_AND_LATER: &[&str] = &["script", "{dir}/script.json", "{dir}/later.json"];

const SCRIPT: &str = r#"[
  {"say": "Scripted."},
  {"execute": {"title": "Bash", "command": "echo hi > hi.txt"}},
  {"execute": {"title": "Bash", "command": "echo failing >&2; exit 3"}},
  {"execute": {"title": "Bash", "command": "git push origin main"}},
  {"read": {"title": "Read", "path": "{cwd}/hi.txt"}},
  {"write": {"title": "Write", "path": "{cwd}/new.txt", "content": "new\n"}},
  {"write": {"title": "Write", "path": "/elsewhere/x", "content": "x"}},
  {"cost": {"usd": 0.5}},
  {"say": "Done."}
]"#;

const POLICY: &str = r#"default = "allow"

[[rule]]
name = "no-push"
decision = "deny"
kind = ["execute"]
command = '\bgit\b.*\bpush\b'

[[rule]]
name = "writes-in-work-only"
decision = "deny"
kind = ["edit"]
outside = ["{dir}/work"]
"#;

#[test]
fn scripted_session() {
    let r = run(
        SCRIPT_MODE,
        Setup {
            files: &[("script.json", SCRIPT)],
            timeout_s: 60,
            budget_aic: Some(100.0),
            permissions: Some(POLICY),
            config_options: &[("max_tokens", "8192")],
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    let work = r.path("work");
    assert_eq!(
        std::fs::read_to_string(work.join("new.txt")).unwrap(),
        "new\n"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("hi.txt")).unwrap(),
        "hi\n"
    );
    assert!(!Path::new("/elsewhere/x").exists());
    let log: Vec<&str> = r.log.lines().collect();
    assert_eq!(
        &log[1..],
        [
            "» Scripted.",
            "▶ Bash: echo hi > hi.txt (exit 0, 0s)",
            "▶ Bash: echo failing >&2; exit 3 (exit 3, 0s)",
            "⚠ tool error: Bash: failing",
            "⛔ denied Bash: git push origin main (rule no-push)",
            "▶ Bash: git push origin main (error, 0s)",
            "⚠ tool error: Bash: The client refused permission",
            "▶ Read: hi.txt (ok, 0s)",
            "✎ Write new.txt",
            "⛔ denied Write: /elsewhere/x (rule writes-in-work-only)",
            "▶ Write: /elsewhere/x (error, 0s)",
            "⚠ tool error: Write: The client refused permission",
            "» Done.",
            "done: end_turn, 6 tool calls",
        ],
        "{}",
        r.log
    );
    assert!(log[0].starts_with("start: fake-agent "), "{}", log[0]);
    // The session says who it is, and asks for nothing it would have to
    // serve from outside the sandbox.
    let init = r
        .records
        .iter()
        .find(|x| x["dir"] == "send" && x["msg"]["method"] == "initialize")
        .unwrap();
    assert_eq!(init["msg"]["params"]["clientInfo"]["name"], "agentic-job");
    // A session option is set before the prompt, and is not the model.
    let set = |x: &Value| x["dir"] == "send" && x["msg"]["method"] == "session/set_config_option";
    let option = r.records.iter().position(set).unwrap();
    assert_eq!(
        r.records[option]["msg"]["params"],
        json!({"sessionId": "fake-session", "configId": "max_tokens", "value": "8192"})
    );
    let prompt = r
        .records
        .iter()
        .position(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
        .unwrap();
    assert!(option < prompt);
    // What the summary is made of.
    let digest = r.digest();
    assert_eq!(digest.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(digest.model.as_deref(), Some("fake"));
    assert_eq!(digest.cost_usd, Some(0.5));
    assert_eq!(digest.allowed, 4);
    // (calls, of which failed)
    let tally = |name: &str| {
        let calls = digest.calls.iter().filter(|c| c.display_name() == name);
        let errors: Vec<bool> = calls.map(|c| c.error == Some(true)).collect();
        (
            errors.len(),
            errors.iter().filter(|failed| **failed).count(),
        )
    };
    assert_eq!(
        [tally("Bash"), tally("Read"), tally("Write")],
        [(3, 2), (1, 0), (2, 1)]
    );
    let rules: Vec<_> = digest
        .denied
        .iter()
        .map(|d| d.rule.as_deref().unwrap())
        .collect();
    assert_eq!(rules, ["no-push", "writes-in-work-only"]);
    // Every decision is in the transcript with the rule that made it.
    let push = r
        .records
        .iter()
        .filter(|x| x["dir"] == "recv" && x["msg"]["method"] == "session/request_permission")
        .find(|x| x["msg"]["params"]["toolCall"]["rawInput"]["command"] == "git push origin main")
        .unwrap();
    let answer = &r.response_to(&push["msg"]["id"])["msg"]["result"];
    assert_eq!(
        answer["_meta"]["botHarness"],
        json!({"decision": "deny", "rule": "no-push"})
    );
    assert_eq!(
        std::fs::read_to_string(r.path("out/agent-stderr.log")).unwrap(),
        ""
    );
}

/// The session runs only if the agent reports, after selecting it, the
/// model it was asked for (#562).
#[test]
fn selected_model() {
    for (model, refusal) in [
        ("m1", None),
        (
            "ignored",
            Some("the agent runs fake, not the requested model ignored"),
        ),
        (
            "unreported",
            Some("the agent runs an unreported model, not the requested model unreported"),
        ),
    ] {
        let (status, result, prompted) = match refusal {
            None => (0, "success", true),
            Some(_) => (1, "failure", false),
        };
        let r = run(
            &["demo"],
            Setup {
                timeout_s: 60,
                model: Some(model),
                ..Setup::default()
            },
        );
        assert_result(&r, status, result);
        let sent = |method: &str| {
            r.records
                .iter()
                .any(|x| x["dir"] == "send" && x["msg"]["method"] == method)
        };
        assert_eq!(sent("session/prompt"), prompted, "{model}");
        if let Some(refusal) = refusal {
            let message = r.result["message"].as_str().unwrap();
            assert!(message.contains(refusal), "{message}");
        }
    }
}

/// The cost the agent reports goes over the budget: the session stops at
/// once, with no hand-back, and the next tool call asks permission after
/// the session was cancelled.
const OVER_BUDGET: &str = r#"[
  {"cost": {"usd": 0.5}},
  {"execute": {"title": "Bash", "command": "touch after"}},
  {"say": "Not reached."}
]"#;

#[test]
fn reported_cost_over_budget() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", OVER_BUDGET),
                ("later.json", r#"[{"say": "Handed back."}]"#),
            ],
            timeout_s: 60,
            budget_aic: Some(10.0),
            ..Setup::default()
        },
    );
    assert_result(&r, 3, "budget");
    assert!(
        r.log.contains("⚠ over budget: spent 50.0 of 10 AIC"),
        "{}",
        r.log
    );
    assert!(!r.path("work/after").exists());
    assert!(!r.log.contains("Not reached"), "{}", r.log);
    // Spending is not handed back from: the money is gone already.
    assert_eq!(r.notices(), Vec::<&str>::new());
    assert_eq!(r.result["handed_back"], false);
    assert_eq!(
        r.result["message"],
        "over budget: spent 50.0 of 10 AIC; cancelled"
    );
    assert_eq!(r.digest().stop_reason.as_deref(), Some("cancelled"));
    assert!(r.elapsed < Duration::from_secs(30), "took {:?}", r.elapsed);
}

/// The reply that crosses the budget is the turn's last: the agent's
/// answer to the cancel is that its turn had ended, so its work stands
/// and the overrun is only a warning. Not where the output the run
/// requires is missing: opencode answers any cancel with end_turn (#2149),
/// so a limit's cancel so answered then ends the run at the limit.
#[test]
fn reported_cost_over_budget_after_the_turn_ended() {
    const OVER_BUDGET: &str = r#"[{"cost": {"usd": 0.5}}, {"sleep": 20}, {"stop": "end_turn"}]"#;
    const WRITE_THEN_OVER_BUDGET: &str = r#"[
      {"write": {"title": "Write", "path": "{cwd}/done.txt", "content": "done\n"}},
      {"cost": {"usd": 0.5}}, {"sleep": 20}, {"stop": "end_turn"}
    ]"#;
    // A one-second timeout stops the turn before the session asks the
    // agent to hand back, or as it does; either way it ends at the limit.
    const TIMEOUT: &str = r#"[{"sleep": 20}, {"stop": "end_turn"}]"#;
    // (name, script, timeout, budget, output, status, result, the message's start)
    let cases = [
        (
            "no output required",
            OVER_BUDGET,
            60,
            Some(10.0),
            None,
            0,
            "success",
            "over budget: spent 50.0 of 10 AIC; the agent had already ended its turn",
        ),
        (
            "the required output is there",
            WRITE_THEN_OVER_BUDGET,
            60,
            Some(10.0),
            Some("work/done.txt"),
            0,
            "success",
            "over budget: spent 50.0 of 10 AIC; the agent had already ended its turn",
        ),
        (
            "the required output is missing",
            OVER_BUDGET,
            60,
            Some(10.0),
            Some("work/done.txt"),
            3,
            "budget",
            "over budget: spent 50.0 of 10 AIC; cancelled",
        ),
        (
            "the timeout with the required output missing",
            TIMEOUT,
            1,
            None,
            Some("work/done.txt"),
            124,
            "timeout",
            "hit the timeout; ",
        ),
    ];
    for (name, script, timeout_s, budget_aic, output, status, result, message) in cases {
        let r = run(
            &["script", "{dir}/script.json"],
            Setup {
                files: &[("script.json", script)],
                timeout_s,
                budget_aic,
                output,
                ..Setup::default()
            },
        );
        assert_result(&r, status, result);
        let got = r.result["message"].as_str().unwrap_or_default();
        assert!(got.starts_with(message), "{name}: {got}");
        if status == 0 {
            assert!(r.log.contains(&format!("⚠ {message}")), "{name}: {}", r.log);
            assert_eq!(r.result["stop_reason"], "end_turn", "{name}");
            assert_eq!(r.result["handed_back"], false, "{name}");
        }
        // The cancel cut the sleep short.
        assert!(
            r.elapsed < Duration::from_secs(15),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

#[test]
fn unadvertised_requests_are_refused() {
    // Each would hang for the fake agent's 5s if left unanswered.
    let r = run(
        &["fs"],
        Setup {
            timeout_s: 60,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    let requests: Vec<&Value> = r
        .records
        .iter()
        .filter(|x| {
            x["dir"] == "recv"
                && x["msg"]["method"]
                    .as_str()
                    .is_some_and(|m| m.starts_with("fs/") || m.starts_with("terminal/"))
        })
        .collect();
    assert_eq!(requests.len(), 3);
    for req in requests {
        let id = &req["msg"]["id"];
        assert_eq!(
            r.response_to(id)["msg"]["error"]["code"],
            -32601,
            "request {id}"
        );
    }
    assert!(r.elapsed < Duration::from_secs(5), "took {:?}", r.elapsed);
}

#[test]
fn update_flood() {
    // A smoke test: unhandled, these piled up in the SDK's retry queue,
    // which shows in memory (about 1 GB for 200k), not in the result.
    let r = run(
        &["flood", "20000"],
        Setup {
            timeout_s: 120,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert!(r.records.len() > 20000);
}

#[test]
fn permission_after_cancel() {
    let r = run(
        &["grace"],
        Setup {
            timeout_s: 60,
            budget_aic: Some(10.0),
            ..Setup::default()
        },
    );
    assert_result(&r, 3, "budget");
    let request = r.request("session/request_permission");
    let answer = &r.response_to(&request["msg"]["id"])["msg"]["result"];
    assert_eq!(answer["outcome"]["outcome"], "cancelled", "{answer}");
    assert_eq!(answer["_meta"]["botHarness"]["decision"], "cancelled");
    // The cancel went out before the request came in.
    let cancel = r.position(|x| x["msg"]["method"] == "session/cancel");
    let asked = r.position(|x| std::ptr::eq(x, request));
    assert!(cancel < asked);
}

#[test]
fn timeout_before_the_session() {
    let r = run(
        &["slow-init"],
        Setup {
            timeout_s: 2,
            ..Setup::default()
        },
    );
    assert_result(&r, 124, "timeout");
    assert!(r.elapsed < Duration::from_secs(10), "took {:?}", r.elapsed);
}

/// An agent that answers its turn and exits, without waiting for its
/// standard input to close, is done: its exit must not race its answer.
#[test]
fn an_agent_that_exits_when_done() {
    // A race does not lose every time.
    for attempt in 0..5 {
        let r = run(
            SCRIPT_MODE,
            Setup {
                files: &[("script.json", r#"[{"say": "Done."}, {"finish": 0}]"#)],
                timeout_s: 60,
                ..Setup::default()
            },
        );
        assert_result(&r, 0, "success");
        assert_eq!(r.result["message"], Value::Null, "attempt {attempt}");
        assert!(r.elapsed < Duration::from_secs(30), "took {:?}", r.elapsed);
    }
}

/// Replays the failure shape recorded in tracker run 41517937001:
/// a completed tool at 20:22:07.925Z, a 429 at 20:22:08.334Z, then
/// no ACP until the stall cancellation ten minutes later. The recording
/// does not include the HTTP headers: the delays here are injected.
#[test]
fn a_long_upstream_rate_limit_stops_silence_without_a_stall_retry() {
    for (name, responses, enabled, stopped) in [
        ("long", vec![(429, Some("36000"))], true, true),
        ("short-stall", vec![(429, Some("36000"))], true, true),
        ("silent-task", vec![(429, Some("600"))], true, true),
        ("exit-on-cancel", vec![(429, Some("36000"))], true, true),
        ("short", vec![(429, Some("120"))], true, false),
        (
            "recovered",
            vec![(429, Some("36000")), (200, None)],
            true,
            false,
        ),
        ("disabled", vec![(429, Some("36000"))], false, false),
    ] {
        let script = format!(
            r#"[
            {}
            {{"write": {{"title": "Write", "path": "{{dir}}/work/partial.txt", "content": "partial\n"}}}},
            {}
        ]"#,
            if name == "silent-task" {
                r#"{"task_pending": "Review"},"#
            } else {
                ""
            },
            if name == "exit-on-cancel" {
                r#"{"exit_on_cancel": 7}"#
            } else {
                r#"{"sleep": 1.5}, {"say": "Done."}"#
            }
        );
        let r = run(
            &["script", "{dir}/script.json"],
            Setup {
                files: &[("script.json", &script)],
                timeout_s: 600,
                stall_s: Some(if matches!(name, "short-stall" | "silent-task") {
                    30
                } else {
                    120
                }),
                rate_responses: Some(&responses),
                observe_rate_limits: enabled,
                ..Setup::default()
            },
        );
        assert_result(
            &r,
            if stopped { 1 } else { 0 },
            if stopped { "failure" } else { "success" },
        );
        assert_eq!(
            r.result["provider_error"],
            if stopped {
                json!("rate_limited")
            } else {
                Value::Null
            },
            "{name}"
        );
        assert_eq!(r.result["stall_retries"], 0, "{name}");
        assert_eq!(r.result["stalls"], 0, "{name}");
        assert_eq!(r.result["resends"], 0, "{name}");
        if stopped {
            assert!(
                r.result["message"]
                    .as_str()
                    .unwrap()
                    .contains(if name == "silent-task" {
                        "retry-after 600s"
                    } else {
                        "retry-after 36000s"
                    }),
                "{}",
                r.result
            );
        }
    }
}

/// A cap on model requests with nothing counting them would be no cap:
/// the session is not run at all.
#[test]
fn a_cap_nothing_counts_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let options = Options {
        name: "fake".to_owned(),
        agent: session::agents::builtin("fake").unwrap(),
        model: None,
        fallback_model: None,
        config_options: Vec::new(),
        cwd: dir.path().to_owned(),
        prompt: String::new(),
        wait_for_client: false,
        out: dir.path().join("out"),
        permissions: Policy::allow_all(),
        limits: Limits {
            timeout_s: 60,
            max_requests: Some(MAX_REQUESTS),
            ..Limits::default()
        },
        requests: None,
        rate_limit: None,
        launch: Launch::Direct,
        clients: Clients::none(),
        bridge: None,
        log: Box::new(std::io::sink()),
        output: None,
        goal: false,
        restate: None,
        mcp_servers: Vec::new(),
        watch: None,
        nudges: false,
        sample_resources: None,
        on_notice: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = runtime.block_on(session::run(options)).unwrap_err();
    assert!(
        format!("{err:#}").contains("nothing that counts"),
        "{err:#}"
    );
    assert!(!dir.path().join("out").exists());
}

/// Exit state 1: every way an agent fails on its own.
#[test]
fn agent_failures() {
    struct Case {
        name: &'static str,
        script: &'static str,
        /// A program to run in place of the fake agent.
        agent: Option<&'static str>,
        config_options: &'static [(&'static str, &'static str)],
        result: &'static str,
        message: &'static [&'static str],
    }
    let cases = [
        Case {
            name: "the agent reports a cancel nobody asked for",
            script: r#"[{"stop": "cancelled"}]"#,
            agent: None,
            config_options: &[],
            result: "cancelled",
            message: &["the agent stopped: cancelled"],
        },
        Case {
            name: "the agent exits in the middle of its turn",
            script: r#"[{"say": "Going."}, {"exit": 7}, {"say": "Not reached."}]"#,
            agent: None,
            config_options: &[],
            result: "failure",
            // Its status and what it last wrote to standard error.
            message: &["the agent exited", "exit status: 7", "as scripted"],
        },
        Case {
            name: "the agent cannot be started",
            script: "[]",
            agent: Some("/nonexistent/agent"),
            config_options: &[],
            result: "failure",
            message: &["the agent could not be started", "/nonexistent/agent"],
        },
        Case {
            name: "the agent refuses a session option",
            script: r#"[{"say": "Not reached."}]"#,
            agent: None,
            config_options: &[("max_tokens", "8192"), ("nope", "1")],
            result: "failure",
            message: &["setting nope to 1 failed", "no such option"],
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            SCRIPT_MODE,
            Setup {
                files: &[("script.json", c.script)],
                timeout_s: 60,
                agent: c.agent.map(str::to_owned),
                config_options: c.config_options,
                ..Setup::default()
            },
        );
        assert_result(&r, 1, c.result);
        let message = r.result["message"].as_str().unwrap();
        for part in c.message {
            assert!(message.contains(part), "{name}: {message}");
        }
        assert_eq!(r.result["handed_back"], false, "{name}");
        assert!(!r.log.contains("Not reached"), "{name}: {}", r.log);
        // Well before the timeout: a dead agent is not waited for.
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

/// A step that sets the count of model requests the session reads: here
/// the agent's own script writes it, where a real run has the proxy's.
fn use_requests(n: u64) -> String {
    format!(r#"{{"execute": {{"title": "Bash", "command": "echo {n} > ../requests"}}}}"#)
}

#[test]
fn notices_as_the_budget_goes() {
    let script = format!(
        r#"[{}, {{"sleep": 2}}, {}, {{"sleep": 2}}, {{"say": "Done."}}]"#,
        use_requests(60),
        use_requests(85)
    );
    let r = run(
        SCRIPT_MODE,
        Setup {
            files: &[("script.json", &script)],
            timeout_s: 60,
            count_requests: true,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.notices(), ["60%", "80%"]);
    let told =
        "⚠ notice to the agent: This run has used 60% of its budget (60 of 100 model requests).";
    assert!(r.log.contains(told), "{}", r.log);
    // The notices' own answers don't end the run early.
    assert!(r.log.contains("» Done."), "{}", r.log);
    assert_eq!(r.digest().notices, ["60%", "80%"]);
    assert_eq!(r.result["handed_back"], false);
    assert_eq!(r.result["limits"]["max_requests"], MAX_REQUESTS);
}

/// With `sample-resources`, each budget notice is logged when it comes
/// due, also for an agent that is not sent it; without, none is. Either
/// way the notice wakes whoever takes evidence then.
#[test]
fn budget_notices_logged_when_sampling() {
    let script = format!(
        r#"[{}, {{"sleep": 2}}, {{"say": "Done."}}]"#,
        use_requests(60)
    );
    let cases = [
        (false, false, None),
        (true, false, Some("budget notice 60% due at minute 0\n")),
        (
            true,
            true,
            Some("budget notice 60% due at minute 0 (the agent takes no notices)\n"),
        ),
    ];
    for (sample_resources, no_notices, want) in cases {
        let on_notice = Arc::new(tokio::sync::Notify::new());
        let r = run(
            SCRIPT_MODE,
            Setup {
                files: &[("script.json", &script)],
                timeout_s: 60,
                count_requests: true,
                sample_resources,
                no_notices,
                on_notice: Some(on_notice.clone()),
                ..Setup::default()
            },
        );
        assert_result(&r, 0, "success");
        assert!(futures::FutureExt::now_or_never(on_notice.notified()).is_some());
        match want {
            Some(line) => assert!(r.log.contains(line), "{}", r.log),
            None => assert!(!r.log.contains("budget notice"), "{}", r.log),
        }
    }
}

/// An agent that isn't known to queue a prompt behind its turn is sent
/// none during it, and is still interrupted to hand back.
#[test]
fn no_notices_for_an_agent_that_takes_none() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            no_notices: true,
            files: &[
                ("script.json", r#"[{"sleep": 60}, {"say": "Not reached."}]"#),
                ("later.json", r#"[{"say": "Handed back."}]"#),
            ],
            // A second to hand back in.
            timeout_s: 20,
            ..Setup::default()
        },
    );
    assert_result(&r, 124, "timeout");
    assert_eq!(r.notices(), ["hand back"]);
    assert_eq!(r.result["handed_back"], true);
    assert!(r.log.contains("» Handed back."), "{}", r.log);
}

/// The run's item on a stub of GitHub's issue and comments endpoints:
/// each answer carries an ETag, and a request whose `If-None-Match` is
/// the current one is answered 304.
#[derive(Clone, Default)]
struct StubItem(Arc<Mutex<ItemState>>);

#[derive(Default)]
struct ItemState {
    body: String,
    comments: Vec<Value>,
    /// Bumped by each change, for the ETags.
    version: u64,
    /// Requests answered, and of those 304.
    requests: usize,
    not_modified: usize,
}

const ITEM_URL: &str = "https://github.com/o/r/issues/7";

impl StubItem {
    /// Serves the item on loopback; the watch of it polls every 100ms.
    fn serve(&self, body: &str) -> Watch {
        self.0.lock().unwrap().body = body.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let state = self.0.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0
                        || line == "\r\n"
                    {
                        break;
                    }
                    head.push_str(&line.to_ascii_lowercase());
                }
                let mut s = state.lock().unwrap();
                s.requests += 1;
                let comments = head.contains("/comments?");
                let etag = format!("\"{}-{}\"", comments, s.version);
                let (status, body) = if head.contains(&format!("if-none-match: {etag}")) {
                    s.not_modified += 1;
                    ("304 Not Modified", String::new())
                } else if comments {
                    ("200 OK", Value::from(s.comments.clone()).to_string())
                } else {
                    let issue = json!({"html_url": ITEM_URL, "body": s.body,
                        "user": {"login": "opener"}, "updated_at": "2026-10-16T10:00:00Z"});
                    ("200 OK", issue.to_string())
                };
                let _ = (&stream).write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nETag: {etag}\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        Watch::Github(agentic_job::session::steer::github::Watch {
            item: "o/r#7".parse().unwrap(),
            api,
            token: "read-token".to_owned(),
            interval: Duration::from_millis(100),
            proxy_roots: None,
        })
    }

    /// After AFTER, someone comments with TEXT; its link.
    fn comment(&self, after: Duration, id: u64, text: &str) -> String {
        let (state, text) = (self.0.clone(), text.to_owned());
        let url = format!("{ITEM_URL}#issuecomment-{id}");
        let link = url.clone();
        std::thread::spawn(move || {
            std::thread::sleep(after);
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let mut s = state.lock().unwrap();
            s.comments
                .push(json!({"id": id, "html_url": link, "created_at": now,
                "body": text, "user": {"login": "someone"}}));
            s.version += 1;
        });
        url
    }

    /// After AFTER, the item's body becomes BODY.
    fn edit(&self, after: Duration, body: &str) {
        let (state, body) = (self.0.clone(), body.to_owned());
        std::thread::spawn(move || {
            std::thread::sleep(after);
            let mut s = state.lock().unwrap();
            s.body = body;
            s.version += 1;
        });
    }
}

/// What changes on the run's item reaches the agent during its turn, as
/// its agent takes a message then: steered into the turn for one that
/// takes `_session/steering` (claude-agent-acp, for which a prompt would
/// end the turn), queued as a notice for one that takes notices, and not
/// at all for one that takes neither. Each update is sent once, and the
/// turn goes on to its end.
#[test]
fn updates_of_the_item_reach_the_turn() {
    const SCRIPT: &str = r#"[{"sleep": 3}, {"say": "Done."}]"#;
    struct Case {
        name: &'static str,
        no_notices: bool,
        steering: bool,
        /// The method the updates are sent by, if any.
        method: Option<&'static str>,
    }
    let cases = [
        Case {
            name: "steered",
            no_notices: true,
            steering: true,
            method: Some("_session/steering"),
        },
        Case {
            name: "steered where it also takes notices",
            no_notices: false,
            steering: true,
            method: Some("_session/steering"),
        },
        Case {
            name: "as a notice",
            no_notices: false,
            steering: false,
            method: Some("session/prompt"),
        },
        Case {
            name: "not at all",
            no_notices: true,
            steering: false,
            method: None,
        },
    ];
    for c in cases {
        let name = c.name;
        let stub = StubItem::default();
        let watch = stub.serve("The brief.");
        let comment = stub.comment(Duration::from_millis(500), 41, "Also do Z.\nThanks");
        stub.edit(Duration::from_millis(1200), "The brief, edited.");
        let r = run(
            SCRIPT_MODE,
            Setup {
                no_notices: c.no_notices,
                steering: c.steering,
                watch: Some(watch),
                files: &[("script.json", SCRIPT)],
                timeout_s: 60,
                ..Setup::default()
            },
        );
        // The turn ends as its script does, after the updates came.
        assert_result(&r, 0, "success");
        assert_eq!(r.result["stop_reason"], "end_turn", "{name}");
        assert!(r.log.contains("» Done."), "{name}: {}", r.log);
        let sent: Vec<&Value> = r
            .records
            .iter()
            .filter(|x| x["dir"] == "send")
            .map(|x| &x["msg"])
            .filter(|m| m["params"]["_meta"]["botHarness"]["notice"] == "update")
            .collect();
        let task_end =
            r.position(|x| x["dir"] == "recv" && x["msg"]["result"]["stopReason"] == "end_turn");
        let Some(method) = c.method else {
            assert!(sent.is_empty(), "{name}: {sent:?}");
            let not = "not sent (the agent takes no message during its turn)";
            assert_eq!(r.log.matches(not).count(), 2, "{name}: {}", r.log);
            assert!(r.digest().updates.is_empty(), "{name}");
            continue;
        };
        let urls: Vec<&str> = sent
            .iter()
            .map(|m| m["params"]["_meta"]["botHarness"]["url"].as_str().unwrap())
            .collect();
        // The comment, then the body's edit, each once.
        assert_eq!(urls, [comment.as_str(), ITEM_URL], "{name}");
        for m in &sent {
            assert_eq!(m["method"], method, "{name}");
            let at = r.position(|x| x["dir"] == "send" && x["msg"]["id"] == m["id"]);
            assert!(at < task_end, "{name}: sent after the turn ended");
        }
        let text = |i: usize| sent[i]["params"]["prompt"][0]["text"].as_str().unwrap();
        assert!(
            text(0).starts_with(&format!("[item update] New input on {ITEM_URL}, 20"))
                && text(0).contains(&format!("a comment by @someone, {comment}."))
                && text(0).ends_with("\n\n> Also do Z.\n> Thanks"),
            "{name}: {}",
            text(0)
        );
        assert!(
            text(1).contains("an edit of its body (the item is by @opener;")
                && text(1).ends_with("\n\n> The brief, edited."),
            "{name}: {}",
            text(1)
        );
        if method == "_session/steering" {
            for m in &sent {
                assert_eq!(
                    m["params"]["_meta"]["steering"]["idleBehavior"], "promptRequired",
                    "{name}"
                );
                let answer = r.position(|x| x["dir"] == "recv" && x["msg"]["id"] == m["id"]);
                assert_eq!(r.records[answer]["msg"]["result"]["outcome"], "injected");
            }
            // Only the task was a prompt: nothing that would end its turn.
            let prompts = r
                .records
                .iter()
                .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
                .count();
            assert_eq!(prompts, 1, "{name}");
        }
        assert_eq!(r.digest().updates, urls, "{name}");
        assert!(
            r.log.contains(&format!(
                "⚠ an update of the run's item to the agent: {comment}"
            )),
            "{name}: {}",
            r.log
        );
        // The watch's polls were conditional, and mostly unchanged.
        let s = stub.0.lock().unwrap();
        assert!(
            s.not_modified * 2 > s.requests,
            "{name}: {}/{}",
            s.not_modified,
            s.requests
        );
    }
}

/// An agent that refuses a prompt during a turn, and says at `initialize`
/// that it takes `_session/steering` (opencode 2.6.4), is steered: a
/// budget notice and an update of the run's item both reach its running
/// turn, which goes on to its end, though its entry says only that it
/// takes notices.
#[test]
fn an_agent_that_says_it_takes_steering_is_steered() {
    let script = format!(
        r#"[{}, {{"sleep": 3}}, {{"say": "Done."}}]"#,
        use_requests(60)
    );
    let stub = StubItem::default();
    let watch = stub.serve("The brief.");
    let comment = stub.comment(Duration::from_millis(500), 41, "Also do Z.");
    let r = run(
        &["steered", "{dir}/script.json", "{dir}/later.json"],
        Setup {
            watch: Some(watch),
            files: &[("script.json", &script), ("later.json", "[]")],
            timeout_s: 60,
            count_requests: true,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["stop_reason"], "end_turn");
    assert!(r.log.contains("» Done."), "{}", r.log);
    assert!(!r.log.contains("refused"), "{}", r.log);
    let task_end =
        r.position(|x| x["dir"] == "recv" && x["msg"]["result"]["stopReason"] == "end_turn");
    let steered: Vec<&Value> = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "_session/steering")
        .map(|x| &x["msg"])
        .collect();
    let labels: Vec<&str> = steered
        .iter()
        .map(|m| {
            m["params"]["_meta"]["botHarness"]["notice"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(labels, ["60%", "update"], "{steered:?}");
    for m in &steered {
        let answer = r.position(|x| x["dir"] == "recv" && x["msg"]["id"] == m["id"]);
        assert_eq!(r.records[answer]["msg"]["result"]["outcome"], "injected");
        assert!(answer < task_end, "answered after the turn ended");
    }
    // Only the task was a prompt.
    let prompts = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
        .count();
    assert_eq!(prompts, 1);
    let digest = r.digest();
    assert_eq!(digest.notices, ["60%"]);
    assert_eq!(digest.updates, [comment.as_str()]);
}

/// An agent that says it reports child sessions (opencode 2.x, whose
/// subagents run in the background) reports their cost too late for a
/// budget alone: with no request cap, the session refuses it before it
/// can make a request, whatever installed it.
#[test]
fn background_subagents_need_a_request_cap_with_a_budget() {
    let script = format!(r#"[{}, {{"say": "Done."}}]"#, use_requests(1));
    for (budget_aic, count_requests, refused) in [
        (Some(500.0), false, true),
        (Some(500.0), true, false),
        (None, false, false),
    ] {
        let r = run(
            &["steered", "{dir}/script.json", "{dir}/later.json"],
            Setup {
                files: &[("script.json", &script), ("later.json", "[]")],
                timeout_s: 60,
                budget_aic,
                count_requests,
                ..Setup::default()
            },
        );
        let case = format!("budget {budget_aic:?}, request cap {count_requests}");
        let new_session = r
            .records
            .iter()
            .any(|x| x["dir"] == "send" && x["msg"]["method"] == "session/new");
        assert_eq!(new_session, !refused, "{case}");
        if refused {
            assert_result(&r, 1, "failure");
            let message = r.result["message"].as_str().unwrap();
            assert!(
                message.contains("set limits.max-requests"),
                "{case}: {message}"
            );
        } else {
            assert_result(&r, 0, "success");
        }
    }
}

/// A GitLab issue's notes, with an optional slow history page.
#[derive(Clone, Default)]
struct StubGitLabItem(Arc<Mutex<GitLabItemState>>);

#[derive(Default)]
struct GitLabItemState {
    notes: Vec<Value>,
}

impl StubGitLabItem {
    /// Serves the issue's notes on loopback, as an installation mounted
    /// under `/gitlab`, over TLS with a certificate of an authority of
    /// the test's own, as an egress proxy's, and to GETs alone, as its
    /// read-only policy; the watch of it polls every 100ms.
    fn serve(&self, slow_history: bool) -> (Watch, gitlab_notes::Stub) {
        let state = self.0.clone();
        let dir = tempfile::tempdir().unwrap();
        let authority = secure_host::proxy::tls::Authority::load_or_create(dir.path()).unwrap();
        let config = authority.server_config("127.0.0.1").unwrap();
        let ca = ureq::tls::Certificate::from_der(authority.ca_der().as_ref()).to_owned();
        let stub = gitlab_notes::serve_tls(config, move |request| {
            assert!(request.head.starts_with("GET /gitlab/api/graphql?"));
            assert!(request.query.contains("ONLY_COMMENTS"));
            assert_eq!(request.variables["project"], "g/p");
            assert_eq!(request.variables["iid"], "7");
            if request.offset > 0 {
                assert!(slow_history);
                std::thread::sleep(Duration::from_secs(8));
                return gitlab_notes::Answer::Page(vec![], false);
            }
            let notes = state.lock().unwrap().notes.clone();
            let more = slow_history && !notes.is_empty();
            gitlab_notes::Answer::Page(notes, more)
        });
        let watch = Watch::Gitlab(agentic_job::session::steer::gitlab::Watch {
            target: agentic_job::session::steer::gitlab::Target {
                server: format!("{}/gitlab", stub.api),
                project: "g/p".to_owned(),
                iid: 7,
            },
            interval: Duration::from_millis(100),
            roots: ureq::tls::RootCerts::new_with_certs(&[ca]),
        });
        (watch, stub)
    }

    /// After AFTER, someone comments with TEXT; its link, on ITEM.
    fn comment(&self, after: Duration, id: u64, text: &str, item: &str) -> String {
        let (state, text) = (self.0.clone(), text.to_owned());
        let url = format!("{item}#note_{id}");
        std::thread::spawn(move || {
            std::thread::sleep(after);
            // GraphQL Time has whole-second precision.
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let mut state = state.lock().unwrap();
            for (id, body, internal) in [
                (id + 1, "Internal triage.", true),
                (id, text.as_str(), false),
            ] {
                state
                    .notes
                    .push(json!({"id": format!("gid://gitlab/DiscussionNote/{id}"),
                    "created_at": now, "body": body, "system": false,
                    "internal": internal,
                    "author": {"username": "someone"}}));
            }
        });
        url
    }
}

/// What changes on the run's GitLab item reaches the agent during its
/// turn as GitHub's does: steered into the turn for an agent that takes
/// `_session/steering`, queued as a notice for one that takes notices.
/// Only a note made after the watch began is an update, and each is sent
/// once, whatever it quotes: a run's footer pasted into a reply does not
/// make it the harness's own.
#[test]
fn gitlab_notes_of_the_item_reach_the_turn() {
    gitlab_notes_reach_the_turn(false);
}

#[test]
fn gitlab_notes_reach_the_turn_despite_slow_history() {
    gitlab_notes_reach_the_turn(true);
}

fn gitlab_notes_reach_the_turn(slow_history: bool) {
    const SCRIPT: &str = r#"[{"sleep": 4}, {"say": "Done."}]"#;
    const NOTE: &str = "> Generated by [agentic-job](https://ci.example/g/p/-/pipelines/1)\n\n\
                        Also do Z.\nThanks";
    let cases = [
        ("steered", true, true, "_session/steering"),
        ("as a notice", false, false, "session/prompt"),
    ];
    for (name, no_notices, steering, method) in cases {
        let stub = StubGitLabItem::default();
        let (watch, http) = stub.serve(slow_history);
        let item = match &watch {
            Watch::Gitlab(w) => format!("{}/g/p/-/issues/7", w.target.server),
            Watch::Github(_) => unreachable!(),
        };
        let comment = stub.comment(Duration::from_millis(500), 41, NOTE, &item);
        let r = run(
            SCRIPT_MODE,
            Setup {
                no_notices,
                steering,
                watch: Some(watch),
                files: &[("script.json", SCRIPT)],
                timeout_s: 60,
                ..Setup::default()
            },
        );
        assert_result(&r, 0, "success");
        assert_eq!(r.result["stop_reason"], "end_turn", "{name}");
        let sent: Vec<&Value> = r
            .records
            .iter()
            .filter(|x| x["dir"] == "send")
            .map(|x| &x["msg"])
            .filter(|m| m["params"]["_meta"]["botHarness"]["notice"] == "update")
            .collect();
        assert_eq!(sent.len(), 1, "{name}: {sent:?}");
        let m = sent[0];
        assert_eq!(m["method"], method, "{name}");
        assert_eq!(
            m["params"]["_meta"]["botHarness"]["url"].as_str().unwrap(),
            comment,
            "{name}"
        );
        let text = m["params"]["prompt"][0]["text"].as_str().unwrap();
        assert!(
            text.starts_with(&format!("[item update] New input on {item}, 20"))
                && text.contains(&format!("a comment by @someone, {comment}."))
                && text.contains("> > Generated by [agentic-job]")
                && text.ends_with("\n> Also do Z.\n> Thanks"),
            "{name}: {text}"
        );
        assert_eq!(r.digest().updates, [comment.as_str()], "{name}");
        let requests = http.requests.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(
            requests
                .iter()
                .all(|r| !r.head.to_ascii_lowercase().contains("authorization:"))
        );
        if slow_history {
            assert!(requests.iter().any(|r| r.offset > 0));
        }
    }
}

/// The nudges on the clock reach the turn as an item's updates do, each
/// once, in order and before the hand-back; an agent that takes no
/// message during its turn goes without, and the log says so.
#[test]
fn nudges_reach_the_turn() {
    let cases = [
        // No notices, as claude-agent-acp: the budget's go unsent.
        ("steered", true, true, Some("_session/steering")),
        ("as a notice", false, false, Some("session/prompt")),
        ("not at all", true, false, None),
    ];
    for (name, no_notices, steering, method) in cases {
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                no_notices,
                steering,
                nudges: true,
                files: &[
                    ("script.json", r#"[{"sleep": 60}, {"say": "Not reached."}]"#),
                    ("later.json", r#"[{"say": "Handed back."}]"#),
                ],
                // Halfway at 4s, wrap up at 6.7s, the hand-back at 7.6s.
                timeout_s: 8,
                ..Setup::default()
            },
        );
        let labels = ["halfway", "wrap up"];
        let sent: Vec<&Value> = r
            .records
            .iter()
            .filter(|x| x["dir"] == "send")
            .map(|x| &x["msg"])
            .filter(|m| {
                labels
                    .iter()
                    .any(|l| m["params"]["_meta"]["botHarness"]["notice"] == *l)
            })
            .collect();
        let hand_back = r.position(|x| {
            x["dir"] == "send" && x["msg"]["params"]["_meta"]["botHarness"]["notice"] == "hand back"
        });
        let Some(method) = method else {
            assert!(sent.is_empty(), "{name}: {sent:?}");
            for label in labels {
                let not = format!(
                    "the {label} nudge not sent (the agent takes no message during its turn)"
                );
                assert!(r.log.contains(&not), "{name}: {}", r.log);
            }
            continue;
        };
        let got: Vec<&str> = sent
            .iter()
            .map(|m| {
                m["params"]["_meta"]["botHarness"]["notice"]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert_eq!(got, labels, "{name}");
        for m in &sent {
            assert_eq!(m["method"], method, "{name}");
            let at = r.position(|x| x["dir"] == "send" && x["msg"]["id"] == m["id"]);
            assert!(at < hand_back, "{name}: sent after the hand-back");
        }
        let text = |i: usize| sent[i]["params"]["prompt"][0]["text"].as_str().unwrap();
        assert!(
            text(0).contains("Halfway: this run has used 4s of its 8s."),
            "{name}: {}",
            text(0)
        );
        assert!(
            text(1).contains("Wrap up: this run has 1s left of its 8s."),
            "{name}: {}",
            text(1)
        );
        // The run's log records each as it is sent.
        assert!(
            r.log.contains("⚠ notice to the agent: Halfway:"),
            "{name}: {}",
            r.log
        );
        assert!(
            r.log.contains("⚠ notice to the agent: Wrap up:"),
            "{name}: {}",
            r.log
        );
    }
}

/// A turn the session interrupts near a limit, and what the agent does in
/// the turn it then gets to hand back in.
#[test]
fn hand_back_near_a_limit() {
    const HAND_BACK: &str = r#"[
      {"write": {"title": "Write", "path": "{cwd}/partial.txt", "content": "partial\n"}},
      {"say": "Handed back."}
    ]"#;
    struct Case {
        name: &'static str,
        script: String,
        later: &'static str,
        timeout_s: u64,
        count_requests: bool,
        max_tasks: Option<usize>,
        max_repeats: Option<usize>,
        /// The output the run requires, as in `Setup`.
        output: Option<&'static str>,
        status: u8,
        result: &'static str,
        message: &'static str,
        notices: &'static [&'static str],
        handed_back: bool,
    }
    // An agent that answers the cancel with end_turn, as opencode does
    // (#2149), after leaving what the script holds before it.
    let ends_turn = |before: &str| format!(r#"[{before}{{"sleep": 60}}, {{"stop": "end_turn"}}]"#);
    let over_requests = format!(
        r#"[{}, {{"sleep": 60}}, {{"say": "Not reached."}}]"#,
        use_requests(95)
    );
    let task = r#"{"task": "Review the change"}"#;
    let subagent =
        |id: &str| format!(r#"{{"subagent": {{"id": "{id}", "description": "Review"}}}}"#);
    // An agent stuck on one call, as GLM agents have been (#1328): each
    // repeat a model step apart, as a real agent's are, and longer than a
    // few of the budget's checks, so that each is seen.
    let same = r#"{"execute": {"title": "Bash", "command": "echo same"}}, {"sleep": 1}"#;
    let cases = [
        Case {
            name: "model requests",
            script: over_requests.clone(),
            later: HAND_BACK,
            timeout_s: 60,
            count_requests: true,
            max_tasks: None,
            max_repeats: None,
            output: None,
            status: 3,
            result: "budget",
            message: "used 95 of 100 model requests; the agent handed back",
            notices: &["hand back"],
            handed_back: true,
        },
        Case {
            name: "an agent that goes on working is stopped at the end of its hand-back",
            script: over_requests,
            later: r#"[{"sleep": 60}, {"say": "Not reached."}]"#,
            // A second to hand back in.
            timeout_s: 20,
            count_requests: true,
            max_tasks: None,
            max_repeats: None,
            output: None,
            status: 3,
            result: "budget",
            message: "used 95 of 100 model requests; cancelled",
            notices: &["hand back"],
            handed_back: false,
        },
        Case {
            name: "subagent tasks",
            script: format!(
                r#"[{task}, {task}, {{"sleep": 1}}, {task}, {{"sleep": 60}}, {{"say": "Not reached."}}]"#
            ),
            later: HAND_BACK,
            timeout_s: 60,
            count_requests: false,
            max_tasks: Some(2),
            max_repeats: None,
            output: None,
            status: 3,
            result: "budget",
            message: "started more than 2 subagent tasks; the agent handed back",
            notices: &["last task", "hand back"],
            handed_back: true,
        },
        // opencode 2.x's: the lead starts A and sends it a follow-up, and
        // A starts B, three tasks.
        Case {
            name: "subagent sessions",
            script: format!(
                r#"[{}, {}, {{"sleep": 1}}, {{"child": {{"id": "b", "status": "created", "parent": "a"}}}}, {{"sleep": 60}}, {{"say": "Not reached."}}]"#,
                subagent("a"),
                r#"{"subagent": {"id": "a", "description": "Also X", "follow_up": true}}"#
            ),
            later: HAND_BACK,
            timeout_s: 60,
            count_requests: false,
            max_tasks: Some(2),
            max_repeats: None,
            output: None,
            status: 3,
            result: "budget",
            message: "started more than 2 subagent tasks; the agent handed back",
            notices: &["last task", "hand back"],
            handed_back: true,
        },
        Case {
            name: "one tool call repeated",
            script: format!(
                r#"[{}, {{"sleep": 60}}, {{"say": "Not reached."}}]"#,
                [same; 8].join(", ")
            ),
            later: HAND_BACK,
            timeout_s: 60,
            count_requests: false,
            max_tasks: None,
            max_repeats: Some(3),
            output: None,
            status: 3,
            result: "budget",
            message: "repeated one tool call 5 times; the agent handed back",
            notices: &["repeated", "hand back"],
            handed_back: true,
        },
        Case {
            name: "the timeout",
            script: r#"[{"sleep": 60}, {"say": "Not reached."}]"#.to_owned(),
            later: HAND_BACK,
            // A second to hand back in.
            timeout_s: 20,
            count_requests: false,
            max_tasks: None,
            max_repeats: None,
            output: None,
            status: 124,
            result: "timeout",
            message: "hit the timeout; the agent handed back",
            notices: &["60%", "80%", "hand back"],
            handed_back: true,
        },
        Case {
            name: "the timeout cancels a handback turn that already wrote output",
            script: r#"[{"sleep": 60}]"#.to_owned(),
            later: r#"[
                {"write": {"title": "Checkpoint", "path": "{cwd}/checkpoint.json", "content": "{\"complete\":false}\n"}},
                {"sleep": 60}, {"say": "Not reached."}
            ]"#,
            timeout_s: 20,
            count_requests: false,
            max_tasks: None,
            max_repeats: None,
            output: Some("work/checkpoint.json"),
            status: 124,
            result: "timeout",
            message: "hit the timeout; cancelled",
            notices: &["60%", "80%", "hand back"],
            handed_back: false,
        },
        Case {
            name: "the timeout's cancel answered with end_turn and no output",
            script: ends_turn(""),
            later: HAND_BACK,
            timeout_s: 20,
            count_requests: false,
            max_tasks: None,
            max_repeats: None,
            output: Some("work/partial.txt"),
            status: 124,
            result: "timeout",
            message: "hit the timeout; the agent handed back",
            notices: &["60%", "80%", "hand back"],
            handed_back: true,
        },
        Case {
            name: "the timeout's cancel answered with end_turn after the output",
            script: ends_turn(
                r#"{"write": {"title": "Write", "path": "{cwd}/done.txt", "content": "done\n"}}, "#,
            ),
            later: HAND_BACK,
            timeout_s: 20,
            count_requests: false,
            max_tasks: None,
            max_repeats: None,
            output: Some("work/done.txt"),
            status: 0,
            result: "success",
            message: "",
            notices: &["60%", "80%"],
            handed_back: false,
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", &c.script), ("later.json", c.later)],
                timeout_s: c.timeout_s,
                count_requests: c.count_requests,
                max_tasks: c.max_tasks,
                max_repeats: c.max_repeats,
                output: c.output,
                ..Setup::default()
            },
        );
        assert_result(&r, c.status, c.result);
        assert_eq!(
            r.result["message"].as_str().unwrap_or_default(),
            c.message,
            "{name}"
        );
        assert_eq!(r.result["handed_back"], c.handed_back, "{name}");
        assert_eq!(r.notices(), c.notices, "{name}");
        assert!(!r.log.contains("Not reached"), "{name}: {}", r.log);
        // Well before the sleeps end, and the timeout where it isn't the limit.
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
        // What the agent wrote while handing back is there to collect.
        assert_eq!(r.path("work/partial.txt").exists(), c.handed_back, "{name}");
        if c.output == Some("work/checkpoint.json") {
            assert_eq!(
                std::fs::read_to_string(r.path("work/checkpoint.json")).unwrap(),
                "{\"complete\":false}\n"
            );
            assert!(r.log.contains("didn't hand back in time"), "{}", r.log);
        }
        assert_eq!(
            r.log.contains("» Handed back."),
            c.handed_back,
            "{name}: {}",
            r.log
        );
        // The turn was cancelled before the agent was asked to hand back.
        let cancel = r.position(|x| x["msg"]["method"] == "session/cancel");
        if c.notices.contains(&"hand back") {
            let asked =
                r.position(|x| x["msg"]["params"]["_meta"]["botHarness"]["notice"] == "hand back");
            assert!(cancel < asked, "{name}");
        }
        let digest = r.digest();
        assert_eq!(digest.notices, c.notices, "{name}");
        assert_eq!(
            digest.task_counts(&[]).0 > 2,
            c.max_tasks.is_some(),
            "{name}"
        );
    }
}

/// A task's turn that ends on an error, as a model request the provider
/// refused ends one: it is no success, and the agent gets a turn to hand
/// back in, which decides between stopped at a limit and failed.
#[test]
fn a_turn_that_ends_on_an_error() {
    // An error whose words fit no class of provider failure: one that a
    // wait may clear is sent again first (`a_rate_limited_turn_is_sent_again`).
    const REFUSAL: &str = "API Error: Request rejected (400) · bad request";
    const PREFIX: Option<&str> = Some("API Error:");
    const HAND_BACK: &str = r#"[
      {"write": {"title": "Write", "path": "{cwd}/partial.txt", "content": "partial\n"}},
      {"say": "Handed back."}
    ]"#;
    let refused = format!(
        r#"[{{"say": "Working."}}, {{"execute": {{"title": "Bash", "command": "true"}}}}, {{"say": "{REFUSAL}"}}]"#
    );
    let failed = r#"[{"say": "Working."}, {"fail": "the model answered nothing usable"}]"#;
    let limit_in_hand_back = format!(r#"[{}, {{"sleep": 60}}]"#, use_requests(100));
    struct Case<'a> {
        name: &'a str,
        script: &'a str,
        later: &'a str,
        provider_error: Option<&'a str>,
        status: u8,
        result: &'a str,
        message: &'a [&'a str],
        handed_back: bool,
        count_requests: bool,
        /// The prompts the session sent as notices.
        notices: &'a [&'a str],
    }
    let cases = [
        Case {
            name: "the agent says the provider refused, then hands back",
            script: &refused,
            later: HAND_BACK,
            provider_error: PREFIX,
            status: 3,
            result: "budget",
            message: &[
                "the agent's turn ended on an error",
                "the model provider refused the agent's request: API Error: Request rejected (400)",
                "the agent handed back",
            ],
            handed_back: true,
            count_requests: false,
            notices: &["hand back"],
        },
        Case {
            name: "the agent says the provider refused, and again while handing back",
            script: &refused,
            later: &refused,
            provider_error: PREFIX,
            status: 1,
            result: "failure",
            message: &["the model provider refused the agent's request: API Error"],
            handed_back: false,
            count_requests: false,
            notices: &["hand back"],
        },
        Case {
            name: "the agent answers its turn with an error, then hands back",
            script: failed,
            later: HAND_BACK,
            provider_error: None,
            status: 3,
            result: "budget",
            message: &[
                "the agent's turn ended on an error (session/prompt failed",
                "nothing usable",
                "the agent handed back",
            ],
            handed_back: true,
            count_requests: false,
            notices: &["hand back"],
        },
        Case {
            name: "the agent answers its turn with an error, and its hand-back too",
            script: failed,
            later: failed,
            provider_error: None,
            status: 1,
            result: "failure",
            message: &["session/prompt failed", "nothing usable"],
            handed_back: false,
            count_requests: false,
            notices: &["hand back"],
        },
        Case {
            name: "an agent with no provider-error is taken at its word",
            script: &refused,
            later: HAND_BACK,
            provider_error: None,
            status: 0,
            result: "success",
            message: &[],
            handed_back: false,
            count_requests: false,
            notices: &[],
        },
        Case {
            name: "an error the agent went on from, to words that are no error",
            script: r#"[{"say": "API Error: 400"}, {"execute": {"title": "Bash", "command": "true"}}, {"say": "API Error responses are retried now."}]"#,
            later: HAND_BACK,
            provider_error: PREFIX,
            status: 0,
            result: "success",
            message: &[],
            handed_back: false,
            count_requests: false,
            notices: &[],
        },
        Case {
            name: "a limit reached while the agent hands back stops it",
            script: &refused,
            later: &limit_in_hand_back,
            provider_error: PREFIX,
            status: 3,
            result: "budget",
            message: &[
                "used 100 of 100 model requests; cancelled, after",
                "the model provider refused the agent's request: API Error",
            ],
            handed_back: false,
            count_requests: true,
            notices: &["hand back"],
        },
        Case {
            name: "an agent that exits as it hands back fails with the error",
            script: failed,
            later: r#"[{"exit": 7}]"#,
            provider_error: None,
            status: 1,
            result: "failure",
            message: &[
                "exit status: 7",
                "session/prompt failed: the model answered nothing usable",
            ],
            handed_back: false,
            count_requests: false,
            notices: &["hand back"],
        },
        Case {
            name: "an agent that exits after its error fails with it",
            script: r#"[{"say": "Working."}, {"fail": "the model answered nothing usable"}, {"finish": 7}]"#,
            later: HAND_BACK,
            provider_error: None,
            status: 1,
            result: "failure",
            message: &[
                "the agent exited",
                "exit status: 7",
                "session/prompt failed: the model answered nothing usable",
            ],
            handed_back: false,
            count_requests: false,
            notices: &[],
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", c.script), ("later.json", c.later)],
                // Three seconds to hand back in, and as long a pause.
                timeout_s: 60,
                provider_error: c.provider_error,
                count_requests: c.count_requests,
                ..Setup::default()
            },
        );
        assert_result(&r, c.status, c.result);
        let message = r.result["message"].as_str().unwrap_or_default();
        for part in c.message {
            assert!(message.contains(part), "{name}: {message}");
        }
        assert_eq!(r.result["handed_back"], c.handed_back, "{name}");
        assert_eq!(r.notices(), c.notices, "{name}");
        assert_eq!(r.path("work/partial.txt").exists(), c.handed_back, "{name}");
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

/// A task's turn that ends well without the output the run requires is
/// followed by one reminder turn, under the same limits; a run whose agent
/// still left none fails (#607), and one that requires none is not
/// reminded.
#[test]
fn a_turn_that_ends_without_the_required_output() {
    const OUTPUT: &str = "work/output.txt";
    const WRITE: &str = r#"[
      {"write": {"title": "Write", "path": "{cwd}/output.txt", "content": "noop\n"}},
      {"say": "Handed back."}
    ]"#;
    const NOTHING: &str = r#"[{"say": "Done, I think."}]"#;
    const QUOTA: &str = r#"[{"fail": "You exceeded your current quota, please check your plan and billing details."}]"#;
    let at_the_limit = format!(r#"[{}, {{"sleep": 60}}]"#, use_requests(100));
    let near_the_limit = format!(r#"[{}, {{"sleep": 60}}]"#, use_requests(95));
    struct Case<'a> {
        name: &'a str,
        script: &'a str,
        later: &'a str,
        output: Option<&'a str>,
        count_requests: bool,
        status: u8,
        result: &'a str,
        message: Option<&'a str>,
        /// The prompts the session sent as notices.
        notices: &'a [&'a str],
        /// The result's `no_handback` and `provider_error`.
        no_handback: bool,
        class: Option<&'a str>,
    }
    let cases = [
        Case {
            name: "the output is there when the turn ends",
            script: WRITE,
            later: WRITE,
            output: Some(OUTPUT),
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            notices: &[],
            no_handback: false,
            class: None,
        },
        Case {
            name: "the reminder has the agent leave its output",
            script: NOTHING,
            later: WRITE,
            output: Some(OUTPUT),
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            notices: &["reminder"],
            no_handback: false,
            class: None,
        },
        Case {
            name: "the agent leaves no output even after the reminder",
            script: NOTHING,
            later: NOTHING,
            output: Some(OUTPUT),
            count_requests: false,
            status: 1,
            result: "failure",
            message: Some("without the output the run requires, even after a reminder"),
            notices: &["reminder"],
            no_handback: true,
            class: None,
        },
        // The provider's failure, not the missing output, ended the run.
        Case {
            name: "the provider fails the reminder",
            script: NOTHING,
            later: QUOTA,
            output: Some(OUTPUT),
            count_requests: false,
            status: 1,
            result: "failure",
            message: Some("exceeded your current quota"),
            notices: &["reminder"],
            no_handback: false,
            class: Some("quota"),
        },
        Case {
            name: "a run that requires no output is not reminded",
            script: NOTHING,
            later: WRITE,
            output: None,
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            notices: &[],
            no_handback: false,
            class: None,
        },
        Case {
            name: "a limit reached during the reminder stops it",
            script: NOTHING,
            later: &at_the_limit,
            output: Some(OUTPUT),
            count_requests: true,
            status: 3,
            result: "budget",
            message: Some("used 100 of 100 model requests; cancelled"),
            notices: &["reminder"],
            no_handback: false,
            class: None,
        },
        Case {
            name: "near a limit during the reminder, the agent is asked to hand back",
            script: NOTHING,
            later: &near_the_limit,
            output: Some(OUTPUT),
            count_requests: true,
            status: 3,
            result: "budget",
            message: Some("model requests; cancelled"),
            notices: &["reminder", "hand back"],
            no_handback: false,
            class: None,
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", c.script), ("later.json", c.later)],
                // Three seconds to hand back in.
                timeout_s: 60,
                output: c.output,
                count_requests: c.count_requests,
                ..Setup::default()
            },
        );
        assert_result(&r, c.status, c.result);
        if let Some(part) = c.message {
            let message = r.result["message"].as_str().unwrap_or_default();
            assert!(message.contains(part), "{name}: {message}");
        } else {
            assert!(r.result["message"].is_null(), "{name}: {}", r.result);
        }
        let reminded = !c.notices.is_empty();
        assert_eq!(r.result["reminded"], reminded, "{name}");
        assert_eq!(r.result["no_handback"], c.no_handback, "{name}");
        assert_eq!(r.result["provider_error"], json!(c.class), "{name}");
        assert_eq!(r.notices(), c.notices, "{name}");
        if reminded {
            assert!(
                r.records.iter().any(|record| {
                    record["dir"] == "send"
                        && record["msg"]["method"] == "session/prompt"
                        && record["msg"]["params"]["prompt"]
                            .as_array()
                            .is_some_and(|blocks| {
                                blocks.iter().any(|block| {
                                    block["text"]
                                        .as_str()
                                        .is_some_and(|text| text.contains("No output was left."))
                                })
                            })
                }),
                "{name}: the reminder omitted the output check's reason"
            );
            assert!(
                r.log
                    .contains("without its required output: reminding it once"),
                "{name}: {}",
                r.log
            );
        }
        if c.status != 3 {
            assert_eq!(r.result["stop_reason"], "end_turn", "{name}");
        }
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

/// opencode 2.x runs every subagent in the background: the task's turn
/// can end before or after its subagent does. The run waits for one still
/// running, even with its output already there, and then sends a turn for
/// its result; at a limit, the subagents still running are in the result,
/// for the hand-back to leave out.
#[test]
fn subagents_that_outlast_the_turn() {
    const OUTPUT: &str = "work/output.txt";
    const WRITE: &str =
        r#"{"write": {"title": "Write", "path": "{cwd}/output.txt", "content": "noop\n"}}"#;
    const START: &str = r#"{"subagent": {"id": "a", "description": "Review"}}"#;
    const DONE: &str = r#"{"child": {"id": "a", "status": "completed"}}"#;
    let later_done = format!(r#"{{"after_turn": [{{"sleep": 0.5}}, {DONE}]}}"#);
    // (name, first turn, later turns, the output the run requires, timeout,
    // status, result, notices, subagents running at the end)
    let cases = [
        (
            "the subagent ends in the turn",
            format!("[{START}, {DONE}, {WRITE}]"),
            r#"[{"say": "Not reached."}]"#.to_owned(),
            Some(OUTPUT),
            60,
            0,
            "success",
            &[][..],
            0,
        ),
        (
            "the subagent ends after the turn",
            format!(r#"[{START}, {{"say": "Started."}}, {later_done}]"#),
            format!(r#"[{WRITE}, {{"say": "Handed back."}}]"#),
            Some(OUTPUT),
            60,
            0,
            "success",
            &["subagents done"][..],
            0,
        ),
        (
            "the output is no sign that the subagent ended",
            format!("[{WRITE}, {START}, {later_done}]"),
            r#"[{"say": "Done."}]"#.to_owned(),
            Some(OUTPUT),
            60,
            0,
            "success",
            &["subagents done"][..],
            0,
        ),
        // The reminder's subagent is waited for too, and its results turn
        // is the first to leave the output.
        (
            "the reminder starts the subagent",
            r#"[{"say": "Nothing yet."}]"#.to_owned(),
            format!(
                r#"[[{START}, {{"say": "Started."}}, {later_done}], [{WRITE}, {{"say": "Handed back."}}]]"#
            ),
            Some(OUTPUT),
            60,
            0,
            "success",
            &["reminder", "subagents done"][..],
            0,
        ),
        (
            "the subagent outlasts the run",
            format!(r#"[{START}, {{"say": "Started."}}]"#),
            format!(r#"[{WRITE}, {{"say": "Handed back."}}]"#),
            None,
            20,
            124,
            "timeout",
            &["hand back"][..],
            1,
        ),
    ];
    for (name, script, later, output, timeout_s, status, result, notices, open) in cases {
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", &script), ("later.json", &later)],
                timeout_s,
                output,
                ..Setup::default()
            },
        );
        assert_result(&r, status, result);
        assert_eq!(r.notices(), notices, "{name}");
        assert_eq!(
            r.result["reminded"],
            notices.contains(&"reminder"),
            "{name}"
        );
        assert_eq!(r.result["open_children"], open, "{name}");
        assert!(r.path(OUTPUT).exists(), "{name}");
        assert!(!r.log.contains("Not reached"), "{name}: {}", r.log);
        if notices.contains(&"subagents done") {
            assert!(r.log.contains("waiting for them"), "{name}: {}", r.log);
            // Sent once the subagent had ended, not before.
            let ended = r.position(|x| x["msg"]["params"]["status"] == "completed");
            let sent = r.position(|x| {
                x["msg"]["params"]["_meta"]["botHarness"]["notice"] == "subagents done"
            });
            assert!(ended < sent, "{name}");
        }
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

/// With `Options::goal`, an agent that advertises a goal control is set
/// the task as its goal once its turn shows it runs, and one that stops
/// early goes back to work by itself, with no reminder. The reminder stays
/// where the goal does not help, the run's limits end a goal's rounds as
/// any turn, and an agent without the control, a run without the option,
/// or a listening session, is sent no goal.
#[test]
fn a_goal_holds_the_agent_to_its_task() {
    const OUTPUT: &str = "work/output.txt";
    const GOAL_MODE: &[&str] = &[
        "goal",
        "{dir}/script.json",
        "{dir}/later.json",
        "{dir}/work/output.txt",
    ];
    const WRITE: &str = r#"[
      {"write": {"title": "Write", "path": "{cwd}/output.txt", "content": "noop\n"}},
      {"say": "Handed back."}
    ]"#;
    const NOTHING: &str = r#"[{"say": "Done, I think."}]"#;
    let at_the_limit = format!(r#"[{}, {{"sleep": 60}}]"#, use_requests(100));
    struct Case<'a> {
        name: &'a str,
        mode: &'a [&'a str],
        goal: bool,
        later: &'a str,
        count_requests: bool,
        status: u8,
        result: &'a str,
        message: Option<&'a str>,
        /// Whether the session sent the goal.
        goal_sent: bool,
        notices: &'a [&'a str],
    }
    let cases = [
        Case {
            name: "stopping early, the agent goes back to work and finishes",
            mode: GOAL_MODE,
            goal: true,
            later: WRITE,
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            goal_sent: true,
            notices: &[],
        },
        Case {
            name: "never finishing, the reminder still fails the run",
            mode: GOAL_MODE,
            goal: true,
            later: NOTHING,
            count_requests: false,
            status: 1,
            result: "failure",
            message: Some("without the output the run requires, even after a reminder"),
            goal_sent: true,
            notices: &["reminder"],
        },
        Case {
            name: "a limit reached in a goal's round stops the run",
            mode: GOAL_MODE,
            goal: true,
            later: &at_the_limit,
            count_requests: true,
            status: 3,
            result: "budget",
            message: Some("used 100 of 100 model requests; cancelled"),
            goal_sent: true,
            notices: &[],
        },
        Case {
            name: "an agent without a goal control has the reminder alone",
            mode: SCRIPT_AND_LATER,
            goal: true,
            later: WRITE,
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            goal_sent: false,
            notices: &["reminder"],
        },
        Case {
            name: "a run that does not ask for it sets no goal",
            mode: GOAL_MODE,
            goal: false,
            later: WRITE,
            count_requests: false,
            status: 0,
            result: "success",
            message: None,
            goal_sent: false,
            notices: &["reminder"],
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            c.mode,
            Setup {
                files: &[("script.json", NOTHING), ("later.json", c.later)],
                timeout_s: 60,
                output: Some(OUTPUT),
                goal: c.goal,
                count_requests: c.count_requests,
                ..Setup::default()
            },
        );
        assert_result(&r, c.status, c.result);
        let message = r.result["message"].as_str();
        assert_eq!(
            message.map(|m| c.message.is_some_and(|part| m.contains(part))),
            c.message.map(|_| true),
            "{name}: {message:?}"
        );
        assert_eq!(r.notices(), c.notices, "{name}");
        let sent = r
            .records
            .iter()
            .find(|x| x["dir"] == "send" && x["msg"]["method"] == "_session/goal");
        assert_eq!(sent.is_some(), c.goal_sent, "{name}");
        if let Some(sent) = sent {
            // Set once the agent showed its turn runs, not merely once the
            // task was sent, and answered.
            let set = r.position(|x| x["msg"]["method"] == "_session/goal");
            let working = r.position(|x| {
                x["dir"] == "recv"
                    && x["msg"]["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
            });
            assert!(working < set, "{name}");
            assert!(
                r.records.iter().any(|x| x["dir"] == "recv"
                    && x["msg"]["id"] == sent["msg"]["id"]
                    && x["msg"]["result"].is_object()),
                "{name}"
            );
            assert!(
                r.log.contains("the task is set as its goal"),
                "{name}: {}",
                r.log
            );
        }
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
    // A listening session, which an operator may go on with, sets none.
    let r = run(
        GOAL_MODE,
        Setup {
            files: &[("script.json", NOTHING), ("later.json", WRITE)],
            timeout_s: 60,
            output: Some(OUTPUT),
            goal: true,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    client.wait_for_the_task(&sid);
                },
                Duration::from_secs(1),
            )),
            ..Setup::default()
        },
    );
    assert!(
        !r.records
            .iter()
            .any(|x| x["msg"]["method"] == "_session/goal"),
        "{}",
        r.log
    );
}

/// A task's turn in which the agent sends nothing for its stall timeout,
/// with no tool call running, is cancelled and the task sent again once on
/// the same session; a second stall fails the run, saying so, even where
/// the agent answers the cancel with end_turn. A quiet tool call is no
/// stall.
#[test]
fn a_stalled_turn_is_sent_again_once() {
    // Answers the cancel with cancelled, as Claude Code's adapter does.
    const STALL: &str = r#"[{"say": "Working."}, {"sleep": 60}]"#;
    const DONE: &str = r#"[{"say": "Done."}]"#;
    const QUIET_TOOL: &str =
        r#"[{"execute": {"title": "Bash", "command": "sleep 3"}}, {"say": "Done."}]"#;
    const QUIET_TASK: &str = r#"[{"task_pending": "Review"}, {"sleep": 60}]"#;
    // Progress keeps the wait moving even with a single request in flight.
    const ACTIVE_TASK: &str = r#"[{"task_pending": "Review"}, {"sleep": 0.4}, {"say": "Thinking."}, {"sleep": 0.4}, {"say": "Still thinking."}, {"sleep": 0.4}, {"say": "Done."}]"#;
    // Leaves the output the run requires, then answers the cancel with
    // end_turn, as opencode does (#2149): still a stall, not the end.
    const PARTIAL_THEN_END_TURN: &str = r#"[{"write": {"title": "Write", "path": "{cwd}/partial.txt", "content": "partial\n"}}, {"task_pending": "Review"}, {"sleep": 60}, {"stop": "end_turn"}]"#;
    // (name, first turn, later turns, result, the message's start, stalls, retries)
    let cases = [
        ("a silent subagent", QUIET_TASK, DONE, "success", None, 1, 1),
        (
            "a subagent silent again after cancellation",
            QUIET_TASK,
            QUIET_TASK,
            "failure",
            Some("the agent stalled: nothing from it for 1s in its turn, and again"),
            2,
            1,
        ),
        (
            "an active subagent",
            ACTIVE_TASK,
            DONE,
            "success",
            None,
            0,
            0,
        ),
        ("one stall, then done", STALL, DONE, "success", None, 1, 1),
        (
            "two stalls",
            STALL,
            STALL,
            "failure",
            Some("the agent stalled: nothing from it for 1s in its turn, and again"),
            2,
            1,
        ),
        ("a quiet tool call", QUIET_TOOL, DONE, "success", None, 0, 0),
        (
            "a cancel answered with end_turn after a partial output",
            PARTIAL_THEN_END_TURN,
            DONE,
            "success",
            None,
            1,
            1,
        ),
        (
            "two cancels answered with end_turn",
            PARTIAL_THEN_END_TURN,
            PARTIAL_THEN_END_TURN,
            "failure",
            Some("the agent stalled: nothing from it for 1s in its turn, and again"),
            2,
            1,
        ),
    ];
    for (name, script, later, result, message, stalls, retries) in cases {
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", script), ("later.json", later)],
                timeout_s: 60,
                stall_s: Some(1),
                output: (script == PARTIAL_THEN_END_TURN).then_some("work/partial.txt"),
                ..Setup::default()
            },
        );
        assert_result(&r, u8::from(result != "success"), result);
        let said = r.result["message"].as_str();
        match message {
            Some(start) => assert!(
                said.is_some_and(|m| m.starts_with(start)),
                "{name}: {said:?}"
            ),
            None => assert_eq!(said, None, "{name}"),
        }
        assert_eq!(
            (
                r.result["stalls"].as_u64(),
                r.result["stall_retries"].as_u64()
            ),
            (Some(stalls), Some(retries)),
            "{name}"
        );
        // The task again, behind a note, on the agent's one session.
        let resent: Vec<&Value> = r
            .records
            .iter()
            .filter(|record| {
                record["dir"] == "send"
                    && record["msg"]["params"]["_meta"][session::permission::META_KEY]["notice"]
                        == "stalled"
            })
            .collect();
        assert_eq!(resent.len() as u64, retries, "{name}");
        for record in resent {
            let params = &record["msg"]["params"];
            assert_eq!(params["sessionId"], "fake-session", "{name}");
            assert_eq!(params["prompt"][1]["text"], "Do the fake task.\n", "{name}");
        }
        let sessions = r
            .records
            .iter()
            .filter(|record| record["msg"]["method"] == "session/new")
            .count();
        assert_eq!(sessions, 1, "{name}");
        assert_eq!(
            r.log.contains("the agent stalled: nothing from it for 1s"),
            stalls > 0,
            "{name}: {}",
            r.log
        );
        assert!(
            r.elapsed < Duration::from_secs(30),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

/// A task's turn that ends on a model provider's failure a wait may clear
/// (the agent's rate-limit error, or an error or a refusal whose words
/// say rate-limited, overloaded or unreachable, for any agent) is sent
/// again after a wait, on the same session, up to three times, the wait
/// the provider's own where it names one; an overload longer, and then on
/// the run's fallback model if it names one; then, or for any other error,
/// the agent is asked to hand back as after any error, and at once
/// after a failure no wait clears. The class of the failure the run ended
/// on is in its result, an agent that dies of one included, and a wait
/// never runs into the time limit: near it the agent hands back instead.
#[test]
fn a_rate_limited_turn_is_sent_again() {
    const VIBE_RATE_LIMIT: i32 = -31001;
    const ONCE: &str = r#"[{"say": "Working."}, {"rate_limit": "Rate limit exceeded"}]"#;
    const ALWAYS: &str = r#"[{"rate_limit": "Rate limit exceeded"}]"#;
    const FAILED: &str = r#"[{"say": "Working."}, {"fail": "Internal error"}]"#;
    const OVERLOADED: &str = r#"[{"say": "Working."}, {"fail": "AI_RetryError: Failed after 3 attempts. Last error: Service Unavailable"}]"#;
    const ALWAYS_OVERLOADED: &str = r#"[{"fail": "API Error: 529 Overloaded"}]"#;
    const CLOSED: &str = r#"[{"say": "Working."}, {"fail": "socket hang up"}]"#;
    const RETRY_AFTER: &str =
        r#"[{"say": "Working."}, {"fail": "Rate limit exceeded. Retry-After: 1"}]"#;
    const QUOTA: &str = r#"[{"say": "Working."}, {"fail": "You exceeded your current quota, please check your plan and billing details."}]"#;
    const UNAUTHORIZED: &str = r#"[{"say": "Working."}, {"fail": "API Error: 401 {\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}"}]"#;
    const SAID_THEN_DIED: &str = r#"[{"say": "API Error: 529 Overloaded"}, {"exit": 7}]"#;
    const CONTENT_REFUSED: &str =
        r#"[{"fail": "This content was flagged for possible cybersecurity risk."}]"#;
    const NEAR_THE_TIMEOUT: &str = r#"[{"sleep": 36.5}, {"rate_limit": "Rate limit exceeded"}]"#;
    const TOO_LONG_A_WAIT: &str =
        r#"[{"say": "Working."}, {"fail": "Rate limit exceeded, retry after 10 minutes"}]"#;
    const DONE: &str = r#"[{"say": "Done."}]"#;
    const LIMITED: &str = "rate limited";
    const PROVIDER: &str = "provider error";
    const HAND_BACK: &str = "hand back";
    const PREFIX: Option<&str> = Some("API Error:");
    struct Case {
        name: &'static str,
        script: &'static str,
        later: &'static str,
        code: Option<i32>,
        provider_error: Option<&'static str>,
        /// The run's timeout: three seconds to hand back in, and each
        /// wait as long, unless the case is about the timeout.
        timeout_s: u64,
        status: u8,
        result: &'static str,
        message: &'static [&'static str],
        notices: &'static [&'static str],
        /// The seconds of each wait the log says.
        wait_s: u64,
        /// What the log says besides.
        log: &'static [&'static str],
        /// `provider_error` and `resends` in the result.
        class: Option<&'static str>,
        resends: u64,
        /// The run's fallback model, and the result's `fallback_model`.
        fallback: Option<&'static str>,
        switched: Option<&'static str>,
    }
    let case = Case {
        name: "",
        script: ONCE,
        later: DONE,
        code: None,
        provider_error: None,
        timeout_s: 60,
        status: 0,
        result: "success",
        message: &[],
        notices: &[LIMITED],
        wait_s: 3,
        log: &[],
        class: None,
        resends: 1,
        fallback: None,
        switched: None,
    };
    let cases = [
        Case {
            name: "rate-limited once, then done",
            code: Some(VIBE_RATE_LIMIT),
            ..case
        },
        Case {
            name: "always rate-limited",
            script: ALWAYS,
            later: ALWAYS,
            code: Some(VIBE_RATE_LIMIT),
            status: 1,
            result: "failure",
            message: &["session/prompt failed: Rate limit exceeded"],
            notices: &[LIMITED, LIMITED, LIMITED, HAND_BACK],
            log: &["asking the agent to hand back in 3s"],
            class: Some("rate_limited"),
            resends: 3,
            ..case
        },
        Case {
            name: "another error",
            script: FAILED,
            code: Some(VIBE_RATE_LIMIT),
            status: 3,
            result: "budget",
            message: &["the agent handed back"],
            notices: &[HAND_BACK],
            log: &["asking the agent to hand back in 3s"],
            class: Some("other"),
            resends: 0,
            ..case
        },
        Case {
            name: "an agent with no rate-limit-code is sent again by the error's words",
            ..case
        },
        Case {
            name: "overloaded by the error's words, then done",
            script: OVERLOADED,
            notices: &[PROVIDER],
            log: &["the provider was overloaded; sending the task again"],
            ..case
        },
        // Waited out for longer than a rate limit, and then the agent,
        // which needs the provider to hand back too, cannot: the run
        // hands back its working tree itself (tests/run.rs).
        Case {
            name: "always overloaded",
            script: ALWAYS_OVERLOADED,
            later: ALWAYS_OVERLOADED,
            status: 1,
            result: "failure",
            message: &["session/prompt failed: API Error: 529 Overloaded"],
            notices: &[
                PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, HAND_BACK,
            ],
            log: &["(6 of 6)", "asking the agent to hand back in 3s"],
            class: Some("overloaded"),
            resends: 6,
            ..case
        },
        // With a fallback model, the agent is switched to it after the
        // waits, keeping its session, and the task sent again at once:
        // the fake agent's `spare` model serves what the other failed.
        Case {
            name: "always overloaded, then switched to the fallback and done",
            script: ALWAYS_OVERLOADED,
            later: ALWAYS_OVERLOADED,
            fallback: Some("spare"),
            notices: &[
                PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER,
            ],
            log: &[
                "(6 of 6)",
                "the provider stayed overloaded; switched the agent to model spare, sending the task again",
            ],
            switched: Some("spare"),
            resends: 7,
            ..case
        },
        // One the agent will not switch to leaves it to hand back.
        Case {
            name: "always overloaded, and the fallback not taken",
            script: ALWAYS_OVERLOADED,
            later: ALWAYS_OVERLOADED,
            fallback: Some("ignored"),
            status: 1,
            result: "failure",
            message: &["session/prompt failed: API Error: 529 Overloaded"],
            notices: &[
                PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, PROVIDER, HAND_BACK,
            ],
            log: &[
                "the agent could not be switched to the fallback model ignored: the agent still runs fake",
                "asking the agent to hand back in 3s",
            ],
            class: Some("overloaded"),
            resends: 6,
            ..case
        },
        Case {
            name: "the connection closed by the error's words, then done",
            script: CLOSED,
            notices: &[PROVIDER],
            log: &["the provider was unreachable; sending the task again"],
            ..case
        },
        Case {
            name: "the provider's retry-after is the wait",
            script: RETRY_AFTER,
            wait_s: 1,
            ..case
        },
        Case {
            name: "a usage limit is not waited on",
            script: QUOTA,
            status: 3,
            result: "budget",
            message: &[
                "the agent's turn ended on an error",
                "exceeded your current quota",
                "the agent handed back",
            ],
            notices: &[HAND_BACK],
            log: &["asking the agent to hand back now"],
            class: Some("quota"),
            resends: 0,
            ..case
        },
        Case {
            name: "a refused credential is not waited on",
            script: UNAUTHORIZED,
            status: 3,
            result: "budget",
            message: &["the agent handed back"],
            notices: &[HAND_BACK],
            log: &["asking the agent to hand back now"],
            class: Some("unauthorized"),
            resends: 0,
            ..case
        },
        Case {
            name: "a content filter error is not waited on",
            script: CONTENT_REFUSED,
            later: CONTENT_REFUSED,
            status: 1,
            result: "failure",
            message: &["This content was flagged for possible cybersecurity risk"],
            notices: &[HAND_BACK],
            class: Some("refused"),
            resends: 0,
            wait_s: 0,
            ..case
        },
        Case {
            name: "the credential error explains the refusal stop reason",
            script: r#"[{"say": "API Error: 401 Unauthorized"}, {"stop": "refusal"}]"#,
            provider_error: PREFIX,
            status: 1,
            result: "failure",
            message: &["the agent stopped: refusal"],
            notices: &[],
            class: Some("unauthorized"),
            resends: 0,
            wait_s: 0,
            ..case
        },
        Case {
            name: "an agent that dies after saying the provider refused died of it",
            script: SAID_THEN_DIED,
            provider_error: PREFIX,
            status: 1,
            result: "failure",
            message: &[
                "the agent exited",
                "exit status: 7",
                "after the provider was overloaded (API Error: 529 Overloaded)",
            ],
            notices: &[],
            class: Some("overloaded"),
            resends: 0,
            ..case
        },
        Case {
            name: "a provider that asks for longer than the cap is not waited for",
            script: TOO_LONG_A_WAIT,
            status: 3,
            result: "budget",
            message: &[
                "the agent's turn ended on an error",
                "the agent handed back",
            ],
            notices: &[HAND_BACK],
            log: &[
                "asks for a wait of 600s, more than the 120s waited for: not sending the task again",
                "asking the agent to hand back in 3s",
            ],
            class: Some("rate_limited"),
            resends: 0,
            ..case
        },
        // The wait (two seconds, the window) would run past the point
        // where the agent is to hand back for the time: it hands back
        // instead, and the task is not sent again (the budget's notices
        // came during the long turn).
        Case {
            name: "a wait that would run into the time limit hands back instead",
            script: NEAR_THE_TIMEOUT,
            timeout_s: 40,
            status: 124,
            result: "timeout",
            message: &["hit the timeout", "the agent handed back"],
            notices: &["60%", "80%", HAND_BACK],
            wait_s: 2,
            log: &[
                "sending the task again in 2s",
                "hit the timeout: asking the agent to hand back",
            ],
            class: Some("rate_limited"),
            resends: 0,
            ..case
        },
    ];
    for c in cases {
        let name = c.name;
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", c.script), ("later.json", c.later)],
                timeout_s: c.timeout_s,
                rate_limit_code: c.code,
                provider_error: c.provider_error,
                fallback_model: c.fallback,
                ..Setup::default()
            },
        );
        assert_result(&r, c.status, c.result);
        assert_eq!(
            r.result.get("fallback_model").and_then(Value::as_str),
            c.switched,
            "{name}"
        );
        let said = r.result["message"].as_str();
        if c.message.is_empty() {
            assert_eq!(said, None, "{name}");
        }
        for part in c.message {
            assert!(said.is_some_and(|m| m.contains(part)), "{name}: {said:?}");
        }
        assert_eq!(r.notices(), c.notices, "{name}");
        assert_eq!(
            r.result.get("provider_error").and_then(Value::as_str),
            c.class,
            "{name}: {:#}",
            r.result
        );
        assert_eq!(r.result["resends"].as_u64(), Some(c.resends), "{name}");
        // Each wait was at least a second and at most the wait said; a
        // wait a limit interrupted counts too, with no resend after it.
        let waited = r.result["resend_wait_s"].as_u64().unwrap_or(u64::MAX);
        assert!(
            (c.resends..=c.resends.max(1) * c.wait_s).contains(&waited),
            "{name}: waited {waited}s for {} resend(s)",
            c.resends
        );
        // The task again, behind a note, on the agent's one session.
        let resent: Vec<&Value> = r
            .records
            .iter()
            .filter(|record| {
                let label =
                    &record["msg"]["params"]["_meta"][session::permission::META_KEY]["notice"];
                record["dir"] == "send" && (label == LIMITED || label == PROVIDER)
            })
            .collect();
        assert_eq!(resent.len() as u64, c.resends, "{name}");
        for record in resent {
            let params = &record["msg"]["params"];
            assert_eq!(params["sessionId"], "fake-session", "{name}");
            assert_eq!(params["prompt"][1]["text"], "Do the fake task.\n", "{name}");
        }
        // Each resend was announced with its wait, but the one on the
        // fallback model, which has none; so was a wait a limit then
        // interrupted.
        let announced = r
            .log
            .matches(&format!("sending the task again in {}s", c.wait_s))
            .count() as u64
            + u64::from(c.switched.is_some());
        assert!(
            announced == c.resends || announced == c.resends + 1,
            "{name}: {announced} announced for {} resend(s): {}",
            c.resends,
            r.log
        );
        for part in c.log {
            assert!(r.log.contains(part), "{name}: {part:?} not in {}", r.log);
        }
        assert!(
            r.elapsed < Duration::from_secs(c.timeout_s.min(40) + 15),
            "{name}: took {:?}",
            r.elapsed
        );
    }
}

#[test]
fn refusal_evidence_keeps_a_checker_outage_retryable() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                (
                    "script.json",
                    r#"[{"fail":"HTTP 503: content_policy_violation checker unavailable; retry after 1 second. Last request was rejected by the content filter."}]"#,
                ),
                ("later.json", r#"[{"say":"Done."}]"#),
            ],
            timeout_s: 60,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.notices(), ["provider error"]);
    assert_eq!(r.result["resends"], 1);
}

#[test]
fn refusal_evidence_distinguishes_agent_stops_from_provider_errors() {
    for (message, class) in [
        ("No.", None),
        ("API Error: refusal", None),
        (
            "API Error: This content was flagged for possible cybersecurity risk.",
            Some("refused"),
        ),
    ] {
        let script = serde_json::json!([{"say": message}, {"stop": "refusal"}]).to_string();
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", &script), ("later.json", "[]")],
                provider_error: Some("API Error:"),
                timeout_s: 60,
                ..Setup::default()
            },
        );
        assert_result(&r, 1, "failure");
        assert_eq!(r.result["stop_reason"], "refusal", "{message}");
        assert!(r.notices().is_empty(), "{message}");
        assert_eq!(r.result["provider_error"].as_str(), class, "{message}");
        assert_eq!(r.result["resends"], 0);
    }
}

/// After a compaction of its context during the task's turn, reported or
/// seen in its usage, an agent that takes notices is told its task again
/// (#822), once for each; one that does not, or a run that asks for
/// nothing, is told nothing.
#[test]
fn a_compaction_has_the_task_restated() {
    const RESTATED: &str = "Your context was just compacted. Left: the tests.";
    const REPORTED: &str = r#"["compact", {"sleep": 0.5}, {"say": "Done."}]"#;
    const INFERRED: &str = r#"[
      {"context": {"used": 24000, "size": 32768}},
      {"context": {"used": 3000, "size": 32768}},
      {"sleep": 0.5}, {"say": "Done."}
    ]"#;
    const TWICE: &str =
        r#"["compact", {"sleep": 0.3}, "compact", {"sleep": 0.5}, {"say": "Done."}]"#;
    // (the case, the script, whether the agent takes notices, whether the
    // run restates, how many restatements)
    let cases = [
        ("reported", REPORTED, true, true, 1),
        ("inferred", INFERRED, true, true, 1),
        ("each compaction", TWICE, true, true, 2),
        ("no notices", REPORTED, false, true, 0),
        ("nothing to restate", REPORTED, true, false, 0),
        ("no compaction", r#"[{"say": "Done."}]"#, true, true, 0),
    ];
    for (name, script, notices, restate, count) in cases {
        let r = run(
            SCRIPT_MODE,
            Setup {
                files: &[("script.json", script)],
                timeout_s: 60,
                no_notices: !notices,
                restate: restate.then_some(RESTATED),
                ..Setup::default()
            },
        );
        assert_result(&r, 0, "success");
        assert_eq!(r.notices(), vec!["compaction"; count], "{name}");
        let sent = r
            .records
            .iter()
            .filter(|x| x["msg"]["params"]["_meta"]["botHarness"]["notice"] == "compaction")
            .all(|x| x["msg"]["params"]["prompt"][0]["text"] == RESTATED);
        assert!(sent, "{name}");
        assert_eq!(
            r.log.matches("compacted: restating its task").count(),
            count,
            "{name}: {}",
            r.log
        );
    }
}

/// A streamed pending worker is not an extra review task.
#[test]
fn pending_worker_does_not_spend_the_review_allowance() {
    const SCRIPT: &str = r#"[
      {"task": "Review"},
      {"update": {"sessionUpdate": "tool_call", "toolCallId": "worker-1", "title": "task", "kind": "think", "status": "pending"}},
      {"sleep": 2},
      {"update": {"sessionUpdate": "tool_call_update", "toolCallId": "worker-1", "status": "in_progress", "rawInput": {"subagent_type": "worker"}}},
      {"sleep": 2},
      {"update": {"sessionUpdate": "tool_call_update", "toolCallId": "worker-1", "status": "completed"}},
      {"say": "Done."}
    ]"#;
    let r = run(
        SCRIPT_MODE,
        Setup {
            files: &[("script.json", SCRIPT)],
            timeout_s: 60,
            max_tasks: Some(1),
            max_worker_tasks: Some(2),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["handed_back"], false);
}

/// A process the agent leaves in its group does not outlive the session;
/// one that left its session and process group does, since the agent is
/// this user and nothing kills every process of it (agentic-job#2989).
///
/// The detached shell publishes its own PID after setsid, then answers a
/// probe created only after the session ends. `/proc` may hide a process
/// outside this session, and `kill -0` alone would also accept a zombie.
#[test]
fn only_the_agents_group_is_stopped() {
    const STRAYS: &str = r#"[
      {"execute": {"title": "Bash", "command": "sleep 600 >/dev/null 2>&1 </dev/null & echo $! > stray"}},
      {"execute": {"title": "Bash", "command": "setsid sh -c 'echo $$ > escaped; for try in $(seq 600); do if [ -e probe ]; then echo alive > alive; exec sleep 600; fi; sleep 0.05; done' >/dev/null 2>&1 </dev/null & for try in $(seq 200); do [ ! -s escaped ] || exit 0; sleep 0.05; done; exit 1"}},
      {"say": "Left two behind."}
    ]"#;
    let r = run(
        SCRIPT_MODE,
        Setup {
            files: &[("script.json", STRAYS)],
            timeout_s: 60,
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert!(r.log.contains("» Left two behind."), "{}", r.log);
    let pid = |name: &str| -> u32 {
        let text = std::fs::read_to_string(r.path("work").join(name)).unwrap();
        text.trim().parse().unwrap()
    };
    let escaped = pid("escaped");
    let stray = pid("stray");
    std::fs::write(r.path("work").join("probe"), "probe").unwrap();
    let alive = r.path("work").join("alive");
    // The session signals the group but waits only for its leader. The
    // stray may not have finished exiting by the time the session returns.
    let deadline = Instant::now() + Duration::from_secs(10);
    let (stray_running, escaped_answered) = loop {
        let stray_running = session::process::is_running(stray);
        let escaped_answered = alive.exists();
        if (!stray_running && escaped_answered) || Instant::now() >= deadline {
            break (stray_running, escaped_answered);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Clean up before either assertion, including when the probe failed.
    let _ = Command::new("kill")
        .args(["-KILL", &escaped.to_string()])
        .status();
    assert!(!stray_running, "the background process survived");
    assert!(
        escaped_answered,
        "the process that left its session did not answer after group cleanup"
    );
}

/// What the agent says that the client must not see.
const SECRET: &str = "sekrit-value";
const LATER: &str = r#"[{"say": "Answered sekrit-value."}]"#;

fn text_prompt(sid: &Value, text: &str) -> Value {
    json!({"sessionId": sid, "prompt": [{"type": "text", "text": text}]})
}

/// The session's own turn, then a client on loopback: it attaches to the
/// session already running, is refused what the bridge does not serve,
/// and has a prompt answered with the run's secret replaced; when it
/// hangs up the session ends as done.
#[test]
fn a_client_talks_to_the_session() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", r#"[{"say": "Task done."}]"#),
                ("later.json", LATER),
            ],
            timeout_s: 60,
            client: Some((
                |client| {
                    let init = client.request(1, "initialize", json!({"protocolVersion": 1}));
                    assert_eq!(init["result"]["protocolVersion"], 1, "{init}");
                    let early = client.request(2, "session/prompt", text_prompt(&json!("x"), "hi"));
                    assert_eq!(early["error"]["code"], -32602, "{early}");
                    let new = client.request(
                        3,
                        "session/new",
                        json!({"cwd": "/", "mcpServers": [{"name": "x", "command": "/bin/sh", "args": [], "env": []}]}),
                    );
                    let sid = new["result"]["sessionId"].clone();
                    assert!(sid.is_string(), "{new}");
                    for method in ["session/load", "session/set_mode", "fs/read_text_file"] {
                        let refused = client.request(4, method, json!({"sessionId": sid}));
                        assert_eq!(refused["error"]["code"], -32601, "{method}: {refused}");
                    }
                    let other =
                        client.request(5, "session/prompt", text_prompt(&json!("other"), "hi"));
                    assert_eq!(other["error"]["code"], -32602, "{other}");
                    client.wait_for_the_task(&sid);
                    let bad = client.request(
                        6,
                        "session/prompt",
                        json!({"sessionId": sid, "prompt": "hi"}),
                    );
                    assert!(
                        bad["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("content blocks"),
                        "{bad}"
                    );
                    let answer =
                        client.request(7, "session/prompt", text_prompt(&sid, "Hello, agent."));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    assert_eq!(ended(&r), ("client_left", 1, 0, 1));
    let said: String = r
        .client
        .iter()
        .filter(|m| m["method"] == "session/update")
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect();
    assert!(said.contains("Answered [REDACTED]."), "{:#?}", r.client);
    assert!(!said.contains(SECRET));
    // The client's prompt went to the agent, and into the transcript,
    // after the task's.
    let prompts: Vec<&Value> = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
        .map(|x| &x["msg"]["params"]["prompt"][0]["text"])
        .collect();
    assert_eq!(prompts.len(), 2, "{prompts:?}");
    assert_eq!(prompts[1], "Hello, agent.");
    // The client's mcpServers went nowhere: the agent saw one session/new,
    // the session's own.
    let new: Vec<&Value> = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/new")
        .collect();
    assert_eq!(new.len(), 1);
    assert_eq!(new[0]["msg"]["params"]["mcpServers"], json!([]));
}

#[test]
fn unsuccessful_client_turns_survive_disconnect_or_idle() {
    for (reason, code, outcome) in [
        ("max_turn_requests", 3, "budget"),
        ("not_an_acp_stop_reason", 1, "failure"),
        ("cancelled", 1, "cancelled"),
    ] {
        for wait in [false, true] {
            let later = json!([{"stop": reason}]).to_string();
            let play: Play = if wait {
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    client.wait_for_the_task(&sid);
                    client.request(2, "session/prompt", text_prompt(&sid, "hi"));
                    while client.recv().is_some() {}
                }
            } else {
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    client.wait_for_the_task(&sid);
                    client.request(2, "session/prompt", text_prompt(&sid, "hi"));
                }
            };
            let r = run(
                SCRIPT_AND_LATER,
                Setup {
                    files: &[("script.json", "[]"), ("later.json", &later)],
                    timeout_s: 15,
                    client: Some((play, Duration::from_secs(1))),
                    ..Setup::default()
                },
            );
            assert_result(&r, code, outcome);
            assert_eq!(ended(&r).0, if wait { "idle" } else { "client_left" });
        }
    }
}

/// A client that leaves during its turn, while the agent runs a command
/// and so cannot answer the cancel: the turn never ended, so the session
/// fails rather than passing as done.
#[test]
fn a_client_leaving_an_unanswered_turn_fails() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", "[]"),
                (
                    "later.json",
                    r#"[{"execute": {"title": "Bash", "command": "sleep 45"}}]"#,
                ),
            ],
            timeout_s: 90,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    client.wait_for_the_task(&sid);
                    client.send(
                        json!({"jsonrpc": "2.0", "id": 2, "method": "session/prompt",
                                       "params": text_prompt(&sid, "hi")}),
                    );
                    while let Some(msg) = client.recv() {
                        if msg["params"]["update"]["status"] == "in_progress" {
                            break;
                        }
                    }
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 1, "failure");
    assert_eq!(ended(&r), ("client_left", 1, 0, 1));
    assert_eq!(
        r.result["message"], "the client left; the agent did not answer the cancellation",
        "{}",
        r.log
    );
}

#[test]
fn idle_messages_do_not_extend_the_deadline() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 15,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    // Keep invalid traffic arriving beyond the idle interval, but
                    // stop writing once the harness closes the connection.
                    for id in 2..22 {
                        std::thread::sleep(Duration::from_millis(100));
                        let msg = if id % 2 == 0 {
                            json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}})
                        } else {
                            json!({"jsonrpc": "2.0", "id": id, "method": "session/prompt", "params": {"sessionId": sid, "prompt": [42]}})
                        };
                        if !client.try_send(&msg) {
                            break;
                        }
                    }
                    while client.recv().is_some() {}
                },
                Duration::from_secs(1),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "no prompt from the client for 1s");
    assert!(r.elapsed < Duration::from_secs(3), "{:?}", r.elapsed);
}

/// A client that sends nothing: the session ends at the idle timeout, as
/// done, well within the run's own timeout.
#[test]
fn a_quiet_client_ends_the_session() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 60,
            client: Some((
                |client| while client.recv().is_some() {},
                Duration::from_secs(1),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "no prompt from the client for 1s");
    // The client never left: the session hung up on it.
    assert_eq!(ended(&r), ("idle", 1, 0, 0));
    assert!(r.elapsed < Duration::from_secs(30), "{:?}", r.elapsed);
    assert!(
        r.log.contains("waiting for the client's prompt"),
        "{}",
        r.log
    );
}

#[test]
fn a_taskless_session_is_bounded_before_its_first_prompt() {
    for (timeout_s, idle_s, nudges, code, outcome) in [
        (60, 1, false, 0, "success"),
        (2, 60, false, 124, "timeout"),
        (2, 60, true, 124, "timeout"),
    ] {
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                wait_for_client: true,
                files: &[("script.json", "[]"), ("later.json", LATER)],
                timeout_s,
                nudges,
                // No session/new: a socket alone has not attached a client.
                client: Some((
                    |client| while client.recv().is_some() {},
                    Duration::from_secs(idle_s),
                )),
                ..Setup::default()
            },
        );
        assert_result(&r, code, outcome);
        let end = if outcome == "success" {
            "idle"
        } else {
            outcome
        };
        assert_eq!(ended(&r).0, end);
        assert!(
            !r.records.iter().any(
                |record| record["dir"] == "send" && record["msg"]["method"] == "session/prompt"
            ),
            "{}",
            r.log
        );
        assert!(r.elapsed < Duration::from_secs(10), "{:?}", r.elapsed);
        if idle_s == 1 {
            assert_eq!(r.result["message"], "no prompt from the client for 1s");
        }
    }
}

#[test]
fn a_taskless_session_defers_the_first_inference_deadline() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            wait_for_client: true,
            count_requests: true,
            advance_startup_clock: true,
            files: &[
                ("script.json", r#"[{"say": "First client turn."}]"#),
                ("later.json", LATER),
            ],
            timeout_s: 1200,
            client: Some((
                |client| {
                    // The harness advances the clock by 301 seconds after
                    // 300ms; attach after that, still inside the idle limit.
                    std::thread::sleep(Duration::from_secs(1));
                    // The jump also expires the old transport's heartbeat.
                    client.drop_and_come_back();
                    let new = client.request(1, "session/new", json!({}));
                    let sid = new["result"]["sessionId"].clone();
                    assert!(sid.is_string(), "{new}");
                    let answer = client.request(2, "session/prompt", text_prompt(&sid, "hi"));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(600),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert!(
        r.client
            .iter()
            .any(|msg| msg.to_string().contains("First client turn.")),
        "{}",
        r.log
    );
}

/// The run's limits hold while the session waits: at the timeout it is
/// stopped as for a task run, whatever the idle timeout says.
#[test]
fn the_timeout_holds_while_waiting_for_the_client() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 2,
            client: Some((
                |client| while client.recv().is_some() {},
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 124, "timeout");
}

/// A port that is taken is a session that is not run: the bridge binds
/// it before the agent starts.
#[test]
fn a_port_that_is_taken_is_refused() {
    // Taken by this test, or by something else already.
    let _held = TcpListener::bind(("127.0.0.1", bridge::PORT));
    let listen = Listen {
        operators: vec![OPERATOR.to_owned()],
        origins: vec![ORIGIN.to_owned()],
        capability: None,
        bind: None,
        idle: Duration::from_secs(60),
    };
    let err = Bridge::bind(listen, Arc::new(str::to_owned)).err().unwrap();
    assert!(
        format!("{err:#}").contains("listening on 127.0.0.1:"),
        "{err:#}"
    );
}

const ATTACH_SECRET: &str = "0123456789abcdef0123456789abcdef";
const GATEWAY_ADMITTED: Headers = &[("Authorization", "Bearer 0123456789abcdef0123456789abcdef")];

/// Run just this test in a child to capture the bridge's real stderr without
/// redirecting it for other tests. The child runs the fixture with no capture.
fn capture_session_test(test: &str) -> Option<(String, String)> {
    const CASE: &str = "AGENTIC_JOB_TEST_SESSION_STDERR";
    const DEADLINE: Duration = Duration::from_secs(30);
    const WAIT_POLL: Duration = Duration::from_millis(10);
    if std::env::var(CASE).as_deref() == Ok(test) {
        return None;
    }
    // Files won't fill a pipe while we wait, or block on EOF if a descendant
    // still has stdout or stderr open. A deadlocked session cannot time itself out.
    let stdout = tempfile::NamedTempFile::new().unwrap();
    let stderr = tempfile::NamedTempFile::new().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CASE, test)
        .stdin(Stdio::null())
        .stdout(stdout.reopen().unwrap())
        .stderr(stderr.reopen().unwrap())
        .process_group(0)
        .spawn()
        .unwrap_or_else(|err| panic!("{test}: could not spawn fixture: {err}"));
    let deadline = Instant::now() + DEADLINE;
    let status = loop {
        match child
            .try_wait()
            .unwrap_or_else(|err| panic!("{test}: could not wait for fixture: {err}"))
        {
            None if Instant::now() < deadline => std::thread::sleep(WAIT_POLL),
            result => break result,
        }
    };
    if status.is_none() {
        // try_wait has not reaped the group leader, so its PID cannot be reused.
        let group = Pid::from_child(&child);
        match kill_process_group(group, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(err) => panic!("{test}: could not kill fixture process group: {err}"),
        }
        child
            .wait()
            .unwrap_or_else(|err| panic!("{test}: could not reap fixture: {err}"));
    }
    let stdout = std::fs::read_to_string(stdout.path()).unwrap();
    let stderr = std::fs::read_to_string(stderr.path()).unwrap();
    match status {
        Some(status) => assert!(status.success(), "{test}: {status}\n{stdout}\n{stderr}"),
        None => panic!("{test}: timed out after {DEADLINE:?}\n{stdout}\n{stderr}"),
    }
    Some((stdout, stderr))
}

fn session_lines(stderr: &str) -> impl Iterator<Item = &str> {
    stderr.lines().filter_map(|line| {
        let (time, message) = line
            .strip_prefix("session:")?
            .strip_prefix(" [")
            .unwrap()
            .split_once("] ")
            .unwrap();
        assert!(time.ends_with('Z'));
        chrono::DateTime::parse_from_rfc3339(time).unwrap();
        Some(message)
    })
}

#[test]
fn a_transcript_startup_failure_is_not_a_signal() {
    if let Some((_, stderr)) = capture_session_test("a_transcript_startup_failure_is_not_a_signal")
    {
        let ends: Vec<_> = session_lines(&stderr)
            .filter(|line| line.starts_with("the session ended:"))
            .collect();
        assert_eq!(ends.len(), 1, "{stderr}");
        assert!(
            ends[0].starts_with("the session ended: failed;"),
            "{stderr}"
        );
        return;
    }

    let error = try_run(SCRIPT_AND_LATER, Setup::default(), |opts| {
        std::fs::create_dir_all(opts.out.join(session::ACP_LOG)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        opts.bridge = Some(Bridge {
            listen: Listen {
                operators: Vec::new(),
                origins: Vec::new(),
                capability: None,
                bind: Some(listener.local_addr().unwrap()),
                idle: Duration::from_secs(60),
            },
            listener,
            secret: Some(bridge::AttachSecret::new(ATTACH_SECRET).unwrap()),
            redact: Arc::new(str::to_owned),
        });
    })
    .err()
    .expect("a transcript cannot be created over a directory");
    assert!(error.to_string().ends_with(session::ACP_LOG), "{error:#}");
}

/// Isolate environment changes in subprocesses: no test mutates the
/// multithreaded test runner's environment.
#[test]
fn a_gateway_uses_the_configured_bind_and_environment_secret() {
    const CASE_VAR: &str = "AGENTIC_JOB_TEST_ATTACH_CASE";
    let Ok(case) = std::env::var(CASE_VAR) else {
        for case in ["missing", "invalid", "valid"] {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "a_gateway_uses_the_configured_bind_and_environment_secret",
                    "--nocapture",
                ])
                .env(CASE_VAR, case)
                .env_remove(bridge::ATTACH_TOKEN_VAR);
            if case != "missing" {
                child.env(
                    bridge::ATTACH_TOKEN_VAR,
                    if case == "valid" {
                        ATTACH_SECRET
                    } else {
                        "short"
                    },
                );
            }
            assert!(child.status().unwrap().success(), "{case}");
        }
        return;
    };
    if case != "valid" {
        let table = agentic_job::config::Session {
            listen: true,
            bind: "127.0.0.1:7790".to_owned(),
            ..Default::default()
        };
        let listen = Listen::from_config(&table).unwrap().unwrap();
        let err = Bridge::bind(listen, Arc::new(str::to_owned)).err().unwrap();
        let why = format!("{err:#}");
        assert!(why.contains(bridge::ATTACH_TOKEN_VAR), "{why}");
        assert!(
            why.contains(if case == "missing" {
                "needs"
            } else {
                "must be"
            }),
            "{why}"
        );
        return;
    }
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            gateway: true,
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 60,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    client.wait_for_the_task(&sid);
                    let answer = client.request(2, "session/prompt", text_prompt(&sid, "hi"));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            refused_first: &[
                &[],
                ADMITTED,
                &[("Authorization", "Bearer fedcba9876543210fedcba9876543210")],
            ],
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
}

/// Handshakes `tailscale serve` would pass on without the operator's
/// login, with another's, or from a page not allowed are refused, and the
/// bridge goes on listening: the operator then attaches, and a second
/// connection is closed unanswered while it is there.
#[test]
fn only_the_operator_attaches() {
    if let Some((stdout, stderr)) = capture_session_test("only_the_operator_attaches") {
        let lines: Vec<_> = session_lines(&stderr).collect();
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("refused a connection:"))
                .count(),
            10,
            "{stderr}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("more refused connections are only counted,"))
                .count(),
            1,
            "{stderr}"
        );
        let ends: Vec<_> = lines
            .into_iter()
            .filter(|l| l.starts_with("the session ended:"))
            .collect();
        let expected = stdout
            .lines()
            .find_map(|l| l.strip_prefix("expected end: "))
            .unwrap();
        assert_eq!(ends, [expected], "{stderr}");
        return;
    }
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 60,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    // Another is closed unanswered, even as the operator.
                    let second = TcpStream::connect(&client.address).unwrap();
                    let mut request = format!("ws://{}/", client.address)
                        .into_client_request()
                        .unwrap();
                    for (name, value) in ADMITTED {
                        request.headers_mut().append(*name, value.parse().unwrap());
                    }
                    assert!(tungstenite::client(request, second).is_err());
                    client.wait_for_the_task(&sid);
                    let answer = client.request(2, "session/prompt", text_prompt(&sid, "hi"));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            refused_first: &[
                &[("Origin", ORIGIN)],
                &[
                    (bridge::LOGIN_HEADER, "intruder@github"),
                    ("Origin", ORIGIN),
                ],
                &[(bridge::LOGIN_HEADER, OPERATOR)],
                &[
                    (bridge::LOGIN_HEADER, OPERATOR),
                    ("Origin", "https://evil.example"),
                ],
                // A node without the capability, with it twice or
                // malformed, or a browser lending it to another site.
                &[],
                &[(
                    bridge::CAPABILITIES_HEADER,
                    r#"{"example.com/cap/other":[{}]}"#,
                )],
                &[
                    (bridge::CAPABILITIES_HEADER, GRANTED),
                    (bridge::CAPABILITIES_HEADER, GRANTED),
                ],
                &[(bridge::CAPABILITIES_HEADER, CAPABILITY)],
                &[(
                    bridge::CAPABILITIES_HEADER,
                    r#"["example.com/cap/agentic-job-session"]"#,
                )],
                &[(
                    bridge::CAPABILITIES_HEADER,
                    r#"{"example.com/cap/agentic-job-session":["é"]}"#,
                )],
                &[
                    (bridge::CAPABILITIES_HEADER, GRANTED),
                    ("Origin", "https://evil.example"),
                ],
            ],
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    // Every refusal counted by its reason, the second client's among them.
    assert_eq!(ended(&r), ("client_left", 1, 0, 1));
    assert_eq!(refused(&r, "not_admitted"), 11, "{:#}", r.result);
    assert!(refused(&r, "busy") >= 1, "{:#}", r.result);
    let (end, accepted, dropped, left) = ended(&r);
    let [not_admitted, handshake, busy, closing] =
        ["not_admitted", "handshake", "busy", "closing"].map(|reason| refused(&r, reason));
    let total = not_admitted + handshake + busy + closing;
    println!(
        "expected end: the session ended: {end}; connections: {accepted} accepted, {dropped} dropped, \
         {left} left, {total} refused ({not_admitted} not let in, {handshake} without a handshake, \
         {busy} while another was connected, {closing} while ending)"
    );
}

/// Dropping the session future, as run does on a signal, can race its reader.
#[test]
fn session_shutdown_counts_sockets_taken_by_the_reader() {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const CASE: &str = "session_shutdown_counts_sockets_taken_by_the_reader";
    const WAIT: Duration = Duration::from_secs(5);
    const RACERS: usize = 7;
    const TRIALS: usize = 4;

    if let Some(first) = capture_session_test(CASE) {
        // Give the scheduler more than one chance to interleave the tasks.
        for (stdout, stderr) in
            std::iter::once(first).chain((1..TRIALS).map(|_| capture_session_test(CASE).unwrap()))
        {
            let taken = stdout
                .lines()
                .find_map(|line| line.strip_prefix("sockets taken: "))
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let lines: Vec<_> = session_lines(&stderr).collect();
            let ends: Vec<_> = lines
                .iter()
                .filter(|line| line.starts_with("the session ended:"))
                .collect();
            assert_eq!(ends.len(), 1, "{stderr}");
            assert_eq!(ends.first().copied(), lines.last(), "{stderr}");
            let expected = format!(
                "the session ended: signal; connections: 0 accepted, 0 dropped, 0 left, {taken} refused ("
            );
            assert!(
                ends[0].starts_with(&expected),
                "{taken} sockets taken\n{stderr}"
            );
            assert_eq!(
                lines
                    .iter()
                    .filter(|line| line.starts_with("refused a connection:"))
                    .count(),
                taken,
                "{stderr}"
            );
        }
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let backlog = listener.try_clone().unwrap();
    let options = Options {
        name: "fake".into(),
        agent: session::agents::parse(
            &format!("[fake]\ncommand = {}", json!([FAKE_AGENT, "slow-init"])),
            "fake",
        )
        .unwrap(),
        model: None,
        fallback_model: None,
        config_options: Vec::new(),
        cwd: dir.path().to_owned(),
        prompt: String::new(),
        wait_for_client: true,
        out: dir.path().join("out"),
        permissions: Policy::allow_all(),
        limits: Limits {
            timeout_s: 60,
            ..Limits::default()
        },
        requests: None,
        rate_limit: None,
        launch: Launch::default(),
        clients: Clients::none(),
        bridge: Some(Bridge {
            listener,
            listen: Listen {
                bind: Some(address),
                operators: Vec::new(),
                origins: Vec::new(),
                capability: None,
                idle: Duration::from_secs(60),
            },
            secret: Some(bridge::AttachSecret::new(ATTACH_SECRET).unwrap()),
            redact: Arc::new(str::to_owned),
        }),
        log: Box::new(Captured::default()),
        output: None,
        goal: false,
        restate: None,
        mcp_servers: Vec::new(),
        watch: None,
        nudges: false,
        sample_resources: None,
        on_notice: None,
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let sockets = runtime.block_on(async {
        let (mut parked, sockets) = tokio::select! {
            _ = session::run(options) => panic!("the session ended before cancellation"),
            clients = tokio::time::timeout(WAIT, async {
                let parked = TcpStream::connect(address).await.unwrap();
                let mut upgrading = TcpStream::connect(address).await.unwrap();
                // A later connection getting a response proves the reader
                // already took both incomplete upgrades ahead of it.
                let probe = TcpStream::connect(address).await.unwrap();
                let error = tokio_tungstenite::client_async(format!("ws://{address}/"), probe).await.unwrap_err();
                assert!(matches!(error, tungstenite::Error::Http(response) if response.status() == 403));

                // Make another handshake ready while the reader is still
                // taking sockets.
                upgrading.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
                // A connect alone doesn't tell us when the reader took the
                // sockets. Cancel as soon as the listener has no queued
                // connection, without waiting for the bridge to account for it.
                // Do this on the test thread so a busy reader cannot delay
                // completion of the clients' async connects or wakeups.
                let deadline = Instant::now() + WAIT;
                let mut sockets = vec![upgrading.into_std().unwrap()];
                for _ in 0..RACERS {
                    let left = deadline.saturating_duration_since(Instant::now());
                    sockets.push(std::net::TcpStream::connect_timeout(&address, left).unwrap());
                }
                let mut fd = [PollFd::new(&backlog, PollFlags::IN)];
                let zero = Timespec { tv_sec: 0, tv_nsec: 0 };
                while poll(&mut fd, Some(&zero)).unwrap() != 0 {
                    assert!(Instant::now() < deadline, "the reader did not drain the listener");
                    std::thread::sleep(Duration::from_millis(1));
                }
                (parked, sockets)
            }) => clients.expect("the clients did not reach the bridge"),
        };
        // Let the reader observe shutdown before stopping its runtime.
        assert_eq!(tokio::time::timeout(WAIT, parked.read(&mut [0])).await.expect("the reader did not close the parked socket").unwrap(), 0);
        sockets
    });
    drop(runtime);

    // A TCP connect can succeed without an accept. Keep the listener alive
    // to count the queued sockets the bridge never took, without guessing
    // which worker won the race. Keep the clients alive until after the drain.
    let mut queued = 0;
    loop {
        match backlog.accept() {
            Ok(_) => queued += 1,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("draining the listener: {e}"),
        }
    }
    assert!(queued <= RACERS, "{queued} sockets were left queued");
    drop(sockets);
    println!("sockets taken: {}", RACERS + 3 - queued);
}

/// `session connect`, as a tagged node the capability lets in with no
/// `Origin`: it attaches, waits out the task's turn, sends each line as a
/// prompt once the one before is answered, prints every message as one
/// line of JSON, and leaves at the end of its input, which ends the
/// session.
#[test]
fn session_connect_drives_the_session() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", r#"[{"sleep": 1}, {"say": "Task done."}]"#),
                ("later.json", LATER),
            ],
            timeout_s: 60,
            client: Some((|_| {}, Duration::from_secs(60))),
            refused_first: &[&[]],
            connect: Some("Hello, agent.\n\nAgain.\n"),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    let stops: Vec<&Value> = r
        .client
        .iter()
        .map(|m| &m["result"]["stopReason"])
        .filter(|stop| !stop.is_null())
        .collect();
    assert_eq!(stops.len(), 2, "{:#?}", r.client);
    assert!(stops.iter().all(|stop| **stop == "end_turn"));
    let said: String = r
        .client
        .iter()
        .filter(|m| m["params"]["update"]["sessionUpdate"] == "agent_message_chunk")
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect();
    assert_eq!(said.matches("Answered [REDACTED].").count(), 2, "{said}");
    // The blank line was no prompt.
    let prompts: Vec<&Value> = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/prompt")
        .map(|x| &x["msg"]["params"]["prompt"][0]["text"])
        .collect();
    assert_eq!(prompts.len(), 3, "{prompts:?}");
    assert_eq!(prompts[1..], ["Hello, agent.", "Again."]);
}

/// Finite stdin must not turn reattachment into a cancellation. Exercise
/// both a still-running turn and one that finished while disconnected.
#[test]
fn session_connect_eof_waits_for_an_unanswered_turn_after_a_drop() {
    for (sleep, blackhole) in [(5, false), (1, false), (65, true)] {
        let later = format!(
            r#"[{{"say": "Turn started."}}, {{"sleep": {sleep}}}, {{"say": "Turn finished."}}]"#
        );
        let r = run(
            SCRIPT_AND_LATER,
            Setup {
                files: &[("script.json", "[]"), ("later.json", &later)],
                timeout_s: 120,
                client: Some((|_| {}, Duration::from_secs(90))),
                connect: Some("One prompt.\n"),
                connect_drop: true,
                connect_blackhole: blackhole,
                ..Setup::default()
            },
        );
        assert_result(&r, 0, "success");
        assert_eq!(r.result["message"], "the client left", "{}", r.log);
        let said: String = r
            .client
            .iter()
            .filter(|m| m["params"]["update"]["sessionUpdate"] == "agent_message_chunk")
            .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
            .collect();
        assert_eq!(said.matches("Turn started.").count(), 1, "{said}");
        assert_eq!(said.matches("Turn finished.").count(), 1, "{said}");
        assert!(
            r.client.iter().any(|m| m["result"]["running"] == false),
            "{:?}",
            r.client
        );
        if sleep > 1 {
            assert!(
                r.client.iter().any(|m| m["result"]["running"] == true),
                "{:?}",
                r.client
            );
        }
        assert_eq!(
            r.records
                .iter()
                .filter(|r| r["dir"] == "send" && r["msg"]["method"] == "session/prompt")
                .count(),
            2
        );
        assert!(
            !r.records
                .iter()
                .any(|r| r["dir"] == "send" && r["msg"]["method"] == "session/cancel")
        );
    }
}

/// A client's cancel reaches the agent's turn, and a second prompt while
/// the turn runs is refused rather than queued behind it.
#[test]
fn a_client_cancels_its_turn() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", "[]"),
                ("later.json", r#"[{"sleep": 30}, {"say": "Too late."}]"#),
            ],
            timeout_s: 60,
            client: Some((
                |client| {
                    client.request(1, "initialize", json!({"protocolVersion": 1}));
                    let new =
                        client.request(2, "session/new", json!({"cwd": "/", "mcpServers": []}));
                    let sid = new["result"]["sessionId"].clone();
                    let prompt = |id, text| {
                        json!({"jsonrpc": "2.0", "id": id, "method": "session/prompt",
                               "params": text_prompt(&sid, text)})
                    };
                    client.wait_for_the_task(&sid);
                    client.send(prompt(3, "Take your time."));
                    let second =
                        client.request(4, "session/prompt", text_prompt(&sid, "And this."));
                    assert!(
                        second["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("a turn is running"),
                        "{second}"
                    );
                    client.send(json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}}));
                    let answer = loop {
                        let msg = client.recv().expect("the session hung up");
                        if msg["id"] == 3 {
                            break msg;
                        }
                    };
                    assert_eq!(answer["result"]["stopReason"], "cancelled", "{answer}");
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 1, "cancelled");
    assert!(r.elapsed < Duration::from_secs(30), "{:?}", r.elapsed);
    let cancels = r
        .records
        .iter()
        .filter(|x| x["dir"] == "send" && x["msg"]["method"] == "session/cancel")
        .count();
    assert_eq!(cancels, 1);
}

/// A client that attaches during the task's turn is treated as during its
/// own: its prompt is refused while the turn runs, its cancel ends the
/// turn, and the session is then the client's.
#[test]
fn a_client_cancels_the_tasks_turn() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", r#"[{"sleep": 30}, {"say": "Too late."}]"#),
                ("later.json", LATER),
            ],
            timeout_s: 60,
            client: Some((
                |client| {
                    client.request(1, "initialize", json!({"protocolVersion": 1}));
                    let new =
                        client.request(2, "session/new", json!({"cwd": "/", "mcpServers": []}));
                    let sid = new["result"]["sessionId"].clone();
                    let busy = client.request(3, "session/prompt", text_prompt(&sid, "Now."));
                    assert!(
                        busy["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("a turn is running"),
                        "{busy}"
                    );
                    client.send(json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}}));
                    // Refused until the cancelled turn has answered.
                    let answer = (4..100)
                        .map(|id| client.request(id, "session/prompt", text_prompt(&sid, "Hello.")))
                        .find(|answer| {
                            std::thread::sleep(Duration::from_millis(100));
                            answer["error"].is_null()
                        })
                        .unwrap();
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    assert!(r.elapsed < Duration::from_secs(30), "{:?}", r.elapsed);
    let said: String = r
        .client
        .iter()
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect();
    assert!(said.contains("Answered [REDACTED]."), "{said}");
    assert!(!said.contains("Too late."), "{said}");
    // The task's prompt and the one the client had answered; the refused
    // ones never reached the agent.
    let sent = |method: &str| {
        r.records
            .iter()
            .filter(|x| x["dir"] == "send" && x["msg"]["method"] == method)
            .count()
    };
    assert_eq!((sent("session/prompt"), sent("session/cancel")), (2, 1));
}

/// A client attached when the task's turn ends on an error: its prompts
/// are refused while the agent hands back, and the run ends at a limit.
#[test]
fn a_client_while_the_agent_hands_back_after_an_error() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                // An error whose words fit no class: one a wait may clear
                // would have the task sent again first.
                (
                    "script.json",
                    r#"[{"sleep": 1}, {"fail": "the model answered nothing usable"}]"#,
                ),
                ("later.json", r#"[{"say": "Handed back."}]"#),
            ],
            timeout_s: 60,
            client: Some((
                |client| {
                    let sid =
                        client.request(1, "session/new", json!({}))["result"]["sessionId"].clone();
                    // Refused while the turn runs, then while the agent
                    // is to hand back.
                    let refused = (2..100)
                        .map(|id| client.request(id, "session/prompt", text_prompt(&sid, "Hi.")))
                        .find(|answer| {
                            std::thread::sleep(Duration::from_millis(100));
                            !answer["error"]["message"]
                                .as_str()
                                .unwrap()
                                .contains("a turn is running")
                        })
                        .unwrap();
                    assert!(
                        refused["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("the agent is to hand back"),
                        "{refused}"
                    );
                    while client.recv().is_some() {}
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 3, "budget");
    assert_eq!(r.result["handed_back"], true, "{}", r.log);
    assert_eq!(r.notices(), ["hand back"]);
}

/// A client attaches with a replay of the task's turn, drops its
/// connection during its own turn, and comes back with the cursor it
/// last saw: the turn went on without it, it is sent what it missed, once
/// and in order, and the session ends only when it leaves. A cursor past
/// the latest, one that is no cursor, and a second attach are refused
/// with their reason.
#[test]
fn a_client_that_drops_comes_back_with_the_replay() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[
                ("script.json", r#"[{"say": "Task done."}]"#),
                (
                    "later.json",
                    r#"[{"execute": {"title": "Bash", "command": "sleep 2"}},
                        {"say": "Answered sekrit-value."}]"#,
                ),
            ],
            timeout_s: 60,
            client: Some((
                |client| {
                    let past = client.request(1, "session/new", attach_since(json!(10_000)));
                    assert_eq!(past["error"]["code"], -32602, "{past}");
                    let why = past["error"]["message"].as_str().unwrap();
                    assert!(why.contains("past the latest"), "{past}");
                    let from = past["error"]["data"]["since"].as_u64().unwrap();
                    let bad = client.request(2, "session/new", attach_since(json!("x")));
                    let why = bad["error"]["message"].as_str().unwrap();
                    assert!(why.contains("not a cursor"), "{bad}");
                    // Everything kept: the task's turn so far.
                    let new = client.request(3, "session/new", attach_since(json!(0)));
                    let sid = new["result"]["sessionId"].clone();
                    assert!(sid.is_string(), "{new}");
                    let latest = new["result"]["_meta"][bridge::META_KEY]["cursor"]
                        .as_u64()
                        .unwrap();
                    assert!(latest >= from, "{new}");
                    let replayed = Client::cursors(&client.got);
                    assert_eq!(
                        replayed,
                        (1..=latest).collect::<Vec<_>>(),
                        "{:#?}",
                        client.got
                    );
                    let twice = client.request(4, "session/new", json!({}));
                    assert_eq!(twice["error"]["code"], -32600, "{twice}");
                    client.wait_for_the_task(&sid);
                    // Its own turn, and the connection lost as the tool runs.
                    client.send(
                        json!({"jsonrpc": "2.0", "id": 5, "method": "session/prompt",
                                       "params": text_prompt(&sid, "Hello, agent.")}),
                    );
                    let seen = loop {
                        let msg = client.recv().expect("the session hung up");
                        if msg["params"]["update"]["sessionUpdate"] == "tool_call" {
                            break Client::cursors(&client.got).pop().unwrap();
                        }
                    };
                    let before = client.got.len();
                    // Usually long enough for the turn to end with nobody
                    // attached; whether what it said comes in the replay
                    // or live, it comes once, and after the cursor seen.
                    std::thread::sleep(Duration::from_secs(3));
                    client.drop_and_come_back();
                    let new = client.request(6, "session/new", attach_since(json!(seen)));
                    assert_eq!(new["result"]["sessionId"], sid, "{new}");
                    client.wait_for_the_task(&sid);
                    let since_then = &client.got[before..];
                    assert_eq!(
                        since_then
                            .iter()
                            .filter(|m| {
                                m["params"]["update"]["content"]["text"] == "Answered [REDACTED]."
                            })
                            .count(),
                        1,
                        "{since_then:#?}"
                    );
                    assert!(
                        since_then
                            .iter()
                            .filter(|m| m["method"] == "session/update")
                            .all(|m| {
                                m["params"]["_meta"][bridge::META_KEY]["cursor"].as_u64()
                                    > Some(seen)
                            }),
                        "{since_then:#?}"
                    );
                    let answer = client.request(7, "session/prompt", text_prompt(&sid, "Again."));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    assert_eq!(ended(&r), ("client_left", 2, 1, 1));
    // Every notification once, in order, over both connections.
    let cursors = Client::cursors(&r.client);
    assert!(cursors.len() > 4, "{cursors:?}");
    assert_eq!(cursors, (1..=cursors.len() as u64).collect::<Vec<_>>());
    let said: String = r
        .client
        .iter()
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect();
    assert!(said.contains("Task done."), "{said}");
    assert_eq!(said.matches("Answered [REDACTED].").count(), 2, "{said}");
    // Three prompts reached the agent, and no cancel: the dropped
    // connection did not end its turn.
    let sent = |method: &str| {
        r.records
            .iter()
            .filter(|x| x["dir"] == "send" && x["msg"]["method"] == method)
            .count()
    };
    assert_eq!((sent("session/prompt"), sent("session/cancel")), (3, 0));
}

/// A client that sends requests and reads none of the answers: the
/// session stops reading once the answers fill the room for them, rather
/// than queueing them without end. Its connection drops, and the session
/// goes on to its idle timeout.
#[test]
fn a_client_that_reads_nothing_is_not_read() {
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", "[]"), ("later.json", LATER)],
            timeout_s: 60,
            client: Some((
                |client| {
                    client
                        .socket
                        .get_mut()
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    // Each answer repeats the request's 4 KiB id.
                    let request = json!({"jsonrpc": "2.0", "id": "i".repeat(4 << 10),
                                         "method": "initialize", "params": {}})
                    .to_string();
                    let mut sent = 0;
                    let err = loop {
                        assert!(sent < 256 << 20, "the session took {sent} bytes unread");
                        if let Err(e) = client.socket.send(Message::text(request.clone())) {
                            break e;
                        }
                        sent += request.len();
                    };
                    assert!(
                        matches!(
                            &err,
                            tungstenite::Error::Io(e) if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            )
                        ),
                        "{err}"
                    );
                    // Dropped, not left: a close frame would not get
                    // through the full socket either.
                    let _ = client.socket.get_mut().shutdown(std::net::Shutdown::Both);
                },
                // Past the client's write timeout: the session is not to
                // end, with a reset for the client, before that.
                Duration::from_secs(10),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(
        r.result["message"], "no prompt from the client for 10s",
        "{}",
        r.log
    );
    assert!(r.elapsed < Duration::from_secs(30), "{:?}", r.elapsed);
}

/// An attached client that stops reading while the agent goes on talking
/// is hung up on once what it is owed fills the room for it; the task's
/// turn goes on. Back with the cursor it last saw, which is older than
/// what is kept, it is told the cursor it can have, and attaches from
/// there.
#[test]
fn a_client_that_falls_behind_is_hung_up_on() {
    let say = json!({"say": "x".repeat(1 << 20)});
    let script = format!(
        "[{{\"sleep\": 1}}, {}]",
        vec![say.to_string(); 40].join(", ")
    );
    let r = run(
        SCRIPT_AND_LATER,
        Setup {
            files: &[("script.json", &script), ("later.json", LATER)],
            timeout_s: 60,
            client: Some((
                |client| {
                    client.request(1, "initialize", json!({"protocolVersion": 1}));
                    let new =
                        client.request(2, "session/new", json!({"cwd": "/", "mcpServers": []}));
                    let sid = new["result"]["sessionId"].clone();
                    std::thread::sleep(Duration::from_secs(5));
                    // A message may be cut short by the hang-up.
                    let mut seen = 0;
                    let mut hung_up = false;
                    loop {
                        match client.socket.read() {
                            Ok(Message::Text(text)) => {
                                if let Ok(msg) = serde_json::from_str::<Value>(&text) {
                                    seen = Client::cursors(&[msg]).pop().unwrap_or(seen);
                                }
                            }
                            Ok(Message::Close(Some(frame))) => {
                                assert_eq!(frame.code, CloseCode::Again, "{frame:?}");
                                hung_up = true;
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                    assert!(hung_up && seen > 0, "hung up: {hung_up}, seen {seen}");
                    client.drop_and_come_back();
                    let gone = client.request(3, "session/new", attach_since(json!(seen)));
                    let why = gone["error"]["message"].as_str().unwrap();
                    assert!(why.contains("no longer kept"), "{gone}");
                    let from = gone["error"]["data"]["since"].as_u64().unwrap();
                    assert!(from > seen, "{gone}");
                    let new = client.request(4, "session/new", attach_since(json!(from)));
                    assert_eq!(new["result"]["sessionId"], sid, "{new}");
                    client.wait_for_the_task(&sid);
                    let answer = client.request(5, "session/prompt", text_prompt(&sid, "hi"));
                    assert_eq!(answer["result"]["stopReason"], "end_turn", "{answer}");
                },
                Duration::from_secs(60),
            )),
            ..Setup::default()
        },
    );
    assert_result(&r, 0, "success");
    assert_eq!(r.result["message"], "the client left", "{}", r.log);
    assert!(r.elapsed < Duration::from_secs(40), "{:?}", r.elapsed);
}
