//! Wire-level compatibility with the external AWF sidecar. No real clients or credentials.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const AWF_REV: &str = "ceeeaf9d3457472021c36d234070b37d4a910d82";
const PLACEHOLDER: &str = "mock-client-placeholder";
const ANTHROPIC_KEY: &str = "mock-anthropic-key";
const OPENAI_KEY: &str = "mock-openai-key";
const IDENTITY: &str = "mock-identity-bearer";
const AUDIENCE: &str = "mock-anthropic";
const CLAUDE: &str = "claude-sonnet-4-5";
const OPENAI: &str = "gpt-4o";
const IO_TIMEOUT: Duration = Duration::from_secs(4);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Default)]
struct Mock {
    mints: AtomicUsize,
    exchanges: AtomicUsize,
    streamed_with: AtomicUsize,
    client_saw_first_event: AtomicBool,
}

fn json_response(mut stream: &TcpStream, status: &str, body: Value) -> std::io::Result<()> {
    let body = body.to_string();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn events(path: &str) -> (&'static str, &'static str) {
    match path {
        "/v1/messages" => (
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ),
        "/v1/responses" => (
            "event: response.created\ndata: {\"type\":\"response.created\"}\n\n",
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
        ),
        _ => (
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"mock\"}}]}\n\n",
            "data: [DONE]\n\n",
        ),
    }
}

fn stream_response(mut stream: &TcpStream, path: &str, mock: &Mock) -> std::io::Result<()> {
    let (first, last) = events(path);
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{first}\r\n",
        first.len()
    )?;
    // A buffered proxy cannot get the terminal event until the client sees event one.
    let deadline = Instant::now() + IO_TIMEOUT;
    while !mock.client_saw_first_event.load(SeqCst) {
        if Instant::now() >= deadline {
            return Ok(());
        }
        thread::sleep(POLL_INTERVAL);
    }
    write!(stream, "{:x}\r\n{last}\r\n0\r\n\r\n", last.len())
}

fn serve(stream: TcpStream, mock: &Mock) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut request = line.split_whitespace();
    let (Some(method), Some(path)) = (request.next(), request.next()) else {
        return Ok(());
    };
    let mut headers = std::collections::BTreeMap::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let header = |name| headers.get(name).map_or("", String::as_str);
    let size: usize = header("content-length").parse().unwrap_or_default();
    if size > 8192 {
        return json_response(&stream, "413 Payload Too Large", json!({}));
    }
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let authorization = header("authorization");
    let response = match (method, path) {
        ("GET", "/identity?audience=mock-anthropic")
            if authorization == format!("Bearer {IDENTITY}") =>
        {
            let n = mock.mints.fetch_add(1, SeqCst) + 1;
            json!({"value": format!("mock-assertion-{n}")})
        }
        ("POST", "/exchange") => {
            let n = mock.exchanges.load(SeqCst) + 1;
            let expected = json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": format!("mock-assertion-{n}"),
                "federation_rule_id": "mock-rule", "organization_id": "mock-org",
                "service_account_id": "mock-account", "workspace_id": "mock-workspace",
            });
            if body != expected || mock.mints.load(SeqCst) != n {
                return json_response(&stream, "400 Bad Request", json!({}));
            }
            mock.exchanges.store(n, SeqCst);
            json!({"access_token": format!("mock-exchanged-{n}"), "expires_in": if n == 1 { 5 } else { 3600 }})
        }
        _ => {
            // Only the fixture's injected credential can get a success response.
            let (model, auth_generation) = match (header("x-api-key"), authorization) {
                (ANTHROPIC_KEY, "") => (CLAUDE, 0),
                ("", value) if value == format!("Bearer {OPENAI_KEY}") => (OPENAI, 0),
                ("", "Bearer mock-exchanged-1") => (CLAUDE, 1),
                ("", "Bearer mock-exchanged-2") => (CLAUDE, 2),
                _ => return json_response(&stream, "401 Unauthorized", json!({})),
            };
            match (method, path) {
                ("GET", "/v1/models") => json!({"data": [{"id": model}]}),
                ("POST", "/v1/messages" | "/v1/chat/completions" | "/v1/responses")
                    if body["stream"] == true && body["model"] == model =>
                {
                    mock.streamed_with.store(auth_generation, SeqCst);
                    return stream_response(&stream, path, mock);
                }
                // AWF's startup probe posts an empty message body to validate the key.
                ("POST", "/v1/messages") => {
                    return json_response(&stream, "400 Bad Request", json!({}));
                }
                _ => return json_response(&stream, "404 Not Found", json!({})),
            }
        }
    };
    json_response(&stream, "200 OK", response)
}

struct Sidecar {
    child: Child,
    scratch: tempfile::TempDir,
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking()
            && let Ok(log) = fs::read_to_string(self.scratch.path().join("awf.log"))
        {
            eprintln!("{log}");
        }
    }
}

fn probe_stream(client: &ureq::Agent, base: &str, route: &str, model: &str, mock: &Mock) {
    mock.client_saw_first_event.store(false, SeqCst);
    mock.streamed_with.store(usize::MAX, SeqCst);
    let mut body = match route {
        "messages" => json!({"messages":[{"role":"user","content":"mock"}], "max_tokens":16}),
        "responses" => json!({"input":"mock"}),
        _ => json!({"messages":[{"role":"user","content":"mock"}]}),
    };
    body["stream"] = json!(true);
    body["model"] = json!(model);
    let mut response = client
        .post(format!("{base}/{route}"))
        .header("authorization", format!("Bearer {PLACEHOLDER}"))
        .header("content-type", "application/json")
        .send(body.to_string())
        .unwrap_or_else(|err| panic!("{route} request: {err}"));
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut reader = response.body_mut().as_reader();
    let (first, last) = events(&format!("/v1/{route}"));
    let mut expect_frame = |expected: &str| {
        let mut actual = vec![0; expected.len()];
        reader
            .read_exact(&mut actual)
            .unwrap_or_else(|err| panic!("{route} SSE frame: {err}"));
        assert_eq!(
            String::from_utf8_lossy(&actual),
            expected,
            "{route} SSE frame"
        );
    };
    expect_frame(first);
    mock.client_saw_first_event.store(true, SeqCst);
    expect_frame(last);
}

fn wait_for(mut ready: impl FnMut() -> bool, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        thread::sleep(POLL_INTERVAL);
    }
}

#[test]
#[ignore = "requires pinned external AWF dependencies and a loopback-only namespace; run just awf-spike"]
fn standalone_awf() {
    // Refuse direct runs that could reach live endpoints through a normal interface.
    assert_eq!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect::<Vec<_>>(),
        ["lo"],
        "run via just awf-spike"
    );
    let checkout = std::env::var("AWF_SPIKE_CHECKOUT").expect("run via just awf-spike");
    let source = Path::new(&checkout).canonicalize().unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&source)
            .args(args)
            .output()
            .unwrap()
    };
    let head = git(&["rev-parse", "HEAD"]);
    assert!(head.status.success());
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), AWF_REV);
    assert!(
        git(&["diff", "--quiet", "HEAD", "--", "containers/api-proxy"])
            .status
            .success(),
        "use unchanged AWF source"
    );

    let anthropic = format!("{}/v1", std::env::var("ANTHROPIC_BASE_URL").unwrap());
    let openai = std::env::var("OPENAI_BASE_URL").unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let mock = Arc::new(Mock::default());
    let state = Arc::clone(&mock);
    // The test process owns the fixture thread; it exits with the process.
    thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = serve(stream.unwrap(), &state);
        }
    });
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(IO_TIMEOUT))
        .build()
        .into();

    for federation in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let log = File::create(tmp.path().join("awf.log")).unwrap();
        let mut cmd = Command::new("node");
        cmd.current_dir(source.join("containers/api-proxy"))
            .arg("server.js")
            .env_clear()
            .env("HOME", tmp.path())
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("AWF_MODEL_CATALOGUE", r#"{"enabled":false}"#)
            .env("AWF_API_PROXY_LOG_DIR", tmp.path())
            .env("AWF_TOKEN_LOG_DIR", tmp.path())
            .env("OPENAI_API_TARGET", &upstream)
            .env("OPENAI_API_BASE_PATH", "/v1")
            .env("ANTHROPIC_API_TARGET", &upstream)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        if federation {
            cmd.env("AWF_AUTH_TYPE", "github-oidc")
                .env("AWF_AUTH_PROVIDER", "anthropic")
                .env(
                    "ACTIONS_ID_TOKEN_REQUEST_URL",
                    format!("{upstream}/identity"),
                )
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", IDENTITY)
                .env("AWF_AUTH_OIDC_AUDIENCE", AUDIENCE)
                .env(
                    "AWF_AUTH_ANTHROPIC_TOKEN_URL",
                    format!("{upstream}/exchange"),
                )
                .env("AWF_AUTH_ANTHROPIC_FEDERATION_RULE_ID", "mock-rule")
                .env("AWF_AUTH_ANTHROPIC_ORGANIZATION_ID", "mock-org")
                .env("AWF_AUTH_ANTHROPIC_SERVICE_ACCOUNT_ID", "mock-account")
                .env("AWF_AUTH_ANTHROPIC_WORKSPACE_ID", "mock-workspace");
        } else {
            cmd.env("OPENAI_API_KEY", OPENAI_KEY)
                .env("ANTHROPIC_API_KEY", ANTHROPIC_KEY);
        }
        let _sidecar = Sidecar {
            child: cmd.spawn().unwrap(),
            scratch: tmp,
        };
        {
            let models = |base: &str, model: &str| {
                wait_for(
                    || {
                        client
                            .get(format!("{base}/models"))
                            .header("authorization", format!("Bearer {PLACEHOLDER}"))
                            .call()
                            .ok()
                            .and_then(|mut response| response.body_mut().read_to_string().ok())
                            .and_then(|body| serde_json::from_str::<Value>(&body).ok())
                            .and_then(|body| {
                                body["data"]
                                    .as_array()
                                    .map(|models| models.iter().any(|m| m["id"] == model))
                            })
                            .unwrap_or(false)
                    },
                    model,
                );
            };
            models(&anthropic, CLAUDE);
            probe_stream(&client, &anthropic, "messages", CLAUDE, &mock);
            if federation {
                // A slow startup may already be using generation two. The
                // exchange fixture still requires both ordered mint/exchange pairs.
                assert!(matches!(mock.streamed_with.load(SeqCst), 1 | 2));
                wait_for(
                    || mock.exchanges.load(SeqCst) == 2,
                    "automatic Anthropic refresh",
                );
                wait_for(
                    || {
                        probe_stream(&client, &anthropic, "messages", CLAUDE, &mock);
                        mock.streamed_with.load(SeqCst) == 2
                    },
                    "refreshed Anthropic bearer upstream",
                );
                eprintln!(
                    "Anthropic: mock identity mint, exchange and refreshed credential observed"
                );
            } else {
                assert_eq!(mock.streamed_with.load(SeqCst), 0);
                eprintln!(
                    "Claude Code wire shape: models and Messages SSE with stored-key injection"
                );
                models(&openai, OPENAI);
                for route in ["chat/completions", "responses"] {
                    probe_stream(&client, &openai, route, OPENAI, &mock);
                    assert_eq!(mock.streamed_with.load(SeqCst), 0);
                    eprintln!(
                        "OpenCode wire shape: models and {route} SSE with stored-key injection"
                    );
                }
            }
        }
    }
}
