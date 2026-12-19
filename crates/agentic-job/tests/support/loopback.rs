//! A forge on loopback that records what `publish` and `apply` send it,
//! and `publish` run as apply.yml's step runs it against one.
#![allow(dead_code, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// The variables proxying requests to the loopback forge elsewhere.
pub const PROXY_VARS: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

/// One request as the loopback forge saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: Value,
}

/// A forge on loopback that answers each request with ANSWER's status
/// and JSON, and records it.
pub struct Forge {
    pub url: String,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl Forge {
    pub fn new(mut answer: impl FnMut(&str, &str) -> (u16, Value) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let path = parts.next().unwrap_or_default().to_owned();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let route = path.split('?').next().unwrap();
                let (status, answer) = answer(&method, route);
                record.lock().unwrap().push(Seen { method, path, body });
                let answer = answer.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        Self { url, seen }
    }

    /// The bodies of the comments posted, in order.
    pub fn comments(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.method == "POST" && seen.path.ends_with("/comments"))
            .map(|seen| seen.body["body"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// Runs BIN's `publish` on the checked ITEMS of a run for REPO against
/// FORGE, as apply.yml's step does: DIR holds the run's `policy.json` and
/// check's upload in `checked`, and gets publish's files; HANDLERS is the
/// handlers' configuration.
pub fn publish(
    bin: &str,
    dir: &Path,
    repo: &str,
    forge: &Forge,
    items: &[Value],
    handlers: &Value,
) -> Output {
    publish_command(bin, dir, repo, forge, items, handlers)
        .output()
        .unwrap()
}

pub fn publish_command(
    bin: &str,
    dir: &Path,
    repo: &str,
    forge: &Forge,
    items: &[Value],
    handlers: &Value,
) -> Command {
    publish_command_at(bin, dir, repo, forge, items, handlers, "https://github.com")
}

pub fn publish_command_at(
    bin: &str,
    dir: &Path,
    repo: &str,
    forge: &Forge,
    items: &[Value],
    handlers: &Value,
    git_server: &str,
) -> Command {
    let outputs = dir.join("agent_output.json");
    std::fs::write(&outputs, json!({"items": items}).to_string()).unwrap();
    let config = dir.join("handler-config.json");
    std::fs::write(&config, handlers.to_string()).unwrap();
    let mut command = Command::new(bin);
    for name in PROXY_VARS {
        command.env_remove(name);
    }
    command
        .arg("publish")
        .arg("--policy")
        .arg(dir.join("policy.json"))
        .arg("--outputs")
        .arg(&outputs)
        .arg("--handlers")
        .arg(&config)
        .arg("--checked")
        .arg(dir.join("checked"))
        .args(["--server", git_server])
        .arg("--remainder")
        .arg(dir.join("remainder.json"))
        .arg("--made")
        .arg(dir.join("made.jsonl"))
        .arg("--errors")
        .arg(dir.join("errors.json"))
        .env("GITHUB_SERVER_URL", "https://github.com")
        .env("GITHUB_API_URL", &forge.url)
        .env("GITHUB_REPOSITORY", repo)
        .env("GITHUB_REPOSITORY_ID", "77")
        .env("GITHUB_RUN_ID", "4242")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_JOB", "apply")
        .env("GITHUB_EVENT_NAME", "workflow_dispatch")
        .env("GH_AW_JOB_CHECK_RUN_ID", "9001")
        .env("GH_AW_WORKFLOW_ID", "agentic-job")
        .env("GH_AW_WORKFLOW_NAME", "agentic-job")
        .env("GH_AW_SAFE_OUTPUTS_URLS", "allowed-or-code-region")
        .env("GH_AW_ALLOWED_DOMAINS", "github.com")
        .env("GH_TOKEN", "not-a-token")
        .env_remove("GITHUB_OUTPUT")
        .env_remove("GITHUB_STEP_SUMMARY");
    command
}
