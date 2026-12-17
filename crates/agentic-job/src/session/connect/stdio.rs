//! `session connect --stdio`: the agent command of a standard ACP client,
//! such as an editor's, which speaks JSON-RPC lines on this process's
//! standard streams. Each line the client writes goes to the bridge as
//! the JSON value it parses to; the client is the one that sends
//! `initialize`, `session/new` and its prompts.
//!
//! What comes back is filtered, as specs/session.md promises: the client
//! gets the answers to its own requests and the session's
//! `session/update` notifications, and never a request. A client answers
//! a request from its agent, such as one for a permission or a file, on
//! the operator's behalf, so nothing that reaches the bridge, the agent
//! included, may put one to it.
//!
//! There is one connection: a drop ends this process with an error, and
//! the client starts it again. At the end of the client's input, once its
//! requests are answered, it leaves with a normal close, which ends the
//! session.

use std::collections::HashSet;
use std::io::Write;

use anyhow::{Context, Result, bail};
use futures::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use super::{Converse, Diagnostics, SILENCE, open, send};
use crate::exit::Exit;

/// The one notification the client is given.
const UPDATE: &str = "session/update";

/// Relays between LINES, the client's, and ENDPOINT, writing what the
/// client may have to OUT.
pub(super) async fn relay(
    endpoint: &str,
    token: Option<&HeaderValue>,
    lines: mpsc::Receiver<Result<String>>,
    out: impl Write,
) -> Result<Exit> {
    let diagnostics = Diagnostics::new(token);
    match open(endpoint, token).await? {
        Converse::Plain(socket) => forward(*socket, lines, out, diagnostics).await,
        Converse::Tls(socket) => forward(*socket, lines, out, diagnostics).await,
    }
}

async fn forward<S: AsyncRead + AsyncWrite + Unpin>(
    socket: WebSocketStream<S>,
    mut lines: mpsc::Receiver<Result<String>>,
    mut out: impl Write,
    diagnostics: Diagnostics,
) -> Result<Exit> {
    let (mut write, mut read) = socket.split();
    // The ids of the client's requests not yet answered, as JSON.
    let mut pending = HashSet::new();
    let mut input_open = true;
    loop {
        if !input_open && pending.is_empty() {
            let frame = CloseFrame {
                code: CloseCode::Normal,
                reason: "the client left".into(),
            };
            let _ = write.send(Message::Close(Some(frame))).await;
            let _ = write.close().await;
            return Ok(Exit::Success);
        }
        tokio::select! {
            msg = tokio::time::timeout(SILENCE, read.next()) => {
                let Ok(msg) = msg else {
                    bail!("no traffic from the bridge for {} seconds", SILENCE.as_secs());
                };
                let text = match msg {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(Some(frame)))) if frame.code == CloseCode::Normal => {
                        eprintln!("session: the session ended");
                        return Ok(Exit::Failure);
                    }
                    Some(Ok(Message::Close(frame))) => {
                        bail!("{}", diagnostics.hung_up(frame));
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => bail!("{}", diagnostics.message("reading from the session", e)),
                    None => bail!("the connection to the session dropped"),
                };
                let msg: Value = serde_json::from_str(&text)
                    .context("a message from the session is not JSON")?;
                if for_client(&mut pending, &msg) {
                    // Parsed and printed again: one line, whatever was sent.
                    writeln!(out, "{msg}")?;
                    out.flush()?;
                }
            }
            line = lines.recv(), if input_open => match line {
                None => input_open = false,
                Some(line) => {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let msg: Value = serde_json::from_str(&line)
                        .context("a line of standard input is not JSON-RPC")?;
                    if msg.get("method").is_some()
                        && let Some(id) = msg.get("id")
                    {
                        pending.insert(id.to_string());
                    }
                    if !send(&mut write, msg).await? {
                        bail!("the connection to the session dropped");
                    }
                }
            },
        }
    }
}

/// Whether MSG, from the bridge, goes to the client: an answer to one of
/// its PENDING requests, which it then no longer is, or an update.
fn for_client(pending: &mut HashSet<String>, msg: &Value) -> bool {
    match (msg.get("method"), msg.get("id")) {
        (Some(method), None) => method == UPDATE,
        (None, Some(id)) => pending.remove(&id.to_string()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn only_answers_and_updates_reach_the_client() {
        let mut pending: HashSet<String> = ["1", "\"n\""].map(str::to_owned).into();
        for (msg, wanted) in [
            (
                json!({"method": "session/request_permission", "id": 1}),
                false,
            ),
            (
                json!({"method": "fs/read_text_file", "id": 7, "params": {}}),
                false,
            ),
            (json!({"method": "session/update", "params": {}}), true),
            (json!({"method": "_botHarness/notice", "params": {}}), false),
            (json!({"id": 9, "result": {}}), false),
            (json!({"id": null, "error": {}}), false),
            (json!({"id": "1", "result": {}}), false),
            (json!({"id": 1, "result": {}}), true),
            (json!({"id": 1, "result": {}}), false),
            (json!({"id": "n", "error": {}}), true),
            (json!([{"id": "n"}]), false),
            (json!("session/update"), false),
        ] {
            assert_eq!(for_client(&mut pending, &msg), wanted, "{msg}");
        }
        assert!(pending.is_empty());
    }

    /// Over a real socket: the bridge sees the client's lines, the client
    /// sees only answers and updates, and leaves with a normal close once
    /// its input has ended and its requests are answered.
    #[tokio::test]
    async fn a_client_is_relayed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
        let update = json!({"jsonrpc": "2.0", "method": "session/update",
                            "params": {"sessionId": "s", "update": {}}});
        let expected = update.clone();
        let bridge = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut server = tokio_tungstenite::accept_async(stream).await.unwrap();
            let mut ids = Vec::new();
            for method in ["initialize", "session/new", "session/cancel"] {
                let Message::Text(text) = server.next().await.unwrap().unwrap() else {
                    panic!("not text");
                };
                let msg: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(msg["method"], method);
                ids.push(msg["id"].clone());
            }
            for msg in [
                json!({"jsonrpc": "2.0", "id": 5, "method": "session/request_permission",
                       "params": {}}),
                json!({"jsonrpc": "2.0", "method": "_botHarness/notice", "params": {}}),
                json!({"jsonrpc": "2.0", "id": 42, "result": {}}),
                json!({"jsonrpc": "2.0", "id": ids[0], "result": {}}),
                update,
                json!({"jsonrpc": "2.0", "id": ids[1], "result": {"sessionId": "s"}}),
            ] {
                server.send(Message::text(msg.to_string())).await.unwrap();
            }
            loop {
                match server.next().await.expect("the client hung up").unwrap() {
                    Message::Close(Some(frame)) => {
                        assert_eq!(frame.code, CloseCode::Normal);
                        break;
                    }
                    Message::Close(None) => panic!("closed without a code"),
                    _ => {}
                }
            }
        });
        let (tx, rx) = mpsc::channel(3);
        for line in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json!({"jsonrpc": "2.0", "id": "n", "method": "session/new", "params": {}}),
            json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {}}),
        ] {
            tx.send(Ok(line.to_string())).await.unwrap();
        }
        drop(tx);
        let mut out = Vec::new();
        let exit = relay(&endpoint, None, rx, &mut out).await.unwrap();
        assert_eq!(exit, Exit::Success);
        bridge.await.unwrap();
        let got: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            got,
            [
                json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
                expected,
                json!({"jsonrpc": "2.0", "id": "n", "result": {"sessionId": "s"}}),
            ]
        );
    }
}
