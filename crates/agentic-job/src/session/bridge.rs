//! The bridge: how an operator reaches a session (specs/session.md).
//! `run` listens on a loopback port, which its root helper exposes on
//! the runner's tailnet name with `tailscale serve`, as HTTPS. A client
//! opens a WebSocket there, and each of its text messages is one of
//! ACP's JSON-RPC messages, with the session in the agent's role toward
//! it.
//!
//! Who connects is decided at the handshake, from what `tailscale serve`
//! adds: `Tailscale-User-Login`, the tailnet login of the person at the
//! other end, which serve sets for a user's device and strips from what
//! the client sent, must be one of `session.operators`. `Origin` must be
//! one of `session.origins`, so that a page of another site the
//! operator's browser has open cannot use the operator's tailnet identity
//! to attach (cross-site WebSocket hijacking). A tagged device has no
//! login; it is let in instead where `session.capability` is set and
//! serve, which then forwards it, names that app capability among the
//! node's in `Tailscale-App-Capabilities`. Such a client need not send an
//! `Origin`, since it is no browser, but one it sends must be allowed: a
//! browser on that device would otherwise lend the capability to any
//! site. The tailnet policy's grant, not this repository, then decides
//! which nodes may attach. A refused handshake leaves
//! the bridge listening; the client let in is the only one while it is
//! connected. When it leaves on purpose, with a normal close, the session
//! ends. When its connection drops any other way, the session goes on
//! without it until the idle timeout, and the bridge listens again for a
//! client, which passes the same checks: the operator comes back from
//! another device, or after a laptop's sleep, with the cursor it last saw.
//!
//! With `session.bind`, for an attach gateway that reaches a job with no
//! tailnet identity (a runner's pod), `run` listens on that address
//! instead, with no `tailscale serve` in front, so no header but the
//! client's own reaches the bridge and the tailnet's are not looked at.
//! A client is let in only by `Authorization: Bearer SECRET`, where
//! SECRET is the run's attach secret, which the runner gives `run` in
//! [`ATTACH_TOKEN_VAR`] and the gateway alone holds besides. It keeps out
//! whatever else reaches that address, such as other jobs on the
//! cluster's network. A browser cannot set that header on a WebSocket, so
//! a page cannot attach either.
//!
//! The client gets a narrow part of ACP: `initialize`; `session/new`,
//! which attaches it to the session already running instead of starting
//! another; `session/prompt` and `session/cancel`. Every other request is
//! refused. So a client cannot have a program started (`mcpServers` is
//! never passed on), load another session, or change the session's mode
//! or model: what the agent may do was fixed before it started, and a
//! client is only another source of prompts. The agent's notifications
//! reach the client once it has attached, with the run's secrets
//! replaced; its permission requests stay with the session's policy.
//!
//! Each notification is numbered: its cursor is in `_meta.botHarness`
//! ([`META_KEY`]), and the bridge keeps the latest within
//! [`HISTORY_ENTRIES`] and [`HISTORY_BYTES`] ([`History`]). A client that
//! names a cursor in its `session/new` (`_meta.botHarness.since`, 0 for
//! all that is kept) is sent what came after it before the response,
//! which names the latest cursor, and is refused with the cursor it can
//! have where what it asks for is past the latest or no longer kept. So a
//! client sees the task's turn when it attaches late, and nothing twice
//! or missing when it comes back. The rest is in the run's transcript.
//!
//! None of this keeps out the agent itself: it is the runner's user, as
//! `run` is, and can connect on loopback with whatever headers it likes
//! (agentic-job#2989). So nothing a client sends authorizes anything
//! beyond a prompt: writes wait for the end-of-run check and apply.
//!
//! The job's log is public, so what the bridge prints of its clients is
//! fixed words, numbers and a UTC time, never an address, login, header or
//! message ([`Tally`]): a line for each connection let in, dropped or
//! left, one for each refusal up to [`MAX_REFUSAL_LINES`], since anyone who
//! reaches the port can cause them, and one when the session ends, with
//! why ([`SessionEnd`]) and the counts ([`Connections`]), which the run's
//! summary has too.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

use crate::config;

/// The loopback port `run` listens on and its root helper serves: fixed,
/// so that both know it, and below Linux's ephemeral range, so that no
/// outgoing connection holds it.
pub const PORT: u16 = 7790;
/// Where `sandbox setup` leaves the address the client connects to,
/// `wss://NAME/` for the runner's tailnet name, for the job to publish:
/// secure-host's setup writes it for [`PORT`].
pub use ::secure_host::setup::SERVE_ENDPOINT as ENDPOINT_FILE;
/// What `tailscale serve` sets to the tailnet login of a user's device
/// (`tailscale serve --help`); it drops one the client sent.
pub const LOGIN_HEADER: &str = "Tailscale-User-Login";
/// What `tailscale serve --accept-app-caps` sets to a JSON object of the
/// connecting node's capabilities among those accepted; it drops one the
/// client sent. Tailscale encodes a value that is not ASCII as RFC 2047,
/// which is never decoded here: it is refused as not JSON.
pub const CAPABILITIES_HEADER: &str = "Tailscale-App-Capabilities";
/// The longest `Tailscale-App-Capabilities` taken, in bytes: serve
/// forwards only the one accepted capability, with the grant's values.
const MAX_CAPABILITIES_BYTES: usize = 4096;
const NO_LOGIN: &str = "no tailnet login: not through tailscale serve, or from a tagged device";
const NO_CAPABILITY: &str = "no tailnet login or app capability: not through tailscale serve, \
                             or the tailnet policy grants this device no session.capability";
const CAPABILITIES_TWICE: &str = "Tailscale-App-Capabilities more than once";
const CAPABILITIES_NOT_ASCII: &str =
    "Tailscale-App-Capabilities is not plain ASCII within its limit";
const CAPABILITIES_NOT_OBJECT: &str = "Tailscale-App-Capabilities is not a JSON object";
const CAPABILITY_NOT_GRANTED: &str = "the app capabilities do not include session.capability";
/// The variable of `run`'s environment that holds the attach secret with
/// `session.bind`. Nothing `run` starts inherits it
/// (`session::process::NOT_INHERITED`), and its `_TOKEN` suffix has every
/// log of the run redacted of it.
pub const ATTACH_TOKEN_VAR: &str = "AGENTIC_JOB_ATTACH_TOKEN";
/// How long an attach secret may be, in bytes: at least 128 bits written
/// as hex, and within a header.
const ATTACH_TOKEN_LEN: std::ops::RangeInclusive<usize> = 32..=1024;
/// What an attach secret must be, for refusals: [`ATTACH_TOKEN_LEN`].
pub const ATTACH_TOKEN_SHAPE: &str =
    "32 to 1024 bytes of visible ASCII, such as `openssl rand -hex 32`";
pub const BEARER: &str = "Bearer ";
const NO_ATTACH_TOKEN: &str = "no Authorization: Bearer with the attach secret";
const WRONG_ATTACH_TOKEN: &str = "the attach secret is not this run's";
/// How long the session waits for a prompt unless `session.idle-minutes`
/// says otherwise: a runner waiting for nobody still costs its minutes.
const DEFAULT_IDLE_MINUTES: u64 = 10;
const MAX_IDLE_MINUTES: u64 = 60;
/// The most operators and origins: a few people and pages, not a
/// directory.
const MAX_ALLOWED: usize = 16;
/// The longest login or origin taken, in bytes.
const MAX_NAME_BYTES: usize = 256;
/// How long a connection has to finish its handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 16;
/// How long what is left to send the client gets once the session ended.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// How often the client is pinged, and how long a connection may be
/// silent before it is taken for dropped: a path lost without a close (a
/// laptop asleep, a tunnel gone) would otherwise hold the one client slot
/// until the idle timeout, against the client coming back.
const PING_INTERVAL: Duration = Duration::from_secs(20);
pub(super) const SILENCE: Duration = Duration::from_secs(60);
/// The longest message taken from the client: a prompt as large as the
/// largest task, with room for its JSON. A longer one ends the bridge.
pub(super) const MAX_MESSAGE_BYTES: usize = 2 * crate::run::MAX_TASK_BYTES as usize;
/// The client's requests that wait for the session at once: the reading
/// stops beyond them.
const INBOX: usize = 4;
/// The answers to the client's prompts that wait to be sent at once: the
/// reading stops beyond them.
const PENDING_ANSWERS: usize = INBOX;
/// The most bytes queued for the client at once. A client that does not
/// read is not to fill the memory of the process that holds the run: an
/// agent's notification that finds no room hangs up on the client, and a
/// response to the client waits for room, which stops the reading.
pub(super) const MAX_QUEUED_BYTES: usize = 8 << 20;
/// The most of the agent's notifications kept for a client that attaches
/// late or comes back, and the most bytes of them: the latest are kept,
/// and a replay always fits the room for a client that has just come.
/// The whole conversation is in the run's transcript.
pub const HISTORY_ENTRIES: usize = 4096;
pub const HISTORY_BYTES: usize = MAX_QUEUED_BYTES / 2;
/// The `_meta` key of what the bridge adds for its client: each
/// notification's `cursor`, the latest in the response to `session/new`,
/// and the `since` a client asks a replay from. The session's own key in
/// what it sends the agent.
pub const META_KEY: &str = super::permission::META_KEY;
/// What the bridge's close frame says when the session has ended, and
/// when it hangs up on a client that reads too slowly, which may come
/// back.
const SESSION_ENDED: &str = "the session ended";
const FELL_BEHIND: &str = "the client fell behind: come back with its cursor";
const PROTOCOL_VERSION: u64 = 1;
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
/// The refusals printed in a run's log; later ones are only counted.
const MAX_REFUSAL_LINES: u64 = 10;

/// Why a connection was turned away, in fixed words for the public log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Its handshake was refused by who may attach.
    NotAdmitted,
    /// No WebSocket handshake, or none within [`HANDSHAKE_TIMEOUT`], or
    /// one displaced by later ones beyond [`MAX_HANDSHAKES`].
    Handshake,
    /// Another client is connected.
    Busy,
    /// The session is ending.
    Closing,
}

impl Refusal {
    fn says(self) -> &'static str {
        match self {
            Self::NotAdmitted => "not let in",
            Self::Handshake => "no WebSocket handshake in time",
            Self::Busy => "another client is connected",
            Self::Closing => "the session is ending",
        }
    }
}

/// The bridge's connections, counted in full however few are printed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Connections {
    pub accepted: u64,
    pub dropped: u64,
    pub left: u64,
    pub refused: Refused,
}

/// The refused connections, by [`Refusal`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Refused {
    pub not_admitted: u64,
    pub handshake: u64,
    pub busy: u64,
    pub closing: u64,
}

impl Refused {
    fn count(&mut self, reason: Refusal) -> &mut u64 {
        match reason {
            Refusal::NotAdmitted => &mut self.not_admitted,
            Refusal::Handshake => &mut self.handshake,
            Refusal::Busy => &mut self.busy,
            Refusal::Closing => &mut self.closing,
        }
    }

    fn total(&self) -> u64 {
        self.not_admitted + self.handshake + self.busy + self.closing
    }
}

/// Why a session with a bridge ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEnd {
    /// No prompt from the client for the idle timeout.
    Idle,
    ClientLeft,
    /// The run's limits, by name.
    Timeout,
    Budget,
    NoRequests,
    /// A signal stopped the run, or it stopped before its session's end
    /// was known.
    Signal,
    /// The agent, or the session around it, failed.
    Failed,
    /// The agent finished its turn, and nothing more was waited for.
    Finished,
}

impl SessionEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ClientLeft => "client_left",
            Self::Timeout => "timeout",
            Self::Budget => "budget",
            Self::NoRequests => "no_requests",
            Self::Signal => "signal",
            Self::Failed => "failed",
            Self::Finished => "finished",
        }
    }
}

/// How a session with a bridge ended, for its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReport {
    pub end: SessionEnd,
    #[serde(default)]
    pub connections: Connections,
}

/// Prints WHAT as a line of the bridge's, with the time, which not every
/// forge's log adds.
fn log(what: &str) {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    eprintln!("session: [{now}] {what}");
}

/// The bridge's connections, counted and printed.
#[derive(Debug, Default)]
struct Tally {
    counts: Connections,
    pending: usize,
    ended: bool,
}

impl Tally {
    /// A panic while the lock was held loses nothing a later count needs.
    fn lock(tally: &Mutex<Self>) -> MutexGuard<'_, Self> {
        tally.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open(tally: &Mutex<Self>) -> Option<MutexGuard<'_, Self>> {
        let tally = Self::lock(tally);
        (!tally.ended).then_some(tally)
    }

    fn accepted(&mut self) {
        self.counts.accepted += 1;
        log("a client is connected");
    }

    fn dropped(&mut self) {
        self.counts.dropped += 1;
        log("the client's connection dropped: it can come back");
    }

    fn left(&mut self) {
        self.counts.left += 1;
        log("the client left");
    }

    /// Counts a refusal for REASON, and prints it, with WHY where the
    /// admission check gave one, while fewer than [`MAX_REFUSAL_LINES`]
    /// were; then once that later ones are only counted.
    fn refused(&mut self, reason: Refusal, why: Option<&'static str>) {
        match self.counts.refused.total() {
            n if n < MAX_REFUSAL_LINES => {
                log(&format!(
                    "refused a connection: {}",
                    why.unwrap_or(reason.says())
                ));
            }
            MAX_REFUSAL_LINES => {
                log("more refused connections are only counted, in the line at the session's end");
            }
            _ => (),
        }
        *self.counts.refused.count(reason) += 1;
    }

    fn refuse_pending(&mut self, reason: Refusal) {
        for _ in 0..std::mem::take(&mut self.pending) {
            self.refused(reason, None);
        }
    }
}

/// Prints the line that the session ended, with why and the counts, once:
/// as [`SessionEnd::Signal`] where it is dropped unreported, as when a
/// signal drops the session.
pub(super) struct Ending {
    tally: Arc<Mutex<Tally>>,
    reported: bool,
}

impl Ending {
    pub(super) fn report(mut self, end: SessionEnd) -> SessionReport {
        self.reported = true;
        self.print(end)
    }

    fn print(&self, end: SessionEnd) -> SessionReport {
        let mut tally = Tally::lock(&self.tally);
        // A signal can drop the driver before the reader stops. Finalize
        // under the same lock so no connection is counted after this line.
        tally.refuse_pending(Refusal::Closing);
        tally.ended = true;
        let connections = tally.counts.clone();
        let Connections {
            accepted,
            dropped,
            left,
            refused,
        } = &connections;
        log(&format!(
            "the session ended: {}; connections: {accepted} accepted, {dropped} dropped, \
             {left} left, {} refused ({} not let in, {} without a handshake, {} while another was connected, \
             {} while ending)",
            end.as_str(),
            refused.total(),
            refused.not_admitted,
            refused.handshake,
            refused.busy,
            refused.closing,
        ));
        SessionReport { end, connections }
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        if !self.reported {
            self.print(SessionEnd::Signal);
        }
    }
}

/// Replaces the run's secrets in a string sent to the client.
pub type Redact = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// The session of a run's configuration, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub operators: Vec<String>,
    pub origins: Vec<String>,
    /// The Tailscale app capability that lets a node in without a login.
    pub capability: Option<String>,
    /// Where `run` listens for a gateway instead of the tailnet.
    pub bind: Option<SocketAddr>,
    pub idle: Duration,
}

impl Listen {
    /// `None` where `session.listen` is not set: a task run.
    pub fn from_config(table: &config::Session) -> Result<Option<Self>> {
        let config::Session {
            listen,
            operators,
            origins,
            capability,
            bind,
            idle_minutes,
            ..
        } = table;
        // The rest is inert without it: a caller's file names who may
        // attach once, and the workflow's `session` input turns it on per
        // run.
        if !listen {
            return Ok(None);
        }
        let minutes = match *idle_minutes {
            0 => DEFAULT_IDLE_MINUTES,
            n => n,
        };
        ensure!(
            minutes <= MAX_IDLE_MINUTES,
            "session.idle-minutes = {minutes} is over {MAX_IDLE_MINUTES}"
        );
        let idle = Duration::from_secs(minutes * 60);
        if !bind.is_empty() {
            let address: SocketAddr = bind.parse().map_err(|_| {
                anyhow::anyhow!(
                    "session.bind: {bind:?} is not an ADDRESS:PORT, such as 0.0.0.0:{PORT}"
                )
            })?;
            ensure!(address.port() != 0, "session.bind: {bind:?} needs a port");
            // Nothing in front of the bridge sets the tailnet's headers
            // there: any client could send them.
            ensure!(
                operators.is_empty() && origins.is_empty() && capability.is_empty(),
                "session.bind admits by the attach secret alone: leave session.operators, \
                 session.origins and session.capability out"
            );
            return Ok(Some(Self {
                operators: Vec::new(),
                origins: Vec::new(),
                capability: None,
                bind: Some(address),
                idle,
            }));
        }
        let capability = (!capability.is_empty()).then(|| capability.clone());
        if let Some(capability) = &capability {
            ensure!(
                is_capability(capability),
                "session.capability: {capability:?} is not a Tailscale app capability: \
                 DOMAIN/cap/NAME, with DOMAIN in lower case"
            );
        }
        // Empty would let nobody in: a session nobody can reach is a
        // runner spent for nothing. Operators may be empty where the
        // capability lets someone in; origins still bound browsers on
        // either path.
        let fewest_operators = usize::from(capability.is_none());
        for (key, list, fewest) in [
            ("operators", operators, fewest_operators),
            ("origins", origins, 1),
        ] {
            ensure!(
                (fewest..=MAX_ALLOWED).contains(&list.len()),
                "session.{key} needs {fewest} to {MAX_ALLOWED} entries with session.listen"
            );
        }
        for login in operators {
            // Compared as it is with the header: something like
            // `name@github` or `name@example.com`.
            ensure!(
                login.len() <= MAX_NAME_BYTES
                    && login.contains('@')
                    && login.bytes().all(|b| b.is_ascii_graphic()),
                "session.operators: {login:?} is not a tailnet login"
            );
        }
        for origin in origins {
            ensure!(
                origin.len() <= MAX_NAME_BYTES && is_origin(origin),
                "session.origins: {origin:?} is not an origin: https://HOST[:PORT], with HOST \
                 in lower case, or http:// for localhost"
            );
        }
        Ok(Some(Self {
            operators: operators.clone(),
            origins: origins.clone(),
            capability,
            bind: None,
            idle,
        }))
    }

    /// Whether setup serves the bridge's port on the tailnet: not for a
    /// gateway's `session.bind`.
    pub fn on_tailnet(&self) -> bool {
        self.bind.is_none()
    }

    /// Why REQUEST, a client's handshake, is refused; `None` to let it
    /// in. Each header must be there once, so that no proxy and no
    /// client can disagree about which counts. A client is let in by its
    /// login or, where `session.capability` is set, by its capability;
    /// the capability's refusal is the one given once serve sent it.
    fn refusal(&self, request: &Request) -> Option<&'static str> {
        // None: let in by its login.
        let by_login = self.login_refusal(request)?;
        match &self.capability {
            Some(capability) if request.headers().contains_key(CAPABILITIES_HEADER) => {
                self.capability_refusal(capability, request)
            }
            Some(_) if by_login == NO_LOGIN => Some(NO_CAPABILITY),
            _ => Some(by_login),
        }
    }

    /// Why REQUEST is not let in by its tailnet login.
    fn login_refusal(&self, request: &Request) -> Option<&'static str> {
        match (one(request, LOGIN_HEADER), one(request, "Origin")) {
            (None, _) => Some(NO_LOGIN),
            (Some(login), _) if !self.operators.iter().any(|o| o == login) => {
                Some("the tailnet login is not one of session.operators")
            }
            (_, None) => Some("no Origin"),
            (_, Some(origin)) if !self.origins.iter().any(|o| o == origin) => {
                Some("the Origin is not one of session.origins")
            }
            _ => None,
        }
    }

    /// Why REQUEST is not let in by CAPABILITY, which serve names among
    /// the node's: a JSON object keyed by capability, with the grant's
    /// values, which are not looked at.
    fn capability_refusal(&self, capability: &str, request: &Request) -> Option<&'static str> {
        let mut values = request.headers().get_all(CAPABILITIES_HEADER).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return Some(CAPABILITIES_TWICE);
        };
        let bytes = value.as_bytes();
        if bytes.len() > MAX_CAPABILITIES_BYTES
            || !bytes.iter().all(|b| *b == b' ' || b.is_ascii_graphic())
        {
            return Some(CAPABILITIES_NOT_ASCII);
        }
        let Ok(Value::Object(granted)) = serde_json::from_slice::<Value>(bytes) else {
            return Some(CAPABILITIES_NOT_OBJECT);
        };
        if !granted.contains_key(capability) {
            return Some(CAPABILITY_NOT_GRANTED);
        }
        // No Origin is a client that is no browser. A browser always
        // sends one, so a page of another site is still kept out.
        let allowed = |origin: &[u8]| self.origins.iter().any(|o| o.as_bytes() == origin);
        let mut origins = request.headers().get_all("Origin").iter();
        match (origins.next(), origins.next()) {
            (None, _) => None,
            (Some(origin), None) if allowed(origin.as_bytes()) => None,
            (Some(_), None) => Some("the Origin is not one of session.origins"),
            (Some(_), Some(_)) => Some("Origin more than once"),
        }
    }
}

/// The value of REQUEST's header NAME where it is there once.
fn one<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// Whether TEXT is a Tailscale app capability name, `DOMAIN/cap/NAME`
/// (`example.com/cap/agentic-job-session`), narrowly enough that it is
/// one argument of `tailscale serve --accept-app-caps`, which takes a
/// comma-separated list.
fn is_capability(text: &str) -> bool {
    let mut parts = text.split('/');
    let (Some(domain), Some("cap"), Some(name), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let domain_ok = domain.contains('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b));
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    text.len() <= MAX_NAME_BYTES && domain_ok && name_ok
}

/// Whether TEXT is an origin as a browser sends it: a scheme, a host and
/// a port where it is not the scheme's, and nothing after them. Plain
/// HTTP only for a page on the operator's own machine: anyone on the path
/// to another could put script in it, which would then connect with the
/// operator's tailnet identity.
fn is_origin(text: &str) -> bool {
    let (local, authority) = match text.strip_prefix("https://") {
        Some(authority) => (false, authority),
        None => match text.strip_prefix("http://") {
            Some(authority) => (true, authority),
            None => return false,
        },
    };
    let (host, port) = authority.split_once(':').unwrap_or((authority, "80"));
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b));
    let port_ok = port.parse::<u16>().is_ok_and(|p| p != 0) && !port.starts_with('0');
    host_ok && port_ok && (!local || matches!(host, "localhost" | "127.0.0.1"))
}

/// The run's attach secret, kept only as its SHA-256 digest, which a
/// client's is compared with: digests of equal length, compared in full,
/// tell a client nothing of the secret by how long the comparison took.
#[derive(Clone)]
pub struct AttachSecret(ring::digest::Digest);

impl AttachSecret {
    pub fn new(secret: &str) -> Result<Self> {
        ensure!(
            Self::well_formed(secret),
            "{ATTACH_TOKEN_VAR} must be {ATTACH_TOKEN_SHAPE}"
        );
        Ok(Self(digest(secret.as_bytes())))
    }

    /// Whether SECRET is one the bridge takes, as [`ATTACH_TOKEN_SHAPE`]
    /// says.
    pub fn well_formed(secret: &str) -> bool {
        ATTACH_TOKEN_LEN.contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic())
    }

    /// Why REQUEST is refused; `None` where its one `Authorization` is
    /// the bearer of this secret.
    fn refusal(&self, request: &Request) -> Option<&'static str> {
        let presented = one(request, "Authorization").and_then(|v| v.strip_prefix(BEARER));
        let Some(presented) = presented else {
            return Some(NO_ATTACH_TOKEN);
        };
        let presented = digest(presented.as_bytes());
        let differs = presented
            .as_ref()
            .iter()
            .zip(self.0.as_ref())
            .fold(0, |acc, (a, b)| acc | (a ^ b));
        (differs != 0).then_some(WRONG_ATTACH_TOKEN)
    }
}

fn digest(bytes: &[u8]) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, bytes)
}

/// Who may attach: by the tailnet's headers, or with `session.bind` by
/// the attach secret alone.
struct Admission {
    listen: Listen,
    secret: Option<AttachSecret>,
}

impl Admission {
    fn refusal(&self, request: &Request) -> Option<&'static str> {
        match &self.secret {
            Some(secret) => secret.refusal(request),
            None => self.listen.refusal(request),
        }
    }
}

/// What a session is given to reach its client.
pub struct Bridge {
    pub listen: Listen,
    /// Bound already, so that a port that is taken stops the run before
    /// the agent starts.
    pub listener: std::net::TcpListener,
    /// The attach secret, with `session.bind`.
    pub secret: Option<AttachSecret>,
    pub redact: Redact,
}

impl Bridge {
    /// Binds [`PORT`] on loopback, where the root helper's `tailscale serve` passes
    /// connections on. Loopback alone: the tailnet's peers come through
    /// serve, which names them. The agent, the runner's user as `run`
    /// is, can reach this port too and attach first with forged headers
    /// (agentic-job#2989): that only denies the operator the session, and
    /// no message over the bridge authorizes a write.
    ///
    /// With `session.bind`, binds that address instead, and takes the
    /// attach secret from [`ATTACH_TOKEN_VAR`], without which the run does
    /// not start. The agent can read it from this process's environment
    /// as it could forge serve's headers: the secret keeps out the
    /// network, not the agent.
    pub fn bind(listen: Listen, redact: Redact) -> Result<Self> {
        let secret = match listen.bind {
            Some(_) => {
                let secret = std::env::var(ATTACH_TOKEN_VAR).with_context(|| {
                    format!("session.bind needs the run's attach secret in {ATTACH_TOKEN_VAR}")
                })?;
                Some(AttachSecret::new(&secret)?)
            }
            None => None,
        };
        let address = listen
            .bind
            .unwrap_or((std::net::Ipv4Addr::LOCALHOST, PORT).into());
        let listener = std::net::TcpListener::bind(address)
            .with_context(|| format!("listening on {address} for the session's client"))?;
        Ok(Self {
            listen,
            listener,
            secret,
            redact,
        })
    }
}

/// What the client asks of the session.
pub(super) enum FromClient {
    /// A prompt turn, with the prompt's content blocks as the client sent
    /// them; the turn's response, or why there is none, goes to ANSWER.
    Prompt {
        prompt: Value,
        answer: oneshot::Sender<Result<Value, String>>,
    },
    Cancel,
    /// Whether a turn is executing, sampled by the driver, not the socket.
    Status(oneshot::Sender<bool>),
    /// The client closed its connection normally: it is done, and the
    /// session ends. A connection that drops any other way sends nothing;
    /// the client may come back.
    Left,
}

/// A line for the client, with the room it takes until it is written.
struct Line {
    text: Arc<str>,
    _room: OwnedSemaphorePermit,
}

/// Ends the connection: whichever half learns first that the client is
/// gone, or must be, tells the other, and nothing more is queued.
#[derive(Clone)]
struct HangUp {
    room: Arc<Semaphore>,
    gone: Arc<watch::Sender<bool>>,
}

impl HangUp {
    fn new() -> Self {
        Self {
            room: Arc::new(Semaphore::new(MAX_QUEUED_BYTES)),
            gone: Arc::new(watch::channel(false).0),
        }
    }

    fn now(&self) {
        self.room.close();
        self.gone.send_replace(true);
    }
}

/// Waits until the connection is hung up.
async fn hung_up(gone: &mut watch::Receiver<bool>) {
    let _ = gone.wait_for(|gone| *gone).await;
}

/// Waits until the session has ended, or is gone with its sender.
async fn session_ended(closing: &mut watch::Receiver<bool>) {
    let _ = closing.wait_for(|closing| *closing).await;
}

/// What goes to one client's connection, in order, held to
/// `MAX_QUEUED_BYTES`.
#[derive(Clone)]
struct Outbox {
    lines: mpsc::UnboundedSender<Line>,
    hang_up: HangUp,
    redact: Redact,
}

impl Outbox {
    /// Queues TEXT if there is room for it at once; hangs up otherwise,
    /// and false: the agent is not held up by a client that does not
    /// read.
    fn queue(&self, text: Arc<str>) -> bool {
        let room = u32::try_from(text.len())
            .ok()
            .filter(|n| *n as usize <= MAX_QUEUED_BYTES)
            .and_then(|n| self.hang_up.room.clone().try_acquire_many_owned(n).ok());
        match room {
            Some(room) => {
                let _ = self.lines.send(Line { text, _room: room });
                true
            }
            None => {
                self.hang_up.now();
                false
            }
        }
    }

    /// Queues a response once there is room for it; false once the
    /// client is gone.
    async fn send(&self, msg: Value) -> bool {
        let text: Arc<str> = redacted(msg, &self.redact).to_string().into();
        let size = u32::try_from(text.len())
            .ok()
            .filter(|n| *n as usize <= MAX_QUEUED_BYTES);
        let Some(size) = size else {
            self.hang_up.now();
            return false;
        };
        match self.hang_up.room.clone().acquire_many_owned(size).await {
            Ok(room) => self.lines.send(Line { text, _room: room }).is_ok(),
            Err(_) => false,
        }
    }
}

/// The agent's notifications, numbered from 1, the latest kept within
/// bounds for a client that attaches late or comes back.
struct History {
    kept: VecDeque<(u64, Arc<str>)>,
    bytes: usize,
    /// The cursor of the latest notification; 0 before the first.
    latest: u64,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for History {
    fn default() -> Self {
        Self::bounded(HISTORY_ENTRIES, HISTORY_BYTES)
    }
}

impl History {
    fn bounded(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            kept: VecDeque::new(),
            bytes: 0,
            latest: 0,
            max_entries,
            max_bytes,
        }
    }

    /// The cursor the next notification gets.
    fn next(&self) -> u64 {
        self.latest + 1
    }

    /// Keeps TEXT as the next notification, dropping the oldest beyond
    /// the bounds.
    fn push(&mut self, text: Arc<str>) {
        self.latest = self.next();
        self.bytes += text.len();
        self.kept.push_back((self.latest, text));
        while self.kept.len() > self.max_entries || self.bytes > self.max_bytes {
            if let Some((_, old)) = self.kept.pop_front() {
                self.bytes -= old.len();
            }
        }
    }

    /// The cursor all that is kept comes after: the earliest a client
    /// can attach since.
    fn oldest(&self) -> u64 {
        self.kept
            .front()
            .map_or(self.latest, |(cursor, _)| cursor - 1)
    }

    /// The notifications after CURSOR, in order; or why they cannot be
    /// replayed, with the cursor the client can attach since instead.
    fn since(&self, cursor: u64) -> Result<impl Iterator<Item = &Arc<str>>, (String, u64)> {
        if cursor > self.latest {
            return Err((
                format!(
                    "cursor {cursor} is past the latest, {}: another session?",
                    self.latest
                ),
                self.latest,
            ));
        }
        let oldest = self.oldest();
        if cursor < oldest {
            return Err((
                format!(
                    "the {} notifications after cursor {cursor}, up to {oldest}, are no longer \
                     kept: attach since {oldest}, and read them in the run's transcript",
                    oldest - cursor
                ),
                oldest,
            ));
        }
        Ok(self
            .kept
            .iter()
            .skip_while(move |(c, _)| *c <= cursor)
            .map(|(_, text)| text))
    }
}

/// MSG with CURSOR in its `_meta`, where its params are an object, as
/// ACP's are.
fn with_cursor(mut msg: Value, cursor: u64) -> Value {
    /// The object at KEY, put there over anything that is not one: the
    /// agent's `_meta` does not get to keep the cursor out, which would
    /// have a client that comes back sent the same stretch again.
    fn object<'a>(map: &'a mut serde_json::Map<String, Value>, key: &str) -> &'a mut Value {
        let value = map.entry(key).or_insert_with(|| json!({}));
        if !value.is_object() {
            *value = json!({});
        }
        value
    }
    if let Some(Value::Object(params)) = msg.get_mut("params")
        && let Value::Object(meta) = object(params, "_meta")
        && let Value::Object(ours) = object(meta, META_KEY)
    {
        ours.insert("cursor".to_owned(), json!(cursor));
    }
    msg
}

/// What the agent says: numbered and kept ([`History`]), and passed on to
/// the client attached, if one is. One lock orders the two, so that a
/// client that attaches with a replay gets each notification once.
struct Relay {
    inner: Mutex<RelayInner>,
    redact: Redact,
}

struct RelayInner {
    history: History,
    /// The attached client's connection.
    client: Option<Outbox>,
}

impl Relay {
    fn new(redact: Redact, history: History) -> Self {
        Self {
            inner: Mutex::new(RelayInner {
                history,
                client: None,
            }),
            redact,
        }
    }

    /// A panic while the lock was held loses nothing a later line needs.
    fn lock(&self) -> MutexGuard<'_, RelayInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Numbers and keeps a notification of the agent's, and queues it for
    /// the attached client, or hangs up on one that leaves no room for
    /// it.
    fn notify(&self, msg: Value) {
        let mut inner = self.lock();
        let cursor = inner.history.next();
        let text: Arc<str> = redacted(with_cursor(msg, cursor), &self.redact)
            .to_string()
            .into();
        inner.history.push(text.clone());
        if inner.client.as_ref().is_some_and(|out| !out.queue(text)) {
            inner.client = None;
        }
    }

    /// Attaches OUT's client: queues the notifications after SINCE where
    /// it asks for them, then the response RESPOND makes for the latest
    /// cursor, which everything sent after it is past; false where the
    /// client left no room, and was hung up on. Or why the replay cannot
    /// be made, with the cursor it can be made from. All under the one
    /// lock, so that nothing live comes before the response.
    fn attach(
        &self,
        since: Option<u64>,
        out: Outbox,
        respond: impl FnOnce(u64) -> Value,
    ) -> Result<bool, (String, u64)> {
        let mut inner = self.lock();
        if let Some(since) = since {
            for text in inner.history.since(since)? {
                if !out.queue(text.clone()) {
                    return Err(("no room for the replay".to_owned(), since));
                }
            }
        }
        let response = redacted(respond(inner.history.latest), &self.redact).to_string();
        if !out.queue(response.into()) {
            return Ok(false);
        }
        inner.client = Some(out);
        Ok(true)
    }

    fn detach(&self) {
        self.lock().client = None;
    }
}

/// A bridge that is listening.
pub(super) struct Connected {
    /// Passes a notification of the agent's on to the client.
    pub send: Box<dyn Fn(Value) + Send + Sync>,
    pub from_client: mpsc::Receiver<FromClient>,
    pub idle: Duration,
    pub close: Close,
}

/// Stops listening, and hangs up on the client once the session has
/// ended: the client learns of the end at once, not when `run` exits
/// after its hand-back.
pub(super) struct Close {
    guard: Option<crate::sandbox::session::Guard>,
    /// Listens, and then reads the client's messages.
    reader: tokio::task::JoinHandle<()>,
    /// The writer of the latest connection, once a client was let in.
    writer: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    closing: watch::Sender<bool>,
    ending: Ending,
}

impl Close {
    /// Whether serve was revoked, and what prints the session's end once
    /// the counts are final.
    pub(super) async fn close(self) -> (Result<()>, Ending) {
        // Root retains its duplicate even if revocation fails or this future
        // is cancelled. Release our listener only after requesting teardown.
        let revoked = match self.guard {
            Some(guard) => guard.close().await,
            None => Ok(()),
        };
        // The writer sends what was queued for the client, and hangs up.
        self.closing.send_replace(true);
        self.reader.abort();
        let _ = self.reader.await;
        let writer = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut writer) = writer
            && tokio::time::timeout(CLOSE_GRACE, &mut writer)
                .await
                .is_err()
        {
            writer.abort();
        }
        (revoked, self.ending)
    }
}

type Socket = WebSocketStream<TcpStream>;

/// What waits for the client to be let in.
struct Waiting {
    listener: TcpListener,
    admission: Admission,
    relay: Arc<Relay>,
    inbox: mpsc::Sender<FromClient>,
    session_id: watch::Receiver<Option<String>>,
    closing: watch::Receiver<bool>,
    writer: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    tally: Arc<Mutex<Tally>>,
}

impl Bridge {
    /// Starts listening for the client. SESSION_ID is the agent's
    /// session, once there is one: the client attaches to it.
    pub(super) fn start(self, session_id: watch::Receiver<Option<String>>) -> Result<Connected> {
        let guard = if self.listen.on_tailnet() && std::path::Path::new(ENDPOINT_FILE).exists() {
            Some(crate::sandbox::session::Guard::start(&self.listener)?)
        } else {
            // Unprepared hosts are used by the loopback-only protocol tests.
            None
        };
        self.listener
            .set_nonblocking(true)
            .context("listening for the session's client")?;
        let listener =
            TcpListener::from_std(self.listener).context("listening for the session's client")?;
        let relay = Arc::new(Relay::new(self.redact, History::default()));
        let (inbox, from_client) = mpsc::channel(INBOX);
        let (closing_tx, closing) = watch::channel(false);
        let writer = Arc::new(Mutex::new(None));
        let idle = self.listen.idle;
        let tally = Arc::new(Mutex::new(Tally::default()));
        let waiting = Waiting {
            listener,
            admission: Admission {
                listen: self.listen,
                secret: self.secret,
            },
            relay: relay.clone(),
            inbox,
            session_id,
            closing,
            writer: writer.clone(),
            tally: tally.clone(),
        };
        let mut cancelled = waiting.closing.clone();
        let reader = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = session_ended(&mut cancelled) => (),
                () = serve(waiting) => (),
            }
        });
        Ok(Connected {
            // A client that went away, or has not come yet, is no reason
            // to stop the agent: what it says is kept for the next.
            send: Box::new(move |msg| relay.notify(msg)),
            from_client,
            idle,
            close: Close {
                guard,
                reader,
                writer,
                closing: closing_tx,
                ending: Ending {
                    tally,
                    reported: false,
                },
            },
        })
    }
}

/// How a client's connection ended.
enum Gone {
    /// With a normal close: the client is done, and the session ends.
    Left,
    /// Any other way, the bridge's hang-up included: the client may come
    /// back.
    Dropped,
}

/// Takes connections until one is let in, and then serves it alone: a
/// later connection is closed unanswered. When the client's connection
/// drops, listens again for one; when the client leaves, the session
/// ends.
async fn serve(waiting: Waiting) {
    let Waiting {
        listener,
        admission,
        relay,
        inbox,
        mut session_id,
        closing,
        writer,
        tally,
    } = waiting;
    while let Some(socket) = admit(&listener, &admission, &tally).await {
        let (sink, stream) = socket.split();
        let (lines, outgoing) = mpsc::unbounded_channel();
        let hang_up = HangUp::new();
        let out = Outbox {
            lines,
            hang_up: hang_up.clone(),
            redact: relay.redact.clone(),
        };
        *writer.lock().unwrap_or_else(PoisonError::into_inner) = Some(tokio::spawn(write_lines(
            sink,
            outgoing,
            closing.clone(),
            hang_up.clone(),
        )));
        // The port stays owned until serve is revoked, even if reaping
        // fails: an agent that bound it once it was free would be handed
        // every later connection through serve, with the operator's login
        // on it.
        let gone = tokio::select! {
            gone = read_lines(stream, out, &relay, &inbox, &mut session_id) => gone,
            () = refuse_all(&listener, &tally, Refusal::Busy) => Gone::Dropped,
        };
        relay.detach();
        match gone {
            Gone::Left => {
                if let Some(mut tally) = Tally::open(&tally) {
                    tally.left();
                }
                // Nothing more reaches a client that closed; the writer
                // ends with the session.
                let _ = inbox.send(FromClient::Left).await;
                break;
            }
            Gone::Dropped => {
                // The writer also hangs up after sending the session's
                // close frame. That isn't a dropped client.
                if *closing.borrow() || closing.has_changed().is_err() {
                    return;
                }
                hang_up.now();
                if let Some(mut tally) = Tally::open(&tally) {
                    tally.dropped();
                }
            }
        }
    }
    refuse_all(&listener, &tally, Refusal::Closing).await;
}

/// A stalled unauthenticated connection cannot occupy the only admission
/// slot. Bound both the number of pending upgrades and their lifetime.
async fn admit(
    listener: &TcpListener,
    admission: &Admission,
    tally: &Mutex<Tally>,
) -> Option<Socket> {
    let mut pending = Vec::new();
    loop {
        tokio::select! {
            stream = accept(listener, tally, None) => {
                let stream = stream?;
                let mut tally = Tally::open(tally)?;
                if pending.len() == MAX_HANDSHAKES {
                    // Do not let parked unauthenticated sockets reserve all
                    // slots: a newcomer displaces the oldest pending upgrade.
                    drop(pending.remove(0));
                    tally.refused(Refusal::Handshake, None);
                }
                pending.push(Box::pin(tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, admission))));
                tally.pending = pending.len();
            }
            (result, index, _) = async { futures::future::select_all(pending.iter_mut()).await }, if !pending.is_empty() => {
                let mut tally = Tally::open(tally)?;
                drop(pending.remove(index));
                tally.pending = pending.len();
                let refused = match result {
                    Ok(Ok(socket)) => {
                        tally.accepted();
                        tally.refuse_pending(Refusal::Busy);
                        return Some(socket);
                    }
                    Ok(Err(Some(why))) => (Refusal::NotAdmitted, Some(why)),
                    Ok(Err(None)) | Err(_) => (Refusal::Handshake, None),
                };
                tally.refused(refused.0, refused.1);
            }
        }
    }
}

/// Take and tally a connection together: on a signal the end line can
/// finalize the count from another thread. No lock is held while waiting.
async fn accept(
    listener: &TcpListener,
    tally: &Mutex<Tally>,
    refusal: Option<Refusal>,
) -> Option<TcpStream> {
    loop {
        let result = poll_fn(|cx| {
            let Some(mut tally) = Tally::open(tally) else {
                return Poll::Ready(None);
            };
            listener.poll_accept(cx).map(|result| {
                Some(result.map(|(stream, _)| {
                    if let Some(reason) = refusal {
                        tally.refused(reason, None);
                    } else {
                        tally.pending += 1;
                    }
                    stream
                }))
            })
        })
        .await;
        match result? {
            Ok(stream) => return Some(stream),
            // Out of descriptors, for one: not a reason to stop, nor to
            // spin.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Closes every connection on LISTENER as it comes, counted as refused
/// for REASON, until the tally is finalized.
async fn refuse_all(listener: &TcpListener, tally: &Mutex<Tally>, reason: Refusal) {
    while accept(listener, tally, Some(reason)).await.is_some() {}
}

/// The WebSocket handshake on STREAM, refused unless ADMISSION lets the
/// client in; why ADMISSION refused it otherwise, or `None` where it was
/// no WebSocket handshake, whose error is the client's words and stays
/// out of the log.
// The refusal's type is tungstenite's `Callback`'s.
#[allow(clippy::result_large_err)]
async fn handshake(
    stream: TcpStream,
    admission: &Admission,
) -> Result<Socket, Option<&'static str>> {
    let mut refused = None;
    let check = |request: &Request, response: Response| match admission.refusal(request) {
        None => Ok(response),
        Some(why) => {
            refused = Some(why);
            let mut answer = ErrorResponse::new(Some(format!("{why}\n")));
            *answer.status_mut() = StatusCode::FORBIDDEN;
            Err(answer)
        }
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let socket = tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(config)).await;
    match (socket, refused) {
        (_, Some(why)) => Err(Some(why)),
        (Ok(socket), None) => Ok(socket),
        (Err(_), None) => Err(None),
    }
}

/// VALUE with SECRETS replaced in each of its strings: in the line as a
/// whole, a replacement could cut through JSON's escapes.
fn redacted(value: Value, redact: &Redact) -> Value {
    match value {
        Value::String(s) => Value::String(redact(&s)),
        Value::Array(items) => items.into_iter().map(|v| redacted(v, redact)).collect(),
        Value::Object(map) => map
            .into_iter()
            .map(|(k, v)| (redact(&k), redacted(v, redact)))
            .collect(),
        other => other,
    }
}

/// Writes the client's messages until the session has ended and they are
/// all sent, the connection fails or it is hung up, pinging the client
/// meanwhile. The close frame says which: a normal close for the
/// session's end, "try again later" for a hang-up.
async fn write_lines(
    mut write: SplitSink<Socket, Message>,
    mut outgoing: mpsc::UnboundedReceiver<Line>,
    mut closing: watch::Receiver<bool>,
    hang_up: HangUp,
) {
    let mut gone = hang_up.gone.subscribe();
    let mut closed = *closing.borrow();
    let mut ping = tokio::time::interval(PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut ping_due = false;
    loop {
        // A write the client does not take is no reason to wait past a
        // hang-up.
        if ping_due {
            ping_due = false;
            let sent = tokio::select! {
                r = write.send(Message::Ping(Default::default())) => r.is_ok(),
                () = hung_up(&mut gone) => false,
            };
            if !sent {
                break;
            }
        }
        let line = if closed {
            outgoing.try_recv().ok()
        } else {
            tokio::select! {
                line = outgoing.recv() => line,
                () = session_ended(&mut closing) => {
                    closed = true;
                    continue;
                }
                () = hung_up(&mut gone) => None,
                // The client answers with a pong, which the reader hears.
                _ = ping.tick() => {
                    ping_due = true;
                    continue;
                }
            }
        };
        let Some(line) = line else {
            break;
        };
        let written = tokio::select! {
            r = write.send(Message::text(&*line.text)) => r.is_ok(),
            () = hung_up(&mut gone) => false,
        };
        if !written {
            break;
        }
    }
    hang_up.now();
    // The session's end, whether this writer heard of it or its sender
    // went with the reader.
    let (code, reason) = if closed || *closing.borrow() || closing.has_changed().is_err() {
        (CloseCode::Normal, SESSION_ENDED)
    } else {
        (CloseCode::Again, FELL_BEHIND)
    };
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    // A client that takes nothing, the one hung up on for that among
    // them, does not keep this writer and its socket for the run's life.
    let _ = tokio::time::timeout(CLOSE_GRACE, async {
        let _ = write.send(Message::Close(Some(frame))).await;
        let _ = write.close().await;
    })
    .await;
}

fn response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// An error with DATA for the client to act on.
fn error_with(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message, "data": data}})
}

/// The cursor a `session/new` with PARAMS asks a replay from: none where
/// it asks for none, or why what it names is not a cursor.
fn since(params: &Value) -> Result<Option<u64>, &'static str> {
    let meta = match params {
        Value::Null => return Ok(None),
        Value::Object(params) => params.get("_meta"),
        _ => return Err("params is not an object"),
    };
    let ours = match meta {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(meta)) => meta.get(META_KEY),
        Some(_) => return Err("_meta is not an object"),
    };
    match ours {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(ours)) => match ours.get("since") {
            None | Some(Value::Null) => Ok(None),
            Some(since) => since
                .as_u64()
                .map(Some)
                .ok_or("_meta.botHarness.since is not a cursor: a whole number, 0 for all kept"),
        },
        Some(_) => Err("_meta.botHarness is not an object"),
    }
}

/// Reads the client's messages until it closes the connection, sends
/// one too long, is hung up on, or the session stops listening; how the
/// connection ended.
async fn read_lines(
    mut read: SplitStream<Socket>,
    out: Outbox,
    relay: &Relay,
    inbox: &mpsc::Sender<FromClient>,
    session_id: &mut watch::Receiver<Option<String>>,
) -> Gone {
    let mut gone = out.hang_up.gone.subscribe();
    let pending = Arc::new(Semaphore::new(PENDING_ANSWERS));
    let mut attached: Option<String> = None;
    loop {
        let read = tokio::select! {
            // Silent past the pings' answers: the path is gone.
            read = tokio::time::timeout(SILENCE, read.next()) => match read {
                Ok(read) => read,
                Err(_) => return Gone::Dropped,
            },
            () = hung_up(&mut gone) => return Gone::Dropped,
        };
        let parsed = match read {
            // Each text message is one of ACP's.
            Some(Ok(Message::Text(text))) => serde_json::from_str::<Value>(&text).ok(),
            Some(Ok(Message::Binary(_))) => None,
            // Answered by the library, or nothing.
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            // The client is done.
            Some(Ok(Message::Close(Some(frame)))) if frame.code == CloseCode::Normal => {
                return Gone::Left;
            }
            // Closed otherwise, failed, or a message over the limit.
            Some(Ok(Message::Close(_)) | Err(_)) | None => return Gone::Dropped,
        };
        let Some(msg) = parsed else {
            if !out.send(error(Value::Null, PARSE_ERROR, "not JSON")).await {
                return Gone::Dropped;
            }
            continue;
        };
        let id = msg.get("id").cloned();
        let params = &msg["params"];
        let ours = attached.is_some() && params["sessionId"].as_str() == attached.as_deref();
        let sent = match (id, msg["method"].as_str()) {
            (Some(id), Some("initialize")) => {
                out.send(response(
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "agentCapabilities": {},
                    "authMethods": [],
                    "agentInfo": {"name": env!("CARGO_PKG_NAME"), "version": env!("CARGO_PKG_VERSION")},
                }),
                ))
                .await
            }
            (Some(id), Some("session/new")) if attached.is_some() => {
                // A second replay would repeat what the first sent.
                out.send(error(
                    id,
                    INVALID_REQUEST,
                    "already attached: one session/new a connection",
                ))
                .await
            }
            (Some(id), Some("session/new")) => match since(params) {
                Err(why) => out.send(error(id, INVALID_PARAMS, why)).await,
                Ok(since) => {
                    let Ok(sid) = session_id
                        .wait_for(Option::is_some)
                        .await
                        .map(|sid| sid.clone())
                    else {
                        return Gone::Dropped;
                    };
                    let respond = |latest| {
                        let result = json!({
                            "sessionId": sid,
                            "_meta": {META_KEY: {"cursor": latest}},
                        });
                        response(id.clone(), result)
                    };
                    match relay.attach(since, out.clone(), respond) {
                        Ok(sent) => {
                            attached = sid;
                            sent
                        }
                        Err((why, from)) => {
                            out.send(error_with(
                                id,
                                INVALID_PARAMS,
                                &why,
                                json!({"since": from}),
                            ))
                            .await
                        }
                    }
                }
            },
            (Some(id), Some("_session/status")) if ours => {
                let Ok(slot) = pending.clone().acquire_owned().await else {
                    return Gone::Dropped;
                };
                let (tx, rx) = oneshot::channel();
                if inbox.send(FromClient::Status(tx)).await.is_err() {
                    return Gone::Dropped;
                }
                let out = out.clone();
                tokio::spawn(async move {
                    let msg = match rx.await {
                        Ok(running) => response(id, json!({"running": running})),
                        Err(_) => error(id, INTERNAL_ERROR, "the session has ended"),
                    };
                    out.send(msg).await;
                    drop(slot);
                });
                true
            }
            (Some(id), Some("session/prompt")) if ours => {
                let Ok(slot) = pending.clone().acquire_owned().await else {
                    return Gone::Dropped;
                };
                let (tx, rx) = oneshot::channel();
                let prompt = params["prompt"].clone();
                if inbox
                    .send(FromClient::Prompt { prompt, answer: tx })
                    .await
                    .is_err()
                {
                    return Gone::Dropped;
                }
                let out = out.clone();
                tokio::spawn(async move {
                    let msg = match rx.await {
                        Ok(Ok(result)) => response(id, result),
                        Ok(Err(why)) => error(id, INTERNAL_ERROR, &why),
                        Err(_) => error(id, INTERNAL_ERROR, "the session has ended"),
                    };
                    out.send(msg).await;
                    drop(slot);
                });
                true
            }
            (Some(id), Some("session/prompt")) => {
                out.send(error(
                    id,
                    INVALID_PARAMS,
                    "no such session: session/new first",
                ))
                .await
            }
            (None, Some("session/cancel")) if ours => {
                if inbox.send(FromClient::Cancel).await.is_err() {
                    return Gone::Dropped;
                }
                true
            }
            (Some(id), method) => {
                out.send(error(
                    id,
                    METHOD_NOT_FOUND,
                    &format!("{} is not served to the session's client", method.unwrap_or("?")),
                ))
                .await
            }
            // The client's other notifications, and responses: the bridge
            // sends it no request.
            (None, _) => true,
        };
        if !sent {
            return Gone::Dropped;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};

    use super::*;

    const OPERATOR: &str = "operator@github";
    const ORIGIN: &str = "https://review.example.ts.net";
    const CAPABILITY: &str = "example.com/cap/agentic-job-session";

    #[tokio::test]
    async fn stalled_handshake_does_not_block_the_operator() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let listen = Listen::from_config(&table(true, &[OPERATOR], &[ORIGIN], 0))
            .unwrap()
            .unwrap();
        let admission = Admission {
            listen,
            secret: None,
        };
        let mut stalled = Vec::new();
        for _ in 0..MAX_HANDSHAKES {
            stalled.push(TcpStream::connect(address).await.unwrap());
        }
        let mut request = format!("ws://{address}/").into_client_request().unwrap();
        request
            .headers_mut()
            .insert(LOGIN_HEADER, OPERATOR.parse().unwrap());
        request
            .headers_mut()
            .insert("Origin", ORIGIN.parse().unwrap());
        tokio::time::timeout(Duration::from_secs(2), async {
            let client = async {
                let stream = TcpStream::connect(address).await.unwrap();
                tokio_tungstenite::client_async(request, stream).await
            };
            let tally = Mutex::default();
            let (server, client) = tokio::join!(admit(&listener, &admission, &tally), client);
            client.unwrap();
            drop(server.unwrap());
            let refused = &Tally::lock(&tally).counts.refused;
            assert_eq!(refused.handshake, 1);
            assert_eq!(refused.busy, (MAX_HANDSHAKES - 1) as u64);
        })
        .await
        .expect("one stalled handshake must not hold up an operator for ten seconds");
        drop(stalled);
    }

    /// A connection that is no WebSocket handshake and one that is not let
    /// in are each counted by their reason before the operator is let in.
    #[tokio::test]
    async fn refusals_are_counted_by_reason() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let admission = Admission {
            listen: Listen::from_config(&table(true, &[OPERATOR], &[ORIGIN], 0))
                .unwrap()
                .unwrap(),
            secret: None,
        };
        let tally = Mutex::default();
        let clients = async {
            // Plain HTTP: the bridge closes it.
            let mut junk = TcpStream::connect(address).await.unwrap();
            junk.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let _ = junk.read_to_end(&mut Vec::new()).await;
            let stream = TcpStream::connect(address).await.unwrap();
            let err = tokio_tungstenite::client_async(format!("ws://{address}/"), stream)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("403"), "{err}");
            let mut request = format!("ws://{address}/").into_client_request().unwrap();
            for (name, value) in [(LOGIN_HEADER, OPERATOR), ("Origin", ORIGIN)] {
                request.headers_mut().insert(name, value.parse().unwrap());
            }
            let stream = TcpStream::connect(address).await.unwrap();
            tokio_tungstenite::client_async(request, stream)
                .await
                .unwrap()
        };
        let (_server, _client) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(admit(&listener, &admission, &tally), clients)
        })
        .await
        .unwrap();
        let refused = Tally::lock(&tally).counts.refused.clone();
        assert_eq!(
            refused,
            Refused {
                not_admitted: 1,
                handshake: 1,
                ..Refused::default()
            }
        );
    }

    /// A connection that goes silent is pinged, and taken for dropped
    /// once nothing has come back for [`SILENCE`]: a path lost without a
    /// close does not hold the slot until the idle timeout. The clock is
    /// paused, so the minute passes at once.
    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_dropped_after_the_pings() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            let (client, _) = tokio_tungstenite::client_async(format!("ws://{address}/"), stream)
                .await
                .unwrap();
            client
        };
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(stream).await.unwrap()
        };
        let (mut client, server) = tokio::join!(client, server);
        let (sink, stream) = server.split();
        let (lines, outgoing) = mpsc::unbounded_channel();
        let hang_up = HangUp::new();
        let out = Outbox {
            lines,
            hang_up: hang_up.clone(),
            redact: Arc::new(str::to_owned),
        };
        let (_closing, closing) = watch::channel(false);
        let writer = tokio::spawn(write_lines(sink, outgoing, closing, hang_up));
        let relay = Relay::new(Arc::new(str::to_owned), History::default());
        let (inbox, _from_client) = mpsc::channel(INBOX);
        let (_session_id, mut session_id) = watch::channel(None);
        let started = tokio::time::Instant::now();
        // The client answers the first ping, and then goes silent.
        let client = async {
            let msg = client.next().await.unwrap().unwrap();
            assert!(matches!(msg, Message::Ping(_)), "{msg:?}");
            let pinged = tokio::time::Instant::now();
            client
                .send(Message::Pong(Default::default()))
                .await
                .unwrap();
            (pinged, client)
        };
        let reader = read_lines(stream, out, &relay, &inbox, &mut session_id);
        let ((pinged, client), gone) = tokio::join!(client, reader);
        let dropped = tokio::time::Instant::now();
        assert!(matches!(gone, Gone::Dropped));
        assert!(pinged - started >= PING_INTERVAL, "{:?}", pinged - started);
        assert!(dropped - pinged >= SILENCE, "{:?}", dropped - pinged);
        // Serve would hang up on the client's connection here.
        writer.abort();
        drop(client);
    }

    /// A gateway's connections to `session.bind`, over a real socket:
    /// refused without the attach secret or with another, let in with it.
    #[tokio::test]
    async fn a_gateway_attaches_with_the_secret_alone() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let config = config::Session {
            bind: address.to_string(),
            ..table(true, &[], &[], 0)
        };
        let admission = Admission {
            listen: Listen::from_config(&config).unwrap().unwrap(),
            secret: Some(AttachSecret::new(SECRET).unwrap()),
        };
        let server =
            tokio::spawn(async move { admit(&listener, &admission, &Mutex::default()).await });
        let connect = |headers: Vec<(&'static str, String)>| async move {
            let mut request = format!("ws://{address}/").into_client_request().unwrap();
            for (name, value) in headers {
                request.headers_mut().append(name, value.parse().unwrap());
            }
            let stream = TcpStream::connect(address).await.unwrap();
            tokio_tungstenite::client_async(request, stream).await
        };
        let wrong = SECRET.replace('0', "1");
        // The tailnet's headers count for nothing here.
        for refused in [
            vec![
                (LOGIN_HEADER, OPERATOR.to_owned()),
                ("Origin", ORIGIN.to_owned()),
            ],
            vec![("Authorization", format!("{BEARER}{wrong}"))],
            vec![("Authorization", SECRET.to_owned())],
        ] {
            let err = connect(refused.clone()).await.unwrap_err();
            assert!(err.to_string().contains("403"), "{refused:?}: {err}");
        }
        assert!(!server.is_finished());
        connect(vec![("Authorization", format!("{BEARER}{SECRET}"))])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    fn gateway() -> (Bridge, SocketAddr) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let bridge = Bridge {
            listen: Listen {
                bind: Some(address),
                ..Listen::from_config(&table(true, &[OPERATOR], &[ORIGIN], 0))
                    .unwrap()
                    .unwrap()
            },
            listener,
            secret: Some(AttachSecret::new(SECRET).unwrap()),
            redact: Arc::new(str::to_owned),
        };
        (bridge, address)
    }

    #[tokio::test]
    async fn closing_counts_unfinished_handshakes() {
        use tokio::io::AsyncReadExt;

        for signal in [false, true] {
            let (bridge, address) = gateway();
            let (_id, session_id) = watch::channel(None);
            let connected = bridge.start(session_id).unwrap();
            let mut stalled = TcpStream::connect(address).await.unwrap();
            let tally = connected.close.ending.tally.clone();
            tokio::time::timeout(Duration::from_secs(2), async {
                while Tally::lock(&tally).pending == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the reader did not take the connection");

            let refused = if signal {
                drop(connected);
                Tally::lock(&tally).counts.refused.clone()
            } else {
                let (revoked, ending) = connected.close.close().await;
                revoked.unwrap();
                ending.report(SessionEnd::Idle).connections.refused
            };
            assert_eq!(
                refused,
                Refused {
                    closing: 1,
                    ..Refused::default()
                }
            );
            let read = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut [0])).await;
            assert_eq!(read.unwrap().unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn the_session_ends_normally_before_acp_attach() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (bridge, address) = gateway();
        let (_id, session_id) = watch::channel(None);
        let connected = bridge.start(session_id).unwrap();
        let mut request = format!("ws://{address}/").into_client_request().unwrap();
        request.headers_mut().insert(
            "Authorization",
            format!("{BEARER}{SECRET}").parse().unwrap(),
        );
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut client, _) = tokio_tungstenite::client_async(request, stream)
            .await
            .unwrap();

        let (revoked, ending) = connected.close.close().await;
        revoked.unwrap();
        let counts = ending.report(SessionEnd::Idle).connections;
        assert_eq!((counts.accepted, counts.dropped), (1, 0));
        let close = tokio::time::timeout(Duration::from_secs(2), client.next())
            .await
            .expect("the session did not send a close frame")
            .unwrap()
            .unwrap();
        assert!(matches!(close, Message::Close(Some(frame)) if frame.code == CloseCode::Normal));
    }

    #[test]
    fn older_reports_without_counts_still_read() {
        let old: SessionReport = serde_json::from_value(json!({"end": "idle"})).unwrap();
        assert_eq!(old.connections, Connections::default());
    }

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn who_has_the_attach_secret() {
        let secret = AttachSecret::new(SECRET).unwrap();
        let bearer = format!("{BEARER}{SECRET}");
        let cases: &[(&[&str], Option<&str>)] = &[
            (&[&bearer], None),
            (&[], Some(NO_ATTACH_TOKEN)),
            (&[SECRET], Some(NO_ATTACH_TOKEN)),
            (&[&format!("Basic {SECRET}")], Some(NO_ATTACH_TOKEN)),
            (&[&bearer, &bearer], Some(NO_ATTACH_TOKEN)),
            (&[&format!("{bearer}0")], Some(WRONG_ATTACH_TOKEN)),
            (&[&bearer[..bearer.len() - 1]], Some(WRONG_ATTACH_TOKEN)),
            (&[BEARER], Some(WRONG_ATTACH_TOKEN)),
        ];
        for &(values, expected) in cases {
            let mut request = Request::new(());
            for value in values {
                request
                    .headers_mut()
                    .append("Authorization", value.parse().unwrap());
            }
            assert_eq!(secret.refusal(&request), expected, "{values:?}");
        }
        for refused in [
            &SECRET[1..],
            &"x".repeat(*ATTACH_TOKEN_LEN.end() + 1),
            &format!("{} ", &SECRET[1..]),
            "",
        ] {
            let err = AttachSecret::new(refused).err().unwrap().to_string();
            assert!(err.contains(ATTACH_TOKEN_VAR), "{refused:?}: {err}");
        }
    }

    fn table(
        listen: bool,
        operators: &[&str],
        origins: &[&str],
        idle_minutes: u64,
    ) -> config::Session {
        let owned = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect();
        config::Session {
            listen,
            operators: owned(operators),
            origins: owned(origins),
            idle_minutes,
            ..config::Session::default()
        }
    }

    /// TABLE with `session.capability = CAPABILITY`.
    fn with_capability(table: config::Session, capability: &str) -> config::Session {
        config::Session {
            capability: capability.to_owned(),
            ..table
        }
    }

    #[test]
    fn sessions_that_are_taken() {
        for off in [
            table(false, &[], &[], 0),
            table(false, &[OPERATOR], &[ORIGIN], 5),
        ] {
            assert_eq!(Listen::from_config(&off).unwrap(), None);
        }
        let cases = [
            (table(true, &[OPERATOR], &[ORIGIN], 0), 10 * 60),
            (
                table(
                    true,
                    &[OPERATOR, "a.b@example.com"],
                    &["http://localhost:5173", ORIGIN],
                    3,
                ),
                3 * 60,
            ),
            (
                table(
                    true,
                    &[OPERATOR],
                    &[
                        "https://review.example.ts.net:8443",
                        "http://127.0.0.1:8080",
                    ],
                    MAX_IDLE_MINUTES,
                ),
                60 * 60,
            ),
            // The capability lets nodes in with no operator listed.
            (
                with_capability(table(true, &[], &[ORIGIN], 0), CAPABILITY),
                10 * 60,
            ),
            (
                with_capability(
                    table(true, &[OPERATOR], &[ORIGIN], 0),
                    "tailscale.example/cap/Agent_job.2",
                ),
                10 * 60,
            ),
            // A gateway's address, with nobody named: the secret admits.
            (with_bind(table(true, &[], &[], 0), "0.0.0.0:7790"), 10 * 60),
            (with_bind(table(true, &[], &[], 5), "[::]:8000"), 5 * 60),
        ];
        for (table, idle_s) in cases {
            let listen = Listen::from_config(&table).unwrap().unwrap();
            assert_eq!(listen.operators, table.operators);
            assert_eq!(listen.origins, table.origins);
            assert_eq!(
                listen.capability.clone().unwrap_or_default(),
                table.capability,
                "{table:?}"
            );
            assert_eq!(
                listen.bind.map(|a| a.to_string()).unwrap_or_default(),
                table.bind
            );
            assert_eq!(listen.on_tailnet(), table.bind.is_empty());
            assert_eq!(listen.idle, Duration::from_secs(idle_s));
        }
    }

    /// TABLE with `session.bind = ADDRESS`.
    fn with_bind(table: config::Session, address: &str) -> config::Session {
        config::Session {
            bind: address.to_owned(),
            ..table
        }
    }

    #[test]
    fn sessions_that_are_refused() {
        let many: Vec<String> = (0..=MAX_ALLOWED).map(|i| format!("u{i}@github")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let cases = [
            (
                table(true, &[], &[ORIGIN], 0),
                "session.operators needs 1 to",
            ),
            (
                table(true, &[OPERATOR], &[], 0),
                "session.origins needs 1 to",
            ),
            (
                table(true, &many, &[ORIGIN], 0),
                "session.operators needs 1 to",
            ),
            (
                table(true, &["operator"], &[ORIGIN], 0),
                "is not a tailnet login",
            ),
            (
                table(true, &["a b@github"], &[ORIGIN], 0),
                "is not a tailnet login",
            ),
            (table(true, &[""], &[ORIGIN], 0), "is not a tailnet login"),
            (table(true, &[OPERATOR], &["*"], 0), "is not an origin"),
            (
                table(true, &[OPERATOR], &["https://"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["review.example.ts.net"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://review.example.ts.net/"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://Review.example.ts.net"], 0),
                "is not an origin",
            ),
            (table(true, &[OPERATOR], &["null"], 0), "is not an origin"),
            (
                table(true, &[OPERATOR], &["http://review.example.ts.net"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://a:b:c"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://]"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://review:0"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://review:"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &["https://review:65536"], 0),
                "is not an origin",
            ),
            (
                table(true, &[OPERATOR], &[ORIGIN], MAX_IDLE_MINUTES + 1),
                "is over",
            ),
            (
                with_capability(table(true, &many, &[ORIGIN], 0), CAPABILITY),
                "session.operators needs 0 to",
            ),
            (
                with_capability(table(true, &[], &[], 0), CAPABILITY),
                "session.origins needs 1 to",
            ),
            (
                with_bind(table(true, &[], &[], 0), "0.0.0.0"),
                "is not an ADDRESS:PORT",
            ),
            (
                with_bind(table(true, &[], &[], 0), "gateway.example:7790"),
                "is not an ADDRESS:PORT",
            ),
            (
                with_bind(table(true, &[], &[], 0), "0.0.0.0:0"),
                "needs a port",
            ),
            (
                with_bind(table(true, &[], &[], MAX_IDLE_MINUTES + 1), "0.0.0.0:7790"),
                "is over",
            ),
            // The tailnet's headers would be the client's own there.
            (
                with_bind(table(true, &[OPERATOR], &[], 0), "0.0.0.0:7790"),
                "by the attach secret alone",
            ),
            (
                with_bind(table(true, &[], &[ORIGIN], 0), "0.0.0.0:7790"),
                "by the attach secret alone",
            ),
            (
                with_bind(
                    with_capability(table(true, &[], &[], 0), CAPABILITY),
                    "0.0.0.0:7790",
                ),
                "by the attach secret alone",
            ),
        ];
        let long = format!("example.com/cap/{}", "x".repeat(MAX_NAME_BYTES));
        let mut cases = Vec::from(cases);
        for capability in [
            "agentic-job-session",
            "example.com/agentic-job-session",
            "example.com/caps/session",
            "example.com/cap/",
            "/cap/session",
            "localhost/cap/session",
            "Example.com/cap/session",
            "example.com/cap/a/b",
            "example.com/cap/a,example.com/cap/b",
            "example.com/cap/a b",
            "example.com/cap/sessi\u{f6}n",
            " example.com/cap/session",
            long.as_str(),
        ] {
            cases.push((
                with_capability(table(true, &[], &[ORIGIN], 0), capability),
                "is not a Tailscale app capability",
            ));
        }
        for (table, expected) in cases {
            let err = format!("{:#}", Listen::from_config(&table).unwrap_err());
            assert!(err.contains(expected), "{table:?}: {err}");
        }
    }

    /// The handshake's headers, as `tailscale serve` passes them on, to
    /// a session that also takes CAPABILITY.
    #[test]
    fn who_is_let_in() {
        let config = with_capability(table(true, &[OPERATOR], &[ORIGIN], 0), CAPABILITY);
        let listen = Listen::from_config(&config).unwrap().unwrap();
        let granted = format!(r#"{{"{CAPABILITY}":[{{"to":"any"}}]}}"#);
        let granted = granted.as_str();
        let other = r#"{"example.com/cap/other":[{}]}"#;
        let long = format!(
            r#"{{"{CAPABILITY}":["{}"]}}"#,
            "x".repeat(MAX_CAPABILITIES_BYTES)
        );
        let not_ascii = format!(r#"{{"{CAPABILITY}":["café"]}}"#);
        type Headers<'a> = &'a [(&'a str, &'a str)];
        let cases: &[(Headers, Option<&str>)] = &[
            (&[(LOGIN_HEADER, OPERATOR), ("Origin", ORIGIN)], None),
            (&[("Origin", ORIGIN)], Some("no tailnet login")),
            (
                &[(LOGIN_HEADER, "other@github"), ("Origin", ORIGIN)],
                Some("not one of session.operators"),
            ),
            (
                &[(LOGIN_HEADER, "OPERATOR@github"), ("Origin", ORIGIN)],
                Some("not one of session.operators"),
            ),
            (
                &[
                    (LOGIN_HEADER, "other@github"),
                    (LOGIN_HEADER, OPERATOR),
                    ("Origin", ORIGIN),
                ],
                Some("no tailnet login"),
            ),
            (&[(LOGIN_HEADER, OPERATOR)], Some("no Origin")),
            (
                &[(LOGIN_HEADER, OPERATOR), ("Origin", "https://evil.example")],
                Some("not one of session.origins"),
            ),
            (
                &[
                    (LOGIN_HEADER, OPERATOR),
                    ("Origin", ORIGIN),
                    ("Origin", ORIGIN),
                ],
                Some("no Origin"),
            ),
            // A node the tailnet policy grants the capability: no
            // browser, or a browser at an allowed page.
            (&[(CAPABILITIES_HEADER, granted)], None),
            (&[(CAPABILITIES_HEADER, granted), ("Origin", ORIGIN)], None),
            (
                &[
                    (CAPABILITIES_HEADER, granted),
                    ("Origin", "https://evil.example"),
                ],
                Some("not one of session.origins"),
            ),
            (
                &[
                    (CAPABILITIES_HEADER, granted),
                    ("Origin", ORIGIN),
                    ("Origin", ORIGIN),
                ],
                Some("Origin more than once"),
            ),
            (&[], Some("no tailnet login or app capability")),
            (
                &[(CAPABILITIES_HEADER, other)],
                Some("do not include session.capability"),
            ),
            (
                &[(CAPABILITIES_HEADER, "{}")],
                Some("do not include session.capability"),
            ),
            (
                &[
                    (CAPABILITIES_HEADER, granted),
                    (CAPABILITIES_HEADER, granted),
                ],
                Some("more than once"),
            ),
            (
                &[(CAPABILITIES_HEADER, "not json")],
                Some("not a JSON object"),
            ),
            (
                &[(CAPABILITIES_HEADER, &format!("[{granted}]"))],
                Some("not a JSON object"),
            ),
            (
                &[(CAPABILITIES_HEADER, &format!(r#""{CAPABILITY}""#))],
                Some("not a JSON object"),
            ),
            // How serve would encode a value that is not ASCII: not
            // decoded.
            (
                &[(CAPABILITIES_HEADER, "=?utf-8?q?=7B=7D?=")],
                Some("not a JSON object"),
            ),
            (
                &[(CAPABILITIES_HEADER, &not_ascii)],
                Some("not plain ASCII"),
            ),
            (
                &[(CAPABILITIES_HEADER, &format!("{granted}\t"))],
                Some("not plain ASCII"),
            ),
            (&[(CAPABILITIES_HEADER, &long)], Some("not plain ASCII")),
            // The login path is as it was: a login with no Origin is
            // refused, whether or not the node also has the capability.
            (&[(LOGIN_HEADER, OPERATOR)], Some("no Origin")),
            (
                &[(LOGIN_HEADER, OPERATOR), (CAPABILITIES_HEADER, granted)],
                None,
            ),
            (
                &[(LOGIN_HEADER, OPERATOR), (CAPABILITIES_HEADER, other)],
                Some("do not include session.capability"),
            ),
        ];
        fn request(headers: Headers) -> Request {
            let mut request = Request::new(());
            for (name, value) in headers {
                // Bytes, so that a value need not be visible ASCII.
                let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
                let name = HeaderName::try_from(*name).unwrap();
                request.headers_mut().append(name, value);
            }
            request
        }
        for &(headers, expected) in cases {
            let refusal = listen.refusal(&request(headers));
            match expected {
                None => assert_eq!(refusal, None, "{headers:?}"),
                Some(why) => assert!(
                    refusal.is_some_and(|r| r.contains(why)),
                    "{headers:?}: {refusal:?}"
                ),
            }
        }
        // Without session.capability, the header lets nobody in, and the
        // refusal is the login's.
        let logins = Listen::from_config(&table(true, &[OPERATOR], &[ORIGIN], 0))
            .unwrap()
            .unwrap();
        assert_eq!(
            logins.refusal(&request(&[(CAPABILITIES_HEADER, granted)])),
            Some(NO_LOGIN)
        );
        assert_eq!(
            logins.refusal(&request(&[(LOGIN_HEADER, OPERATOR), ("Origin", ORIGIN)])),
            None
        );
    }

    #[test]
    fn secrets_are_replaced_in_every_string() {
        let redact: Redact = Arc::new(|s: &str| s.replace("sekrit", "[REDACTED]"));
        let msg = json!({"a": ["sekrit \"quoted\"", 1, {"sekrit": "x"}], "b": null});
        assert_eq!(
            redacted(msg, &redact),
            json!({"a": ["[REDACTED] \"quoted\"", 1, {"[REDACTED]": "x"}], "b": null})
        );
    }

    /// The cursor goes into the notification's `_meta`, beside what is
    /// there, and nowhere a client could mistake for the agent's words.
    #[test]
    fn the_cursor_is_in_meta() {
        let cases = [
            (
                json!({"method": "session/update", "params": {"sessionId": "s", "update": {}}}),
                json!({"method": "session/update", "params": {"sessionId": "s", "update": {},
                       "_meta": {"botHarness": {"cursor": 7}}}}),
            ),
            (
                json!({"method": "x", "params": {"_meta": {"other": 1, "botHarness": {"a": 2}}}}),
                json!({"method": "x", "params": {"_meta": {"other": 1,
                       "botHarness": {"a": 2, "cursor": 7}}}}),
            ),
            // Not ACP's shape: left as it is.
            (json!({"method": "x"}), json!({"method": "x"})),
            (
                json!({"method": "x", "params": [1]}),
                json!({"method": "x", "params": [1]}),
            ),
            // The agent's `_meta`, where it is no object, does not keep
            // the cursor out.
            (
                json!({"method": "x", "params": {"_meta": "text"}}),
                json!({"method": "x", "params": {"_meta": {"botHarness": {"cursor": 7}}}}),
            ),
            (
                json!({"method": "x", "params": {"_meta": {"botHarness": 1}}}),
                json!({"method": "x", "params": {"_meta": {"botHarness": {"cursor": 7}}}}),
            ),
        ];
        for (msg, want) in cases {
            assert_eq!(with_cursor(msg, 7), want);
        }
    }

    /// The history keeps the latest within its bounds, replays after a
    /// cursor it still has, and says from where it can otherwise.
    #[test]
    fn the_history_is_bounded_and_replays_since_a_cursor() {
        let text = |n: u64| -> Arc<str> { format!("n{n}").into() };
        let mut history = History::bounded(3, 1 << 10);
        assert_eq!(history.latest, 0);
        assert_eq!(history.oldest(), 0);
        assert_eq!(history.since(0).unwrap().count(), 0);
        for n in 1..=5 {
            assert_eq!(history.next(), n);
            history.push(text(n));
        }
        assert_eq!(history.latest, 5);
        assert_eq!(history.oldest(), 2);
        // (since, the replay, or the error and the cursor to attach since)
        type Replay<'a> = Result<&'a [&'a str], (&'a str, u64)>;
        let cases: &[(u64, Replay)] = &[
            (2, Ok(&["n3", "n4", "n5"])),
            (3, Ok(&["n4", "n5"])),
            (5, Ok(&[])),
            (1, Err(("the 1 notifications after cursor 1, up to 2", 2))),
            (0, Err(("the 2 notifications after cursor 0, up to 2", 2))),
            (6, Err(("cursor 6 is past the latest, 5", 5))),
            (u64::MAX, Err(("is past the latest, 5", 5))),
        ];
        for (since, want) in cases {
            let got = history
                .since(*since)
                .map(|lines| lines.map(|l| l.to_string()).collect::<Vec<_>>());
            match (got, want) {
                (Ok(got), Ok(want)) => assert_eq!(got, *want, "since {since}"),
                (Err((why, from)), Err((want, want_from))) => {
                    assert!(why.contains(want), "since {since}: {why}");
                    assert_eq!(from, *want_from, "since {since}");
                }
                (got, want) => panic!("since {since}: {got:?}, wanted {want:?}"),
            }
        }
        // By bytes too: one line over the limit leaves nothing kept, and
        // the cursor to attach since is the latest.
        let mut history = History::bounded(3, 4);
        history.push("abcde".into());
        assert_eq!((history.latest, history.bytes, history.oldest()), (1, 0, 1));
        history.push("ab".into());
        history.push("cd".into());
        assert_eq!(history.oldest(), 1);
        assert_eq!(history.since(1).unwrap().count(), 2);
    }

    /// A client attached with a replay gets each notification once, in
    /// order, and the relay drops a client that leaves no room.
    #[test]
    fn a_replay_and_the_live_stream_do_not_overlap() {
        let relay = Relay::new(Arc::new(str::to_owned), History::bounded(8, 1 << 20));
        let notification = |n: u64| json!({"method": "session/update", "params": {"n": n}});
        for n in 1..=3 {
            relay.notify(notification(n));
        }
        let (lines, mut outgoing) = mpsc::unbounded_channel();
        let out = Outbox {
            lines,
            hang_up: HangUp::new(),
            redact: Arc::new(str::to_owned),
        };
        let respond = |latest| json!({"id": 1, "result": {"latest": latest}});
        assert_eq!(relay.attach(Some(1), out.clone(), respond), Ok(true));
        relay.notify(notification(4));
        // The replay, the response naming the latest, then the live
        // stream: each notification once, and none before the response.
        let mut lines = Vec::new();
        while let Ok(line) = outgoing.try_recv() {
            let msg: Value = serde_json::from_str(&line.text).unwrap();
            let cursor = msg["params"]["_meta"][META_KEY]["cursor"].as_u64();
            lines.push((cursor, msg["result"]["latest"].as_u64()));
            if cursor.is_some() {
                assert_eq!(
                    msg["params"]["n"],
                    msg["params"]["_meta"][META_KEY]["cursor"]
                );
            }
        }
        assert_eq!(
            lines,
            [
                (Some(2), None),
                (Some(3), None),
                (None, Some(3)),
                (Some(4), None)
            ]
        );
        // Hung up on for a notification that could never fit, and detached.
        relay.notify(json!({"method": "x", "params": {"big": "x".repeat(MAX_QUEUED_BYTES)}}));
        assert!(out.hang_up.room.is_closed());
        assert!(relay.lock().client.is_none());
        assert_eq!(relay.lock().history.latest, 5);
        // Another client: what was asked for fits, or is refused with the
        // cursor it can have.
        let (lines, _outgoing) = mpsc::unbounded_channel();
        let out = Outbox {
            lines,
            hang_up: HangUp::new(),
            redact: Arc::new(str::to_owned),
        };
        let err = relay.attach(Some(9), out.clone(), respond).unwrap_err();
        assert!(err.0.contains("past the latest, 5"), "{}", err.0);
        assert_eq!(err.1, 5);
        assert!(relay.lock().client.is_none());
        assert_eq!(relay.attach(None, out, respond), Ok(true));
        assert!(relay.lock().client.is_some());
    }
}
