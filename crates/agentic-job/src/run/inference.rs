//! The run's side of the inference proxy: announce the run and get its
//! token, read the proxy's count of the run's model requests while the
//! agent works, and end the run so the token admits nothing more.
//!
//! `github-oidc` and `plain` speak praxis-credential-broker's run API
//! (its INTERNALS.md, "Run tokens"): `POST /v1/runs`, then `GET` and
//! `DELETE /v1/runs/self` with the token. `github-oidc` sends the job's
//! identity token, which the sandbox user cannot get, so the agent cannot
//! register a run of its own. Or an earlier job with the identity token
//! registers (`agentic-job register`, [`super::register`]) and passes on
//! the run token alone, which `run` takes over after checking the run is
//! active: the agent's job then holds no identity token to get. `plain`
//! sends a name and no proof, and is
//! for a client with no identity token. `token-file` has no run API: the
//! token is read from a file, nothing counts the run's requests and
//! nothing ends it. `external` has neither a run API nor a token: a
//! trusted owner off the runner registers, caps and ends the run, the
//! broker admits the agent by an identity other than a bearer, and the
//! agent's configuration holds only [`NO_CREDENTIAL`], which grants
//! nothing. `api-key` has no broker: `run` serves the proxy
//! itself ([`super::api_key`]) and gives the agent its address.
//!
//! The old tree's `praxis.mjs` took a proxy without the run API (404) as
//! one that needs no token, and ran the agent uncapped. Here a run that
//! cannot announce itself does not start.
//!
//! The token is held in memory only. It reaches the sandbox user in one
//! file of the agent's configuration (`super::agent`) and nowhere else.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use tokio::sync::watch;

use super::api_key::{self, ApiKey, Local, Upstream};
use super::mcp;
use crate::config::{self, Provider, Register};
use crate::sandbox::network;

/// The proxy's run API, under its root.
const RUNS_PATH: &str = "/v1/runs";
const RUN_SELF_PATH: &str = "/v1/runs/self";
/// Where the proxy serves each API, unless the configuration says.
const ANTHROPIC_PATH: &str = "/anthropic";
const OPENAI_PATH: &str = "/v1";
/// Names the run of a registration without proof.
const RUN_ID_HEADER: &str = "x-run-id";
const AUTHORIZATION: &str = "authorization";
/// The usage record the run API answers with.
pub const RECORD_SCHEMA: &str = "praxis-run-usage/v2";
const STATE_ACTIVE: &str = "active";
/// The variables GitHub gives a job with `id-token: write`: all the
/// binary knows of GitHub.
pub const OIDC_URL_VAR: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
pub const OIDC_TOKEN_VAR: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
/// A `github-oidc` run token that `agentic-job register` got in an earlier
/// job, so that the agent's job need not hold `id-token: write`.
pub const RUN_TOKEN_VAR: &str = "AGENTIC_JOB_INFERENCE_RUN_TOKEN";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// How much of an answer is read: a usage record is a few hundred bytes.
const MAX_BODY_BYTES: u64 = 1 << 20;
/// How much of a refusal's text goes into an error.
const MAX_DETAIL_CHARS: usize = 200;
/// How often the run's request count is fetched while the agent runs:
/// several subagents at once make a request every few seconds between them.
pub const COUNT_INTERVAL: Duration = Duration::from_secs(5);
/// After this many failed polls the request cap must no longer trust the
/// last count. Each poll has HTTP_TIMEOUT plus COUNT_INTERVAL as its bound,
/// so lost accounting stops a capped run within this many times that bound
/// plus scheduling delay: a guard, not the broker's hard spending cap.
const MISSED_COUNTS_BEFORE_WARNING: u32 = 6;
/// The answer of a proxy that has the run API but no policy for it.
const NOT_CONFIGURED: &str = "run registration is not configured";
/// What a token may consist of. It is written into a header and into
/// JSON, so nothing that could end either.
const TOKEN_LEN: std::ops::RangeInclusive<usize> = 16..=4096;
/// The longest name the proxy takes for a run registered without proof.
const MAX_RUN_NAME: usize = 128;
/// What an `external` run's agent sends where its clients want a key: a
/// public value, so copying it grants nothing. A broker must never admit
/// a request for it.
pub const NO_CREDENTIAL: &str = "agentic-job-no-credential";

/// A run token. It is never printed: `Debug` and `Display` do not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    pub fn new(text: &str) -> Result<Self> {
        let text = text.trim();
        ensure!(
            TOKEN_LEN.contains(&text.len())
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b)),
            "not a token: it must be {} to {} letters, digits and ._~+/=-",
            TOKEN_LEN.start(),
            TOKEN_LEN.end()
        );
        Ok(Self(text.to_owned()))
    }

    /// The token an earlier job registered, from [`RUN_TOKEN_VAR`];
    /// `None` when it is unset or empty.
    pub fn from_env() -> Result<Option<Self>> {
        match std::env::var(RUN_TOKEN_VAR) {
            Ok(text) if !text.trim().is_empty() => Self::new(&text)
                .with_context(|| format!("in {RUN_TOKEN_VAR}"))
                .map(Some),
            _ => Ok(None),
        }
    }

    /// The token itself, for the one file it is written to and the
    /// requests that carry it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// How the run gets its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    GithubOidc {
        audience: String,
        /// The HTTP proxy the identity-token request goes through, on a
        /// host where nothing else reaches the CI system: see
        /// [`identity_http`].
        identity_proxy: Option<String>,
    },
    Plain,
    TokenFile {
        path: PathBuf,
    },
    /// The run holds no credential: see [`NO_CREDENTIAL`].
    External,
    /// `url` is the provider's root, which only `run` reaches.
    ApiKey {
        provider: Provider,
    },
}

impl Mode {
    pub fn register(&self) -> Register {
        match self {
            Self::GithubOidc { .. } => Register::GithubOidc,
            Self::Plain => Register::Plain,
            Self::TokenFile { .. } => Register::TokenFile,
            Self::External => Register::External,
            Self::ApiKey { .. } => Register::ApiKey,
        }
    }

    /// Whether the proxy counts the run's requests and can end it.
    pub fn has_run_api(&self) -> bool {
        self.register().has_run_api()
    }
}

/// The `[inference]` table, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The proxy's root, without a trailing slash.
    pub url: String,
    pub mode: Mode,
    pub anthropic_url: String,
    pub openai_url: String,
    /// `inference.front`: the agent is given a proxy `run` serves in front
    /// of the broker ([`Run::front`]), not the broker.
    pub front: bool,
}

/// An http or https URL with no credentials, query or fragment, without
/// its trailing slashes.
fn base_url(key: &str, url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    let host = rest.map(|rest| rest.split('/').next().unwrap_or_default());
    ensure!(
        host.is_some_and(|host| !host.is_empty() && !host.contains('@'))
            && !url.contains(|c: char| c.is_whitespace() || c.is_control() || "?#\"\\".contains(c)),
        "inference.{key}: {url:?} is not an http or https URL without credentials, query or \
         fragment"
    );
    Ok(url.trim_end_matches('/').to_owned())
}

/// The longest DNS name, and the longest label of one.
const MAX_NAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// A URL [`base_url`] accepted, split around its host, which is held to
/// the syntax of a DNS name or an IP literal, and its port, if any, to
/// a number from 1 to 65535.
struct Authority<'a> {
    /// `http://` or `https://`.
    scheme: &'a str,
    /// Whether the host is a name rather than an IP literal.
    named: bool,
    /// What follows the host: `:PORT`, if the URL gives one, and the path.
    rest: &'a str,
}

impl<'a> Authority<'a> {
    fn parse(url: &'a str) -> Result<Self> {
        let refusal = || format!("inference.url: {url:?} has no valid host and port");
        let split = url.find("://").map(|at| at + 3).with_context(refusal)?;
        let (scheme, after) = url.split_at(split);
        let end = after.find('/').unwrap_or(after.len());
        let authority = &after[..end];
        let (host, port) = match authority.strip_prefix('[') {
            Some(inner) => {
                let (literal, port) = inner.split_once(']').with_context(refusal)?;
                literal.parse::<Ipv6Addr>().ok().with_context(refusal)?;
                (&authority[..literal.len() + 2], port)
            }
            None => {
                let at = authority.find(':').unwrap_or(authority.len());
                authority.split_at(at)
            }
        };
        if !port.is_empty() {
            ensure!(
                port.strip_prefix(':')
                    .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|digits| digits.parse::<u16>().ok())
                    .is_some_and(|port| port != 0),
                refusal()
            );
        }
        let named = !host.starts_with('[') && host.parse::<Ipv4Addr>().is_err();
        ensure!(!named || is_name(host), refusal());
        Ok(Self {
            scheme,
            named,
            rest: &after[host.len()..],
        })
    }
}

/// Whether HOST is a DNS name: labels of letters, digits and inner
/// hyphens, the last not all digits, which would be a mistyped address.
/// One terminal dot, an absolute name such as `broker.example.`, is kept.
fn is_name(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= MAX_NAME_BYTES
        && labels.iter().all(|label| {
            (1..=MAX_LABEL_BYTES).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && labels
            .last()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

/// URL with its host, a name, replaced by ADDRESS, and its scheme, port
/// and path kept: for a broker on the tailnet whose name only a step of
/// the agent's job, once on the tailnet, can resolve. The address has to
/// be on the tailnet, so that a wrong one sends the run's identity and
/// token nowhere else; IPv4 only, as `egress.direct` is, which opens it
/// to the agent. A URL that is an address already keeps it: the policy's
/// address is not replaced by another. Only `http`: an `https` broker's
/// certificate names its host, not the address, so registration would
/// fail verification; tailnet traffic is already encrypted.
pub fn with_address(url: &str, address: &str) -> Result<String> {
    let address: Ipv4Addr = address
        .parse()
        .ok()
        .filter(|&address| network::tailnet_v4(address))
        .with_context(|| {
            format!(
                "inference address {address:?} is not a tailnet IPv4 address ({})",
                network::TAILNET_V4
            )
        })?;
    let url = base_url("url", url)?;
    let authority = Authority::parse(&url)?;
    ensure!(
        authority.named,
        "inference.url {url:?} gives an address, not a name for an inference address to replace"
    );
    ensure!(
        authority.scheme == "http://",
        "inference.url {url:?} is https, whose certificate would not name an inference address"
    );
    Ok(format!("{}{address}{}", authority.scheme, authority.rest))
}

impl Endpoint {
    /// `None` for a configuration with no proxy. A proxy without a mode is
    /// refused: `plain` is never what leaving `register` out means.
    pub fn from_config(inference: &config::Inference) -> Result<Option<Self>> {
        let config::Inference {
            url,
            register,
            audience,
            token_file,
            identity_proxy,
            anthropic_url,
            openai_url,
            provider,
            front,
            stop_long_retry_after,
            allow_base_address_lines: _,
        } = inference;
        let front = *front;
        if url.is_empty() {
            ensure!(
                register.is_none()
                    && audience.is_none()
                    && token_file.is_none()
                    && identity_proxy.is_none()
                    && provider.is_none()
                    && anthropic_url.is_none()
                    && openai_url.is_none()
                    && !front
                    && !stop_long_retry_after,
                "inference.url is not set, and the rest of [inference] means nothing without it"
            );
            return Ok(None);
        }
        let url = base_url("url", url)?;
        Authority::parse(&url)?;
        let Some(register) = register else {
            bail!(
                "inference.register is not set: say \"github-oidc\", \"plain\", \
                 \"token-file\", \"external\" or \"api-key\". There is no default, since \"plain\" lets whoever reaches the \
                 proxy register a run"
            );
        };
        let unused = |key: &str, set: bool| {
            ensure!(
                !set,
                "inference.{key} is set, which register = {:?} does not use",
                register.as_str()
            );
            Ok(())
        };
        ensure!(
            !stop_long_retry_after || front || *register == Register::ApiKey,
            "inference.stop-long-retry-after needs inference.front or register = \"api-key\" to observe model responses"
        );
        if *register != Register::ApiKey {
            unused("provider", provider.is_some())?;
        }
        let mode = match register {
            Register::GithubOidc => {
                unused("token-file", token_file.is_some())?;
                let audience = audience.as_deref().unwrap_or_default();
                // It goes into the query of the token request as it is.
                ensure!(
                    !audience.is_empty()
                        && audience
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)),
                    "inference.audience: register = \"github-oidc\" needs the audience the proxy \
                     expects, of letters, digits and ._:/-"
                );
                Mode::GithubOidc {
                    audience: audience.to_owned(),
                    identity_proxy: identity_proxy
                        .as_deref()
                        .map(|proxy| base_url("identity-proxy", proxy))
                        .transpose()?,
                }
            }
            Register::Plain => {
                unused("audience", audience.is_some())?;
                unused("token-file", token_file.is_some())?;
                unused("identity-proxy", identity_proxy.is_some())?;
                Mode::Plain
            }
            Register::TokenFile => {
                unused("audience", audience.is_some())?;
                unused("identity-proxy", identity_proxy.is_some())?;
                // Nothing would count or end the run behind the proxy.
                unused("front", front)?;
                let path = token_file.clone().unwrap_or_default();
                ensure!(
                    path.is_absolute(),
                    "inference.token-file: register = \"token-file\" needs the absolute path of \
                     the file that holds the token"
                );
                Mode::TokenFile { path }
            }
            Register::External => {
                unused("audience", audience.is_some())?;
                unused("token-file", token_file.is_some())?;
                unused("identity-proxy", identity_proxy.is_some())?;
                // There is no token for a proxy in front to send.
                unused("front", front)?;
                Mode::External
            }
            Register::ApiKey => {
                unused("audience", audience.is_some())?;
                unused("token-file", token_file.is_some())?;
                unused("identity-proxy", identity_proxy.is_some())?;
                // The agent gets the proxy `run` serves, at one root.
                unused("anthropic-url", anthropic_url.is_some())?;
                unused("openai-url", openai_url.is_some())?;
                // The proxy is `run`'s already.
                unused("front", front)?;
                // The key goes to `url` with every request: never in the
                // clear over a network, only to this machine's loopback.
                let host = url
                    .strip_prefix("http://")
                    .map(|rest| rest.split(['/', ':']).next().unwrap_or_default());
                ensure!(
                    host.is_none_or(|host| host == "127.0.0.1" || host == "localhost"),
                    "inference.url: register = \"api-key\" sends the key to {url:?}, which must \
                     be https"
                );
                let provider = provider.context(
                    "inference.provider: register = \"api-key\" needs the API the key is for, \
                     \"anthropic\", \"openai\" or \"github\"",
                )?;
                return Ok(Some(Self {
                    anthropic_url: url.clone(),
                    openai_url: url.clone(),
                    url,
                    mode: Mode::ApiKey { provider },
                    front,
                }));
            }
        };
        let or_under = |key: &str, set: &Option<String>, path: &str| match set {
            Some(set) => base_url(key, set),
            None => Ok(format!("{url}{path}")),
        };
        Ok(Some(Self {
            anthropic_url: or_under("anthropic-url", anthropic_url, ANTHROPIC_PATH)?,
            openai_url: or_under("openai-url", openai_url, OPENAI_PATH)?,
            url,
            mode,
            front,
        }))
    }
}

impl Endpoint {
    /// The host and port of each of the proxy's URLs, each once: where the
    /// sandbox user may not connect under `front`.
    pub fn hosts(&self) -> Result<Vec<(String, u16)>> {
        let mut hosts = Vec::new();
        for url in [&self.url, &self.anthropic_url, &self.openai_url] {
            let uri: ureq::http::Uri = url
                .parse()
                .with_context(|| format!("the inference URL {url:?}"))?;
            let host = uri
                .host()
                .with_context(|| format!("the inference URL {url:?} has no host"))?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("https") => api_key::HTTPS_PORT,
                _ => api_key::HTTP_PORT,
            });
            if !hosts.contains(&(host.clone(), port)) {
                hosts.push((host, port));
            }
        }
        Ok(hosts)
    }
}

/// What lets this process ask for the job's identity token.
#[derive(Clone)]
pub struct OidcRequest {
    pub url: String,
    pub bearer: String,
}

impl OidcRequest {
    /// From the job's environment, if it has `id-token: write`.
    pub fn from_env() -> Option<Self> {
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        Some(Self {
            url: var(OIDC_URL_VAR)?,
            bearer: var(OIDC_TOKEN_VAR)?,
        })
    }
}

/// Who the run says it is.
#[derive(Clone, Default)]
pub struct Identity {
    /// For `github-oidc`.
    pub oidc: Option<OidcRequest>,
    /// For `github-oidc`: the token of a run an earlier job registered,
    /// which is taken in place of registering one with `oidc`.
    pub run_token: Option<Token>,
    /// For `plain`: the run's identifier, from `--meta`.
    pub name: Option<String>,
    /// For `api-key`: the provider's key, as `run`'s environment has it.
    pub api_key: Option<String>,
    /// For `api-key`: `limits.max-requests`, which the proxy `run` serves
    /// enforces itself, as a broker would.
    pub max_requests: Option<u64>,
}

/// How often a request to the proxy is tried, and the wait before the
/// second try, which doubles for each next one (with jitter, up to
/// [`MAX_RETRY_WAIT`]): a proxy that is restarting is back within
/// seconds, one that is overloaded wants to be left alone a while.
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    pub attempts: u32,
    pub delay: Duration,
}

/// The longest one wait between tries grows to.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(32);

impl Default for Retry {
    /// About 14 seconds in all (2, 4 and 8 s): what a registration, a
    /// key check or an MCP check waits for a proxy that is restarting.
    fn default() -> Self {
        Self {
            attempts: 4,
            delay: Duration::from_secs(2),
        }
    }
}

/// One try of something that may be worth another.
pub(super) enum Attempt<T> {
    Done(T),
    Again(String),
    Failed(String),
}

/// Whether whoever asked for the request no longer wants it.
pub type Stopped<'a> = &'a dyn Fn() -> bool;

/// For a request nobody stops.
pub const NEVER: Stopped<'static> = &|| false;

impl Retry {
    /// For the call that ends the run at the proxy: about a minute in
    /// all (2, 4, 8, 16 and 32 s). A finished run has been lost to a
    /// proxy that restarted for a few seconds just then (#1796), and
    /// nothing of it is uploaded until the run is ended.
    pub fn end_of_run() -> Self {
        Self {
            attempts: 6,
            delay: Duration::from_secs(2),
        }
    }

    /// The wait before try N (from 1): the delay, doubled for each
    /// earlier wait, capped, and with jitter.
    fn wait(self, n: u32) -> Duration {
        let doubled = self
            .delay
            .saturating_mul(2u32.saturating_pow(n.saturating_sub(1)))
            .min(MAX_RETRY_WAIT);
        crate::session::provider::jittered(doubled)
    }

    /// Tries until an attempt settles it, the tries are used up, or
    /// STOPPED says to go no further: a registration that is retried for
    /// minutes after its run was told to stop would leave a run at the
    /// proxy that nobody ends. An error after the last try says how many
    /// there were and how long they took.
    pub(super) fn run<T>(
        self,
        stopped: Stopped,
        mut attempt: impl FnMut(u32) -> Attempt<T>,
    ) -> Result<T> {
        let started = std::time::Instant::now();
        let mut last = String::from("no attempt was made");
        let attempts = self.attempts.max(1);
        for n in 0..attempts {
            if n > 0 {
                std::thread::sleep(self.wait(n));
            }
            ensure!(!stopped(), "stopped; the last try said: {last}");
            match attempt(n) {
                Attempt::Done(value) => return Ok(value),
                Attempt::Again(why) => last = why,
                Attempt::Failed(why) => bail!(why),
            }
        }
        bail!(
            "{last} (after {attempts} tries over {}s)",
            started.elapsed().as_secs()
        )
    }
}

/// An answer: its status and the start of its text.
struct Answer {
    status: u16,
    text: String,
}

impl Answer {
    fn detail(&self) -> String {
        self.text.trim().chars().take(MAX_DETAIL_CHARS).collect()
    }

    /// The start of its text with SECRET cut out of it, as it is and
    /// JSON-escaped, whole: `check-key` and `run` print this to the job
    /// log before any redaction is set up. The secret is cut out of the
    /// whole text first; cut short first, a secret across the cut would
    /// no longer match, and its start would stay in the log.
    fn detail_without(&self, secret: &str) -> String {
        let text = mcp::cut(self.text.clone().into_bytes(), &mcp::quoted(secret));
        String::from_utf8_lossy(&text)
            .trim()
            .chars()
            .take(MAX_DETAIL_CHARS)
            .collect()
    }

    fn json(&self) -> Option<Value> {
        serde_json::from_str(&self.text).ok()
    }

    /// Whether a refusal may be gone at the next try.
    fn transient(&self) -> bool {
        match self.status {
            503 => !self.text.starts_with(NOT_CONFIGURED),
            status => status >= 500 || status == 429,
        }
    }
}

fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        // A refusal is an answer to read, not an error.
        .http_status_as_error(false)
        // Not through a proxy the job's environment names (HTTP_PROXY
        // and the like, which ureq would take): the run token and the
        // job's identity token would pass through it, in the clear for
        // a proxy without TLS.
        .proxy(None)
        // The run API redirects nowhere, and a token is not sent after
        // an answer that says it does.
        .max_redirects(0)
        .build()
        .into()
}

/// The client for the identity-token request: [`http`]'s, or the same
/// through PROXY, which the configuration names for a host that reaches
/// the CI system only through one. The job's own HTTP_PROXY is still not
/// taken: which proxy may carry the request is the configuration's to
/// say. The proxy is a CONNECT proxy, and REQUEST_URL must be https: the
/// proxy then passes on TLS it cannot read, and sees neither the job's
/// request token nor the identity token, only the CI system's host. The
/// run API, which carries the run token, never goes through it.
fn identity_http(proxy: Option<&str>, request_url: &str) -> Result<ureq::Agent> {
    let Some(proxy) = proxy else {
        return Ok(http());
    };
    ensure!(
        request_url.starts_with("https://"),
        "inference.identity-proxy: the identity token is asked for at an URL that is not https, \
         which would show the proxy the job's credential"
    );
    let proxy = ureq::Proxy::new(proxy).context("inference.identity-proxy")?;
    ensure!(
        matches!(
            proxy.protocol(),
            ureq::ProxyProtocol::Http | ureq::ProxyProtocol::Https
        ),
        "inference.identity-proxy: only an http or https CONNECT proxy is supported"
    );
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .http_status_as_error(false)
        .proxy(Some(proxy))
        .max_redirects(0)
        .build()
        .into())
}

/// The requests the run API and the identity token take: none has a
/// body.
#[derive(Debug, Clone, Copy)]
enum Method {
    Get,
    Post,
    Delete,
}

/// Sends a request with no body; `Err` is a failure to get any answer.
fn send(
    agent: &ureq::Agent,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Answer, ureq::Error> {
    // The builders differ in type by whether the method takes a body.
    macro_rules! with_headers {
        ($request:expr) => {
            headers.iter().fold($request, |request, (name, value)| {
                request.header(*name, *value)
            })
        };
    }
    let response = match method {
        Method::Get => with_headers!(agent.get(url)).call(),
        Method::Delete => with_headers!(agent.delete(url)).call(),
        // An empty body with its length, not a chunked one.
        Method::Post => with_headers!(agent.post(url)).send_empty(),
    };
    let mut response = response?;
    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_string()?;
    Ok(Answer { status, text })
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// Refuse a worker model before launch if the run's actual API route does
/// not advertise it. No inference request is made and no catalog text (which
/// could quote credentials) is included in errors. Unknown catalog shapes
/// fail closed rather than guessing which aliases a provider might accept.
pub fn check_worker_models(
    kind: super::agent::Kind,
    endpoint: &Endpoint,
    token: &Token,
    models: &[String],
) -> Result<()> {
    use super::agent::Kind;
    let url = match kind {
        Kind::Claude => format!("{}/v1/models", endpoint.anthropic_url),
        Kind::Opencode => format!("{}/models", endpoint.openai_url),
        Kind::Vibe => format!("{}/mistral/v1/models", endpoint.url),
        Kind::Fake => bail!("fake has no worker inference route"),
    };
    // Match the launcher's Claude authentication, including when talking to
    // the local front: it accepts the same run-token header as the broker.
    let claude_run = kind == Kind::Claude && endpoint.mode.has_run_api();
    let auth = bearer(if claude_run {
        super::agent::PLACEHOLDER_CREDENTIAL
    } else {
        token.expose()
    });
    let mut headers = vec![("Authorization", auth.as_str())];
    if kind == Kind::Claude {
        headers.push(("anthropic-version", "2023-06-01"));
    }
    if claude_run {
        headers.push((super::agent::RUN_TOKEN_HEADER, token.expose()));
    }
    let answer = send(&http(), Method::Get, &url, &headers)
        .context("agent.subagents: cannot read the inference route's model catalog")?;
    ensure!(
        answer.status == 200,
        "agent.subagents: inference route model catalog returned HTTP {}",
        answer.status
    );
    let catalog = answer
        .json()
        .context("agent.subagents: inference route model catalog is not JSON")?;
    let advertised = catalog["data"]
        .as_array()
        .context("agent.subagents: inference route model catalog has no data array")?;
    for model in models {
        ensure!(
            !(endpoint.front || matches!(endpoint.mode, Mode::ApiKey { .. }))
                || !api_key::model_searches_network(model),
            "agent.subagents: worker model {model:?} searches the network outside the egress filter and is refused by the run's inference front"
        );
        ensure!(
            advertised
                .iter()
                .any(|entry| entry["id"].as_str() == Some(model)),
            "agent.subagents: worker model {model:?} is not advertised by the run's inference route; choose an allowed model ID"
        );
    }
    Ok(())
}

/// A usage record of the run API, kept as the proxy sent it for the run's
/// summary.
#[derive(Debug, Clone, PartialEq)]
pub struct Record(Value);

impl Record {
    fn parse(value: Value) -> Option<Self> {
        (value.get("schema").and_then(Value::as_str) == Some(RECORD_SCHEMA)).then_some(Self(value))
    }

    pub fn as_json(&self) -> &Value {
        &self.0
    }

    fn count(&self, key: &str) -> Option<u64> {
        self.0.get(key).and_then(Value::as_u64)
    }

    pub fn state(&self) -> &str {
        self.0
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    pub fn expires_at_unix(&self) -> Option<u64> {
        self.count("expires_at_unix")
    }

    /// The model requests the proxy answered for the run: those it
    /// metered, and those answered without usage.
    pub fn model_requests(&self) -> Option<u64> {
        self.count("requests")?
            .checked_add(self.0.get("unmetered").map_or(Some(0), Value::as_u64)?)
    }

    /// What names the run in the proxy's own records, for the log.
    fn name(&self) -> String {
        let field = |key: &str| match self.0.get(key) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        };
        match (field("run"), field("run_id"), field("run_attempt")) {
            (Some(name), ..) => name,
            (None, Some(id), Some(attempt)) => format!("{id}/{attempt}"),
            (None, Some(id), None) => id,
            _ => String::from("(unnamed)"),
        }
    }
}

/// A run the proxy knows, or a token it was given for one.
pub struct Run {
    http: ureq::Agent,
    url: String,
    token: Token,
    register: Register,
    /// What the proxy said of the run when it registered.
    registered: Option<Record>,
    /// For `api-key`, and under `inference.front`: the proxy this process
    /// serves the agent.
    local: Option<Local>,
}

/// How ending a run went.
#[derive(Debug, Clone, PartialEq)]
pub enum Ended {
    /// The token admits nothing more. No record if the proxy gave none.
    Ended(Option<Record>),
    /// The proxy no longer knows the token (HTTP 401), so it admits
    /// nothing, and there is no record of the run: the proxy forgot it,
    /// as when it restarts, and the agent may have lost inference before
    /// it was done.
    Forgotten,
    /// `token-file`: there is nothing to end, and the token lives as long
    /// as the proxy lets it. `external`: the run's owner off the runner
    /// ends it.
    NoRunApi,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The name a registration without proof asks for at its Nth try. The
/// proxy keeps a name it registered, and nothing tells the caller whose
/// reply was lost from any other: a later try needs a new one.
fn plain_name(name: &str, attempt: u32) -> Result<String> {
    let name = match attempt {
        0 => name.to_owned(),
        n => format!("{name}.retry{n}"),
    };
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_RUN_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "the run's identifier {name:?} cannot name it at the proxy: 1 to {MAX_RUN_NAME} letters, \
         digits and ._-"
    );
    Ok(name)
}

/// Why a registration answered like this failed, for whoever reads the
/// job's log.
fn refusal(endpoint: &Endpoint, answer: &Answer) -> String {
    let at = format!("the inference proxy at {}", endpoint.url);
    let detail = answer.detail();
    let status = answer.status;
    match (status, &endpoint.mode) {
        (404, _) => format!(
            "{at} has no run API (HTTP 404 from {RUNS_PATH}), so the run cannot announce itself \
             and does not start: is inference.url the proxy's root? A proxy without the run API \
             is used with register = \"token-file\""
        ),
        (503, _) if detail.starts_with(NOT_CONFIGURED) => {
            format!("{at} has no policy for registering runs (HTTP 503: {detail})")
        }
        (401, Mode::GithubOidc { audience, .. }) => format!(
            "{at} rejected the job's identity token (HTTP 401: {detail}): its audience is \
             {audience:?}, which the proxy's must match, and it must be issued after the proxy \
             started"
        ),
        (401, Mode::Plain) => format!(
            "{at} does not register runs without proof (HTTP 401: {detail}): it needs an \
             identity token (register = \"github-oidc\"), or its policy must admit unproven runs"
        ),
        (403, Mode::GithubOidc { .. }) => format!(
            "{at} refused to register runs of this workflow (HTTP 403: {detail}): its policy \
             must admit it"
        ),
        (409, _) => format!(
            "{at} refused to register this run again (HTTP 409: {detail}): it is registered \
             already, or has ended"
        ),
        _ => format!("registering the run with {at} failed (HTTP {status}: {detail})"),
    }
}

/// Asks the CI system for the job's identity token.
fn identity_token(http: &ureq::Agent, request: &OidcRequest, audience: &str) -> Attempt<String> {
    let separator = if request.url.contains('?') { '&' } else { '?' };
    let url = format!("{}{separator}audience={audience}", request.url);
    let answer = match send(
        http,
        Method::Get,
        &url,
        &[(AUTHORIZATION, &bearer(&request.bearer))],
    ) {
        Ok(answer) => answer,
        // Said apart from the inference proxy, which this is easily taken
        // for: Forgejo builds the request URL from its ROOT_URL, which a
        // runner may not resolve though it reaches the server URL the job
        // otherwise uses. The host alone: the URL may carry more than a
        // log should show.
        Err(err) => {
            let host = request
                .url
                .parse::<ureq::http::Uri>()
                .ok()
                .and_then(|uri| uri.host().map(str::to_owned))
                .unwrap_or_else(|| String::from("(none)"));
            let why = match err {
                ureq::Error::BadUri(_) => String::from("the URL is not valid"),
                err => err.to_string(),
            };
            return Attempt::Again(format!(
                "asking for the identity token at the CI system's ID token endpoint \
                 ({OIDC_URL_VAR}, host {host}) got no answer ({why}): that request failed, not \
                 the inference proxy; does {host} resolve and is it reachable from this runner, \
                 or through inference.identity-proxy where one is set?"
            ));
        }
    };
    let value = answer
        .json()
        .and_then(|json| json.get("value")?.as_str().map(str::to_owned))
        .filter(|value| !value.is_empty());
    match (answer.status, value) {
        (200, Some(value)) => Attempt::Done(value),
        (200, None) => Attempt::Failed("the identity token response holds no token".into()),
        (status, _) if answer.transient() => {
            Attempt::Again(format!("asking for the identity token: HTTP {status}"))
        }
        (status, _) => Attempt::Failed(format!("asking for the identity token: HTTP {status}")),
    }
}

/// The proxy's own lifetime for a run may be shorter than the agent's
/// timeout.
fn warn_if_expires_early(record: &Record, timeout_s: u64) {
    let deadline = unix_now().saturating_add(timeout_s);
    if record.expires_at_unix().is_some_and(|at| at < deadline) {
        eprintln!(
            "warning: the run expires at the proxy before the agent's timeout of {timeout_s}s: \
             its last model requests will be refused"
        );
    }
}

/// The record of the run an earlier job registered and passed on TOKEN
/// of, which must still be active: a token the proxy does not know, or
/// one whose run has ended, starts nothing.
fn registered_earlier(http: &ureq::Agent, endpoint: &Endpoint, token: &Token) -> Attempt<Record> {
    let at = format!("the inference proxy at {}", endpoint.url);
    let answer = match send(
        http,
        Method::Get,
        &format!("{}{RUN_SELF_PATH}", endpoint.url),
        &[(AUTHORIZATION, &bearer(token.expose()))],
    ) {
        Ok(answer) => answer,
        Err(err) => {
            return Attempt::Again(format!(
                "cannot reach {at} ({err}): is this machine on its network?"
            ));
        }
    };
    match (answer.status, answer.json().and_then(Record::parse)) {
        (200, Some(record)) if record.state() == STATE_ACTIVE => Attempt::Done(record),
        (200, Some(record)) => Attempt::Failed(format!(
            "{at} has the run the earlier job registered as {:?}, not active: a re-run of the \
             agent's job alone takes the token of a run that has ended; re-run all jobs",
            record.state()
        )),
        (200, None) => Attempt::Failed(format!("{at} answered with no {RECORD_SCHEMA} record")),
        (401, _) => Attempt::Failed(format!(
            "{at} does not know the run token the earlier job registered (HTTP 401): it has \
             ended or expired, or the proxy restarted; re-run all jobs"
        )),
        (status, _) if answer.transient() => Attempt::Again(format!("{at}: HTTP {status}")),
        (status, _) => Attempt::Failed(format!(
            "{at} refused the run token the earlier job registered (HTTP {status}: {})",
            answer.detail()
        )),
    }
}

impl Run {
    /// Announces the run and gets its token, or reads the given one.
    ///
    /// TIMEOUT_S is the agent's timeout, to warn of a run that expires at
    /// the proxy before it. STOPPED ends the retries early. Every failure
    /// is one of a run that has not started: nothing was spent and trying
    /// again is safe.
    pub fn register(
        endpoint: &Endpoint,
        identity: &Identity,
        retry: Retry,
        timeout_s: u64,
        stopped: Stopped,
    ) -> Result<Self> {
        let http = http();
        let run = |token, registered, local| Self {
            http: http.clone(),
            url: endpoint.url.clone(),
            token,
            register: endpoint.mode.register(),
            registered,
            local,
        };
        let proof = match &endpoint.mode {
            Mode::TokenFile { path } => {
                let token = read_token_file(path)?;
                eprintln!(
                    "warning: inference with a given token ({}): the proxy has no run API, so \
                     nothing counts this run's model requests, nothing ends it, and the token \
                     lives as long as the proxy lets it",
                    path.display()
                );
                return Ok(run(token, None, None));
            }
            Mode::External => {
                eprintln!(
                    "warning: inference without a run credential: the agent is given the \
                     broker's address alone, and whoever registered the run off this runner \
                     must cap and end it; nothing here counts its model requests"
                );
                return Ok(run(Token::new(NO_CREDENTIAL)?, None, None));
            }
            Mode::GithubOidc {
                audience,
                identity_proxy,
            } => {
                if let Some(token) = &identity.run_token {
                    let record =
                        retry.run(stopped, |_| registered_earlier(&http, endpoint, token))?;
                    eprintln!(
                        "Took over run {} that an earlier job registered at the inference proxy",
                        record.name()
                    );
                    warn_if_expires_early(&record, timeout_s);
                    return Ok(run(token.clone(), Some(record), None));
                }
                let request = identity.oidc.as_ref().with_context(|| {
                    format!(
                        "register = \"github-oidc\" needs {OIDC_URL_VAR} and {OIDC_TOKEN_VAR}, \
                         where the job has the permission id-token: write, or the run token an \
                         earlier job's `agentic-job register` got, in {RUN_TOKEN_VAR}"
                    )
                })?;
                let http = identity_http(identity_proxy.as_deref(), &request.url)?;
                Some(retry.run(stopped, |_| identity_token(&http, request, audience))?)
            }
            Mode::Plain => None,
            Mode::ApiKey { provider } => {
                let key = check_api_key(
                    &endpoint.url,
                    *provider,
                    identity.api_key.as_deref(),
                    retry,
                    stopped,
                )?;
                let upstream = Upstream::Provider {
                    provider: *provider,
                    root: endpoint.url.clone(),
                    key,
                };
                let local = Local::start(upstream, identity.max_requests, None)?;
                eprintln!(
                    "Serving the run's inference proxy at {} for the {} API at {}",
                    local.url(),
                    provider.as_str(),
                    endpoint.url
                );
                let (token, record) = (
                    local.token().clone(),
                    Record::parse(local.record(RECORD_SCHEMA)),
                );
                return Ok(run(token, record, Some(local)));
            }
        };
        let name = match &endpoint.mode {
            Mode::Plain => Some(identity.name.as_deref().context(
                "register = \"plain\" needs the run's identifier: --meta has no \"run_id\"",
            )?),
            _ => None,
        };
        let runs = format!("{}{RUNS_PATH}", endpoint.url);
        // After a try that got no answer the proxy may hold the name.
        let mut lost = 0;
        let (token, record) = retry.run(stopped, |_| {
            // The same identity token every time: the proxy answers it
            // with the same run and a new token, so a lost reply costs
            // nothing.
            let header = match (&proof, name) {
                (Some(jwt), _) => (AUTHORIZATION, bearer(jwt)),
                (None, Some(name)) => match plain_name(name, lost) {
                    Ok(name) => (RUN_ID_HEADER, name),
                    Err(err) => return Attempt::Failed(format!("{err:#}")),
                },
                (None, None) => return Attempt::Failed("nothing identifies the run".into()),
            };
            let answer = match send(&http, Method::Post, &runs, &[(header.0, &header.1)]) {
                Ok(answer) => answer,
                Err(err) => {
                    lost += 1;
                    return Attempt::Again(format!(
                        "cannot reach the inference proxy at {} ({err}): is this machine on its \
                         network?",
                        endpoint.url
                    ));
                }
            };
            if answer.status != 201 {
                let why = refusal(endpoint, &answer);
                return if answer.transient() {
                    Attempt::Again(why)
                } else {
                    Attempt::Failed(why)
                };
            }
            let json = answer.json().unwrap_or_default();
            let token = json.get("token").and_then(Value::as_str).map(Token::new);
            match token {
                Some(Ok(token)) => {
                    Attempt::Done((token, json.get("usage").cloned().and_then(Record::parse)))
                }
                _ => Attempt::Failed(format!(
                    "the inference proxy at {} registered the run and returned no token",
                    endpoint.url
                )),
            }
        })?;
        match &record {
            Some(record) => {
                eprintln!(
                    "Registered run {} at the inference proxy ({})",
                    record.name(),
                    endpoint.mode.register().as_str()
                );
                warn_if_expires_early(record, timeout_s);
            }
            None => eprintln!(
                "warning: the inference proxy registered the run without a {RECORD_SCHEMA} record"
            ),
        }
        Ok(run(token, record, None))
    }

    /// Under `inference.front`, serves the agent a proxy of this process's
    /// own in front of the broker at ENDPOINT, which adds the run token to
    /// what it forwards, refuses model requests past MAX_REQUESTS and
    /// holds them to the checks of `api-key`'s proxy. The agent then holds
    /// that proxy's token, good on loopback alone, and the egress filter
    /// keeps it from the broker, so it cannot register runs of its own
    /// there. The broker's names are resolved here, once: the proxy
    /// connects to those addresses alone ([`api_key::Pinned`]), which are
    /// what the probes then hold to the sandbox's boundary
    /// ([`Self::broker_addresses`]). It listens at LISTEN, or a port the
    /// kernel picks. A run whose proxy cannot start is ended: nobody would
    /// hold its token.
    pub fn front(
        mut self,
        endpoint: &Endpoint,
        max_requests: Option<u64>,
        listen: Option<std::net::SocketAddr>,
    ) -> Result<Self> {
        if !endpoint.front || self.local.is_some() {
            return Ok(self);
        }
        let started = endpoint
            .hosts()
            .and_then(|hosts| api_key::Pinned::lookup(&hosts))
            .and_then(|pinned| {
                let upstream = Upstream::Broker {
                    anthropic: endpoint.anthropic_url.clone(),
                    openai: endpoint.openai_url.clone(),
                    mistral: format!("{}{}", endpoint.url, api_key::FRONT_MISTRAL),
                    token: self.token.clone(),
                    pinned,
                };
                Local::start(upstream, max_requests, listen)
            });
        match started {
            Ok(local) => {
                eprintln!(
                    "Serving the run's inference proxy at {} in front of the broker at {}",
                    local.url(),
                    endpoint.url
                );
                self.local = Some(local);
                Ok(self)
            }
            Err(err) => {
                if let Err(end) = self.end(Retry::default()) {
                    eprintln!("error: {end:#}");
                }
                Err(err)
            }
        }
    }

    /// The run token: the broker's, which under `inference.front` only
    /// this process sends, or under `api-key` that of the proxy this
    /// process serves.
    pub fn token(&self) -> &Token {
        &self.token
    }

    /// The token the agent is given: the run's, or that of the proxy this
    /// process serves it.
    pub fn agent_token(&self) -> &Token {
        self.local.as_ref().map_or(&self.token, Local::token)
    }

    /// Where the proxy this process serves the agent listens, if it serves
    /// one.
    pub fn proxy_address(&self) -> Option<std::net::SocketAddr> {
        self.local.as_ref().map(Local::address)
    }

    /// Model-response observations from the run's local proxy, if any.
    pub fn rate_limit(
        &self,
    ) -> Option<watch::Receiver<Option<crate::session::provider::LongRateLimit>>> {
        self.local.as_ref().map(Local::rate_limit)
    }

    /// Under `inference.front`, every address the broker is reached at:
    /// its names as they resolved when the run was fronted.
    pub fn broker_addresses(&self) -> Vec<std::net::SocketAddr> {
        self.local
            .as_ref()
            .map_or_else(Vec::new, Local::broker_addresses)
    }

    /// Whether the agent is given a token of this process's proxy where
    /// it would be given the broker's run token.
    pub fn fronted(&self) -> bool {
        self.local.is_some() && self.register != Register::ApiKey
    }

    /// Where the agent sends its requests: ENDPOINT, or the proxy this
    /// process serves, in place of the provider under `api-key` and of
    /// each of the broker's routes under `inference.front`.
    pub fn agent_endpoint(&self, endpoint: &Endpoint) -> Endpoint {
        let Some(local) = &self.local else {
            return endpoint.clone();
        };
        let under = |path: &str| {
            if self.fronted() {
                format!("{}{path}", local.url())
            } else {
                local.url()
            }
        };
        Endpoint {
            url: local.url(),
            anthropic_url: under(api_key::FRONT_ANTHROPIC),
            openai_url: under(api_key::FRONT_OPENAI),
            mode: endpoint.mode.clone(),
            front: endpoint.front,
        }
    }

    pub fn register_mode(&self) -> Register {
        self.register
    }

    /// Whether the proxy counts this run's requests and can end it.
    pub fn has_run_api(&self) -> bool {
        self.register.has_run_api()
    }

    /// Whether the run holds no credential, only [`NO_CREDENTIAL`]: then
    /// [`Self::token`] is public, and no secret to redact or refuse.
    pub fn credentialless(&self) -> bool {
        self.register == Register::External
    }

    pub fn registered(&self) -> Option<&Record> {
        self.registered.as_ref()
    }

    /// The model requests the proxy had counted for the run when it
    /// registered it. `None` means the proxy gave no count the session's
    /// cap could read: that cap would then never bind.
    pub fn counted_at_registration(&self) -> Option<u64> {
        self.registered.as_ref()?.model_requests()
    }

    fn own(&self, method: Method) -> Result<Answer, String> {
        send(
            &self.http,
            method,
            &format!("{}{RUN_SELF_PATH}", self.url),
            &[(AUTHORIZATION, &bearer(self.token.expose()))],
        )
        .map_err(|err| err.to_string())
    }

    /// The run's usage so far, or `None` when the proxy has none to give
    /// right now: the count is advisory, so nothing here is an error.
    pub fn usage(&self) -> Option<Record> {
        if !self.has_run_api() {
            return None;
        }
        if let Some(local) = self.local.as_ref().filter(|_| !self.fronted()) {
            return Record::parse(local.record(RECORD_SCHEMA));
        }
        let answer = self.own(Method::Get).ok()?;
        (answer.status == 200)
            .then(|| answer.json())
            .flatten()
            .and_then(Record::parse)
    }

    /// Keeps a channel at the number of model requests the proxy has
    /// answered for the run, subagents' included: what the session's cap
    /// on them reads, since ACP reports none. A count that cannot be
    /// fetched leaves the last one for five polls, then publishes `None`
    /// so a configured request cap stops the session. No cap, no stop.
    /// Under `inference.front` it is the higher of the broker's count and
    /// the one of the proxy this process serves: neither alone can be
    /// trusted to see every request.
    pub fn count(
        self: &Arc<Self>,
        every: Duration,
    ) -> Option<(watch::Receiver<Option<u64>>, Counter)> {
        if !self.has_run_api() {
            return None;
        }
        let (count, requests) = watch::channel(self.counted_at_registration());
        let (stop, stopped) = mpsc::channel::<()>();
        let run = Arc::clone(self);
        // A thread, not a task: the request blocks.
        std::thread::spawn(move || {
            let mut missed = 0u32;
            loop {
                let counted = run.usage().and_then(|record| record.model_requests());
                match counted.map(|n| n.max(run.local.as_ref().map_or(0, Local::requests))) {
                    Some(n) => {
                        count.send_replace(Some(n));
                        missed = 0;
                    }
                    None => missed = missed.saturating_add(1),
                }
                // Said once per outage: the cap is reading a count that
                // no longer moves.
                if missed == MISSED_COUNTS_BEFORE_WARNING {
                    eprintln!(
                        "warning: the inference proxy has given no count of this run's model \
                         requests {missed} times in a row: a request-capped session must stop"
                    );
                    count.send_replace(None);
                }
                if !matches!(
                    stopped.recv_timeout(every),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    return;
                }
            }
        });
        Some((requests, Counter { _stop: stop }))
    }

    /// Ends the run, so its token admits nothing more, and returns the
    /// final record. Ending it again returns the same record.
    ///
    /// Until this succeeds the token may still be live, and nothing the
    /// run produced may be uploaded.
    pub fn end(&self, retry: Retry) -> Result<Ended> {
        if !self.has_run_api() {
            return Ok(Ended::NoRunApi);
        }
        // Closed first, so that no request reaches the broker once it is
        // asked to end the run.
        if let Some(local) = self.local.as_ref().filter(|_| self.fronted()) {
            local.end();
            eprintln!(
                "Closed the run's inference proxy in front of the broker: {} model request(s)",
                local.requests()
            );
        }
        if let Some(local) = self.local.as_ref().filter(|_| !self.fronted()) {
            local.end();
            let record = Record::parse(local.record(RECORD_SCHEMA));
            eprintln!(
                "Ended the run's inference proxy: {} model request(s)",
                local.requests()
            );
            return Ok(Ended::Ended(record));
        }
        const LIVE: &str = "its token may still be live until the run expires";
        retry.run(NEVER, |_| {
            let answer = match self.own(Method::Delete) {
                Ok(answer) => answer,
                Err(err) => {
                    return Attempt::Again(format!(
                        "cannot reach the inference proxy at {} to end the run ({err}); {LIVE}",
                        self.url
                    ));
                }
            };
            // The proxy answers 401 only for a token it does not know, by
            // the lookup that admits inference: the token admits nothing.
            // It keeps runs in memory and forgets them when it restarts.
            if answer.status == 401 {
                eprintln!(
                    "warning: the inference proxy at {} no longer knows this run's token (HTTP \
                     401; did it restart?), so the token admits nothing, but there is no usage \
                     record of the run",
                    self.url
                );
                return Attempt::Done(Ended::Forgotten);
            }
            let why = |what: String| format!("ending the run at the proxy failed: {what}; {LIVE}");
            if answer.status != 200 {
                let why = why(format!("HTTP {}", answer.status));
                return if answer.transient() {
                    Attempt::Again(why)
                } else {
                    Attempt::Failed(why)
                };
            }
            match answer.json().and_then(Record::parse) {
                Some(record) if record.state() != STATE_ACTIVE => {
                    eprintln!(
                        "Ended run {} at the inference proxy ({}): {} model request(s)",
                        record.name(),
                        record.state(),
                        record.model_requests().unwrap_or_default()
                    );
                    Attempt::Done(Ended::Ended(Some(record)))
                }
                Some(_) => Attempt::Failed(why("the proxy still has the run active".into())),
                None => Attempt::Failed(why(format!("the answer is no {RECORD_SCHEMA} record"))),
            }
        })
    }
}

/// Stops the counting of a run's requests when dropped.
pub struct Counter {
    _stop: mpsc::Sender<()>,
}

/// Checks KEY, as the environment has it, with the provider at URL, and
/// returns it: what `run` does before the agent starts, and `check-key`
/// before the host is secured.
pub fn check_api_key(
    url: &str,
    provider: Provider,
    key: Option<&str>,
    retry: Retry,
    stopped: Stopped,
) -> Result<ApiKey> {
    let key = key.with_context(|| {
        format!(
            "register = \"api-key\" needs the provider's key in {}: pass it as the workflow's \
              secret INFERENCE_API_KEY{}",
            api_key::API_KEY_VAR,
            github_hint(provider)
        )
    })?;
    let key = ApiKey::new(key)?;
    let http = http();
    retry.run(stopped, |_| check_key(&http, url, provider, &key))?;
    Ok(key)
}

/// Checks KEY with the provider at URL by asking for its list of models,
/// so that a key it refuses stops the run before the agent starts.
fn check_key(http: &ureq::Agent, url: &str, provider: Provider, key: &ApiKey) -> Attempt<()> {
    let path = api_key::models_path(provider);
    let headers = api_key::check_headers(provider, key);
    let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let answer = match send(http, Method::Get, &format!("{url}{path}"), &headers) {
        Ok(answer) => answer,
        Err(err) => {
            return Attempt::Again(format!(
                "cannot reach the {} API at {url} ({err})",
                provider.as_str()
            ));
        }
    };
    // Some providers quote the key they refuse, and this error goes to
    // the job's log.
    let detail = answer.detail_without(key.expose());
    let at = format!("the {} API at {url}", provider.as_str());
    match answer.status {
        200 => Attempt::Done(()),
        401 | 403 => Attempt::Failed(format!(
            "{at} refused the API key in {} (HTTP {}: {detail}): is it a key of this provider, \
             and still valid?{}",
            api_key::API_KEY_VAR,
            answer.status,
            github_hint(provider)
        )),
        // GitHub's answer to a token whose App it does not serve.
        400 if provider == Provider::Github => Attempt::Failed(format!(
            "{at} refused the token in {} (HTTP 400: {detail}){}",
            api_key::API_KEY_VAR,
            github_hint(provider)
        )),
        404 => Attempt::Failed(format!(
            "{at} has no {path} (HTTP 404): is inference.url the API's root, such as {}?",
            match provider {
                Provider::Github => "https://api.githubcopilot.com",
                Provider::Anthropic | Provider::Openai => {
                    "https://api.anthropic.com or https://api.openai.com/v1"
                }
            }
        )),
        status if answer.transient() => {
            Attempt::Again(format!("checking the key with {at}: HTTP {status}"))
        }
        status => Attempt::Failed(format!(
            "checking the key with {at} failed (HTTP {status}: {detail})"
        )),
    }
}

/// What GitHub's API takes as the key, for a refusal to say.
fn github_hint(provider: Provider) -> &'static str {
    match provider {
        Provider::Github => {
            " (GitHub's API takes the job's token where the job has the permission \
             copilot-requests: write, or a fine-grained personal access token with the \
             Copilot Requests permission)"
        }
        Provider::Anthropic | Provider::Openai => "",
    }
}

fn read_token_file(path: &Path) -> Result<Token> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the token file {}", path.display()))?;
    Token::new(&text).with_context(|| format!("in the token file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{Shutdown, TcpListener};

    use serde_json::json;

    use super::*;

    fn inference(text: &str) -> config::Inference {
        config::Config::parse(&format!("[inference]\n{text}"))
            .unwrap_or_else(|err| panic!("{text:?}: {err:#}"))
            .inference
    }

    /// A provider that answers its one request with STATUS and BODY: its
    /// URL.
    fn scripted(status: u16, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.shutdown(Shutdown::Write);
        });
        url
    }

    #[test]
    fn worker_catalog_uses_the_agents_route_authentication() {
        use super::super::agent::{Kind, PLACEHOLDER_CREDENTIAL, RUN_TOKEN_HEADER};
        for kind in [Kind::Claude, Kind::Opencode, Kind::Vibe] {
            for registration in [
                "register = 'plain'",
                "register = 'github-oidc'\naudience = 'test'",
                "register = 'plain'\nfront = true",
                "register = 'token-file'\ntoken-file = '/run/token'",
                "register = 'external'",
            ] {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let server = std::thread::spawn(move || {
                    use std::io::{BufRead, BufReader, Write};
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut lines = Vec::new();
                    loop {
                        let mut line = String::new();
                        assert!(reader.read_line(&mut line).unwrap() > 0);
                        if line == "\r\n" {
                            break;
                        }
                        lines.push(line.trim().to_ascii_lowercase());
                    }
                    let body = r#"{"data":[{"id":"example/fast"}]}"#;
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                    lines
                });
                let endpoint =
                    Endpoint::from_config(&inference(&format!("url = '{url}'\n{registration}")))
                        .unwrap()
                        .unwrap();
                let token = Token::new("catalog-test-token").unwrap();
                check_worker_models(kind, &endpoint, &token, &["example/fast".into()]).unwrap();
                let lines = server.join().unwrap();
                let claude_run = kind == Kind::Claude && endpoint.mode.has_run_api();
                let credential = if claude_run {
                    PLACEHOLDER_CREDENTIAL
                } else {
                    token.expose()
                };
                assert!(
                    lines.contains(
                        &format!("authorization: Bearer {credential}").to_ascii_lowercase()
                    ),
                    "{lines:?}"
                );
                assert_eq!(
                    lines.contains(&format!("{RUN_TOKEN_HEADER}: {}", token.expose())),
                    claude_run,
                    "{lines:?}"
                );
                assert!(
                    !lines.iter().any(|line| line.starts_with("x-api-key:")),
                    "{lines:?}"
                );
                let path = match kind {
                    Kind::Claude => "/anthropic/v1/models",
                    Kind::Opencode => "/v1/models",
                    Kind::Vibe => "/mistral/v1/models",
                    Kind::Fake => unreachable!(),
                };
                assert_eq!(lines[0], format!("get {path} http/1.1"));
            }
        }
    }

    #[test]
    fn workers_require_a_model_on_the_runs_route() {
        for kind in [
            super::super::agent::Kind::Claude,
            super::super::agent::Kind::Opencode,
            super::super::agent::Kind::Vibe,
        ] {
            for (status, body, allowed) in [
                (200, r#"{"data":[{"id":"example/fast"}]}"#, true),
                (200, r#"{"data":[{"id":"other/fast"}]}"#, false),
                (200, r#"{"models":["example/fast"]}"#, false),
                (403, r#"{"error":"not allowed"}"#, false),
            ] {
                let url = scripted(status, body.into());
                let endpoint = Endpoint::from_config(&inference(&format!(
                    "url = '{url}'\nregister = 'plain'"
                )))
                .unwrap()
                .unwrap();
                let result = check_worker_models(
                    kind,
                    &endpoint,
                    &Token::new("unused-test-token").unwrap(),
                    &["example/fast".into()],
                );
                assert_eq!(result.is_ok(), allowed, "{kind:?}: {result:?}");
                if let Err(error) = result {
                    assert!(error.to_string().contains("agent.subagents"), "{error}");
                }
            }
        }
        let url = scripted(200, r#"{"data":[{"id":"gpt-4o-search-preview"}]}"#.into());
        let endpoint = Endpoint::from_config(&inference(&format!(
            "url = '{url}'\nregister = 'plain'\nfront = true"
        )))
        .unwrap()
        .unwrap();
        let error = check_worker_models(
            super::super::agent::Kind::Opencode,
            &endpoint,
            &Token::new("unused-test-token").unwrap(),
            &["gpt-4o-search-preview".into()],
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("refused by the run's inference front"),
            "{error}"
        );
    }

    /// The error of a refused key quotes the provider's answer without
    /// the key, wherever and however the answer quotes it: the error goes
    /// to the job's log, before any redaction.
    #[test]
    fn a_refused_key_is_cut_out_of_the_error_whole() {
        let key = format!("{}/{}", "test-key-not-secret", "0123456789abcdef");
        let once = Retry {
            attempts: 1,
            delay: Duration::ZERO,
        };
        let check = |status: u16, body: String| {
            let url = scripted(status, body);
            check_api_key(&url, Provider::Openai, Some(&key), once, NEVER)
                .map(|_| ())
                .unwrap_err()
                .to_string()
        };
        // The key begins before the error's cut of the answer, at
        // MAX_DETAIL_CHARS, and ends after it: cut short first, nothing of
        // it would match. It begins where what stands in for it ends at
        // the cut.
        let lead = "{\"error\":\"invalid key: ".len() + " ".len();
        let preamble = "x".repeat(MAX_DETAIL_CHARS - lead - mcp::CUT.len());
        // (the status, how the answer quotes the key, what the error says)
        let cases = [
            (401, key.clone(), "invalid key: [the credential]"),
            (
                401,
                format!("{preamble} {key}"),
                "x [the credential]): is it",
            ),
            (403, key.replace('/', "\\/"), "[the credential]"),
            (418, key.clone(), "[the credential]"),
        ];
        for (status, quoted, says) in cases {
            let err = check(status, format!("{{\"error\":\"invalid key: {quoted}\"}}"));
            assert!(err.contains(&format!("HTTP {status}")), "{err}");
            assert!(err.contains(says), "{err}");
            for part in ["test-key", "0123456789abcdef"] {
                assert!(!err.contains(part), "{err}");
            }
        }
    }

    #[test]
    fn endpoints() {
        const URL: &str = "url = \"http://proxy.example:18080/\"\n";
        let oidc = Endpoint::from_config(&inference(&format!(
            "{URL}register = \"github-oidc\"\naudience = \"praxis-credential-broker\""
        )))
        .unwrap()
        .unwrap();
        assert_eq!(
            oidc,
            Endpoint {
                url: "http://proxy.example:18080".into(),
                mode: Mode::GithubOidc {
                    audience: "praxis-credential-broker".into(),
                    identity_proxy: None,
                },
                anthropic_url: "http://proxy.example:18080/anthropic".into(),
                openai_url: "http://proxy.example:18080/v1".into(),
                front: false,
            }
        );
        let fronted = Endpoint::from_config(&inference(&format!(
            "{URL}register = \"plain\"\nfront = true"
        )))
        .unwrap()
        .unwrap();
        assert!(fronted.front);
        assert_eq!(
            fronted.hosts().unwrap(),
            [("proxy.example".to_owned(), 18080)]
        );
        let elsewhere = Endpoint {
            url: "https://[fd7a:115c:a1e0::1]".into(),
            openai_url: "http://100.64.0.2/v1".into(),
            ..fronted
        };
        assert_eq!(
            elsewhere.hosts().unwrap(),
            [
                ("fd7a:115c:a1e0::1".to_owned(), 443),
                ("proxy.example".to_owned(), 18080),
                ("100.64.0.2".to_owned(), 80),
            ]
        );
        let given = Endpoint::from_config(&inference(&format!(
            "{URL}register = \"token-file\"\ntoken-file = \"/run/token\"\n\
             anthropic-url = \"https://llm.example\"\nopenai-url = \"https://llm.example/openai/v1/\""
        )))
        .unwrap()
        .unwrap();
        assert_eq!(given.anthropic_url, "https://llm.example");
        assert_eq!(given.openai_url, "https://llm.example/openai/v1");
        assert!(!given.mode.has_run_api());
        let plain = Endpoint::from_config(&inference(&format!("{URL}register = \"plain\"")))
            .unwrap()
            .unwrap();
        assert_eq!(plain.mode, Mode::Plain);
        let external = Endpoint::from_config(&inference(&format!("{URL}register = \"external\"")))
            .unwrap()
            .unwrap();
        assert_eq!(external.mode, Mode::External);
        assert!(!external.mode.has_run_api());
        assert_eq!(Endpoint::from_config(&inference("")).unwrap(), None);
        let proxied = Endpoint::from_config(&inference(&format!(
            "{URL}register = \"github-oidc\"\naudience = \"a\"\n\
             identity-proxy = \"http://squid.example:3128/\""
        )))
        .unwrap()
        .unwrap();
        assert_eq!(
            proxied.mode,
            Mode::GithubOidc {
                audience: "a".into(),
                identity_proxy: Some("http://squid.example:3128".into()),
            }
        );
    }

    #[test]
    fn long_rate_limit_detection_requires_local_observation() {
        for (mode, accepted) in [
            ("", false),
            ("url = \"http://broker\"\nregister = \"plain\"", false),
            (
                "url = \"http://broker\"\nregister = \"plain\"\nfront = true",
                true,
            ),
            (
                "url = \"http://127.0.0.1\"\nregister = \"api-key\"\nprovider = \"openai\"",
                true,
            ),
        ] {
            let config = inference(&format!("{mode}\nstop-long-retry-after = true"));
            assert_eq!(Endpoint::from_config(&config).is_ok(), accepted, "{mode}");
        }
        assert!(!inference("").stop_long_retry_after);
    }

    /// A configuration that names no mode is refused, and so is one whose
    /// keys belong to another mode: neither may quietly mean `plain`.
    #[test]
    fn endpoints_that_are_refused() {
        const URL: &str = "url = \"http://proxy.example:18080\"\n";
        let cases = [
            (URL.to_owned(), "inference.register is not set"),
            (
                "register = \"plain\"".to_owned(),
                "inference.url is not set",
            ),
            ("audience = \"x\"".to_owned(), "inference.url is not set"),
            (
                format!("{URL}register = \"github-oidc\""),
                "needs the audience",
            ),
            (
                format!("{URL}register = \"github-oidc\"\naudience = \"a b\""),
                "needs the audience",
            ),
            (
                format!("{URL}register = \"github-oidc\"\naudience = \"a&b=c\""),
                "needs the audience",
            ),
            (
                format!("{URL}register = \"plain\"\naudience = \"x\""),
                "inference.audience is set",
            ),
            (
                format!("{URL}register = \"plain\"\ntoken-file = \"/t\""),
                "inference.token-file is set",
            ),
            (
                format!("{URL}register = \"token-file\""),
                "needs the absolute path",
            ),
            (
                format!("{URL}register = \"plain\"\nidentity-proxy = \"http://p:3128\""),
                "inference.identity-proxy is set",
            ),
            (
                format!(
                    "{URL}register = \"github-oidc\"\naudience = \"a\"\n\
                     identity-proxy = \"http://user:pw@p:3128\""
                ),
                "inference.identity-proxy: \"http://user:pw@p:3128\" is not an http",
            ),
            (
                "identity-proxy = \"http://p:3128\"".to_owned(),
                "inference.url is not set",
            ),
            (
                format!("{URL}register = \"token-file\"\ntoken-file = \"token\""),
                "needs the absolute path",
            ),
            (
                "url = \"proxy.example:18080\"\nregister = \"plain\"".to_owned(),
                "not an http or https URL",
            ),
            (
                "url = \"http://user:pw@proxy.example\"\nregister = \"plain\"".to_owned(),
                "not an http or https URL",
            ),
            (
                "url = \"http://proxy.example/?x=1\"\nregister = \"plain\"".to_owned(),
                "not an http or https URL",
            ),
            (
                "url = \"ftp://proxy.example\"\nregister = \"plain\"".to_owned(),
                "not an http or https URL",
            ),
            (
                format!("{URL}register = \"plain\"\nanthropic-url = \"x\""),
                "inference.anthropic-url",
            ),
            ("front = true".to_owned(), "inference.url is not set"),
            (
                format!("{URL}register = \"token-file\"\ntoken-file = \"/t\"\nfront = true"),
                "inference.front is set",
            ),
            (
                format!("{URL}register = \"external\"\nfront = true"),
                "inference.front is set",
            ),
            (
                format!("{URL}register = \"external\"\ntoken-file = \"/t\""),
                "inference.token-file is set",
            ),
            (
                format!("{URL}register = \"external\"\naudience = \"a\""),
                "inference.audience is set",
            ),
            (
                format!("{URL}register = \"external\"\nidentity-proxy = \"http://p:3128\""),
                "inference.identity-proxy is set",
            ),
            (
                format!("{URL}register = \"external\"\nprovider = \"openai\""),
                "inference.provider is set",
            ),
            (
                "url = \"https://api.example\"\nregister = \"api-key\"\nprovider = \"openai\"\n\
                 front = true"
                    .to_owned(),
                "inference.front is set",
            ),
            // The key would cross the network in the clear.
            (
                format!(
                    "{URL}register = \"api-key\"\nprovider = \"openai\"\n\
                     identity-proxy = \"http://p:3128\""
                ),
                "inference.identity-proxy is set",
            ),
            (
                format!("{URL}register = \"api-key\"\nprovider = \"openai\""),
                "which must be https",
            ),
            (
                "url = \"http://127.0.0.1.example\"\nregister = \"api-key\"\n\
                 provider = \"openai\""
                    .to_owned(),
                "which must be https",
            ),
        ];
        for (text, want) in cases {
            let err = Endpoint::from_config(&inference(&text)).expect_err(&text);
            assert!(format!("{err:#}").contains(want), "{text:?}: {err:#}");
        }
    }

    /// The host of `url` is a name or an IP literal, and its port a port.
    #[test]
    fn hosts_and_ports() {
        for (url, taken) in [
            ("http://broker", true),
            ("http://broker.tail-1234.ts.net:18080/v1", true),
            ("https://100.64.0.1:443", true),
            ("http://[fd7a:115c:a1e0::1]:18080", true),
            ("http://[::1]", true),
            ("http://broker:65535", true),
            ("https://broker.example./", true),
            ("http://broker.example.:18080", true),
            ("http://broker..", false),
            ("http://.", false),
            ("http://broker:0", false),
            ("http://broker:65536", false),
            ("http://broker:+80", false),
            ("http://broker:", false),
            ("http://broker:80:80", false),
            ("http://:80", false),
            ("http://broker..example", false),
            ("http://-broker", false),
            ("http://broker_x", false),
            ("http://1.2.3", false),
            ("http://100.64.0.256", false),
            ("http://[fd7a::1", false),
            ("http://[zz]:80", false),
            ("http://[::1]80", false),
        ] {
            let text = format!("url = {url:?}\nregister = \"plain\"");
            match Endpoint::from_config(&inference(&text)) {
                Ok(_) => assert!(taken, "{url} was taken"),
                Err(err) => {
                    assert!(!taken, "{url}: {err:#}");
                    assert!(
                        format!("{err:#}").contains("has no valid host and port"),
                        "{url}: {err:#}"
                    );
                }
            }
        }
    }

    /// Only a name is replaced, only by a tailnet IPv4 address, and the
    /// scheme, port and path stay.
    #[test]
    fn addresses_for_names() {
        for (url, address, want) in [
            (
                "http://broker:18080/v1/",
                "100.100.1.2",
                Ok("http://100.100.1.2:18080/v1"),
            ),
            (
                "http://broker.tail-1234.ts.net.",
                "100.64.0.1",
                Ok("http://100.64.0.1"),
            ),
            (
                "https://broker.tail-1234.ts.net",
                "100.64.0.1",
                Err("is https"),
            ),
            (
                "http://broker",
                "100.127.255.255",
                Ok("http://100.127.255.255"),
            ),
            (
                "http://100.64.0.1:18080",
                "100.64.0.2",
                Err("gives an address, not a name"),
            ),
            (
                "http://[fd7a:115c:a1e0::1]:18080",
                "100.64.0.2",
                Err("gives an address, not a name"),
            ),
            ("http://broker", "100.128.0.1", Err("not a tailnet IPv4")),
            ("http://broker", "10.0.0.1", Err("not a tailnet IPv4")),
            (
                "http://broker",
                "fd7a:115c:a1e0::1",
                Err("not a tailnet IPv4"),
            ),
            ("http://broker", "100.64.0.1:80", Err("not a tailnet IPv4")),
            ("http://broker", "other-broker", Err("not a tailnet IPv4")),
            ("http://broker", "", Err("not a tailnet IPv4")),
            (
                "http://user@broker",
                "100.64.0.1",
                Err("without credentials"),
            ),
        ] {
            match (with_address(url, address), want) {
                (Ok(got), Ok(want)) => assert_eq!(got, want, "{url}"),
                (Err(err), Err(want)) => {
                    assert!(format!("{err:#}").contains(want), "{url}: {err:#}");
                }
                (got, want) => panic!("{url} {address}: {got:?}, not {want:?}"),
            }
        }
    }

    #[test]
    fn tokens() {
        let good = format!("praxis-run-{}", "a".repeat(64));
        assert_eq!(Token::new(&format!("{good}\n")).unwrap().expose(), good);
        assert_eq!(format!("{:?}", Token::new(&good).unwrap()), "Token(..)");
        for bad in [
            "",
            "short",
            "sixteen characters or more with spaces",
            "a-token-then\r\nx-injected: header",
            "a-token-then\"-a-quote",
        ] {
            assert!(Token::new(bad).is_err(), "{bad:?} was taken as a token");
        }
    }

    #[test]
    fn records() {
        let record = |json: Value| Record::parse(json);
        let proven = record(json!({
            "schema": RECORD_SCHEMA, "proof": "github-oidc", "run_id": 7, "run_attempt": 2,
            "state": "active", "expires_at_unix": 100, "requests": 3, "unmetered": 2,
        }))
        .unwrap();
        assert_eq!(proven.name(), "7/2");
        assert_eq!(proven.model_requests(), Some(5));
        assert_eq!(proven.expires_at_unix(), Some(100));
        assert_eq!(proven.state(), "active");
        let unproven = record(json!({"schema": RECORD_SCHEMA, "run": "a-name", "requests": 1}));
        let unproven = unproven.unwrap();
        assert_eq!(unproven.name(), "a-name");
        assert_eq!(unproven.model_requests(), Some(1));
        // A count that is no count is none, not zero.
        let odd = record(json!({"schema": RECORD_SCHEMA, "requests": -1})).unwrap();
        assert_eq!(odd.model_requests(), None);
        let odd = record(json!({"schema": RECORD_SCHEMA, "requests": 1, "unmetered": "x"}));
        assert_eq!(odd.unwrap().model_requests(), None);
        assert_eq!(record(json!({"schema": "praxis-run-usage/v1"})), None);
        assert_eq!(record(json!([])), None);
    }

    #[test]
    fn plain_names() {
        assert_eq!(plain_name("37558571698-1", 0).unwrap(), "37558571698-1");
        assert_eq!(plain_name("run", 2).unwrap(), "run.retry2");
        for bad in ["", "a name", "a/b", &"x".repeat(MAX_RUN_NAME + 1)] {
            assert!(plain_name(bad, 0).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn retries_stop_at_the_first_answer_that_settles_it() {
        let quick = Retry {
            attempts: 3,
            delay: Duration::ZERO,
        };
        let mut tries = 0;
        let got = quick.run(NEVER, |n| {
            tries += 1;
            if n < 2 {
                Attempt::Again("not yet".into())
            } else {
                Attempt::Done(n)
            }
        });
        assert_eq!((got.unwrap(), tries), (2, 3));
        let mut tries = 0;
        let got: Result<()> = quick.run(NEVER, |_| {
            tries += 1;
            Attempt::Again(format!("try {tries}"))
        });
        assert_eq!(
            (got.unwrap_err().to_string().as_str(), tries),
            ("try 3 (after 3 tries over 0s)", 3)
        );
        let mut tries = 0;
        let got: Result<()> = quick.run(NEVER, |_| {
            tries += 1;
            Attempt::Failed("refused".into())
        });
        assert_eq!(
            (got.unwrap_err().to_string().as_str(), tries),
            ("refused", 1)
        );
        // Told to stop, it tries no more, and says what the last try did.
        let tries = std::cell::Cell::new(0);
        let got: Result<()> = quick.run(&|| tries.get() > 0, |_| {
            tries.set(tries.get() + 1);
            Attempt::Again("not yet".into())
        });
        assert_eq!(tries.get(), 1);
        let err = got.unwrap_err().to_string();
        assert_eq!(err, "stopped; the last try said: not yet");
    }

    /// The waits double from the delay, up to the cap, with at most a
    /// quarter of jitter; the end-of-run call gets about a minute in all.
    #[test]
    fn retry_waits_grow() {
        let retry = Retry::end_of_run();
        let secs = Duration::from_secs;
        for (n, base) in [(1, 2), (2, 4), (3, 8), (4, 16), (5, 32), (6, 32)] {
            let wait = retry.wait(n);
            assert!(
                wait >= secs(base) && wait <= secs(base).mul_f64(1.25),
                "try {n}: {wait:?}"
            );
        }
        let in_all: Duration = (1..retry.attempts).map(|n| retry.wait(n)).sum();
        assert!(
            in_all >= secs(62) && in_all <= secs(78),
            "end of run: {in_all:?}"
        );
        let in_all: Duration = (1..Retry::default().attempts)
            .map(|n| Retry::default().wait(n))
            .sum();
        assert!(
            in_all >= secs(14) && in_all <= secs(18),
            "default: {in_all:?}"
        );
    }
}
