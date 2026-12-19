//! Compatibility with the existing Praxis broker: route defaults, run
//! registration and takeover, usage records, and finalization.

use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::session::budget::CountUnavailable;

use super::{
    Answer, Attempt, Ended, HTTP_TIMEOUT, Identity, Method, NEVER, OIDC_TOKEN_VAR, OIDC_URL_VAR,
    OidcRequest, RUN_TOKEN_VAR, Retry, Stopped, Token, base_url, bearer, http, http_config, send,
    send_observed,
};

const RUNS_PATH: &str = "/v1/runs";
const RUN_SELF_PATH: &str = "/v1/runs/self";
const ANTHROPIC_PATH: &str = "/anthropic";
const OPENAI_PATH: &str = "/v1";
const MISTRAL_PATH: &str = "/mistral/v1";
const RUN_ID_HEADER: &str = "x-run-id";
const AUTHORIZATION: &str = "authorization";
pub const RECORD_SCHEMA: &str = "praxis-run-usage/v2";
const STATE_ACTIVE: &str = "active";
const NOT_CONFIGURED: &str = "run registration is not configured";
const MAX_RUN_NAME: usize = 128;

/// Compatibility defaults also used by modes with no broker lifecycle.
pub(super) fn routes(
    root: &str,
    anthropic: Option<&str>,
    openai: Option<&str>,
) -> Result<(String, String, String)> {
    let or_under = |key, configured, path| match configured {
        Some(url) => base_url(key, url),
        None => Ok(format!("{root}{path}")),
    };
    Ok((
        or_under("anthropic-url", anthropic, ANTHROPIC_PATH)?,
        or_under("openai-url", openai, OPENAI_PATH)?,
        format!("{root}{MISTRAL_PATH}"),
    ))
}

/// About a minute of waits (2, 4, 8, 16 and 32 s). A finished run has been
/// lost to a proxy that restarted just then (#1796); nothing of it is
/// uploaded until the run is ended.
pub(super) const END_RETRY: Retry = Retry {
    attempts: 6,
    delay: Duration::from_secs(2),
};

impl Answer {
    /// Whether a refusal may be gone at the next try. Retain the same
    /// classification for the identity and API key checks as for the broker.
    pub(super) fn transient(&self) -> bool {
        match self.status {
            503 => !self.text.starts_with(NOT_CONFIGURED),
            status => status >= 500 || status == 429,
        }
    }
}

/// A usage record, kept as the proxy sent it for the legacy summary.
#[derive(Debug, Clone, PartialEq)]
pub struct Record(Value);

impl Record {
    pub(super) fn parse(value: Value) -> Option<Self> {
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

    /// The requests the proxy answered, including those without usage.
    pub fn model_requests(&self) -> Option<u64> {
        self.count("requests")?
            .checked_add(self.0.get("unmetered").map_or(Some(0), Value::as_u64)?)
    }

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

/// One poll of the run's usage.
pub(super) enum Polled {
    Record(Record),
    Unavailable(CountUnavailable),
    Refused,
}

pub(super) enum Registration<'a> {
    GithubOidc {
        audience: &'a str,
        identity_proxy: Option<&'a str>,
    },
    Plain,
}

/// Fixed diagnostics for a registration attempt, never broker-supplied text.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RegistrationFailure {
    Unreachable,
    Denied,
}

impl RegistrationFailure {
    pub(crate) const fn kind(self) -> &'static str {
        match self {
            Self::Unreachable => "registration_unreachable",
            Self::Denied => "registration_denied",
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Unreachable => "No HTTP reply from the inference gateway during registration",
            Self::Denied => "The inference gateway did not accept registration",
        }
    }

    fn attach(failure: Option<Self>, err: anyhow::Error) -> anyhow::Error {
        match failure {
            Some(failure) => err.context(failure),
            None => err,
        }
    }

    fn unreadable_reply(
        status: Option<u16>,
        expected: u16,
        error: &ureq::Error,
    ) -> (Option<Self>, String) {
        match status {
            None => (
                Some(Self::Unreachable),
                format!(
                    "cannot reach the inference proxy ({})",
                    transport_reason(error)
                ),
            ),
            Some(status) => (
                (status != expected).then_some(Self::Denied),
                format!("cannot read the inference proxy's answer (HTTP {status})"),
            ),
        }
    }
}

/// The default resolver can return a generic I/O error. Tag it at the DNS
/// boundary, where we know which operation failed, without changing lookup
/// behavior or inspecting the resolver's platform-specific message.
#[derive(Debug, Default)]
struct BrokerResolver(DefaultResolver);

impl Resolver for BrokerResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        self.0
            .resolve(uri, config, timeout)
            .map_err(|err| match err {
                ureq::Error::Io(_) => ureq::Error::HostNotFound,
                err => err,
            })
    }
}

fn transport_reason(error: &ureq::Error) -> &'static str {
    match error {
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::HostNotFound => "DNS lookup failed",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::TlsRequired => "TLS failed",
        ureq::Error::Io(err) => match err.kind() {
            ErrorKind::ConnectionRefused => "connection refused",
            ErrorKind::TimedOut => "timeout",
            // The TLS stream can wrap a handshake error in an I/O error.
            _ if err
                .get_ref()
                .is_some_and(|cause| cause.is::<tokio_rustls::rustls::Error>()) =>
            {
                "TLS failed"
            }
            _ => "transport error",
        },
        _ => "transport error",
    }
}

#[cfg(test)]
#[test]
fn registration_transport_reasons_use_only_fixed_labels() {
    let detail = "endpoint and raw transport detail";
    for (error, reason) in [
        (ureq::Error::HostNotFound, "DNS lookup failed"),
        (ureq::Error::Timeout(ureq::Timeout::Global), "timeout"),
        (
            ureq::Error::Io(std::io::Error::new(ErrorKind::ConnectionRefused, detail)),
            "connection refused",
        ),
        (
            ureq::Error::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                tokio_rustls::rustls::Error::General(detail.into()),
            )),
            "TLS failed",
        ),
        (ureq::Error::BadUri(detail.into()), "transport error"),
    ] {
        let (failure, message) = RegistrationFailure::unreadable_reply(None, 201, &error);
        assert!(matches!(failure, Some(RegistrationFailure::Unreachable)));
        assert!(message.ends_with(&format!("({reason})")), "{message}");
        assert!(!message.contains(detail));
    }
}

impl std::fmt::Display for RegistrationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

/// The control API is independent of the resolved provider routes; in
/// particular, a provider override or a local front never changes this root.
pub(super) struct Broker {
    http: ureq::Agent,
    root: String,
}

impl Broker {
    pub(super) fn new(root: &str) -> Self {
        Self {
            http: ureq::Agent::with_parts(
                http_config(),
                DefaultConnector::default(),
                BrokerResolver::default(),
            ),
            root: root.to_owned(),
        }
    }

    pub(super) fn register(
        &self,
        registration: Registration<'_>,
        identity: &Identity,
        retry: Retry,
        timeout_s: u64,
        stopped: Stopped,
    ) -> Result<(Token, Option<Record>)> {
        let (proof, name, mode) = match registration {
            Registration::GithubOidc {
                audience,
                identity_proxy,
            } => {
                if let Some(token) = &identity.run_token {
                    let mut failure = None;
                    let record = retry
                        .run(stopped, |_| self.registered_earlier(token, &mut failure))
                        .map_err(|err| RegistrationFailure::attach(failure, err))?;
                    eprintln!(
                        "Took over run {} that an earlier job registered at the inference proxy",
                        record.name()
                    );
                    warn_if_expires_early(&record, timeout_s);
                    return Ok((token.clone(), Some(record)));
                }
                let request = identity.oidc.as_ref().with_context(|| {
                    format!(
                        "register = \"github-oidc\" needs {OIDC_URL_VAR} and {OIDC_TOKEN_VAR}, \
                         where the job has the permission id-token: write, or the run token an \
                         earlier job's `agentic-job register` got, in {RUN_TOKEN_VAR}"
                    )
                })?;
                let http = identity_http(identity_proxy, &request.url)?;
                let proof = retry.run(stopped, |_| identity_token(&http, request, audience))?;
                (Some(proof), None, "github-oidc")
            }
            Registration::Plain => {
                let name = identity.name.as_deref().context(
                    "register = \"plain\" needs the run's identifier: --meta has no \"run_id\"",
                )?;
                (None, Some(name), "plain")
            }
        };
        let runs = format!("{}{RUNS_PATH}", self.root);
        // After a try that got no answer the proxy may hold the name.
        let mut lost = 0;
        let mut failure = None;
        let result = retry.run(stopped, |_| {
            failure = None;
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
            let mut status = None;
            let answer = match send_observed(
                &self.http,
                Method::Post,
                &runs,
                &[(header.0, &header.1)],
                &mut status,
            ) {
                Ok(answer) => answer,
                Err(err) => {
                    lost += 1;
                    let (category, why) = RegistrationFailure::unreadable_reply(status, 201, &err);
                    failure = category;
                    return Attempt::Again(why);
                }
            };
            if answer.status != 201 {
                failure = Some(RegistrationFailure::Denied);
                let why = refusal(&registration, &answer);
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
                _ => Attempt::Failed(
                    "the inference proxy registered the run and returned no token".into(),
                ),
            }
        });
        let (token, record) = result.map_err(|err| RegistrationFailure::attach(failure, err))?;
        match &record {
            Some(record) => {
                eprintln!(
                    "Registered run {} at the inference proxy ({mode})",
                    record.name()
                );
                warn_if_expires_early(record, timeout_s);
            }
            None => eprintln!(
                "warning: the inference proxy registered the run without a {RECORD_SCHEMA} record"
            ),
        }
        Ok((token, record))
    }

    fn own(
        &self,
        method: Method,
        token: &Token,
        status: &mut Option<u16>,
    ) -> Result<Answer, ureq::Error> {
        send_observed(
            &self.http,
            method,
            &format!("{}{RUN_SELF_PATH}", self.root),
            &[(AUTHORIZATION, &bearer(token.expose()))],
            status,
        )
    }

    /// Poll the run API once. An unavailable or unreadable record is not a
    /// count. A token refusal (HTTP 401) may clear on a later poll.
    pub(super) fn usage(&self, token: &Token) -> Polled {
        let Ok(answer) = self.own(Method::Get, token, &mut None) else {
            return Polled::Unavailable(CountUnavailable::Transport);
        };
        match answer.status {
            200 => answer.json().and_then(Record::parse).map_or(
                Polled::Unavailable(CountUnavailable::BadRecord),
                Polled::Record,
            ),
            401 => Polled::Refused,
            500..=599 => Polled::Unavailable(CountUnavailable::Http5xx),
            _ => Polled::Unavailable(CountUnavailable::HttpOther),
        }
    }

    pub(super) fn end(&self, token: &Token, retry: Retry) -> Result<Ended> {
        const LIVE: &str = "its token may still be live until the run expires";
        retry.run(NEVER, |_| {
            let answer = match self.own(Method::Delete, token, &mut None) {
                Ok(answer) => answer,
                Err(err) => {
                    return Attempt::Again(format!(
                        "cannot reach the inference proxy at {} to end the run ({err}); {LIVE}",
                        self.root
                    ));
                }
            };
            // Its admission lookup no longer knows this token (e.g. after a restart).
            if answer.status == 401 {
                eprintln!(
                    "warning: the inference proxy at {} no longer knows this run's token (HTTP \
                     401; did it restart?), so the token admits nothing, but there is no usage \
                     record of the run",
                    self.root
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

    /// A token handed over by the registration job must still be active.
    fn registered_earlier(
        &self,
        token: &Token,
        failure: &mut Option<RegistrationFailure>,
    ) -> Attempt<Record> {
        *failure = None;
        let mut status = None;
        let answer = match self.own(Method::Get, token, &mut status) {
            Ok(answer) => answer,
            Err(err) => {
                let (category, why) = RegistrationFailure::unreadable_reply(status, 200, &err);
                *failure = category;
                return Attempt::Again(why);
            }
        };
        if answer.status != 200 {
            *failure = Some(RegistrationFailure::Denied);
        }
        match (answer.status, answer.json().and_then(Record::parse)) {
            (200, Some(record)) if record.state() == STATE_ACTIVE => Attempt::Done(record),
            (200, Some(_)) => Attempt::Failed(
                "the run the earlier job registered is not active; re-run all jobs".into(),
            ),
            (200, None) => Attempt::Failed(format!(
                "the inference proxy answered with no {RECORD_SCHEMA} record"
            )),
            (401, _) => Attempt::Failed(
                "the inference proxy does not know the run token the earlier job registered \
                 (HTTP 401): it has ended or expired, or the proxy restarted; re-run all jobs"
                    .into(),
            ),
            (status, _) if answer.transient() => {
                Attempt::Again(format!("the inference proxy: HTTP {status}"))
            }
            (status, _) => Attempt::Failed(format!(
                "the inference proxy refused the run token the earlier job registered (HTTP {status})"
            )),
        }
    }
}

fn refusal(registration: &Registration<'_>, answer: &Answer) -> String {
    let at = "the inference proxy";
    let status = answer.status;
    match (status, registration) {
        (404, _) => format!(
            "{at} has no run API (HTTP 404 from {RUNS_PATH}), so the run cannot announce itself \
                 and does not start: is inference.url the proxy's root? A proxy without the run API \
                 is used with register = \"token-file\""
        ),
        (503, _) if answer.text.trim().starts_with(NOT_CONFIGURED) => {
            format!("{at} has no policy for registering runs (HTTP 503)")
        }
        (401, Registration::GithubOidc { .. }) => format!(
            "{at} rejected the job's identity token (HTTP 401): its audience must match the \
                 proxy's, and it must be issued after the proxy started"
        ),
        (401, Registration::Plain) => format!(
            "{at} does not register runs without proof (HTTP 401): it needs an \
                 identity token (register = \"github-oidc\"), or its policy must admit unproven runs"
        ),
        (403, Registration::GithubOidc { .. }) => format!(
            "{at} refused to register runs of this workflow (HTTP 403): its policy \
                 must admit it"
        ),
        (409, _) => format!(
            "{at} refused to register this run again (HTTP 409): it is registered \
                 already, or has ended"
        ),
        _ => format!("registering the run with {at} failed (HTTP {status})"),
    }
}

/// A later try after an unanswered registration needs a fresh name: the
/// broker may have registered the first one without getting its reply back.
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

/// Only the identity request can use an explicitly configured proxy. It
/// must tunnel HTTPS, so neither the job credential nor its identity token
/// is readable by the proxy. The broker run API never goes through it.
pub(super) fn identity_http(proxy: Option<&str>, request_url: &str) -> Result<ureq::Agent> {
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
        // Distinguish the CI endpoint from the inference proxy. Log only
        // the host: the request URL may carry more than a log should show.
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

fn warn_if_expires_early(record: &Record, timeout_s: u64) {
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .saturating_add(timeout_s);
    if record.expires_at_unix().is_some_and(|at| at < deadline) {
        eprintln!(
            "warning: the run expires at the proxy before the agent's timeout of {timeout_s}s: \
             its last model requests will be refused"
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
}
