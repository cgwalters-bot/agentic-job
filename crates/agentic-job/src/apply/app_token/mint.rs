//! Mint in the job that will use the token. Keep the signing key in the
//! mint step and derive the grant receipt from the forge's response, not
//! from what we asked for: a grant can be broader or narrower than requested.

use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::{digest, rand, signature};
use serde_json::{Value, json};

use super::{Scope, apply_scopes, prefix, roles, status_scope};
use crate::apply::github::{API_URL_VAR, DEFAULT_API, Github, Refused, is_transient};
use crate::apply::{PROVENANCE, roles::Role};
use crate::exit::Exit;

/// Share one retry budget across lookup and issuance, as the replaced
/// `create-github-app-token` action did.
const MINT_RETRIES: u32 = 3;

/// Before the first retry; the wait then doubles.
const MINT_RETRY_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    Review(super::Args),
    Publication(super::Args),
    Status {
        #[arg(long)]
        item_repo: String,
    },
    Revoke,
}

impl Command {
    pub fn run(&self) -> Result<Exit> {
        let scope = match self {
            Self::Review(args) => apply_scopes(args)?.remove(&Role::Review),
            Self::Publication(args) => apply_scopes(args)?.remove(&Role::Publication),
            Self::Status { item_repo } => {
                let credentials = roles::read(&|key| std::env::var(key).ok())?
                    .context("status App token needs the caller's role bindings")?;
                status_scope(&credentials, item_repo)?
            }
            Self::Revoke => {
                if let Ok(token) = std::env::var("APP_TOKEN")
                    && !token.is_empty()
                {
                    revoke(&token)?;
                }
                return Ok(Exit::Success);
            }
        };
        let scope = scope.context("the role has no App mint configured")?;
        let key = std::env::var("APP_PRIVATE_KEY").context("the role's App key is missing")?;
        let mut outputs = std::fs::OpenOptions::new()
            .append(true)
            .open(std::env::var_os("GITHUB_OUTPUT").context("GITHUB_OUTPUT is required")?)
            .context("opening the mint step's outputs")?;

        let jwt = sign(&key, &scope.client_id)?;
        let answer = mint(&client(&jwt)?, &scope)?;
        let token = answer["token"]
            .as_str()
            .context("the mint returned no token")?;
        ensure!(
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "the mint returned an invalid token"
        );
        println!("::add-mask::{token}");
        let receipt = json!([fingerprint(token), answer["permissions"]]);
        if writeln!(outputs, "token={token}\ngrant={receipt}").is_err() {
            revoke(token)?;
            bail!("could not save the mint step's outputs; revoked its token");
        }
        Ok(Exit::Success)
    }
}

/// Retry the entire mint without replaying issuance after an ambiguous
/// transport or response-decoding failure. Keep forge response bodies out of
/// diagnostics, including when the retry budget is exhausted.
fn mint(github: &Github, scope: &Scope) -> Result<Value> {
    let repo = scope
        .repositories
        .first()
        .context("empty App token scope")?;
    let lookup = format!("/repos/{}/{repo}/installation", scope.owner);
    let body = json!({"repositories": scope.repositories, "permissions": permissions(scope)});
    let attempt = || {
        let installation = github.request("GET", &lookup, None).map_err(|err| {
            (
                is_transient(&err),
                mint_error("could not find the App's repository installation", &err),
            )
        })?;
        let id = installation["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .context("the App installation has no ID")
            .map_err(|err| (false, err))?;
        github
            .request(
                "POST",
                &format!("/app/installations/{id}/access_tokens"),
                Some(&body),
            )
            .map_err(|err| {
                (
                    err.downcast_ref::<Refused>()
                        .is_some_and(Refused::has_transient_status),
                    mint_error("the forge did not mint the role's App token", &err),
                )
            })
    };

    let mut retries = 0;
    loop {
        match attempt() {
            Err((true, _)) if retries < MINT_RETRIES => {
                std::thread::sleep(MINT_RETRY_WAIT * (1 << retries));
                retries += 1;
            }
            Err((_, err)) => return Err(err),
            Ok(answer) => return Ok(answer),
        }
    }
}

fn mint_error(message: &str, err: &anyhow::Error) -> anyhow::Error {
    match err.downcast_ref::<Refused>() {
        Some(refused) => anyhow::anyhow!("{message} (HTTP {})", refused.status),
        None => anyhow::anyhow!("{message}"),
    }
}

fn client(token: &str) -> Result<Github> {
    let api = std::env::var(API_URL_VAR).unwrap_or_else(|_| DEFAULT_API.to_owned());
    Ok(Github::new(&api, token.to_owned(), PROVENANCE)?.with_max_response(1 << 20))
}

fn revoke(token: &str) -> Result<()> {
    client(token)?
        .request("DELETE", "/installation/token", None)
        .map_err(|_| anyhow::anyhow!("could not revoke the role's App installation token"))?;
    Ok(())
}

fn permissions(scope: &Scope) -> Value {
    Value::Object(
        scope
            .permissions
            .iter()
            .map(|(name, level)| (name.replace('-', "_"), json!(level)))
            .collect(),
    )
}

fn fingerprint(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, token.as_bytes()))
}

/// Check the receipt from the trusted mint step for the very token the
/// writer received. A configured App must not fall back to a supplied token.
pub fn check_grant(role: Role, scope: &Scope, token: &str) -> Result<()> {
    let var = format!("{}_APP_GRANT", prefix(role).to_ascii_uppercase());
    let grant = std::env::var(var).unwrap_or_default();
    let (hash, granted): (String, Value) = serde_json::from_str(&grant)
        .ok()
        .context("missing or invalid App mint receipt")?;
    ensure!(
        !token.is_empty() && hash == fingerprint(token),
        "the App mint receipt does not match {}",
        role.token_env()
    );
    ensure!(
        granted == permissions(scope),
        "{}'s App token permissions do not match its requested scope",
        role.token_env()
    );
    Ok(())
}

fn sign(key: &str, client_id: &str) -> Result<String> {
    let key = key.replace("\\n", "\n");
    let mut lines = key.trim().lines();
    let start = lines.next().context("empty App private key")?;
    let kind = start
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"));
    let end = lines.next_back().context("incomplete App private key")?;
    ensure!(
        kind.is_some_and(|kind| end == format!("-----END {kind}-----")),
        "invalid App key envelope"
    );
    let der = STANDARD
        .decode(lines.map(str::trim).collect::<String>())
        .ok()
        .context("invalid App key encoding")?;
    let key = match kind {
        Some("RSA PRIVATE KEY") => signature::RsaKeyPair::from_der(&der),
        Some("PRIVATE KEY") => signature::RsaKeyPair::from_pkcs8(&der),
        _ => bail!("the App key must be an RSA PEM key"),
    }
    .ok()
    .context("invalid App RSA key")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let claims = json!({"iss": client_id, "iat": now.saturating_sub(60), "exp": now + 480});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| anyhow::anyhow!("could not sign the App JWT"))?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}
