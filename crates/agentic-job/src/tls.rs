//! TLS helpers shared by the commands that pick their own roots. Which
//! roots to trust stays with each caller.

use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use secure_host::egress::{self, CA_CERT, RUNNER_ENV};
use tokio_rustls::rustls::{RootCertStore, pki_types::CertificateDer};
use ureq::tls::{Certificate, RootCerts};

use crate::files::{ReadError, open_regular, read_regular};

const MAX_CA_FILE: u64 = 1 << 20;
const PROXY_CA_ENV: &str = "NODE_EXTRA_CA_CERTS";

/// The certificates of a PEM bundle, skipping keys and unreadable blocks.
/// Shape only: whether their DER is a usable trust anchor is the caller's
/// policy.
pub(crate) fn pem_certificates(pem: &[u8]) -> Vec<Certificate<'static>> {
    ureq::tls::parse_pem(pem)
        .filter_map(|item| match item {
            Ok(ureq::tls::PemItem::Certificate(cert)) => Some(cert),
            _ => None,
        })
        .collect()
}

/// Loads authorities from a caller-selected, bounded regular PEM file.
pub(crate) fn roots_from_bundle(path: &Path, source: &str) -> Result<RootCerts> {
    let pem = read_regular(path, MAX_CA_FILE).with_context(|| format!("reading {source}"))?;
    roots_from_pem(&pem, source)
}

fn roots_from_pem(pem: &[u8], source: &str) -> Result<RootCerts> {
    let certs = pem_certificates(pem);
    ensure!(!certs.is_empty(), "{source} holds no certificate");
    // ureq drops certificates that cannot serve as trust anchors.
    let (usable, _) = RootCertStore::empty()
        .add_parsable_certificates(certs.iter().map(|cert| CertificateDer::from(cert.der())));
    ensure!(usable > 0, "{source} holds no usable certificate");
    Ok(certs.into())
}

/// A CA file alone isn't evidence of setup. Use the action's job export or,
/// for standalone setup, secure-host's root-owned handoff and live service.
pub(crate) fn proxy_roots() -> Result<Option<RootCerts>> {
    proxy_roots_for(
        std::env::var_os(PROXY_CA_ENV).as_deref(),
        Path::new(RUNNER_ENV),
        Path::new(CA_CERT),
        0,
        egress::write_policy_proxy_active,
    )
}

fn proxy_roots_for(
    exported: Option<&OsStr>,
    handoff: &Path,
    ca: &Path,
    setup_uid: u32,
    proxy_active: impl FnOnce() -> bool,
) -> Result<Option<RootCerts>> {
    if exported == Some(CA_CERT.as_ref())
        || (has_setup_handoff(handoff, setup_uid) && proxy_active())
    {
        proxy_roots_at(ca)
    } else {
        Ok(None)
    }
}

fn has_setup_handoff(path: &Path, setup_uid: u32) -> bool {
    let owned = |meta: &std::fs::Metadata| meta.uid() == setup_uid && meta.mode() & 0o022 == 0;
    if !path
        .parent()
        .and_then(|dir| dir.symlink_metadata().ok())
        .is_some_and(|meta| meta.is_dir() && owned(&meta))
    {
        return false;
    }
    let expected = egress::runner_env();
    let Ok(mut file) = open_regular(path, expected.len() as u64) else {
        return false;
    };
    let mut content = Vec::new();
    file.metadata().is_ok_and(|meta| owned(&meta))
        && file.read_to_end(&mut content).is_ok()
        && content == expected.as_bytes()
}

#[cfg(test)]
pub(crate) fn fixture_proxy_roots(
    exported: Option<&OsStr>,
    dir: &Path,
    active: bool,
) -> Result<Option<RootCerts>> {
    proxy_roots_for(
        exported,
        &dir.join("runner.env"),
        &dir.join(secure_host::proxy::tls::CA_CERT),
        rustix::process::geteuid().as_raw(),
        || active,
    )
}

fn proxy_roots_at(path: &Path) -> Result<Option<RootCerts>> {
    match read_regular(path, MAX_CA_FILE) {
        Ok(pem) => roots_from_pem(&pem, "the egress proxy's CA file").map(Some),
        Err(ReadError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("reading the egress proxy CA at {}", path.display()))
        }
    }
}
