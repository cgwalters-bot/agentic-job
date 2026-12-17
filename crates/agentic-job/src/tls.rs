//! TLS helpers shared by the commands that pick their own roots. Which
//! roots to trust stays with each caller.

use std::io;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use secure_host::egress::CA_CERT;
use tokio_rustls::rustls::{RootCertStore, pki_types::CertificateDer};
use ureq::tls::{Certificate, RootCerts};

use crate::files::{ReadError, read_regular};

const MAX_CA_FILE: u64 = 1 << 20;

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

/// The per-job CA secure-host publishes for Node, also available in
/// standalone setup without the action's environment export. Only the
/// fixed, root-owned path is considered, never an agent-writable bundle.
pub(crate) fn proxy_roots() -> Result<Option<RootCerts>> {
    proxy_roots_at(Path::new(CA_CERT))
}

pub(crate) fn proxy_roots_at(path: &Path) -> Result<Option<RootCerts>> {
    match read_regular(path, MAX_CA_FILE) {
        Ok(pem) => roots_from_pem(&pem, "the egress proxy's CA file").map(Some),
        Err(ReadError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("reading the egress proxy CA at {}", path.display()))
        }
    }
}
