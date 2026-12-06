//! TLS helpers shared by the commands that pick their own roots. Which
//! roots to trust stays with each caller.

/// The certificates of a PEM bundle, skipping keys and unreadable blocks.
/// Shape only: whether their DER is a usable trust anchor is the caller's
/// policy.
pub(crate) fn pem_certificates(pem: &[u8]) -> Vec<ureq::tls::Certificate<'static>> {
    ureq::tls::parse_pem(pem)
        .filter_map(|item| match item {
            Ok(ureq::tls::PemItem::Certificate(cert)) => Some(cert),
            _ => None,
        })
        .collect()
}
