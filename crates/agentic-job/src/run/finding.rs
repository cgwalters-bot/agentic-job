//! A zero-byte datagram latches the supervisor's receive queue. An abstract
//! socket has no filesystem entry another process could unlink or replace.

use std::io::{ErrorKind, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use super::{enter::Sandbox, evidence, upload::MAX_FILE_BYTES};

const SOCKET_VAR: &str = "AGENTIC_JOB_FINDING_SOCKET";
pub(super) const BUNDLE: &str = "run.tar.gpg";

pub struct Latch {
    receiver: UnixDatagram,
}

impl Latch {
    pub(super) fn new(sandbox: &mut Sandbox) -> Result<Self> {
        let (latch, name) = Self::bind()?;
        sandbox.set_var(SOCKET_VAR, Some(&name));
        Ok(latch)
    }

    fn bind() -> Result<(Self, String)> {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let name = format!("agentic-job-finding-{}", id.trim());
        let receiver = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name)?)?;
        receiver.set_nonblocking(true)?;
        Ok((Self { receiver }, name))
    }

    /// Sample once, after the session ends. On error never release plaintext.
    pub(super) fn flagged(&self) -> bool {
        // Keep the address bound, but reject all subsequent sends before
        // sampling the queue. A successful send cannot race this decision.
        if self.receiver.shutdown(std::net::Shutdown::Read).is_err() {
            return true;
        }
        !matches!(self.receiver.recv(&mut []), Err(e) if e.kind() == ErrorKind::WouldBlock)
    }
}

pub fn flag() -> Result<()> {
    let name = std::env::var(SOCKET_VAR).context("not in an agentic-job run")?;
    let sender = UnixDatagram::unbound()?;
    sender.set_nonblocking(true)?;
    // A full receive queue already holds a flag.
    match sender.send_to_addr(&[], &SocketAddr::from_abstract_name(name)?) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
        result => result.map(drop).context("flagging the run"),
    }
}

/// ARTIFACTS is a fresh private directory of gated results, never --out or
/// the raw work tree. The caller alone can give the result the upload name.
pub(super) async fn encrypt(
    artifacts: PathBuf,
    evidence: Option<evidence::Pending>,
    cert: &str,
    out: &Path,
) -> Result<tempfile::NamedTempFile> {
    let home = tempfile::tempdir()?;
    let recipient = home.path().join("recipient.asc");
    std::fs::write(&recipient, cert)?;
    let ciphertext = tempfile::NamedTempFile::new_in(out)?;
    let (input, archive) = std::io::pipe().context("opening archive pipe")?;
    let (encrypted, output) = std::io::pipe().context("opening ciphertext pipe")?;
    let mut child = Command::new("/usr/bin/gpg")
        .kill_on_drop(true)
        .env_clear()
        .args(["--no-options", "--batch", "--homedir"])
        .arg(home.path())
        .args(["--trust-model", "always", "--recipient-file"])
        .arg(recipient)
        .args(["--output", "-", "--encrypt"])
        .stdin(input)
        .stdout(output)
        .stderr(Stdio::null())
        .spawn()
        .context("starting OpenPGP encryption")?;
    // Dropping this future kills GnuPG and closes its pipe ends. Neither
    // blocking worker can publish, even if it is still unwinding.
    let packing = tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(evidence) = evidence {
            evidence.bundle(&artifacts)?;
        }
        let mut tar = tar::Builder::new(BoundedWriter {
            inner: archive,
            remaining: MAX_FILE_BYTES,
        });
        tar.follow_symlinks(false);
        tar.append_dir_all(".", artifacts)?;
        tar.into_inner()?.flush()?;
        Ok(())
    });
    let receiving = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut ciphertext = ciphertext;
        let received = std::io::copy(&mut encrypted.take(MAX_FILE_BYTES + 1), &mut ciphertext)?;
        ensure!(
            received <= MAX_FILE_BYTES,
            "encrypted bundle exceeds artifact bound"
        );
        Ok(ciphertext)
    });
    let ((), ciphertext, status) = tokio::try_join!(
        async { packing.await.context("packing run artifacts")? },
        async { receiving.await.context("collecting ciphertext")? },
        async { child.wait().await.context("waiting for OpenPGP encryption") },
    )?;
    ensure!(status.success(), "OpenPGP encryption failed");
    Ok(ciphertext)
}

struct BoundedWriter<W> {
    inner: W,
    remaining: u64,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("run bundle exceeds artifact bound"));
        }
        let n = self.inner.write(bytes)?;
        self.remaining -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
