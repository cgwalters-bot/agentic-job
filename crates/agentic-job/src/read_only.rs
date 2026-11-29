//! Opening a trusted file and checking that this process cannot change it,
//! as `run` does for its configuration and `policy --allow-read-only` for
//! its bounds. Both check the inode they read, not the name.

use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rustix::fs::{Access, AtFlags, CWD, Mode, OFlags, accessat, openat};
use rustix::io::Errno;

/// Opens NAME in DIR (`rustix::fs::CWD` for a plain path) without following
/// a final symbolic link or blocking on a FIFO, refusing anything but a
/// regular file.
pub(crate) fn open_regular(dir: BorrowedFd<'_>, name: &Path) -> Result<File> {
    let file = File::from(openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(file.metadata()?.is_file(), "not a regular file");
    Ok(file)
}

/// Whether this process's effective uid may write the open FD now, which
/// also works for an `O_PATH` descriptor.
pub(crate) fn writable(fd: impl AsFd) -> Result<bool> {
    // /proc keeps this bound to the open inode, including its mount,
    // without requiring faccessat2's AT_EMPTY_PATH support.
    let opened = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    write_access(accessat(
        CWD,
        opened.as_str(),
        Access::WRITE_OK,
        AtFlags::EACCESS,
    ))
}

/// Maps the write-access check's result, failing closed on anything but a
/// definite answer: EPERM can come from a seccomp filter on a writable file.
fn write_access(result: rustix::io::Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(Errno::ACCESS | Errno::ROFS) => Ok(false),
        Err(error) => Err(error).context("checking write access"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_access_fails_closed() {
        assert!(write_access(Ok(())).unwrap());
        assert!(!write_access(Err(Errno::ACCESS)).unwrap());
        assert!(!write_access(Err(Errno::ROFS)).unwrap());
        for errno in [Errno::PERM, Errno::NOSYS, Errno::IO] {
            assert!(write_access(Err(errno)).is_err(), "{errno:?}");
        }
    }
}
