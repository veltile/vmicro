//! First [`ByteStreamDialer`] implementation: a std `UnixStream` dialer.
//!
//! It connects to a per-VM `AF_UNIX` endpoint dialed from the instance
//! record (the VZ helper's `<state_dir>/<name>/relay.sock`;
//! `--listen <path>` serves host-side tests the same way). Kept on the safe
//! std API surface — no libc, no unsafe.

use crate::dial::{ByteStream, ByteStreamDialer};
use anyhow::{Result, bail};
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// POSIX `EINVAL` (22): macOS rejects `SO_RCVTIMEO`/`SO_SNDTIMEO` with it
/// on a Unix socket whose peer already closed. Referenced by raw number to
/// keep this crate off the libc dependency.
const EINVAL: i32 = 22;

/// Dial one framed exchange endpoint at an explicit `AF_UNIX` path.
#[derive(Debug)]
pub struct UnixSocketDialer {
    socket: PathBuf,
}

impl UnixSocketDialer {
    /// Bind the dialer to an explicit endpoint path. Fails closed on an
    /// empty or NUL-containing path; liveness is verified per dial (only a
    /// real Unix socket endpoint counts).
    ///
    /// # Errors
    ///
    /// Returns an error when the path is empty or contains NUL bytes.
    pub fn new(socket: impl Into<PathBuf>) -> Result<Self> {
        let socket = socket.into();
        let raw = socket.as_os_str().as_encoded_bytes();
        if raw.is_empty() {
            bail!("RPC endpoint path is empty");
        }
        if raw.contains(&0) {
            bail!("RPC endpoint path contains NUL bytes");
        }
        Ok(Self { socket })
    }

    /// The endpoint this dialer connects to.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }
}

impl ByteStreamDialer for UnixSocketDialer {
    type Stream = UnixStream;

    /// Verify the endpoint is a real Unix socket, then connect with a hard
    /// deadline. The deadline-bounded connect uses std only: the blocking
    /// `connect` runs on a short-lived helper thread and the caller waits
    /// with `recv_timeout`. On timeout the helper thread outlives the call
    /// until the OS finishes (or fails) the connect; its result is dropped
    /// and the thread exits — acceptable for a one-shot CLI dial, and it
    /// keeps the crate free of libc/unsafe.
    fn dial(&self, deadline: Instant) -> io::Result<UnixStream> {
        let metadata = fs::metadata(&self.socket).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot stat the RPC endpoint {}: {error}",
                    self.socket.display()
                ),
            )
        })?;
        if !metadata.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is not a Unix socket endpoint (is the VM running?)",
                    self.socket.display()
                ),
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let socket = self.socket.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            // Ignore a gone receiver (the caller already timed out).
            let _ = sender.send(UnixStream::connect(socket));
        });
        match receiver.recv_timeout(remaining) {
            // The helper thread sends the connect result itself; a recv
            // timeout is the caller's budget expiring, not a connect error.
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {} timed out", self.socket.display()),
            )),
        }
    }
}

impl ByteStream for UnixStream {
    /// Arm the socket timeouts so reads and writes fail (as `WouldBlock`)
    /// once `deadline` passes. A zero timeout would turn the socket
    /// non-blocking outright, so a passed deadline clamps to 1 ms; the
    /// deadline loops in `crate::framing` keep the timeout verdict.
    ///
    /// `EINVAL` is tolerated silently: macOS rejects `SO_RCVTIMEO`/
    /// `SO_SNDTIMEO` on a Unix socket whose peer already closed. That state
    /// is fail-closed anyway — the pending read/write surfaces EOF (or the
    /// connection error) immediately instead of blocking, which is exactly
    /// the bound we want. Every other error propagates.
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = if remaining.is_zero() {
            Duration::from_millis(1)
        } else {
            remaining
        };
        if let Err(error) = self.set_read_timeout(Some(timeout))
            && error.raw_os_error() != Some(EINVAL)
        {
            return Err(error);
        }
        if let Err(error) = self.set_write_timeout(Some(timeout))
            && error.raw_os_error() != Some(EINVAL)
        {
            return Err(error);
        }
        Ok(())
    }
}
