//! Bounded capture of the native helper's capability response.

use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CAPABILITY_RESPONSE_LIMIT: usize = 16 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)] // engine entry point only
pub(super) enum CaptureFailure {
    Unavailable,
    Deadline,
}

#[allow(clippy::redundant_pub_crate)] // engine entry point only
pub(super) fn capture(
    helper: &std::path::Path,
    budget: Duration,
) -> Result<Vec<u8>, CaptureFailure> {
    let end = Instant::now()
        .checked_add(budget)
        .ok_or(CaptureFailure::Unavailable)?;
    let mut child = Command::new(helper)
        .arg("capabilities")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| CaptureFailure::Unavailable)?;
    let result = read_response(&mut child, end);
    if result.is_err() && matches!(child.try_wait(), Ok(None)) {
        // Child::kill only addresses our own not-yet-reaped child. This is
        // a query helper, never a provider instance or a process group.
        let _ = child.kill();
        let _ = child.try_wait();
    }
    result
}

fn read_response(child: &mut Child, end: Instant) -> Result<Vec<u8>, CaptureFailure> {
    let mut pipe = child.stdout.take().ok_or(CaptureFailure::Unavailable)?;
    let fd = pipe.as_fd().as_raw_fd();
    // SAFETY: fd is borrowed from the uniquely owned capture pipe; neither
    // fcntl call takes ownership of it.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(CaptureFailure::Unavailable);
    }
    // SAFETY: the owned pipe keeps its descriptor open; fcntl borrows it.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(CaptureFailure::Unavailable);
    }
    let mut output = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut eof = false;
    loop {
        let now = Instant::now();
        if now >= end {
            return Err(CaptureFailure::Deadline);
        }
        let status = child.try_wait().map_err(|_| CaptureFailure::Unavailable)?;
        if status.is_some_and(|status| !status.success()) {
            return Err(CaptureFailure::Unavailable);
        }
        if eof && status.is_some() {
            return Ok(output);
        }
        if !eof {
            match pipe.read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(count) if output.len() + count <= CAPABILITY_RESPONSE_LIMIT => {
                    output.extend_from_slice(&buffer[..count]);
                    continue;
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Ok(_) | Err(_) => return Err(CaptureFailure::Unavailable),
            }
        }
        std::thread::sleep(end.saturating_duration_since(now).min(POLL_INTERVAL));
    }
}
