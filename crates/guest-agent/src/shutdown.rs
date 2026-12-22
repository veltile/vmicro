//! Opt-in, host-only graceful poweroff for a Linux Firecracker guest.
//!
//! Correlation IDs do not authorize a caller. Only the socket produced by
//! the host-CID checked AF_VSOCK accept path reaches this request handler.
//! The guest never reports terminal state; the owning host must observe it.

use std::io;

#[cfg(any(target_os = "linux", test))]
use crate::{Agent, Rejection, Response, StreamEnd, serve_stream_with};
#[cfg(any(target_os = "linux", test))]
use micro_rpc::{
    OP_FEATURE_SHUTDOWN, OP_PING, OP_SHUTDOWN, PROTOCOL_VERSION, ShutdownPhase, ShutdownRequest,
};
#[cfg(any(target_os = "linux", test))]
use std::io::{Read, Write};
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

/// Decode the exact 32-hex nonzero boot attempt passed to Linux PID 1.
pub fn parse_boot_attempt(value: &str) -> io::Result<[u8; 16]> {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "shutdown attempt must be a nonzero 32-digit hexadecimal value",
        )
    };
    let bytes = value.as_bytes();
    if bytes.len() != 32 {
        return Err(invalid());
    }
    let mut attempt = [0; 16];
    for (destination, pair) in attempt.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let high = hex(pair[0]).ok_or_else(invalid)?;
        let low = hex(pair[1]).ok_or_else(invalid)?;
        *destination = high * 16 + low;
    }
    if attempt == [0; 16] {
        return Err(invalid());
    }
    Ok(attempt)
}

/// Process-wide one-shot shutdown state for the single Firecracker listener.
#[derive(Debug)]
#[cfg(any(target_os = "linux", test))]
pub struct GuestShutdown {
    attempt: [u8; 16],
    committed: bool,
}

#[cfg(target_os = "linux")]
impl GuestShutdown {
    /// Start a shutdown controller only for the guest's opt-in Linux init.
    pub fn for_pid1(attempt: [u8; 16]) -> io::Result<Self> {
        if !crate::pid1::is_pid1() || attempt == [0; 16] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "guest shutdown requires opted-in Linux PID 1",
            ));
        }
        Ok(Self {
            attempt,
            committed: false,
        })
    }

    /// Serve this exact kernel-verified host socket. At most one valid COMMIT
    /// can reach the poweroff boundary. A lost ACCEPTED leaves the guest
    /// fenced; it does not cause poweroff or allow a second COMMIT.
    pub fn serve_host_connection(
        &mut self,
        agent: &Agent,
        connection: crate::vsock::HostConnection,
    ) {
        use crate::pid1;

        if self.committed || !agent.workspace_flush {
            pid1::park();
        }

        let mut writer = connection.into_stream();
        let timeout = Some(Duration::from_secs(30));
        let reader = writer
            .set_read_timeout(timeout)
            .and_then(|()| writer.set_write_timeout(timeout))
            .and_then(|()| writer.try_clone());
        let mut reader = match reader {
            Ok(reader) => reader,
            Err(error) => {
                pid1::log_start_failure(format_args!(
                    "vmagent: cannot arm the host vsock control stream: {error}"
                ));
                return;
            }
        };
        let result = serve_shutdown_stream(agent, self, &mut reader, &mut writer, || {
            wait_until_quiescent().and_then(|()| agent.flush_filesystems())
        });

        if result == StreamEnd::ShutdownAcknowledged {
            // SAFETY: this API is reachable only from opted-in Linux PID 1
            // after a matching COMMIT and its successfully written reply.
            // This is the fixed kernel poweroff operation, not a host signal
            // or a shell command. Return means the guest is not stopped.
            let result = unsafe { libc::reboot(libc::RB_POWER_OFF) };
            pid1::log_line(format_args!(
                "vmagent: guest poweroff returned ({result}): {}",
                io::Error::last_os_error()
            ));
        }
        if self.committed {
            pid1::log_line(format_args!(
                "vmagent: committed shutdown did not stop PID 1; control stays fenced"
            ));
            pid1::park();
        }
        if result == StreamEnd::Failed {
            pid1::log_start_failure(format_args!(
                "vmagent: host vsock control stream failed before commit"
            ));
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn serve_shutdown_stream(
    agent: &Agent,
    shutdown: &mut GuestShutdown,
    reader: &mut impl Read,
    writer: &mut impl Write,
    mut quiesce_and_flush: impl FnMut() -> io::Result<()>,
) -> StreamEnd {
    let mut negotiated = false;
    let mut prepared = None;
    serve_stream_with(reader, writer, |payload| {
        if shutdown.committed {
            return Err(Rejection::Fatal("guest shutdown already committed".into()));
        }
        if let Some((expected, deadline)) = prepared {
            if Instant::now() >= deadline {
                return Err(Rejection::Fatal("shutdown COMMIT deadline exceeded".into()));
            }
            // No other operation, including EXEC/COPY_IN, may run while
            // prepared. Closing a connection before COMMIT is nonterminal.
            let request = ShutdownRequest::decode(payload, ShutdownPhase::Commit)
                .map_err(|_| Rejection::Fatal("expected shutdown COMMIT on this stream".into()))?;
            if request != expected {
                return Err(Rejection::Fatal(
                    "shutdown COMMIT does not match PREPARE".into(),
                ));
            }
            shutdown.committed = true;
            return Ok(Response::CommitShutdown(
                request.encode(ShutdownPhase::Accepted).to_vec(),
            ));
        }
        if payload.first() == Some(&OP_SHUTDOWN) {
            if !negotiated {
                return Err(Rejection::Fatal(
                    "shutdown requires same-stream capability negotiation".into(),
                ));
            }
            let request = ShutdownRequest::decode(payload, ShutdownPhase::Prepare)
                .map_err(|_| Rejection::Fatal("malformed shutdown PREPARE".into()))?;
            if request.attempt() != shutdown.attempt {
                return Err(Rejection::Fatal(
                    "shutdown boot attempt does not match".into(),
                ));
            }
            // All control requests on this listener are serialized. There
            // are no forwards or other serving modes to admit concurrent
            // mutations. Also verify no detached guest userspace can write.
            quiesce_and_flush().map_err(|error| {
                Rejection::Fatal(format!("shutdown preparation failed: {error}"))
            })?;
            prepared = Some((request, Instant::now() + Duration::from_secs(30)));
            return Ok(Response::Continue(
                request.encode(ShutdownPhase::Prepared).to_vec(),
            ));
        }
        let mut reply = agent.handle(payload)?;
        if payload == [OP_PING, PROTOCOL_VERSION] {
            // Agent::handle validates the versioned PING shape and reply.
            reply[1] |= OP_FEATURE_SHUTDOWN;
            negotiated = true;
        }
        Ok(Response::Continue(reply))
    })
}

#[cfg(target_os = "linux")]
fn wait_until_quiescent() -> io::Result<()> {
    use std::fs::{File, read_dir, read_to_string};
    use std::os::fd::AsRawFd as _;

    let proc = File::open("/proc")?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: proc owns the valid fd; stat points at a writable statfs.
    if unsafe { libc::fstatfs(proc.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // linux/magic.h's PROC_SUPER_MAGIC; f_type's signedness is target-specific.
    // SAFETY: fstatfs returned success and initialized the structure.
    if unsafe { stat.assume_init() }.f_type != 0x9fa0 {
        return Err(io::Error::other(
            "guest process state is not a mounted procfs",
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut busy = false;
        for entry in read_dir("/proc")? {
            let entry = entry?;
            let filename = entry.file_name();
            let Some(pid) = filename
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == 1 {
                continue;
            }
            let status = match read_to_string(entry.path().join("status")) {
                Ok(status) => status,
                // A PID that disappears during enumeration invalidates
                // this observation; start a fresh scan under the deadline.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    busy = true;
                    break;
                }
                Err(error) => return Err(error),
            };
            if !kernel_thread(&status)? {
                busy = true;
                break;
            }
        }
        if !busy {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "guest still has active or changing userspace processes",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(any(target_os = "linux", test))]
fn kernel_thread(status: &str) -> io::Result<bool> {
    let marker = status
        .lines()
        .find_map(|line| line.strip_prefix("Kthread:"));
    match marker.map(str::trim) {
        Some("1") => Ok(true),
        Some("0") => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot classify guest process",
        )),
    }
}

#[cfg(test)]
mod tests;
