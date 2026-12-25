//! Exact helper terminal arming. An armed helper has not stopped anything.
use crate::vz_stop_evidence::Binding;
use std::io;
use std::io::ErrorKind;
use std::io::Read;

const ACK: &[u8] = b"VZCT2|ARMED\n";

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid VZ stop-control exchange")
}

fn wire(binding: &Binding<'_>) -> io::Result<String> {
    crate::vz_stop_evidence::expected_binding(binding).map_err(|_| invalid())?;
    if binding.pid <= 1 || binding.claim.bytes().all(|byte| byte == b'0') {
        return Err(invalid());
    }
    Ok(format!(
        "VZCT2|ARM|{}|{}|{}|{}|{}|{}|{}|{}\n",
        binding.name,
        binding.generation,
        binding.owner,
        binding.attempt,
        binding.disk,
        binding.claim,
        binding.pid,
        binding.proc_start
    ))
}

fn read_ack(mut source: impl Read) -> io::Result<()> {
    let mut bytes = [0; ACK.len()];
    source.read_exact(&mut bytes)?;
    if bytes != ACK || source.read(&mut [0; 1])? != 0 {
        return Err(invalid());
    }
    Ok(())
}

/// Owns the exact helper control stream. Acquiring it sends no request;
/// arming only prevents new guest bindings and enables terminal observation.
#[cfg(target_os = "macos")]
#[allow(clippy::redundant_pub_crate)] // exact engine transaction only
pub(super) struct Control {
    stream: std::os::unix::net::UnixStream,
    scope: crate::vz_control_scope::ControlScope,
    identity: crate::vz_peer_identity::HelperIdentity,
    wire: String,
    deadline: std::time::Instant,
}

#[cfg(target_os = "macos")]
impl Control {
    pub(super) fn open(
        binding: &Binding<'_>,
        identity: crate::vz_peer_identity::HelperIdentity,
        state_directory: &std::path::Path,
        deadline: std::time::Instant,
    ) -> io::Result<Self> {
        use crate::vz_peer_identity::PeerCheckpoint;
        use micro_rpc::{ByteStreamDialer, UnixSocketDialer};
        let wire = wire(binding)?;
        let path = state_directory.join(binding.name);
        let scope = crate::vz_control_scope::ControlScope::open(&path)?;
        let stream = UnixSocketDialer::new(path.join("ctl").join("stop"))
            .map_err(io::Error::other)?
            .dial(deadline)?;
        stream.set_nonblocking(true)?;
        scope.verify_named()?;
        PeerCheckpoint::observe(&stream, identity)?;
        Ok(Self {
            stream,
            scope,
            identity,
            wire,
            deadline,
        })
    }

    pub(super) const fn scope_identity(&self) -> crate::vz_control_scope::ScopeIdentity {
        self.scope.identity()
    }

    /// One ARM request and ACK; no fallback, redial, or retry.
    pub(super) fn arm(mut self) -> io::Result<crate::vz_control_scope::ControlScope> {
        use crate::vz_peer_identity::PeerCheckpoint;
        use std::io::Write as _;
        use std::net::Shutdown;
        self.scope.verify_named()?;
        PeerCheckpoint::observe(&self.stream, self.identity)?;
        let mut remaining = self.wire.as_bytes();
        while !remaining.is_empty() {
            poll_ready(&self.stream, libc::POLLOUT, self.deadline)?;
            match self.stream.write(remaining) {
                Ok(0) => return Err(invalid()),
                Ok(written) => remaining = &remaining[written..],
                Err(error)
                    if matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        self.stream.shutdown(Shutdown::Write)?;
        let mut reader = DeadlineRead {
            inner: &mut self.stream,
            deadline: self.deadline,
        };
        read_ack(&mut reader)?;
        timeout(self.deadline)?;
        self.scope.verify_named()?;
        Ok(self.scope)
    }
}

#[cfg(target_os = "macos")]
struct DeadlineRead<'a> {
    inner: &'a mut std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
}

#[cfg(target_os = "macos")]
impl Read for DeadlineRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            poll_ready(self.inner, libc::POLLIN, self.deadline)?;
            match self.inner.read(buffer) {
                Err(error)
                    if matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                outcome => return outcome,
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn timeout(deadline: std::time::Instant) -> io::Result<std::time::Duration> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "VZ control deadline expired",
        ));
    }
    Ok(left)
}

#[cfg(target_os = "macos")]
fn poll_ready(
    stream: &std::os::unix::net::UnixStream,
    event: libc::c_short,
    deadline: std::time::Instant,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        let time = timeout(deadline)?;
        let millis =
            libc::c_int::try_from(time.as_millis().saturating_add(1)).unwrap_or(libc::c_int::MAX);
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: event,
            revents: 0,
        };
        // SAFETY: one initialized pollfd lives until poll returns.
        let result = unsafe { libc::poll(&raw mut descriptor, 1, millis) };
        match result {
            0 => {}
            count if count > 0 && descriptor.revents & (event | libc::POLLHUP) != 0 => {
                return Ok(());
            }
            count if count > 0 => return Err(invalid()),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // Invalid test data is exercised explicitly.
mod tests {
    use super::*;

    fn binding() -> Binding<'static> {
        Binding {
            name: "example",
            owner: "local-1",
            generation: "123abc",
            attempt: "11111111111111111111111111111111",
            disk: "22222222222222222222222222222222",
            claim: "33333333333333333333333333333333",
            pid: 4312,
            proc_start: 1_700_000_000_000_000_000,
        }
    }

    #[test]
    fn golden_frame_exactly_binds_the_launch() {
        assert_eq!(
            wire(&binding()).unwrap(),
            concat!(
                "VZCT2|ARM|example|123abc|local-1|11111111111111111111111111111111|",
                "22222222222222222222222222222222|33333333333333333333333333333333|",
                "4312|1700000000000000000\n"
            )
        );
        let original = wire(&binding()).unwrap();
        assert_ne!(
            wire(&Binding {
                pid: 4413,
                ..binding()
            })
            .unwrap(),
            original
        );
        assert_ne!(
            wire(&Binding {
                proc_start: 9,
                ..binding()
            })
            .unwrap(),
            original
        );
        assert!(
            wire(&Binding {
                owner: "local|1",
                ..binding()
            })
            .is_err()
        );
        assert!(
            wire(&Binding {
                claim: "00000000000000000000000000000000",
                ..binding()
            })
            .is_err()
        );
    }

    #[test]
    fn only_exact_ack_followed_by_eof_is_accepted() {
        assert!(read_ack(ACK).is_ok());
        for wrong in [
            &ACK[..ACK.len() - 1],
            &b"VZCT2|ARMED\nx"[..],
            &b"VZCT2|REJECTED\n"[..],
            b"VZCT1|ACCEPTED\n",
            b"",
        ] {
            assert!(read_ack(wrong).is_err());
        }
    }
}
