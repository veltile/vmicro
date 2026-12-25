//! VZ helper observation on the same connected stream as a runner FLUSH.
//! The caller holds and validates the committed lifecycle binding.
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)] // binary-internal VZ identity
pub(super) struct HelperIdentity {
    pid: libc::pid_t,
    birth: u64,
    euid: libc::uid_t,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerCredentials {
    pid: libc::pid_t,
    euid: libc::uid_t,
}

fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

impl HelperIdentity {
    /// A binding read from an already-validated VZ instance is expected here;
    /// this does not authenticate a raw user-provided PID or record.
    pub(super) fn from_committed_snapshot(pid: u32, birth: u64) -> io::Result<Self> {
        let pid = libc::pid_t::try_from(pid).map_err(|_| denied("invalid VZ helper PID"))?;
        let self_pid = unsafe { libc::getpid() };
        if pid <= 1 || pid == self_pid || birth == 0 {
            return Err(denied("invalid or unbound VZ helper identity"));
        }
        Ok(Self {
            pid,
            birth,
            euid: unsafe { libc::geteuid() },
        })
    }
}

/// The kernel observations are tied to the same already-connected stream.
/// They are snapshots, not process handles, an executable attestation, a
/// promise the peer stays alive, or protection against same-UID FD transfer.
#[allow(clippy::redundant_pub_crate)] // binary-internal VZ identity
pub(super) struct PeerCheckpoint<'a> {
    stream: &'a UnixStream,
    expected: HelperIdentity,
}

impl<'a> PeerCheckpoint<'a> {
    pub(super) fn observe(stream: &'a UnixStream, expected: HelperIdentity) -> io::Result<Self> {
        let held = Self { stream, expected };
        held.require_current()?;
        Ok(held)
    }

    // The future FLUSH exchange must use this borrowed stream and require the
    // checkpoint again after its private ACK, before forming any eligibility.
    const fn stream(&self) -> &'a UnixStream {
        self.stream
    }

    fn require_current(&self) -> io::Result<()> {
        if unsafe { libc::geteuid() } != self.expected.euid {
            return Err(denied("runner effective UID changed"));
        }
        verify_with(self.expected, read_live_process, || {
            kernel_peer(self.stream())
        })
    }
}

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)] // binary-internal VZ identity
pub(super) enum PeerFlushError {
    Deadline,
    Before(io::Error),
    Exchange(micro_rpc::FlushRootError),
    After(io::Error),
}

impl std::fmt::Display for PeerFlushError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deadline => output.write_str("VZ flush deadline elapsed"),
            Self::Before(error) => write!(output, "VZ peer before flush: {error}"),
            Self::Exchange(error) => write!(output, "VZ flush exchange: {error}"),
            Self::After(error) => write!(output, "VZ peer after flush: {error}"),
        }
    }
}

impl PeerCheckpoint<'_> {
    /// The caller keeps the separately validated runtime and its lifecycle
    /// guard current. Neither this observation nor an ACK authorizes STOP.
    pub(super) fn flush_exact(
        stream: &mut UnixStream,
        expected: HelperIdentity,
        deadline: Instant,
    ) -> Result<(), PeerFlushError> {
        flush_exact_with(stream, expected, deadline, |borrowed, identity| {
            PeerCheckpoint::observe(borrowed, identity).map(|_| ())
        })
    }
}

fn flush_exact_with(
    stream: &mut UnixStream,
    expected: HelperIdentity,
    deadline: Instant,
    mut checkpoint: impl FnMut(&UnixStream, HelperIdentity) -> io::Result<()>,
) -> Result<(), PeerFlushError> {
    let require_remaining = || {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(PeerFlushError::Deadline)
        }
    };
    require_remaining()?;
    checkpoint(stream, expected).map_err(PeerFlushError::Before)?;
    require_remaining()?;
    // This same exclusive borrow enters the wire exchange. Neither the
    // observer nor the protocol implementation has a dialer to swap it.
    micro_rpc::flush_root_on_stream(stream, deadline).map_err(PeerFlushError::Exchange)?;
    require_remaining()?;
    checkpoint(stream, expected).map_err(PeerFlushError::After)?;
    require_remaining()
}

fn verify_with(
    expected: HelperIdentity,
    mut inspect: impl FnMut(libc::pid_t) -> io::Result<HelperIdentity>,
    peer: impl FnOnce() -> io::Result<PeerCredentials>,
) -> io::Result<()> {
    if inspect(expected.pid)? != expected {
        return Err(denied("VZ helper identity differs from committed record"));
    }
    let credential = peer()?;
    if credential.pid != expected.pid || credential.euid != expected.euid {
        return Err(denied("Unix peer does not match the VZ helper"));
    }
    if inspect(expected.pid)? != expected {
        return Err(denied("VZ helper identity changed during peer observation"));
    }
    Ok(())
}

fn read_live_process(pid: libc::pid_t) -> io::Result<HelperIdentity> {
    let mut buffer = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    // The BSD info struct is a fixed, small FFI buffer; its size fits c_int.
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            buffer.as_mut_ptr().cast(),
            size,
        )
    };
    if got != size {
        return Err(denied("cannot read complete VZ helper process identity"));
    }
    let info = unsafe { buffer.assume_init() };
    let birth = info
        .pbi_start_tvsec
        .checked_mul(1_000_000_000)
        .and_then(|seconds| {
            info.pbi_start_tvusec
                .checked_mul(1000)
                .and_then(|value| seconds.checked_add(value))
        })
        .filter(|value| *value != 0 && info.pbi_start_tvusec < 1_000_000)
        .ok_or_else(|| denied("VZ helper process start is unknown"))?;
    // Process ids are positive, so the widening cast never loses the sign.
    #[allow(clippy::cast_sign_loss)]
    if info.pbi_pid != pid as u32 || info.pbi_status == 0 || info.pbi_status == libc::SZOMB {
        return Err(denied("cannot confirm the named VZ helper is live"));
    }
    Ok(HelperIdentity {
        pid,
        birth,
        euid: info.pbi_uid,
    })
}

fn kernel_peer(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let pid = local_peer_pid(stream)?;
    let mut peer_uid = 0;
    let mut peer_group = 0;
    // SAFETY: both out-parameters live and are writable for their u32 length.
    if unsafe {
        libc::getpeereid(
            stream.as_raw_fd(),
            std::ptr::from_mut(&mut peer_uid),
            std::ptr::from_mut(&mut peer_group),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if local_peer_pid(stream)? != pid {
        return Err(denied("Unix peer changed during credential observation"));
    }
    Ok(PeerCredentials {
        pid,
        euid: peer_uid,
    })
}

fn local_peer_pid(stream: &UnixStream) -> io::Result<libc::pid_t> {
    let mut pid: libc::pid_t = 0;
    // A pid_t's fixed size (4) always fits socklen_t.
    #[allow(clippy::cast_possible_truncation)]
    let expected_len = size_of::<libc::pid_t>() as libc::socklen_t;
    let mut len = expected_len;
    // SAFETY: `pid` is writable for exactly `len` bytes and `len` is
    // initialized to that size before the call.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            std::ptr::from_mut(&mut pid).cast(),
            std::ptr::from_mut(&mut len),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != expected_len || pid <= 1 {
        return Err(denied("kernel Unix peer PID is not available"));
    }
    Ok(pid)
}

/// Darwin registers the filter while the process is live and bound to its
/// birth token. The resulting event belongs to that registered process,
/// not a fresh lookup of the numeric PID after shutdown.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)] // binary-internal VZ identity
pub(super) struct ExitWatch {
    queue: OwnedFd,
    helper: HelperIdentity,
}

impl ExitWatch {
    pub(super) fn register(helper: HelperIdentity) -> io::Result<Self> {
        // SAFETY: kqueue takes no pointers and returns a fresh descriptor.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful kqueue transfers this descriptor to the caller.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the held descriptor is valid and no pointer is involved.
        if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let watch = Self { queue, helper };
        watch.require_live()?;
        let change = libc::kevent {
            ident: usize::try_from(helper.pid).map_err(|_| denied("invalid helper PID"))?,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: one valid change is borrowed, and there is no output
        // array or timeout because this call only installs the filter.
        if unsafe {
            libc::kevent(
                watch.queue.as_raw_fd(),
                &raw const change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        watch.require_live()?;
        Ok(watch)
    }

    pub(super) fn require_live(&self) -> io::Result<()> {
        if read_live_process(self.helper.pid)? != self.helper {
            return Err(denied(
                "VZ helper changed after registering death observation",
            ));
        }
        Ok(())
    }

    pub(super) fn confirm_exit(self, deadline: Instant) -> io::Result<()> {
        let pid = usize::try_from(self.helper.pid).map_err(|_| denied("invalid helper PID"))?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let timeout = libc::timespec {
                tv_sec: remaining
                    .as_secs()
                    .try_into()
                    .map_err(|_| denied("excessive wait"))?,
                tv_nsec: remaining.subsec_nanos().into(),
            };
            let mut event = MaybeUninit::<libc::kevent>::uninit();
            // SAFETY: the kernel can write one event to this buffer, and
            // both the buffer and wait limit live for the call.
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    event.as_mut_ptr(),
                    1,
                    &raw const timeout,
                )
            };
            if count == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if let Some(error) = (count < 0).then(io::Error::last_os_error) {
                match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(error),
                }
            }
            // SAFETY: one event was written into the given buffer.
            let event = unsafe { event.assume_init() };
            if event.ident != pid
                || event.filter != libc::EVFILT_PROC
                || event.flags & libc::EV_ERROR != 0
                || event.fflags & libc::NOTE_EXIT == 0
                || Instant::now() >= deadline
            {
                return Err(denied("VZ helper exit event was not confirmed"));
            }
            return Ok(());
        }
    }
}

#[cfg(test)]
#[path = "vz_peer_identity/tests.rs"]
mod tests;
