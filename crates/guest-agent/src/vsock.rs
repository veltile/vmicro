//! `AF_VSOCK` transport, in both directions.
//!
//! The dial half ([`connect_host`]/[`connect`]) is the VZ runtime
//! transport: the guest agent dials the HOST side of the guest's
//! virtio-socket device and serves the same framed protocol as the console
//! mode. The macOS helper (`helpers/vz-micro`, see `docs/vz-helper.md`)
//! registers a listener on the guest vsock control port and bridges each
//! accepted connection to an `AF_UNIX` socket on the host, so the dial is
//! the guest half of that bridge: `socket(AF_VSOCK)` + connect to CID 2
//! (`VMADDR_CID_HOST`), then `serve_stream` over the connected fd.
//!
//! The listen half ([`listen_host`]/[`Listener`]) is the Firecracker
//! runtime transport, the other way round: the HOST initiates the
//! connection (it connects to the vsock UDS the VMM exposes and sends the
//! vsock CONNECT packet for the guest CID:port), so the guest must
//! LISTEN. `listen_host` binds `VMADDR_CID_ANY` on the control port,
//! every accepted fd is close-on-exec, and the accepted connections are
//! served by the same request loop as every other mode, one connection at
//! a time ([`serve_connections`]).
//!
//! The dial is bounded-retry: the helper arms its vsock listener only
//! after `VZVirtualMachine.start`, so a guest that dials earlier is
//! refused and MUST retry (`RETRY_INTERVAL` / `CONNECT_BUDGET`). Giving up
//! is never fatal for the agent — the binary logs to stderr and falls back
//! to console stdio serving, because as PID 1 the agent must never exit on
//! a dial failure. The listen half applies the same policy to bind and
//! listen failures: the caller falls back to console serving, never to an
//! exit.
//!
//! Only the syscall layer is linux-gated (`target_os = "linux"`); the
//! endpoint/port validation and the `sockaddr_vm` layout reproduction are
//! compiled and unit-tested on every unix host. No other platform dials
//! `AF_VSOCK` at runtime (`SUPPORTED` is false there).

use crate::{Agent, pid1, serve_stream};
use std::io;
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// The default control port: the VZ helper bridge registers its listener
/// on guest vsock port 1024 (the spawn spec's `vsock_port_id` default).
pub const DEFAULT_PORT: u32 = 1024;
/// The host CID from the guest's perspective (`VMADDR_CID_HOST` in
/// `linux/vm_sockets.h`): Virtualization.framework routes guest dials to
/// CID 2 regardless of the guest's own CID.
pub const VMADDR_CID_HOST: u32 = 2;
/// The wildcard CID (`VMADDR_CID_ANY` in `linux/vm_sockets.h`).
///
/// A listen address that accepts host dials addressed to whichever CID the
/// guest was allocated (the Firecracker runtime allocates the guest CID per
/// attempt, so a listener must not pin one).
pub const VMADDR_CID_ANY: u32 = 0xffff_ffff;
/// Linux `AF_VSOCK` (40). Reproduced as a plain constant (instead of
/// `libc::AF_VSOCK`) so the sockaddr construction is testable on every
/// host; a linux-only test pins it to `libc::AF_VSOCK`.
pub const AF_VSOCK: u16 = 40;

/// Interval between connect attempts.
///
/// The helper documents that a guest dial racing its listener setup is
/// refused and must be retried; 250ms makes the post-boot race invisible
/// without spinning the guest CPU.
pub const RETRY_INTERVAL: Duration = Duration::from_millis(250);
/// Total connect budget (~120 attempts at [`RETRY_INTERVAL`]).
///
/// The helper arms the listener right after `VZVirtualMachine.start`, so
/// 30s is generous even under slow boot; exhaustion falls back to console
/// serving in the binary, never to an exit.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(30);

/// Whether this build can dial `AF_VSOCK` at all: the syscall layer is
/// linux-only, and the binary rejects `--vsock` with a usage error on any
/// other host before a dial is ever attempted.
pub const SUPPORTED: bool = cfg!(target_os = "linux");

/// Parse and validate a `--vsock [port]` CLI value: a decimal u32 that is
/// not 0 (port 0 is not a valid client target). The `Err` text is a usage
/// message.
///
/// # Errors
///
/// Returns the usage text when the value is not a decimal u32 or is 0.
pub fn parse_port(value: &str) -> Result<u32, String> {
    let port: u32 = value
        .parse()
        .map_err(|_| format!("port {value:?} is not a decimal u32"))?;
    if port == 0 {
        return Err("port 0 is not a valid client target".into());
    }
    Ok(port)
}

/// Parse the optional `[port]` value of `--vsock [port]` /
/// `--vsock-listen [port]` from the token that follows the flag.
///
/// A following non-flag argument is the port ([`parse_port`]) and comes
/// back as `Ok(Some(port))`: the caller consumes the token. A
/// dash-prefixed argument is another flag, and the end of argv has
/// nothing to follow: both keep [`DEFAULT_PORT`] in force and come back
/// as `Ok(None)` — the caller consumes nothing, so a flag stays in argv
/// for the main loop. This is the exact rule the binary applies to both
/// options, factored out so it is unit-testable on every host.
///
/// The flag branch is the fail-closed load-bearing half: the caller must
/// classify the next token BEFORE consuming it, so `--vsock-listen
/// --stdio` reaches the `--stdio` conflict refusal on every platform
/// instead of silently serving (r31 Astra lane finding: the caller used
/// to consume the token first and answered the conflict refusal never —
/// the agent bound the port and served forever on linux, where macOS's
/// earlier `SUPPORTED` refusal does not mask it).
///
/// # Errors
///
/// Returns the [`parse_port`] usage text when the following argument is
/// consumed as the port but is not a valid one.
pub fn parse_optional_port(value: Option<&std::ffi::OsStr>) -> Result<Option<u32>, String> {
    match value {
        Some(value) if !value.to_string_lossy().starts_with('-') => {
            parse_port(&value.to_string_lossy()).map(Some)
        }
        _ => Ok(None),
    }
}

/// Validate an already-parsed port for [`connect`].
fn validate_port(port: u32) -> io::Result<()> {
    if port == 0 {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vsock port 0 is not a valid client target",
        ))
    } else {
        Ok(())
    }
}

/// Validate an already-parsed port for [`listen_host`]: port 0 would bind
/// an ephemeral port the host cannot discover — it must dial a known
/// port.
fn validate_listen_port(port: u32) -> io::Result<()> {
    if port == 0 {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vsock listen port 0 is not usable",
        ))
    } else {
        Ok(())
    }
}

/// The Linux `struct sockaddr_vm` UAPI layout
/// (`include/uapi/linux/vm_sockets.h`).
///
/// Family, a reserved u16 that must be zero, then port and cid as
/// native-endian (host byte order, unlike `sockaddr_in`) u32, and four
/// trailing zero bytes — 16 bytes total. Reproduced here rather than taken
/// from `libc::sockaddr_vm` so the construction is compiled and
/// unit-tested on every host; the linux syscall layer copies it
/// field-by-field into the libc type.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockAddrVm {
    /// Address family, set to [`AF_VSOCK`].
    pub svm_family: u16,
    /// Reserved ABI field, which must be zero.
    pub svm_reserved1: u16,
    /// Destination vsock port in host byte order.
    pub svm_port: u32,
    /// Destination context identifier in host byte order.
    pub svm_cid: u32,
    /// Reserved trailing bytes, all zero.
    pub svm_zero: [u8; 4],
}

/// Build the connect address for `cid:port`.
#[must_use]
pub const fn sockaddr_vm(cid: u32, port: u32) -> SockAddrVm {
    SockAddrVm {
        svm_family: AF_VSOCK,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_zero: [0; 4],
    }
}

/// Dial the VZ helper bridge: the host CID on the control port.
///
/// # Errors
///
/// Returns the [`connect`] error after the retry budget is exhausted (or
/// the port validation error before any dial).
pub fn connect_host(port: u32) -> io::Result<UnixStream> {
    connect(VMADDR_CID_HOST, port)
}

/// Dial `cid:port`, retrying every [`RETRY_INTERVAL`] for up to
/// [`CONNECT_BUDGET`] (each attempt capped at `ATTEMPT_TIMEOUT`).
///
/// On exhaustion the first attempt's failure is logged here and the last
/// attempt's error is returned wrapped with the dial coordinates; the
/// caller decides the fallback (the binary serves the console instead of
/// exiting).
///
/// # Errors
///
/// Returns the port-validation error before any dial, or the last dial
/// attempt's error wrapped with the dial coordinates after the retry
/// budget is exhausted.
///
/// # Panics
///
/// Only on an impossible state: the deadline check always follows at
/// least one failed attempt (the `Ok` arm returned instead), so the
/// recorded `last` error is always present — the `expect` marks that
/// invariant.
pub fn connect(cid: u32, port: u32) -> io::Result<UnixStream> {
    validate_port(port)?;
    let deadline = std::time::Instant::now() + CONNECT_BUDGET;
    let mut logged_first = false;
    // Assigned by every iteration before the deadline check reads it.
    let mut last: Option<io::Error>;
    loop {
        match connect_once(cid, port) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if !logged_first {
                    logged_first = true;
                    // The dial-retry notice is on the PID-1 startup path
                    // (before the first successful connect), so it must
                    // not depend on a working stderr.
                    pid1::log_start_failure(format_args!(
                        "vmagent: vsock CID {cid} port {port} not answering yet ({error}); \
                         retrying every {RETRY_INTERVAL:?} for up to {CONNECT_BUDGET:?}"
                    ));
                }
                last = Some(error);
            }
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            // At least one attempt always precedes this check (the `Ok` arm
            // returned instead), so `last` is always set here; the expect
            // is the deliberate fail-closed marker for that invariant.
            #[allow(clippy::expect_used)]
            let last = last.expect("at least one connect attempt was made");
            return Err(io::Error::new(
                last.kind(),
                format!(
                    "vsock connect to CID {cid} port {port} still failing after {CONNECT_BUDGET:?}: {last}"
                ),
            ));
        }
        std::thread::sleep(RETRY_INTERVAL.min(deadline - now));
    }
}

/// Open the socket of one dial attempt: a non-blocking `AF_VSOCK` stream
/// socket with close-on-exec set — guest EXEC children must never inherit
/// the control fd (an inherited fd would keep the bridge connection alive
/// after the agent's side closed it), and a wedged dial is bounded by the
/// poll in [`finish_attempt`] instead of hanging PID 1 forever. On any
/// failure the socket is closed and the OS error returned.
///
/// # Errors
///
/// Returns the OS error when `socket` or a descriptor-flag call fails.
#[cfg(target_os = "linux")]
fn open_attempt_socket() -> io::Result<FdGuard> {
    // SAFETY: `socket` takes no pointers and yields a fresh descriptor the
    // guard owns until it is closed or handed to `UnixStream`.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = FdGuard(fd);
    unsafe {
        // Close-on-exec: guest EXEC children must never inherit the
        // control fd (an inherited fd would keep the bridge connection
        // alive after the agent's side closed it).
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        // Non-blocking connect so a wedged dial is bounded by the poll in
        // finish_attempt instead of hanging PID 1 forever.
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(guard)
}

/// Complete one non-blocking dial on an [`open_attempt_socket`] fd:
/// connect to `cid:port`, wait for writability within the attempt cap,
/// then fetch the real result via `SO_ERROR` (a refused dial arrives as
/// `POLLERR` with `ECONNREFUSED`; an established one as `POLLOUT` with
/// `SO_ERROR` == 0), and restore blocking I/O for the serve loop
/// (`CLOEXEC` is unaffected by `F_SETFL`).
///
/// # Errors
///
/// Returns the OS error of the connect or its result fetch, and a
/// [`io::ErrorKind::TimedOut`] error when the attempt cap expires before
/// the socket is writable.
#[cfg(target_os = "linux")]
fn finish_attempt(fd: libc::c_int, cid: u32, port: u32) -> io::Result<()> {
    /// Per-attempt cap for the non-blocking connect: a wedged dial cannot
    /// outlive the overall budget (`AF_VSOCK` normally refuses instantly).
    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

    use std::ptr;

    let addr = sockaddr_vm(cid, port);
    // The `sockaddr_vm` UAPI layout is a fixed 16-byte struct, far below
    // `socklen_t::MAX`: the announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let addr_len = size_of_val(&addr) as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_vm` and `addr_len` its size for
    // the duration of the connect call.
    let rc = unsafe { libc::connect(fd, ptr::addr_of!(addr).cast::<libc::sockaddr>(), addr_len) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            // ECONNREFUSED before the helper arms its listener is the
            // expected pre-listener race; the retry loop handles it.
            return Err(error);
        }
    }
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // The attempt cap is the one-second `ATTEMPT_TIMEOUT` constant: its
    // milliseconds are far below `i32::MAX`, so the poll timeout cast is
    // exact.
    #[allow(clippy::cast_possible_truncation)]
    let timeout_ms = ATTEMPT_TIMEOUT.as_millis() as libc::c_int;
    // SAFETY: `poll_fd` is a local whose raw pointer is valid for the
    // duration of the poll call.
    let ready = unsafe { libc::poll(ptr::addr_of_mut!(poll_fd), 1, timeout_ms) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if ready == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "connect attempt timed out",
        ));
    }
    let mut so_error: libc::c_int = 0;
    // `size_of::<libc::c_int>()` is the fixed 4-byte C `int` size, far
    // below `socklen_t::MAX`: the announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `so_error` and `length` are locals whose raw pointers are
    // valid for the duration of the getsockopt call.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            ptr::addr_of_mut!(so_error).cast(),
            ptr::addr_of_mut!(length),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if so_error != 0 {
        return Err(io::Error::from_raw_os_error(so_error));
    }
    unsafe {
        // Back to blocking I/O for the serve loop (serve_stream reads
        // until a full frame or EOF); CLOEXEC is unaffected by F_SETFL.
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One dial attempt ([`open_attempt_socket`] + [`finish_attempt`]): hand
/// the connected fd to `UnixStream`, whose close-on-exec and blocking
/// flags the attempt already set.
#[cfg(target_os = "linux")]
fn connect_once(cid: u32, port: u32) -> io::Result<UnixStream> {
    use std::os::unix::io::FromRawFd;

    let mut guard = open_attempt_socket()?;
    finish_attempt(guard.0, cid, port)?;
    let fd = guard.take();
    // SAFETY: `fd` is an open, connected socket just released by the
    // guard; `UnixStream` takes ownership and closes it on drop. The fd
    // family is irrelevant to reading and writing, which is all
    // `serve_stream` does with it.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

/// Owns a raw socket fd across every early-error path of
/// [`connect_once`]; `take` releases it to `UnixStream::from_raw_fd` on
/// success.
#[cfg(target_os = "linux")]
struct FdGuard(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

#[cfg(target_os = "linux")]
impl FdGuard {
    const fn take(&mut self) -> libc::c_int {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

/// Non-linux hosts never dial `AF_VSOCK`: `SUPPORTED` is false and the
/// binary refuses `--vsock` up front; this stub keeps the module
/// compilable (and its validation unit-tested) everywhere.
#[cfg(not(target_os = "linux"))]
fn connect_once(_cid: u32, _port: u32) -> io::Result<UnixStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK is only implemented for linux guests",
    ))
}

/// A bound, listening `AF_VSOCK` socket.
///
/// `accept` yields one connected stream per host-initiated connection.
/// Only linux can construct one ([`listen_host`]); the type exists on
/// every host so the listen API compiles (and its fallbacks are
/// unit-tested) everywhere, exactly like the dial API over std's
/// `UnixStream`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Listener {
    /// The listening socket fd, owned like every std stream.
    fd: UnixStream,
}

/// Non-linux stand-in so the listen API compiles everywhere; no
/// constructor exists off linux ([`listen_host`] always answers
/// `Unsupported`).
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct Listener;

impl Listener {
    /// Accept the next host-initiated connection. The accepted fd is
    /// close-on-exec (`accept4(SOCK_CLOEXEC)`): a guest EXEC child must
    /// never inherit a control connection — the same guarantee the dial
    /// mode gives its dialed fd (`F_SETFD FD_CLOEXEC`). Blocks until the
    /// host dials.
    ///
    /// # Errors
    ///
    /// Returns the OS error of a failed `accept4` call; the caller logs
    /// it and keeps accepting (a transport problem never ends the agent).
    #[cfg(target_os = "linux")]
    pub fn accept(&self) -> io::Result<UnixStream> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::ptr;

        let fd = unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is an open, connected socket just returned by
        // accept4; `UnixStream` takes ownership and closes it on drop. The
        // fd family is irrelevant to reading and writing, which is all
        // `serve_stream` does with it.
        Ok(unsafe { UnixStream::from_raw_fd(fd) })
    }

    /// Non-linux stub: the binary refuses `--vsock-listen` up front, so
    /// no `Listener` ever exists to accept from.
    ///
    /// # Errors
    ///
    /// Always returns `io::ErrorKind::Unsupported`.
    #[cfg(not(target_os = "linux"))]
    pub fn accept(&self) -> io::Result<UnixStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_VSOCK is only implemented for linux guests",
        ))
    }
}

/// Bind the guest vsock control port for host-initiated connections.
///
/// This is the guest half of the Firecracker transport, whose HOST side
/// dials the guest. Binds [`VMADDR_CID_ANY`] so a dial matches whichever
/// guest CID was allocated, with a small backlog (the mode serves one
/// connection at a time; a few pending dials ride out a request burst).
/// The listening socket is created close-on-exec and every accepted
/// connection inherits the discipline (`accept4(SOCK_CLOEXEC)`): a guest
/// EXEC child must never inherit a control fd — the dial mode closes
/// inherited fds for the same reason.
///
/// # Errors
///
/// Returns the port-validation error before any syscall, or the OS error
/// of a failed `socket`, `bind`, or `listen` call; the caller falls back
/// to console serving, never to an exit.
#[cfg(target_os = "linux")]
pub fn listen_host(port: u32) -> io::Result<Listener> {
    use std::os::fd::FromRawFd;
    use std::ptr;

    validate_listen_port(port)?;
    // SAFETY: `socket` takes no pointers and yields a fresh descriptor the
    // guard owns until it is closed or handed to `Listener`.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut guard = FdGuard(fd);
    let addr = sockaddr_vm(VMADDR_CID_ANY, port);
    // The `sockaddr_vm` UAPI layout is a fixed 16-byte struct, far below
    // `socklen_t::MAX`: the announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let addr_len = size_of_val(&addr) as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_vm` and `addr_len` its size for
    // the duration of the bind call.
    let rc = unsafe { libc::bind(fd, ptr::addr_of!(addr).cast::<libc::sockaddr>(), addr_len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `listen` takes only the descriptor the guard owns.
    if unsafe { libc::listen(fd, 8) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = guard.take();
    // SAFETY: `fd` is an open, bound and listening socket just released
    // by the guard; `UnixStream` takes ownership and closes it on drop
    // (the fd family is irrelevant to accepting, which is all `Listener`
    // does with it).
    Ok(Listener {
        fd: unsafe { UnixStream::from_raw_fd(fd) },
    })
}

/// Non-linux hosts never listen on `AF_VSOCK`: `SUPPORTED` is false and
/// the binary refuses `--vsock-listen` up front.
///
/// This stub keeps the module compilable (and its validation unit-tested)
/// everywhere, exactly like the dial stub. The port-0 refusal mirrors the
/// linux body so the validation is observable on every host.
///
/// # Errors
///
/// Always returns `io::ErrorKind::Unsupported`, after the port-0
/// validation refusal.
#[cfg(not(target_os = "linux"))]
pub fn listen_host(port: u32) -> io::Result<Listener> {
    validate_listen_port(port)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK is only implemented for linux guests",
    ))
}

/// The accept loop of the listen mode: serve each connection pair in
/// order with the shared request loop ([`serve_stream`]), one connection
/// at a time, until the connection source ends.
///
/// The real listener never ends (each `accept` blocks until the host dials
/// again), so the loop is factored over a plain iterator of `(reader,
/// writer)` halves to be drivable — and unit-tested — on every host with
/// an in-memory connection sequence (the same harness as the
/// `serve_stream` tests). A connection that ends with a non-zero serve
/// code is logged to stderr and does NOT end the loop: the next connection
/// is a fresh frame boundary, so a broken stream cannot desynchronize a
/// later peer, and as PID 1 the agent must never exit on a connection
/// problem. Returns the number of connections that ended with a protocol
/// error (the real listener never returns; the tests assert on the count).
pub fn serve_connections<R, W, I>(agent: &Agent, connections: I) -> usize
where
    I: Iterator<Item = (R, W)>,
    R: io::Read,
    W: io::Write,
{
    let mut failures = 0;
    for (mut reader, mut writer) in connections {
        let code = serve_stream(agent, &mut reader, &mut writer);
        if code != 0 {
            failures += 1;
            pid1::log_start_failure(format_args!(
                "vmagent: vsock connection ended with protocol error code {code} \
                 (serving the next connection)"
            ));
        }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    use micro_rpc::framing::OP_PING;
    use std::io::{Cursor, Write};
    use std::sync::{Arc, Mutex};

    #[test]
    fn parse_port_accepts_decimal_nonzero() {
        assert_eq!(parse_port("1024"), Ok(DEFAULT_PORT));
        assert_eq!(parse_port("1"), Ok(1));
        assert_eq!(parse_port("65535"), Ok(65535));
        assert_eq!(parse_port(&u32::MAX.to_string()), Ok(u32::MAX));
    }

    #[test]
    fn parse_port_rejects_zero_and_garbage() {
        assert!(parse_port("0").is_err());
        assert!(parse_port("").is_err());
        assert!(parse_port("-1").is_err());
        assert!(parse_port(" 1024").is_err());
        assert!(parse_port("port").is_err());
        assert!(parse_port("4294967296").is_err());
    }

    #[test]
    fn connect_rejects_an_invalid_port_before_any_dial() {
        let error = connect(VMADDR_CID_HOST, 0).expect_err("port 0 must be refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn retry_bounds_match_the_helper_contract() {
        assert_eq!(RETRY_INTERVAL, Duration::from_millis(250));
        assert_eq!(CONNECT_BUDGET, Duration::from_secs(30));
    }

    #[test]
    fn control_endpoint_is_host_cid_and_fixed_port() {
        assert_eq!(DEFAULT_PORT, 1024);
        assert_eq!(VMADDR_CID_HOST, 2);
        let addr = sockaddr_vm(VMADDR_CID_HOST, DEFAULT_PORT);
        assert_eq!(addr.svm_family, AF_VSOCK);
        assert_eq!(addr.svm_family, 40);
        assert_eq!(addr.svm_reserved1, 0);
        assert_eq!(addr.svm_port, 1024);
        assert_eq!(addr.svm_cid, 2);
        assert_eq!(addr.svm_zero, [0; 4]);
    }

    #[test]
    fn sockaddr_vm_is_16_bytes_with_zeroed_tail_and_native_port_cid() {
        assert_eq!(size_of::<SockAddrVm>(), 16);
        let addr = sockaddr_vm(VMADDR_CID_HOST, u32::MAX);
        assert_eq!(addr.svm_port, u32::MAX);
        assert_eq!(addr.svm_cid, VMADDR_CID_HOST);
        assert_eq!(addr.svm_zero, [0u8; 4]);
    }

    /// The syscall layer is linux-only; pin the reproduced constants and
    /// layout to the real UAPI when the crate is built for linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_layout_matches_libc_sockaddr_vm() {
        assert_eq!(i32::from(AF_VSOCK), libc::AF_VSOCK);
        assert_eq!(VMADDR_CID_HOST as libc::c_uint, libc::VMADDR_CID_HOST);
        assert_eq!(size_of::<libc::sockaddr_vm>(), 16);
        let ours = sockaddr_vm(1, 2);
        let theirs = libc::sockaddr_vm {
            svm_family: ours.svm_family as libc::sa_family_t,
            svm_reserved1: ours.svm_reserved1,
            svm_port: ours.svm_port,
            svm_cid: ours.svm_cid,
            svm_zero: ours.svm_zero,
        };
        assert_eq!(theirs.svm_family, ours.svm_family as libc::sa_family_t);
        assert_eq!(theirs.svm_reserved1, ours.svm_reserved1);
        assert_eq!(theirs.svm_port, ours.svm_port);
        assert_eq!(theirs.svm_cid, ours.svm_cid);
        assert_eq!(theirs.svm_zero, ours.svm_zero);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listen_constants_match_the_linux_uapi() {
        assert_eq!(VMADDR_CID_ANY as libc::c_uint, libc::VMADDR_CID_ANY);
        assert_eq!(libc::VMADDR_CID_ANY, u32::MAX);
    }

    #[test]
    fn optional_port_follows_the_flag_rule_of_both_vsock_options() {
        // Deliberately changed (r31 Astra lane finding): this pin used to
        // answer `Ok(DEFAULT_PORT)` for `--stdio` while the caller
        // consumed the token first, so `vmagent --vsock-listen --stdio`
        // served forever on linux instead of the `--stdio` conflict
        // refusal. The rule now says WHICH tokens are consumed: a
        // non-flag argument is the port and comes back as `Ok(Some)`
        // (consumed); a dash-prefixed argument is another flag and the
        // end of argv has nothing to follow — both come back as
        // `Ok(None)`, the caller consumes nothing, and the flag stays in
        // argv to reach its own refusal.
        assert_eq!(parse_optional_port(None), Ok(None));
        assert_eq!(
            parse_optional_port(Some(std::ffi::OsStr::new("--stdio"))),
            Ok(None)
        );
        assert_eq!(
            parse_optional_port(Some(std::ffi::OsStr::new("2048"))),
            Ok(Some(2048))
        );
        assert!(parse_optional_port(Some(std::ffi::OsStr::new("abc"))).is_err());
        assert!(parse_optional_port(Some(std::ffi::OsStr::new("0"))).is_err());
        assert!(parse_optional_port(Some(std::ffi::OsStr::new(""))).is_err());
    }

    #[test]
    fn stdio_after_a_vsock_flag_is_never_consumed_as_the_port() {
        // Cross-platform regression for the r31 Astra lane finding:
        // `vmagent --vsock-listen --stdio` served forever on linux
        // because the caller consumed the next token before classifying
        // it, and the old flag rule answered "default port" for it — the
        // `--stdio` conflict refusal was never reached. The fail-closed
        // contract holds at the parse level on EVERY host: `--stdio` and
        // every other flag of the vmagent grammar (and any unrecognized
        // dash-prefixed token — the rule is the dash class, not an
        // allowlist) stays in argv, so the combination ends in the
        // `--stdio` conflict refusal on linux and the unsupported-host
        // refusal elsewhere instead of a serve. The binary-level end is
        // pinned by native_agent_vsock_listen_usage_conflicts_fail_closed
        // in tests/stdio_native.rs; this test spawns no process, so a
        // regression fails here in microseconds rather than hanging the
        // lane's harness on a forever-serving agent.
        for flag in [
            "--stdio",
            "--listen",
            "--vsock",
            "--vsock-listen",
            "--forward",
            "--workspace",
            "--hypervsock",
            "--hypervsock-vmid",
            "--hypervsock-service",
            "--help",
            "-h",
            "--not-a-known-flag",
        ] {
            assert_eq!(
                parse_optional_port(Some(std::ffi::OsStr::new(flag))),
                Ok(None),
                "{flag} must stay in argv, never be consumed as the port"
            );
        }
        // End of argv is the second consume-nothing case.
        assert_eq!(parse_optional_port(None), Ok(None));
    }

    #[test]
    fn listen_address_is_cid_any_on_the_requested_port() {
        assert_eq!(VMADDR_CID_ANY, 0xffff_ffff);
        let addr = sockaddr_vm(VMADDR_CID_ANY, DEFAULT_PORT);
        assert_eq!(addr.svm_family, AF_VSOCK);
        assert_eq!(addr.svm_reserved1, 0);
        assert_eq!(addr.svm_port, DEFAULT_PORT);
        assert_eq!(addr.svm_cid, 0xffff_ffff);
        assert_eq!(addr.svm_zero, [0; 4]);
    }

    #[test]
    fn listen_host_rejects_port_zero_before_any_syscall() {
        let error = listen_host(0).expect_err("listen port 0 must be refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    /// Off linux the listen mode is unsupported exactly like the dial
    /// mode (`SUPPORTED` is false; the binary refuses `--vsock-listen`
    /// up front, so no listener is ever created here).
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn listen_host_is_unsupported_off_linux() {
        let error = listen_host(DEFAULT_PORT).expect_err("no AF_VSOCK off linux");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    /// The kernel-facing half of the listen mode, exercised end to end on a
    /// host that actually has `AF_VSOCK` (a linux guest or a CI runner with
    /// the vsock kernel module): listen on a free port (the test sweeps a
    /// few high candidate ports and retries on `EADDRINUSE`), dial it over
    /// the local loopback transport (`VMADDR_CID_LOCAL` = 1 reaches a
    /// listener on the same host), assert the accepted fd is close-on-exec
    /// (`fcntl(F_GETFD)`), serve one scripted PING through `serve_stream`,
    /// close, and accept a second connection. A host without vsock fails
    /// the listen with `EAFNOSUPPORT`/`EPROTONOSUPPORT`/`ENOENT`: the test
    /// prints one SKIP line and returns. Every cross-thread step is bounded
    /// by a deadline (`recv_timeout`, `poll`, a socket read timeout), so it
    /// cannot hang.
    // Test fixture: the whole loopback scenario is one end-to-end sequence
    // (listen, dial, accept, serve, second dial) whose phases depend on the
    // previous phase's connection state, so the test stays whole; a fixture
    // failure must fail the test loudly (the `panic!`), and the SKIP line
    // is the test's evidence that this kernel lacks `AF_VSOCK` (stdout is
    // captured by the test harness).
    #[allow(clippy::too_many_lines, clippy::panic, clippy::print_stdout)]
    #[cfg(target_os = "linux")]
    #[test]
    fn listen_host_serves_loopback_dials_with_cloexec_fds() {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        use std::sync::mpsc;

        /// `VMADDR_CID_LOCAL` in `linux/vm_sockets.h`: the loopback transport
        /// delivers dials for CID 1 to listeners on the same host.
        const VMADDR_CID_LOCAL: u32 = 1;
        /// The first candidate port of the sweep: high, service-free vsock
        /// ports far above the agent's control port 1024.
        const TEST_PORT_FIRST: u32 = 30500;
        /// How many candidates the sweep may try (concurrent runs
        /// self-sequence past `EADDRINUSE`).
        const TEST_PORT_COUNT: u32 = 50;
        /// Bound for every cross-thread wait — generous for loopback, small
        /// enough that a wedged dial or serve fails instead of hanging.
        const DEADLINE: Duration = Duration::from_secs(5);

        // The errnos of a kernel without vsock at socket()/bind(): no such
        // address family or protocol, or the vsock device missing.
        fn no_vsock(error: &io::Error) -> bool {
            matches!(
                error.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOENT)
            )
        }

        // Take the first free candidate port. A host without AF_VSOCK
        // answers listen_host with one of the no-vsock errnos; the test
        // skips there instead of failing (or hanging).
        let mut found = None;
        for candidate in TEST_PORT_FIRST..TEST_PORT_FIRST + TEST_PORT_COUNT {
            match listen_host(candidate) {
                Ok(listener) => {
                    found = Some((listener, candidate));
                    break;
                }
                Err(error) if no_vsock(&error) => {
                    println!("skip: AF_VSOCK is not available in this kernel ({error})");
                    return;
                }
                Err(error) if error.raw_os_error() == Some(libc::EADDRINUSE) => {}
                Err(error) => panic!("listen_host({candidate}) failed: {error}"),
            }
        }
        let (listener, port) = found.expect("no free vsock candidate port in the sweep range");
        assert_eq!(
            VMADDR_CID_LOCAL as libc::c_uint,
            libc::VMADDR_CID_LOCAL,
            "the loopback CID must stay pinned to the UAPI constant"
        );

        // Dial the listener over the loopback transport from a thread and
        // wait for the result behind the deadline: a wedged connect costs
        // the test a failure, never a hang.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(connect_once(VMADDR_CID_LOCAL, port));
        });
        let mut dialed = rx
            .recv_timeout(DEADLINE)
            .expect("the loopback dial must report within the deadline")
            .expect("the loopback dial must succeed");

        // The dial succeeded, so the connection is already queued; poll the
        // listener anyway so a pathological reset fails at the deadline
        // instead of hanging in accept4, then take the connection.
        let mut poll_fd = libc::pollfd {
            fd: listener.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = libc::c_int::try_from(DEADLINE.as_millis())
            .expect("the deadline milliseconds fit an i32 poll timeout");
        // SAFETY: `poll_fd` is a local whose raw pointer is valid for the
        // duration of the poll call only.
        let ready = unsafe { libc::poll(std::ptr::addr_of_mut!(poll_fd), 1, timeout_ms) };
        assert_eq!(
            ready, 1,
            "the accepted connection must be queued within the deadline"
        );
        let first = listener
            .accept()
            .expect("accept the first loopback connection");
        // SAFETY: querying the descriptor flags of a descriptor we own.
        let flags = unsafe { libc::fcntl(first.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "the accepted fd must carry FD_CLOEXEC (fcntl(F_GETFD) = {flags})"
        );

        // Serve the accepted connection with the shared request loop while
        // this thread plays the host peer: one PING in, the PING reply out,
        // then EOF — and serve_stream must report a clean exit.
        let agent = Agent::new("/workspace");
        let (tx_code, rx_code) = mpsc::channel();
        let mut reader = first.try_clone().expect("duplicate the accepted stream");
        let mut writer = first;
        std::thread::spawn(move || {
            let _ = tx_code.send(serve_stream(&agent, &mut reader, &mut writer));
        });
        dialed
            .set_read_timeout(Some(DEADLINE))
            .expect("arm the reply read timeout");
        dialed
            .write_all(&crate::frame(&[OP_PING]))
            .expect("send the scripted PING");
        let mut prefix = [0u8; 4];
        dialed
            .read_exact(&mut prefix)
            .expect("read the PING reply within the deadline");
        let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
        dialed
            .read_exact(&mut body)
            .expect("read the PING reply body within the deadline");
        assert_eq!(body, vec![OP_PING], "the accepted stream must answer PING");
        drop(dialed); // clean EOF at a frame boundary for serve_stream
        let code = rx_code
            .recv_timeout(DEADLINE)
            .expect("serve_stream must finish within the deadline");
        assert_eq!(code, 0, "a clean frame-boundary EOF is a clean serve");

        // The accept loop must be ready for the next connection: dial again
        // over loopback and take the second connection the same bounded way.
        let (tx_next, rx_next) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx_next.send(connect_once(VMADDR_CID_LOCAL, port));
        });
        let dialed_again = rx_next
            .recv_timeout(DEADLINE)
            .expect("the second dial must report within the deadline")
            .expect("the second dial must succeed");
        let mut poll_fd = libc::pollfd {
            fd: listener.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = libc::c_int::try_from(DEADLINE.as_millis())
            .expect("the deadline milliseconds fit an i32 poll timeout");
        // SAFETY: `poll_fd` is a local whose raw pointer is valid for the
        // duration of the poll call only.
        let ready = unsafe { libc::poll(std::ptr::addr_of_mut!(poll_fd), 1, timeout_ms) };
        assert_eq!(
            ready, 1,
            "the accept loop must be ready for the second connection"
        );
        let second = listener
            .accept()
            .expect("accept the second loopback connection");
        drop(dialed_again);
        drop(second);
    }

    /// The serve-loop test harness of tests/handler.rs in unit form:
    /// scripted request bytes on an in-memory cursor, replies accumulated
    /// in a shared buffer the test can read back after the loop consumed
    /// the connection pair.
    fn read_cursor(request: &[u8]) -> Cursor<Vec<u8>> {
        Cursor::new(request.to_vec())
    }

    #[derive(Clone, Default)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("writer buffer lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn accept_loop_serves_one_connection_then_the_next() {
        let agent = Agent::new("/workspace");
        let first = SharedWriter::default();
        let broken = SharedWriter::default();
        let second = SharedWriter::default();

        // Connection 1: PING answered, clean EOF. Connection 2: announces
        // a 9-byte frame and sends one byte — a protocol error that must
        // NOT end the loop. Connection 3: served like the first, proving
        // the loop accepted the next connection after the error.
        let failures = serve_connections(
            &agent,
            [
                (read_cursor(&crate::frame(&[OP_PING])), first.clone()),
                (read_cursor(&[0, 0, 0, 9, 0xAB]), broken.clone()),
                (read_cursor(&crate::frame(&[OP_PING])), second.clone()),
            ]
            .into_iter(),
        );
        assert_eq!(failures, 1, "exactly the truncated connection failed");
        let ping = crate::frame(&[OP_PING]);
        assert_eq!(first.0.lock().expect("first buffer").as_slice(), ping);
        assert_eq!(
            second.0.lock().expect("second buffer").as_slice(),
            ping,
            "the loop served the connection after the error"
        );
        assert_eq!(
            broken.0.lock().expect("broken buffer").as_slice(),
            crate::frame(&crate::reply_error("frame truncated by EOF"))
        );
    }
}
