//! Guest vsock listeners bridged to local Unix sockets.
use std::io;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Guest vsock port and local Unix socket destination for one forward.
pub struct Forward {
    /// Guest vsock port, excluding the reserved control port 1024.
    pub port: u16,
    /// Absolute in-guest Unix socket path receiving forwarded connections.
    pub socket: PathBuf,
}

/// Parse and validate a `<port>:<absolute-socket>` forwarding specification.
///
/// # Errors
///
/// Returns a usage message when the value has no `<port>:<socket>` shape,
/// the port is not a decimal u16 in 1025-65535, or the socket is not an
/// absolute path.
pub fn parse(value: &str) -> Result<Forward, String> {
    let (port, socket) = value
        .split_once(':')
        .ok_or("forward must be <port>:<absolute-socket>")?;
    let port: u16 = port
        .parse()
        .map_err(|_| "forward port must be a decimal u16")?;
    if !(1025..=u16::MAX).contains(&port) {
        return Err("forward port must be 1025-65535".into());
    }
    if !socket.starts_with('/') || socket.as_bytes().contains(&0) {
        return Err("forward socket must be an absolute path".into());
    }
    Ok(Forward {
        port,
        socket: socket.into(),
    })
}

#[cfg(target_os = "linux")]
fn listener(port: u16) -> io::Result<UnixStream> {
    use std::ptr;

    // SAFETY: `socket` takes no pointers and yields a fresh descriptor this
    // function owns until it is closed or handed to `UnixStream`.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = libc::sockaddr_vm {
        svm_family: crate::vsock::AF_VSOCK,
        svm_reserved1: 0,
        svm_port: u32::from(port),
        svm_cid: libc::VMADDR_CID_ANY,
        svm_zero: [0; 4],
    };
    // The `sockaddr_vm` UAPI layout is a fixed 16-byte struct, far below
    // `socklen_t::MAX`: the announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let addr_len = size_of_val(&addr) as _;
    // SAFETY: `addr` is a valid `sockaddr_vm` and `addr_len` its size for
    // the duration of the bind call.
    let rc = unsafe { libc::bind(fd, ptr::addr_of!(addr).cast(), addr_len) };
    // SAFETY: `listen` takes only the descriptor this function owns.
    if rc == 0 && unsafe { libc::listen(fd, 8) } == 0 {
        // UnixStream owns a stream socket fd independent of its family.
        // SAFETY: `fd` is an open, bound and listening descriptor this
        // function owns; `UnixStream` takes it over and closes it on drop.
        Ok(unsafe { UnixStream::from_raw_fd(fd) })
    } else {
        let e = io::Error::last_os_error();
        // SAFETY: closing the descriptor this function owns after a failed
        // bind or listen.
        unsafe {
            libc::close(fd);
        }
        Err(e)
    }
}

#[cfg(not(target_os = "linux"))]
fn listener(_: u16) -> io::Result<UnixStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK forward requires Linux guest",
    ))
}

/// Listen on the configured guest vsock port and bridge accepted connections.
///
/// # Errors
///
/// Returns the listener setup error when the vsock port cannot be bound.
///
/// # Panics
///
/// Panics if the connection-permit mutex is poisoned — a bridge thread
/// panicked while holding the permit — which ends this forward listener
/// (it runs on its own thread and cannot take the agent down).
// The permit-mutex `unwrap`s below are that documented fail-closed
// contract: poisoning requires a bridge thread to have panicked while
// holding the permit, an impossible state in normal operation. The
// "ready" line is the operator's startup evidence for the forward bridge,
// printed from its own thread: plain stderr, unchanged (a panic there
// cannot kill PID 1).
#[allow(clippy::unwrap_used, clippy::print_stderr)]
pub fn serve(forward: &Forward) -> io::Result<()> {
    let listener = listener(forward.port)?;
    eprintln!(
        "vmagent: forward {} -> {} ready",
        forward.port,
        forward.socket.display()
    );
    let permits = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    loop {
        let (fd, ()) = unsafe { accept_fd(listener.as_raw_fd())? };
        let mut n = permits.lock().unwrap();
        if *n >= 8 {
            unsafe {
                libc::close(fd);
            }
            continue;
        }
        *n += 1;
        drop(n);
        let socket = forward.socket.clone();
        let permits = permits.clone();
        std::thread::spawn(move || {
            let peer = unsafe { UnixStream::from_raw_fd(fd) };
            if let Ok(local) = UnixStream::connect(socket) {
                pump(peer, local);
            }
            *permits.lock().unwrap() -= 1;
        });
    }
}

use std::os::fd::AsRawFd;
unsafe fn accept_fd(listener: RawFd) -> io::Result<(RawFd, ())> {
    let fd = unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok((fd, ()))
    }
}

fn pump(a: UnixStream, b: UnixStream) {
    let mut ar = a.try_clone().ok();
    let mut bw = b.try_clone().ok();
    let first = std::thread::spawn(move || {
        if let (Some(mut r), Some(mut w)) = (ar.take(), bw.take()) {
            let _ = io::copy(&mut r, &mut w);
            let _ = w.shutdown(std::net::Shutdown::Write);
        }
    });
    let mut br = b;
    let mut aw = a;
    let _ = io::copy(&mut br, &mut aw);
    let _ = aw.shutdown(std::net::Shutdown::Write);
    let _ = first.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_forward_arguments() {
        assert_eq!(
            parse("2375:/run/docker.sock").unwrap(),
            Forward {
                port: 2375,
                socket: "/run/docker.sock".into()
            }
        );
        for bad in ["1024:/a", "0:/a", "x:/a", "2375:relative", "2375:"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
