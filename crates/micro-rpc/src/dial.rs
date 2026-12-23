//! Transport-neutral dialing abstractions for the serial control protocol.
//!
//! The framing layer ([`crate::framing`]) never names a transport: it works
//! over any [`ByteStream`] and gets its connection from a [`ByteStreamDialer`].
//! v1 keeps the vmcrate discipline — one request per connection — so a dialer
//! models exactly one dial per protocol exchange and holds no state.

use std::io::{self, Read, Write};
use std::time::Instant;

#[cfg(windows)]
#[path = "named_pipe.rs"]
pub mod named_pipe;

/// Concrete transport selected by the host platform.
#[derive(Debug)]
pub enum DialerKind {
    /// Unix-domain socket transport available on Unix hosts.
    #[cfg(unix)]
    Unix(crate::unix::UnixSocketDialer),
    /// Named-pipe transport available on Windows hosts.
    #[cfg(windows)]
    NamedPipe(named_pipe::NamedPipeDialer),
}

impl DialerKind {
    /// Construct the Unix-socket transport. Other platforms refuse it.
    ///
    /// # Errors
    ///
    /// Returns the underlying dialer error as a string when the path is
    /// empty, contains NUL bytes, or the platform dialer refuses it.
    #[cfg(unix)]
    pub fn unix_socket(path: impl Into<std::path::PathBuf>) -> Result<Self, String> {
        crate::unix::UnixSocketDialer::new(path)
            .map_err(|error| error.to_string())
            .map(Self::Unix)
    }

    /// Construct this platform's default transport for a control-socket
    /// path: the unix socket on unix hosts, the named pipe on windows.
    ///
    /// # Errors
    ///
    /// Returns the platform dialer error as a string when the path is not a
    /// usable endpoint for this host's transport.
    pub fn for_path(path: &std::path::Path) -> Result<Self, String> {
        Self::for_path_owned(path.to_path_buf())
    }

    /// The owned-path variant of [`DialerKind::for_path`].
    ///
    /// # Errors
    ///
    /// Returns the platform dialer error as a string when the path is not a
    /// usable endpoint for this host's transport.
    pub fn for_path_owned(path: std::path::PathBuf) -> Result<Self, String> {
        #[cfg(unix)]
        {
            Self::unix_socket(path)
        }
        #[cfg(windows)]
        {
            Self::named_pipe(path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err("no transport for this host".into())
        }
    }

    /// Construct the Windows named-pipe transport. Other platforms refuse it.
    ///
    /// # Errors
    ///
    /// On Windows hosts, returns the underlying dialer error as a string
    /// when the pipe path is unusable. On every other host, refuses the
    /// call unconditionally.
    // The windows arm moves the path into the dialer; every other platform
    // refuses by contract and cannot consume it, so the pass-by-value
    // signature stays only there.
    #[cfg_attr(not(windows), allow(clippy::needless_pass_by_value))]
    pub fn named_pipe(path: impl Into<std::path::PathBuf>) -> Result<Self, String> {
        #[cfg(windows)]
        {
            return named_pipe::NamedPipeDialer::new(path)
                .map(Self::NamedPipe)
                .map_err(|error| error.to_string());
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err("named-pipe dialer is windows-only".into())
        }
    }
}

impl ByteStream for Box<dyn ByteStream> {
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        (**self).set_deadline(deadline)
    }
}

impl ByteStreamDialer for DialerKind {
    /// The platform streams differ, so the shared host code sees one boxed
    /// stream (review §6: transfer/exec stay parametric over the transport).
    type Stream = Box<dyn ByteStream>;

    fn dial(&self, deadline: Instant) -> io::Result<Self::Stream> {
        match self {
            #[cfg(unix)]
            Self::Unix(dialer) => dialer
                .dial(deadline)
                .map(|stream| Box::new(stream) as Box<dyn ByteStream>),
            #[cfg(windows)]
            Self::NamedPipe(dialer) => dialer
                .dial(deadline)
                .map(|stream| Box::new(stream) as Box<dyn ByteStream>),
        }
    }
}

/// A bidirectional byte stream the framing layer can shuttle frames over.
///
/// The framing layer never assumes an unbounded peer: `set_deadline` must
/// make every subsequent read/write fail (typically `ErrorKind::WouldBlock`
/// or `ErrorKind::TimedOut`) once `deadline` passes, so a silent peer can
/// never outwait the caller's budget. The deadline loops in
/// [`crate::framing`] arm once at loop entry and compare against
/// `Instant::now()` on every iteration themselves — streams that cannot
/// time their operations internally still fail closed. Implementations
/// should tolerate arming a socket whose peer already closed (the pending
/// read/write then surfaces EOF immediately, which is fail-closed anyway);
/// see the `UnixStream` impl for the macOS quirk that forces this.
pub trait ByteStream: Read + Write {
    /// Arm the deadline for all subsequent reads and writes on this stream.
    ///
    /// # Errors
    ///
    /// Returns the platform error when the deadline cannot be armed (for
    /// example the OS refuses the socket timeout); the framing layer treats
    /// that as a failed exchange.
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()>;
}

/// One endpoint dial per protocol exchange ("one request per connection").
///
/// Implementations fail closed: a dial that cannot complete within
/// `deadline` is an error, never an unbounded block.
pub trait ByteStreamDialer: Send + Sync {
    /// The stream type this dialer produces.
    type Stream: ByteStream;

    /// Dial one connection, bounded by `deadline`.
    ///
    /// # Errors
    ///
    /// Returns the transport error when the endpoint cannot be connected
    /// before `deadline` (missing endpoint, not a socket, or timeout).
    fn dial(&self, deadline: Instant) -> io::Result<Self::Stream>;
}
