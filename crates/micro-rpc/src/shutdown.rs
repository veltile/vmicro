//! Versioned, same-stream Linux shutdown extension. An acknowledgement
//! means the guest has quiesced and synced; it never proves poweroff.

use crate::ByteStream;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::time::{Duration, Instant};

/// Capability query and exact version advertisement.
pub const SHUTDOWN_CAPABILITY: [u8; 2] = [b'q', 1];
/// Identifies a versioned quiesce-and-poweroff request and acknowledgement.
pub const OP_SHUTDOWN: u8 = b'Q';
/// Guest work budget is bounded independently of the host transport.
pub const MAX_SHUTDOWN_BUDGET_MS: u32 = 15_000;
const VERSION: u8 = SHUTDOWN_CAPABILITY[1];
const CAP: usize = 64;
const ACK_LEN: usize = 50;
const REQUEST_LEN: usize = 54;

/// Authorization and correlation for one attempt's shutdown request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShutdownRequest {
    /// Exact boot attempt, decoded from the private launch record.
    pub attempt: [u8; 16],
    /// Nonce bound to this attempt by the engine and its guest boot.
    pub nonce: [u8; 16],
    /// Fresh per-request ID, not reusable across requests.
    pub request_id: [u8; 16],
    /// Wall time available to quiesce and sync, measured monotonically.
    pub budget_ms: u32,
}

impl fmt::Debug for ShutdownRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownRequest")
            .field("budget_ms", &self.budget_ms)
            .finish_non_exhaustive()
    }
}

/// A validated guest reply, not a terminal provider observation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GuestShutdownAck(ShutdownRequest);

impl GuestShutdownAck {
    /// Return the matched request binding without rendering it in logs.
    #[must_use]
    pub const fn request(self) -> ShutdownRequest {
        self.0
    }
}

impl fmt::Debug for GuestShutdownAck {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestShutdownAck").finish_non_exhaustive()
    }
}

/// Why the host could not obtain an exact guest acknowledgement.
#[derive(Debug)]
pub enum ShutdownError {
    /// Invalid IDs, unsupported budget, or malformed request fields.
    InvalidRequest,
    /// No exact extension advertisement on the current connection.
    Unsupported,
    /// The guest explicitly refused the operation.
    Refused,
    /// Wrong version, shape, or request IDs in the ACK.
    WrongAck,
    /// The caller could not persist admission before sending the request.
    Admission(io::Error),
    /// Deadline expired without an exact acknowledgement.
    Deadline,
    /// I/O failure or invalid bounded framing.
    Transport(io::Error),
}

impl Display for ShutdownError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => f.write_str("invalid guest shutdown request"),
            Self::Unsupported => f.write_str("peer does not advertise shutdown v1"),
            Self::Refused => f.write_str("guest refused the shutdown request"),
            Self::WrongAck => f.write_str("guest shutdown acknowledgement did not match"),
            Self::Admission(_) => f.write_str("guest shutdown could not be durably admitted"),
            Self::Deadline => f.write_str("guest shutdown deadline exceeded"),
            Self::Transport(error) => write!(f, "guest shutdown transport: {error}"),
        }
    }
}
impl std::error::Error for ShutdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) | Self::Admission(error) => Some(error),
            _ => None,
        }
    }
}

impl ShutdownRequest {
    /// Whether all IDs are nonzero and the work budget fits the protocol.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.attempt != [0; 16]
            && self.nonce != [0; 16]
            && self.request_id != [0; 16]
            && (1..=MAX_SHUTDOWN_BUDGET_MS).contains(&self.budget_ms)
    }

    /// Decode an exact v1 request. Unknown versions or trailing bytes fail.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != REQUEST_LEN || bytes[0..2] != [OP_SHUTDOWN, VERSION] {
            return None;
        }
        let value = Self {
            attempt: bytes[2..18].try_into().ok()?,
            nonce: bytes[18..34].try_into().ok()?,
            request_id: bytes[34..50].try_into().ok()?,
            budget_ms: u32::from_be_bytes(bytes[50..54].try_into().ok()?),
        };
        value.valid().then_some(value)
    }

    /// Encode the exact correlated ACK, solely after actual quiescence/sync.
    #[must_use]
    pub fn ack_bytes(&self) -> [u8; ACK_LEN] {
        let mut bytes = [0u8; ACK_LEN];
        bytes[0..2].copy_from_slice(&[OP_SHUTDOWN, VERSION]);
        bytes[2..18].copy_from_slice(&self.attempt);
        bytes[18..34].copy_from_slice(&self.nonce);
        bytes[34..50].copy_from_slice(&self.request_id);
        bytes
    }

    fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut bytes = [0u8; REQUEST_LEN];
        bytes[..ACK_LEN].copy_from_slice(&self.ack_bytes());
        bytes[ACK_LEN..].copy_from_slice(&self.budget_ms.to_be_bytes());
        bytes
    }
}

/// Read a shutdown frame with a 64-byte cap and an absolute deadline.
///
/// # Errors
/// Reports an expired deadline, I/O failure, EOF, or a frame above the cap.
pub fn read_shutdown_frame<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
) -> Result<Vec<u8>, ShutdownError> {
    let mut prefix = [0u8; 4];
    read_exact(stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > CAP {
        return Err(ShutdownError::Transport(io::ErrorKind::InvalidData.into()));
    }
    let mut payload = vec![0; length];
    read_exact(stream, &mut payload, deadline)?;
    Ok(payload)
}

/// Write and flush a capped shutdown frame within the absolute deadline.
///
/// # Errors
/// Reports an expired deadline, I/O failure, EOF, or a frame above the cap.
pub fn write_shutdown_frame<S: ByteStream>(
    stream: &mut S,
    payload: &[u8],
    deadline: Instant,
) -> Result<(), ShutdownError> {
    if payload.len() > CAP {
        return Err(ShutdownError::Transport(io::ErrorKind::InvalidData.into()));
    }
    let prefix = u32::try_from(payload.len())
        .map_err(|_| ShutdownError::InvalidRequest)?
        .to_be_bytes();
    let mut bytes = Vec::with_capacity(prefix.len() + payload.len());
    bytes.extend_from_slice(&prefix);
    bytes.extend_from_slice(payload);
    let mut sent = 0;
    while sent < bytes.len() {
        arm(stream, deadline)?;
        match stream.write(&bytes[sent..]) {
            Ok(0) => return Err(ShutdownError::Transport(io::ErrorKind::WriteZero.into())),
            Ok(count) => sent += count,
            Err(error) => retry_or_fail(error)?,
        }
    }
    arm(stream, deadline)?;
    stream.flush().map_err(ShutdownError::Transport)?;
    require_live(deadline)
}

/// Request shutdown on a caller-authenticated, already connected stream.
///
/// The capability probe and request use the same stream. No reconnect,
/// legacy FLUSH fallback, signal, or provider action is performed. The
/// deadline must leave enough time for the guest work budget after probing.
/// A matched ACK only records guest quiescence and file-system sync; callers
/// must still independently confirm original provider exit.
///
/// # Errors
/// Returns a typed refusal, unsupported peer, invalid request, malformed ACK,
/// deadline, or transport failure. None represents a confirmed stopped VM.
pub fn shutdown_guest<S: ByteStream>(
    stream: &mut S,
    request: ShutdownRequest,
    deadline: Instant,
) -> Result<GuestShutdownAck, ShutdownError> {
    shutdown_guest_checked(stream, request, deadline, || Ok(()))
}

/// Request exact shutdown with a caller-owned durable admission checkpoint.
///
/// After this exact peer advertises the extension, but before writing any
/// shutdown request bytes, call `before_request`. Its successful return is
/// not an ACK. The caller owns recovery if its checkpoint is durable but
/// the subsequent transfer or terminal observation is uncertain.
///
/// # Errors
/// Same as [`shutdown_guest`], or [`ShutdownError::Admission`] when the
/// checkpoint callback fails before any request bytes have been written.
pub fn shutdown_guest_checked<S: ByteStream>(
    stream: &mut S,
    request: ShutdownRequest,
    deadline: Instant,
    before_request: impl FnOnce() -> io::Result<()>,
) -> Result<GuestShutdownAck, ShutdownError> {
    if !request.valid() {
        return Err(ShutdownError::InvalidRequest);
    }
    require_work_budget(request, deadline)?;
    write_shutdown_frame(stream, &SHUTDOWN_CAPABILITY, deadline)?;
    if read_shutdown_frame(stream, deadline)? != SHUTDOWN_CAPABILITY {
        return Err(ShutdownError::Unsupported);
    }
    require_work_budget(request, deadline)?;
    before_request().map_err(ShutdownError::Admission)?;
    require_work_budget(request, deadline)?;
    write_shutdown_frame(stream, &request.encode(), deadline)?;
    let reply = read_shutdown_frame(stream, deadline)?;
    if reply.first() == Some(&crate::OP_ERROR) {
        return Err(ShutdownError::Refused);
    }
    if reply != request.ack_bytes() {
        return Err(ShutdownError::WrongAck);
    }
    Ok(GuestShutdownAck(request))
}

fn require_work_budget(request: ShutdownRequest, deadline: Instant) -> Result<(), ShutdownError> {
    if deadline.saturating_duration_since(Instant::now())
        <= Duration::from_millis(u64::from(request.budget_ms))
    {
        return Err(ShutdownError::Deadline);
    }
    Ok(())
}

fn require_live(deadline: Instant) -> Result<(), ShutdownError> {
    if Instant::now() >= deadline {
        return Err(ShutdownError::Deadline);
    }
    Ok(())
}

fn arm<S: ByteStream>(stream: &mut S, deadline: Instant) -> Result<(), ShutdownError> {
    require_live(deadline)?;
    stream
        .set_deadline(deadline)
        .map_err(ShutdownError::Transport)
}

fn retry_or_fail(error: io::Error) -> Result<(), ShutdownError> {
    match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(()),
        _ => Err(ShutdownError::Transport(error)),
    }
}

fn read_exact<S: ByteStream>(
    stream: &mut S,
    bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), ShutdownError> {
    let mut received = 0;
    while received < bytes.len() {
        arm(stream, deadline)?;
        match stream.read(&mut bytes[received..]) {
            Ok(0) => {
                return Err(ShutdownError::Transport(
                    io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            Ok(count) => received += count,
            Err(error) => retry_or_fail(error)?,
        }
    }
    require_live(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    fn frame(bytes: &[u8]) -> Vec<u8> {
        let length = u32::try_from(bytes.len()).ok().unwrap_or_default();
        [length.to_be_bytes().as_slice(), bytes].concat()
    }

    #[derive(Default)]
    struct Wire {
        replies: Cursor<Vec<u8>>,
        sent: Vec<u8>,
        writes: usize,
    }
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = buf.len().min(1);
            self.replies.read(&mut buf[..count])
        }
    }
    impl Write for Wire {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(3);
            self.sent.extend_from_slice(&bytes[..count]);
            self.writes += 1;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ByteStream for Wire {
        fn set_deadline(&mut self, _: Instant) -> io::Result<()> {
            Ok(())
        }
    }

    fn input(request: ShutdownRequest) -> Vec<u8> {
        [
            b"Q\x01".as_slice(),
            &request.attempt,
            &request.nonce,
            &request.request_id,
        ]
        .concat()
    }
    const REQUEST: ShutdownRequest = ShutdownRequest {
        attempt: [0x11; 16],
        nonce: [0x22; 16],
        request_id: [0x33; 16],
        budget_ms: 250,
    };
    fn host_deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn exact_wire_and_same_stream_ack() -> Result<(), ShutdownError> {
        let ack = input(REQUEST);
        let mut wire = Wire {
            replies: Cursor::new([frame(b"q\x01"), frame(&ack)].concat()),
            ..Wire::default()
        };
        assert_eq!(
            shutdown_guest(&mut wire, REQUEST, host_deadline())?.request(),
            REQUEST
        );
        assert_eq!(
            wire.sent,
            [
                frame(b"q\x01"),
                frame(&[ack.as_slice(), &[0, 0, 0, 250]].concat())
            ]
            .concat(),
        );
        assert!(wire.writes > 2, "short writes exercised");
        Ok(())
    }

    #[test]
    fn old_and_wrong_capability_never_get_a_shutdown_request() {
        for reply in [b"!\0\0\0\0".as_slice(), b"q\x02", b"P\x8d", b"q\x01\0"] {
            let mut wire = Wire {
                replies: Cursor::new(frame(reply)),
                ..Wire::default()
            };
            let admitted = std::cell::Cell::new(false);
            assert!(matches!(
                shutdown_guest_checked(&mut wire, REQUEST, host_deadline(), || {
                    admitted.set(true);
                    Ok(())
                }),
                Err(ShutdownError::Unsupported)
            ));
            assert!(!admitted.get());
            assert_eq!(wire.sent, frame(b"q\x01"));
        }
    }

    #[test]
    fn failed_admission_never_dispatches_shutdown() {
        let mut wire = Wire {
            replies: Cursor::new(frame(b"q\x01")),
            ..Wire::default()
        };
        let admitted = std::cell::Cell::new(false);
        let result = shutdown_guest_checked(&mut wire, REQUEST, host_deadline(), || {
            admitted.set(true);
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert!(matches!(result, Err(ShutdownError::Admission(_))));
        assert!(admitted.get());
        assert_eq!(wire.sent, frame(b"q\x01"));
    }

    #[test]
    fn mismatched_attempt_nonce_id_and_trailing_ack_are_not_success() {
        let mut replies = Vec::new();
        for index in [1, 2, 18, 34] {
            let mut ack = input(REQUEST);
            ack[index] ^= 1;
            replies.push(ack);
        }
        let mut ack = input(REQUEST);
        ack.push(0);
        replies.push(ack);
        for ack in replies {
            let mut wire = Wire {
                replies: Cursor::new([frame(b"q\x01"), frame(&ack)].concat()),
                ..Wire::default()
            };
            assert!(matches!(
                shutdown_guest(&mut wire, REQUEST, host_deadline()),
                Err(ShutdownError::WrongAck)
            ));
        }
    }

    #[test]
    fn malformed_request_deadline_and_oversized_frame_refuse_boundedly() {
        let mut wire = Wire::default();
        let invalid = ShutdownRequest {
            nonce: [0; 16],
            ..REQUEST
        };
        assert!(matches!(
            shutdown_guest(&mut wire, invalid, host_deadline()),
            Err(ShutdownError::InvalidRequest)
        ));
        assert!(matches!(
            shutdown_guest(&mut wire, REQUEST, Instant::now()),
            Err(ShutdownError::Deadline)
        ));
        assert_eq!(wire.sent, [] as [u8; 0]);
        wire.replies = Cursor::new(65u32.to_be_bytes().to_vec());
        assert!(matches!(
            shutdown_guest(&mut wire, REQUEST, host_deadline()),
            Err(ShutdownError::Transport(_))
        ));
        assert_eq!(wire.sent, frame(b"q\x01"));
    }
}
