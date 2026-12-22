//! Two-phase, explicitly negotiated guest shutdown on one verified stream.
//!
//! The attempt ID and nonce correlate the boot and request; neither
//! authenticates a peer. Transport/ownership verification remains outside RPC.

use crate::dial::ByteStream;
use crate::framing::{
    OP_ERROR, OP_FEATURE_V2, OP_PING, PROTOCOL_VERSION, parse_error_reply, read_frame_bounded,
    write_frame,
};
use anyhow::{Context, Result, bail};
use std::fmt;
use std::time::Instant;

/// v2 PING capability for two-phase guest shutdown.
pub const OP_FEATURE_SHUTDOWN: u8 = 0x80;
/// Fixed-size guest shutdown and reply frames.
pub const OP_SHUTDOWN: u8 = b'Q';
const FRAME_BYTES: usize = 34;

/// The shutdown frame kind; terminal VMM state is never a wire reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShutdownPhase {
    /// Host asks the guest to quiesce work and flush root and workspace.
    Prepare = 1,
    /// Guest is quiescent and flushed; it has not begun powering off.
    Prepared = 2,
    /// Host commits on the same stream after durably recording its intent.
    Commit = 3,
    /// Guest accepted COMMIT and will request poweroff; not a terminal proof.
    Accepted = 4,
}

/// Correlation data for both phases, tied to the exact boot and Stop request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShutdownRequest {
    attempt: [u8; 16],
    request_nonce: [u8; 16],
}

impl ShutdownRequest {
    /// Construct nonzero correlation identifiers, which are not credentials.
    pub fn new(attempt: [u8; 16], request_nonce: [u8; 16]) -> Result<Self> {
        if attempt == [0; 16] || request_nonce == [0; 16] {
            bail!("shutdown correlation identifiers must be nonzero");
        }
        Ok(Self {
            attempt,
            request_nonce,
        })
    }

    /// Boot attempt identifier.
    pub fn attempt(self) -> [u8; 16] {
        self.attempt
    }

    /// Per-Stop request nonce.
    pub fn request_nonce(self) -> [u8; 16] {
        self.request_nonce
    }

    /// Represent the request or its reply as an exact-size frame payload.
    pub fn encode(self, phase: ShutdownPhase) -> [u8; FRAME_BYTES] {
        let mut payload = [0; FRAME_BYTES];
        payload[0] = OP_SHUTDOWN;
        payload[1] = phase as u8;
        payload[2..18].copy_from_slice(&self.attempt);
        payload[18..34].copy_from_slice(&self.request_nonce);
        payload
    }

    /// Reject other phases, other opcodes, truncation and trailing bytes.
    pub fn decode(payload: &[u8], phase: ShutdownPhase) -> Result<Self> {
        let [OP_SHUTDOWN, observed_phase, ids @ ..] = payload else {
            bail!("malformed shutdown frame");
        };
        if payload.len() != FRAME_BYTES || *observed_phase != phase as u8 {
            bail!("unexpected shutdown phase or frame length");
        }
        let attempt = ids[..16].try_into().context("invalid shutdown attempt")?;
        let request_nonce = ids[16..].try_into().context("invalid shutdown nonce")?;
        Self::new(attempt, request_nonce)
    }
}

/// Bounded shutdown errors. An uncertain COMMIT must never be repeated.
#[derive(Debug)]
pub enum ShutdownError {
    /// The peer did not advertise versioned shutdown on this stream.
    UnsupportedFeature,
    /// Negotiation failed before any shutdown frame was sent.
    BeforeDispatch(anyhow::Error),
    /// PREPARE failed or its reply did not match; COMMIT was not sent.
    BeforeCommit(anyhow::Error),
    /// COMMIT write was attempted but ACCEPTED was not verified.
    Uncertain(anyhow::Error),
}

impl fmt::Display for ShutdownError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFeature => output.write_str("peer does not support guest shutdown"),
            Self::BeforeDispatch(error) => write!(output, "shutdown negotiation failed: {error}"),
            Self::BeforeCommit(error) => write!(output, "shutdown not committed: {error}"),
            Self::Uncertain(error) => write!(output, "shutdown commit result uncertain: {error}"),
        }
    }
}

impl std::error::Error for ShutdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnsupportedFeature => None,
            Self::BeforeDispatch(error) | Self::BeforeCommit(error) | Self::Uncertain(error) => {
                Some(error.as_ref())
            }
        }
    }
}

/// A validated PREPARED acknowledgement borrowing the exact same stream.
///
/// The caller should durably record the exact boot and nonce before
/// committing. Dropping this value never sends COMMIT.
pub struct ShutdownPrepared<'a, S> {
    stream: &'a mut S,
    deadline: Instant,
    request: ShutdownRequest,
}

impl<S: ByteStream> ShutdownPrepared<'_, S> {
    /// The boot and request the guest confirmed prepared.
    pub fn request(&self) -> ShutdownRequest {
        self.request
    }

    /// Commit once, without redial or fallback. This gate consumes itself.
    ///
    /// On error, the effect may already have happened. Do not retry COMMIT.
    pub fn commit(self) -> std::result::Result<ShutdownAccepted, ShutdownError> {
        check_reply(
            self.stream,
            self.deadline,
            self.request,
            ShutdownPhase::Commit,
            ShutdownPhase::Accepted,
        )
        .map_err(ShutdownError::Uncertain)?;
        Ok(ShutdownAccepted {
            request: self.request,
        })
    }
}

/// The guest acknowledged the prepared request, not that the VM is stopped.
#[derive(Debug, PartialEq, Eq)]
pub struct ShutdownAccepted {
    request: ShutdownRequest,
}

impl ShutdownAccepted {
    /// The exact boot and Stop data from the verified acknowledgement.
    pub fn request(&self) -> ShutdownRequest {
        self.request
    }
}

/// Negotiate and prepare guest shutdown with one absolute deadline.
///
/// The caller must authenticate this already-held stream. This function
/// cannot dial, fall back, send COMMIT, or observe terminal VMM state.
pub fn shutdown_prepare_on_stream<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
    request: ShutdownRequest,
) -> std::result::Result<ShutdownPrepared<'_, S>, ShutdownError> {
    let response = write_frame(stream, &[OP_PING, PROTOCOL_VERSION], deadline)
        .and_then(|()| read_frame_bounded(stream, deadline, 2))
        .map_err(ShutdownError::BeforeDispatch)?;
    let required = OP_FEATURE_V2 | OP_FEATURE_SHUTDOWN;
    if !matches!(response.as_slice(), [OP_PING, bits] if bits & required == required) {
        return Err(ShutdownError::UnsupportedFeature);
    }
    check_reply(
        stream,
        deadline,
        request,
        ShutdownPhase::Prepare,
        ShutdownPhase::Prepared,
    )
    .map_err(ShutdownError::BeforeCommit)?;
    Ok(ShutdownPrepared {
        stream,
        deadline,
        request,
    })
}

fn check_reply(
    stream: &mut impl ByteStream,
    deadline: Instant,
    request: ShutdownRequest,
    sent: ShutdownPhase,
    expected: ShutdownPhase,
) -> Result<()> {
    write_frame(stream, &request.encode(sent), deadline)?;
    // A bounded ERROR reply carries the cause (for example a still-live
    // guest process), never an acknowledgement. Escape it for diagnostics.
    let response = read_frame_bounded(stream, deadline, 256)?;
    if response.first() == Some(&OP_ERROR) {
        let reason = parse_error_reply(&response)?;
        bail!("guest refused shutdown: {reason:?}");
    }
    let observed = ShutdownRequest::decode(&response, expected)
        .context("guest did not return the expected shutdown acknowledgement")?;
    if observed != request {
        bail!("guest shutdown acknowledgement did not match the boot and request");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::OP_FEATURE_EXEC2;
    use std::io::{self, Cursor, Read, Write};
    use std::time::Duration;

    struct MemoryStream {
        replies: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl MemoryStream {
        fn new(replies: &[&[u8]]) -> Self {
            Self {
                replies: Cursor::new(frames(replies)),
                sent: Vec::new(),
            }
        }
    }

    impl Read for MemoryStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.replies.read(buffer)
        }
    }

    impl Write for MemoryStream {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ByteStream for MemoryStream {
        fn set_deadline(&mut self, _deadline: Instant) -> io::Result<()> {
            Ok(())
        }
    }

    fn frames(parts: &[&[u8]]) -> Vec<u8> {
        let mut framed = Vec::new();
        for part in parts {
            framed.extend_from_slice(&(part.len() as u32).to_be_bytes());
            framed.extend_from_slice(part);
        }
        framed
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    fn ids() -> ShutdownRequest {
        ShutdownRequest::new([17; 16], [19; 16]).unwrap()
    }

    const SUPPORTED: &[u8] = &[OP_PING, OP_FEATURE_V2 | OP_FEATURE_SHUTDOWN];

    #[test]
    fn wire_shape_is_exact_and_identifiers_are_nonzero() {
        let request = ids();
        let mut wire = request.encode(ShutdownPhase::Prepare).to_vec();
        assert_eq!(&wire[..2], &[b'Q', 1]);
        assert_eq!(&wire[2..18], &[17; 16]);
        assert_eq!(&wire[18..], &[19; 16]);
        assert_eq!(
            ShutdownRequest::decode(&wire, ShutdownPhase::Prepare).unwrap(),
            request
        );
        assert!(ShutdownRequest::decode(&wire, ShutdownPhase::Commit).is_err());
        assert!(ShutdownRequest::decode(&wire[..33], ShutdownPhase::Prepare).is_err());
        wire.push(0);
        assert!(ShutdownRequest::decode(&wire, ShutdownPhase::Prepare).is_err());
        assert!(ShutdownRequest::new([0; 16], [19; 16]).is_err());
        assert!(ShutdownRequest::new([17; 16], [0; 16]).is_err());
    }

    #[test]
    fn old_peers_receive_ping_only() {
        for reply in [&[OP_PING][..], &[OP_PING, OP_FEATURE_V2 | OP_FEATURE_EXEC2]] {
            let mut stream = MemoryStream::new(&[reply]);
            assert!(matches!(
                shutdown_prepare_on_stream(&mut stream, deadline(), ids()),
                Err(ShutdownError::UnsupportedFeature)
            ));
            assert_eq!(stream.sent, frames(&[&[OP_PING, PROTOCOL_VERSION]]));
        }
    }

    #[test]
    fn prepare_never_sends_commit_until_consumed() {
        let request = ids();
        let mut stream = MemoryStream::new(&[SUPPORTED, &request.encode(ShutdownPhase::Prepared)]);
        {
            let prepared = shutdown_prepare_on_stream(&mut stream, deadline(), request).unwrap();
            assert_eq!(prepared.request(), request);
        }
        assert_eq!(
            stream.sent,
            frames(&[
                &[OP_PING, PROTOCOL_VERSION],
                &request.encode(ShutdownPhase::Prepare)
            ])
        );
    }

    #[test]
    fn commit_accepts_matching_boot_and_nonce_on_the_held_stream() {
        let request = ids();
        let mut stream = MemoryStream::new(&[
            SUPPORTED,
            &request.encode(ShutdownPhase::Prepared),
            &request.encode(ShutdownPhase::Accepted),
        ]);
        let accepted = shutdown_prepare_on_stream(&mut stream, deadline(), request)
            .unwrap()
            .commit()
            .unwrap();
        assert_eq!(accepted.request(), request);
        assert_eq!(
            stream.sent,
            frames(&[
                &[OP_PING, PROTOCOL_VERSION],
                &request.encode(ShutdownPhase::Prepare),
                &request.encode(ShutdownPhase::Commit),
            ])
        );
    }

    #[test]
    fn wrong_prepared_or_oversize_reads_never_write_commit() {
        let request = ids();
        let wrong = ShutdownRequest::new([18; 16], [19; 16]).unwrap();
        for reply in [&wrong.encode(ShutdownPhase::Prepared)[..], &[b'x'; 1025]] {
            let mut stream = MemoryStream::new(&[SUPPORTED, reply]);
            assert!(matches!(
                shutdown_prepare_on_stream(&mut stream, deadline(), request),
                Err(ShutdownError::BeforeCommit(_))
            ));
            assert_eq!(
                stream.sent,
                frames(&[
                    &[OP_PING, PROTOCOL_VERSION],
                    &request.encode(ShutdownPhase::Prepare)
                ])
            );
        }
    }

    #[test]
    fn wrong_or_missing_accepted_is_uncertain_without_another_commit() {
        let request = ids();
        let wrong = ShutdownRequest::new([17; 16], [21; 16]).unwrap();
        let mismatch = wrong.encode(ShutdownPhase::Accepted);
        for replies in [
            vec![SUPPORTED, &request.encode(ShutdownPhase::Prepared)[..]],
            vec![
                SUPPORTED,
                &request.encode(ShutdownPhase::Prepared)[..],
                &mismatch,
            ],
        ] {
            let mut stream = MemoryStream::new(&replies);
            let result = shutdown_prepare_on_stream(&mut stream, deadline(), request)
                .unwrap()
                .commit();
            assert!(matches!(result, Err(ShutdownError::Uncertain(_))));
            assert_eq!(
                stream.sent,
                frames(&[
                    &[OP_PING, PROTOCOL_VERSION],
                    &request.encode(ShutdownPhase::Prepare),
                    &request.encode(ShutdownPhase::Commit),
                ])
            );
        }
    }

    #[test]
    fn expired_deadline_does_not_write_a_request() {
        let mut stream = MemoryStream::new(&[]);
        assert!(matches!(
            shutdown_prepare_on_stream(&mut stream, Instant::now(), ids()),
            Err(ShutdownError::BeforeDispatch(_))
        ));
        assert!(stream.sent.is_empty());
    }
}
