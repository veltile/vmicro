//! vmcrate serial control protocol v1/v2 — transport-neutral client framing.
//!
//! Ported verbatim from `mod serial_rpc` in vmcrate's (tartctl repo)
//! `src/guest_transport.rs`, split into a dialing trait pair
//! ([`ByteStreamDialer`]/[`ByteStream`]), the wire helpers ([`framing`]), and
//! a stateless client ([`SerialRpcClient`]). The v1 bytes are identical to
//! the vmcrate implementation; the guest-side peer is
//! `guest/agent-linux-x86_64/serial_relay.py` (copied unchanged into this
//! repo).
//!
//! # v1 framing (all integers big-endian, one request per connection)
//!
//! - `frame = u32 length + payload`, `length <= MAX_FRAME_BYTES`; the server
//!   closes the connection after exactly one reply.
//! - `PING` (`0x50`, no body) -> reply payload: single `0x50` byte.
//! - `EXEC` (`0x45`): `u32 argc` + `argc * (u32 len + bytes)` argv entries +
//!   `u32 stdin_len` + stdin bytes. Reply: `0x45` + `u32 exit code` (0..=255,
//!   the process exit code) + `u32 stdout_len` + stdout + `u32 stderr_len` +
//!   stderr.
//! - `ERROR` (`0x21`): `u32 len` + UTF-8 message — the relay refused the
//!   request.
//!
//! Unknown opcodes, truncated replies, announced frames above the cap, and
//! exit codes outside 0..=255 all fail closed. VM lifecycle (spawn/stop,
//! teardown) stays with the backend/supervisor layer of this repo, never in
//! the protocol client.
//!
//! # v2 additions
//!
//! The v2 revision adds the opcodes `STREAM` (persistent duplex channel for
//! the broker pump), `CANCEL` (cancel an in-flight operation on the relay),
//! `COPY_IN` / `EXPORT_DIFF` (bulk file transfer in/out, replacing v1's
//! "bulk transfers stay off the control channel" stance), and a per-exec
//! deadline field inside EXEC2 (v1 carries no deadline; the host
//! bounds every exchange). The v1 framing stays byte-identical in v2: same
//! length prefix, same cap, and v1
//! `PING`/`EXEC`/`ERROR` keep their exact semantics — v2 only grows the
//! opcode space. The client exposes versioned feature probing, EXEC2 and
//! CANCEL; relay execution semantics are negotiated by the PING feature byte.
//! `STATS` and `FLUSH_ROOT` keep their versioned PING and negotiated
//! operation on one connection; ordinary one-shot requests are unchanged.

pub mod dial;
pub mod framing;
pub mod guest_logs;
pub mod shutdown;
pub mod stats;

#[cfg(unix)]
pub mod unix;

pub use dial::{ByteStream, ByteStreamDialer, DialerKind};
pub use framing::{
    ExecOutcome, MAX_FRAME_BYTES, MAX_TRANSFER_BLOB_BYTES, OP_CANCEL, OP_COPY_IN, OP_ERROR,
    OP_EXEC, OP_EXEC_RESULT, OP_EXEC2, OP_EXPORT_DIFF, OP_FEATURE_CANCEL, OP_FEATURE_EXEC_RESULT,
    OP_FEATURE_EXEC2, OP_FEATURE_STREAM, OP_FEATURE_V2, OP_PING, OP_STREAM, PROTOCOL_VERSION,
    TransferEntry,
};
pub use framing::{OP_FEATURE_FLUSH_ROOT, OP_FEATURE_FLUSH_WORKSPACE, OP_FLUSH_ROOT};
pub use shutdown::{
    GuestShutdownAck, ShutdownError, ShutdownRequest, shutdown_guest, shutdown_guest_checked,
};
#[cfg(unix)]
pub use unix::UnixSocketDialer;

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsString;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
/// Result of probing whether a peer supports protocol v2.
pub enum NegotiationOutcome {
    /// The peer replied to versioned PING using the v1 one-byte reply.
    V1Peer,
    /// The peer supports v2 and returned its feature bitmask.
    V2 {
        /// Feature bitmask returned by the peer's versioned PING.
        features: u8,
    },
}
#[derive(Debug)]
/// Failure while negotiating protocol features with a peer.
pub enum NegotiationError {
    /// The endpoint could not be dialed.
    Dial(anyhow::Error),
    /// The negotiation budget expired or could not be represented.
    Deadline(anyhow::Error),
    /// The peer returned neither a valid v1 nor v2 PING reply.
    MalformedReply(Vec<u8>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Readiness derived from the capabilities advertised by a peer.
pub struct GuestReadiness {
    /// The peer advertises v2 and the `FLUSH_ROOT` capability.
    pub flush_ready: bool,
    /// The peer advertises v2 and the EXEC2 capability.
    pub exec2_ready: bool,
}
impl GuestReadiness {
    /// Build readiness flags from a successful feature negotiation.
    #[must_use]
    pub const fn from_negotiation(outcome: &NegotiationOutcome) -> Self {
        let bits = match outcome {
            NegotiationOutcome::V1Peer => 0,
            NegotiationOutcome::V2 { features } => *features,
        };
        Self {
            flush_ready: bits & (OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT)
                == (OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT),
            exec2_ready: bits & (OP_FEATURE_V2 | OP_FEATURE_EXEC2)
                == (OP_FEATURE_V2 | OP_FEATURE_EXEC2),
        }
    }
}
#[derive(Debug)]
/// Typed outcomes for a bounded `FLUSH_ROOT` request.
pub enum FlushRootError {
    /// The peer did not advertise v2 and `FLUSH_ROOT` support.
    UnsupportedFeature,
    /// The endpoint or protocol exchange failed before the deadline.
    Transport(anyhow::Error),
    /// The total operation budget expired.
    Deadline,
    /// The peer returned a reply other than the one-byte `FLUSH_ROOT` ack.
    WrongReply(Vec<u8>),
}

impl std::fmt::Display for FlushRootError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedFeature => formatter.write_str("peer does not support FLUSH_ROOT"),
            Self::Transport(error) => write!(formatter, "FLUSH_ROOT transport error: {error}"),
            Self::Deadline => formatter.write_str("FLUSH_ROOT deadline exceeded"),
            Self::WrongReply(reply) => write!(formatter, "unexpected FLUSH_ROOT reply: {reply:?}"),
        }
    }
}

impl std::error::Error for FlushRootError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Bounded exec/probe budgets, mirroring vmcrate's `ExecLimits` so the
/// fail-closed verdicts stay identical on both sides of the wire.
#[derive(Debug, Clone)]
pub struct ExecLimits {
    /// Hard wall-clock budget for one dial + request + reply exchange.
    pub timeout: Duration,
    /// Cap on the stdin bytes one EXEC may carry.
    pub max_stdin_bytes: usize,
    /// Cap on returned stdout; larger replies fail closed.
    pub max_stdout_bytes: usize,
    /// Cap on returned stderr; larger replies fail closed.
    pub max_stderr_bytes: usize,
}

/// Negotiate and acknowledge guest root flush on this already-connected
/// stream under the given absolute deadline.
///
/// No reconnect, fallback, or identity check is performed. Callers that
/// require peer authentication must bracket this call with their own
/// observations of the same stream.
///
/// # Errors
///
/// Returns [`FlushRootError::UnsupportedFeature`] when the peer's versioned
/// PING does not advertise the required features, [`FlushRootError::Deadline`]
/// when the absolute deadline passes mid-exchange, [`FlushRootError::Transport`]
/// when the stream I/O fails, and [`FlushRootError::WrongReply`] when the ack
/// is not the expected one-byte reply.
pub fn flush_root_on_stream<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
) -> std::result::Result<(), FlushRootError> {
    flush_filesystems_on_stream(stream, deadline, OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT)
}

fn flush_filesystems_on_stream<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
    required: u8,
) -> std::result::Result<(), FlushRootError> {
    let features = framing::write_frame(stream, &[OP_PING, PROTOCOL_VERSION], deadline)
        .and_then(|()| framing::read_frame_bounded(stream, deadline, 2))
        .map_err(|e| {
            if Instant::now() >= deadline {
                FlushRootError::Deadline
            } else {
                FlushRootError::Transport(e)
            }
        })?;
    if features.len() != 2 || features[0] != OP_PING || features[1] & required != required {
        return Err(FlushRootError::UnsupportedFeature);
    }
    framing::write_frame(stream, &[OP_FLUSH_ROOT], deadline).map_err(|e| {
        if Instant::now() >= deadline {
            FlushRootError::Deadline
        } else {
            FlushRootError::Transport(e)
        }
    })?;
    let reply = framing::read_frame_bounded(stream, deadline, 1024).map_err(|e| {
        if Instant::now() >= deadline {
            FlushRootError::Deadline
        } else {
            FlushRootError::Transport(e)
        }
    })?;
    if reply != [OP_FLUSH_ROOT] {
        return Err(FlushRootError::WrongReply(reply));
    }
    Ok(())
}

/// Bounded guest exec/probe channel speaking protocol v1 over any
/// [`ByteStreamDialer`].
///
/// Stateless: every operation dials the endpoint once, exchanges one framed
/// request/reply pair, and closes — nothing persists between calls, per the
/// v1 one-request-per-connection rule.
#[derive(Debug)]
pub struct SerialRpcClient<D: ByteStreamDialer> {
    dialer: D,
}

#[derive(Clone, Copy)]
struct ExecTiming {
    deadline: SystemTime,
    budget: Duration,
}

impl<D: ByteStreamDialer> SerialRpcClient<D> {
    /// Bind the client to a dialer (endpoint selection lives in the dialer,
    /// not here — the framing layer stays transport-neutral).
    pub const fn new(dialer: D) -> Self {
        Self { dialer }
    }

    /// Health/ready probe: dial the endpoint and complete one `PING`
    /// exchange within `budget`. A missing endpoint, a non-socket file, or a
    /// silent relay all fail closed.
    ///
    /// # Errors
    ///
    /// Returns the dial, framing, or parse error for a missing endpoint, a
    /// truncated or malformed PING reply, or an exhausted budget.
    pub fn probe(&self, budget: Duration) -> Result<()> {
        let deadline = deadline_after(budget, "serial RPC probe budget is out of range")?;
        // No extra context: dial errors already describe the endpoint (and
        // callers match on them, mirroring vmcrate's assertions).
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(&mut stream, &[OP_PING], deadline)?;
        if (response.len() == 1 || response.len() == 2) && response[0] == OP_PING {
            return Ok(());
        }
        bail!(
            "unexpected serial RPC reply opcode 0x{:02X} for ping",
            response.first().copied().unwrap_or(0)
        );
    }

    /// Probe the endpoint and distinguish v1 peers from v2 peers with features.
    ///
    /// # Errors
    ///
    /// Returns [`NegotiationError::Deadline`] when the budget cannot be
    /// applied or expires, [`NegotiationError::Dial`] when the endpoint
    /// cannot be dialed or the exchange fails, and
    /// [`NegotiationError::MalformedReply`] when the PING reply is neither a
    /// valid v1 nor a valid v2 reply.
    pub fn negotiate(
        &self,
        budget: Duration,
    ) -> std::result::Result<NegotiationOutcome, NegotiationError> {
        let deadline = deadline_after(budget, "serial RPC probe budget is out of range")
            .map_err(NegotiationError::Deadline)?;
        let mut stream = self
            .dialer
            .dial(deadline)
            .map_err(|e| NegotiationError::Dial(e.into()))?;
        let response =
            exchange(&mut stream, &[OP_PING, PROTOCOL_VERSION], deadline).map_err(|e| {
                if Instant::now() >= deadline {
                    NegotiationError::Deadline(e)
                } else {
                    NegotiationError::Dial(e)
                }
            })?;
        if response == [OP_PING] {
            return Ok(NegotiationOutcome::V1Peer);
        }
        if response.len() == 2 && response[0] == OP_PING && response[1] & OP_FEATURE_V2 != 0 {
            return Ok(NegotiationOutcome::V2 {
                features: response[1],
            });
        }
        Err(NegotiationError::MalformedReply(response))
    }

    /// Bounded guest exec: argv and optional stdin in, exit status plus
    /// bounded stdout/stderr out, the whole exchange capped by
    /// `limits.timeout`. Unlike the vmcrate original (which enforced the
    /// stdin cap one layer up), the cap is enforced here so an oversized
    /// stdin fails closed before any byte moves.
    ///
    /// # Errors
    ///
    /// Returns an error when argv is empty, the stdin exceeds the cap, the
    /// deadline budget is out of range, the request cannot be encoded, the
    /// endpoint cannot be dialed, or the reply is malformed.
    pub fn exec(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: &ExecLimits,
    ) -> Result<ExecOutcome> {
        if argv.is_empty() {
            bail!("guest command argv must not be empty");
        }
        let input = input.unwrap_or(&[]);
        if input.len() > limits.max_stdin_bytes {
            bail!(
                "serial RPC stdin of {} bytes exceeds the {}-byte exec limit",
                input.len(),
                limits.max_stdin_bytes
            );
        }
        let deadline = deadline_after(limits.timeout, "serial RPC timeout is out of range")?;
        let request = framing::build_exec_request(argv, input)?;
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(&mut stream, &request, deadline)?;
        framing::parse_exec_reply(&response, limits)
    }

    /// Request the relay's v2 feature bitmask using versioned PING.
    ///
    /// # Errors
    ///
    /// Returns an error when the budget is out of range, the endpoint
    /// cannot be dialed, or the versioned PING reply is malformed.
    pub fn probe_features(&self, budget: Duration) -> Result<u8> {
        let deadline = deadline_after(budget, "serial RPC probe budget is out of range")?;
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(&mut stream, &[OP_PING, PROTOCOL_VERSION], deadline)?;
        if response.len() != 2 || response[0] != OP_PING || response[1] & OP_FEATURE_V2 == 0 {
            bail!("malformed versioned serial RPC PING reply");
        }
        Ok(response[1])
    }

    /// Collect optional Linux guest counters, sharing one budget for the
    /// feature probe and request on one connection. Older peers are not sent `STATS`.
    ///
    /// # Errors
    ///
    /// Returns an error when the budget is out of range, the exchange fails
    /// or times out, or the STATS reply is malformed.
    pub fn guest_stats(&self, budget: Duration) -> Result<Option<stats::GuestStats>> {
        let deadline = deadline_after(budget, "guest stats timeout is out of range")?;
        let mut stream = self.dialer.dial(deadline)?;
        framing::write_frame(&mut stream, &[OP_PING, PROTOCOL_VERSION], deadline)?;
        let response = framing::read_frame_bounded(&mut stream, deadline, 2)?;
        if response == [OP_PING] {
            return Ok(None);
        }
        if response.len() != 2 || response[0] != OP_PING || response[1] & OP_FEATURE_V2 == 0 {
            bail!("malformed versioned serial RPC PING reply");
        }
        if response[1] & stats::FEATURE_STATS == 0 {
            return Ok(None);
        }
        framing::write_frame(&mut stream, &[stats::OP_STATS], deadline)?;
        let response = framing::read_frame_bounded(&mut stream, deadline, stats::REPLY_LEN)?;
        stats::GuestStats::decode(&response).map(Some)
    }

    /// Negotiate and acknowledge guest root flush on one connection and budget.
    ///
    /// # Errors
    ///
    /// Returns the same variants as [`flush_root_on_stream`]: unsupported
    /// features, transport failure, expired budget, or a wrong reply.
    pub fn flush_root(&self, budget: Duration) -> std::result::Result<(), FlushRootError> {
        self.flush_filesystems(budget, OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT)
    }

    /// Require the guest to flush both root and its separate writable workspace.
    ///
    /// # Errors
    ///
    /// Returns the same variants as [`flush_root_on_stream`]: unsupported
    /// features, transport failure, expired budget, or a wrong reply.
    pub fn flush_root_and_workspace(
        &self,
        budget: Duration,
    ) -> std::result::Result<(), FlushRootError> {
        self.flush_filesystems(
            budget,
            OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT | OP_FEATURE_FLUSH_WORKSPACE,
        )
    }

    fn flush_filesystems(
        &self,
        budget: Duration,
        required: u8,
    ) -> std::result::Result<(), FlushRootError> {
        let deadline = deadline_after(budget, "guest flush timeout is out of range")
            .map_err(FlushRootError::Transport)?;
        let mut stream = self
            .dialer
            .dial(deadline)
            .map_err(|e| FlushRootError::Transport(e.into()))?;
        flush_filesystems_on_stream(&mut stream, deadline, required)
    }

    /// Run EXEC2. `deadline` is an absolute Unix wall-clock deadline used by
    /// the guest; the host exchange remains bounded to one day.
    ///
    /// # Errors
    ///
    /// Returns an error when argv is empty, the deadline predates the Unix
    /// epoch or overflows, the request cannot be encoded, the endpoint
    /// cannot be dialed, or the reply is malformed.
    pub fn exec2(
        &self,
        argv: &[OsString],
        stdin: Option<&[u8]>,
        deadline: SystemTime,
    ) -> Result<ExecOutcome> {
        self.exec2_with_budget(argv, stdin, deadline, Duration::from_hours(24))
    }

    /// Run EXEC2 with a separate host-side exchange budget.
    ///
    /// `deadline` is sent to the guest as an absolute Unix epoch deadline;
    /// `budget` bounds the host's dial and exchange, capped at one day.
    ///
    /// # Errors
    ///
    /// Returns an error when argv is empty, the deadline predates the Unix
    /// epoch or overflows, the budget is out of range, the request cannot be
    /// encoded, the endpoint cannot be dialed, the relay reports an ERROR
    /// frame, or the reply is malformed.
    pub fn exec2_with_budget(
        &self,
        argv: &[OsString],
        stdin: Option<&[u8]>,
        deadline: SystemTime,
        budget: Duration,
    ) -> Result<ExecOutcome> {
        self.deadline_exec(argv, stdin, ExecTiming { deadline, budget }, OP_EXEC2)
    }

    /// Run `EXEC_RESULT` on a peer that advertises its feature. A signal is
    /// distinct from a normal exit (for example, exit 143 vs SIGTERM).
    ///
    /// # Errors
    /// Returns an error for an invalid request or an unconfirmed reply.
    pub fn exec_result(
        &self,
        argv: &[OsString],
        stdin: Option<&[u8]>,
        deadline: SystemTime,
        budget: Duration,
    ) -> Result<ExecOutcome> {
        self.deadline_exec(argv, stdin, ExecTiming { deadline, budget }, OP_EXEC_RESULT)
    }

    fn deadline_exec(
        &self,
        argv: &[OsString],
        stdin: Option<&[u8]>,
        timing: ExecTiming,
        opcode: u8,
    ) -> Result<ExecOutcome> {
        if argv.is_empty() {
            bail!("guest command argv must not be empty");
        }
        let deadline_ms: u64 = timing
            .deadline
            .duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow!("EXEC2 deadline predates Unix epoch"))?
            .as_millis()
            .try_into()
            .map_err(|_| anyhow!("EXEC2 deadline is out of range"))?;
        let mut request = framing::build_exec2_request(argv, stdin.unwrap_or(&[]), deadline_ms)?;
        request[0] = opcode;
        let host_deadline = deadline_after(
            timing.budget.min(Duration::from_hours(24)),
            "serial RPC timeout is out of range",
        )?;
        let mut stream = self.dialer.dial(host_deadline)?;
        let mut response = exchange(&mut stream, &request, host_deadline)?;
        if response.first() == Some(&OP_ERROR) {
            let message = framing::parse_error_reply(&response)
                .context("malformed serial RPC ERROR reply")?;
            bail!("serial RPC relay reported an error: {message}");
        }
        if response.first() != Some(&opcode) {
            bail!("unexpected serial RPC reply opcode for deadline-bearing EXEC");
        }
        let limits = ExecLimits {
            timeout: Duration::from_hours(24),
            max_stdin_bytes: MAX_FRAME_BYTES,
            max_stdout_bytes: MAX_FRAME_BYTES,
            max_stderr_bytes: MAX_FRAME_BYTES,
        };
        if opcode == OP_EXEC_RESULT {
            framing::parse_exec_result_reply(&response, &limits)
        } else {
            response[0] = OP_EXEC;
            framing::parse_exec_reply(&response, &limits)
        }
    }

    /// Cancel an active process group and validate the echoed-id acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns an error when the budget is out of range, the endpoint cannot
    /// be dialed, or the CANCEL acknowledgement is malformed.
    pub fn cancel(&self, exec_generation: u32, budget: Duration) -> Result<bool> {
        let deadline = deadline_after(budget, "serial RPC cancel budget is out of range")?;
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(
            &mut stream,
            &framing::build_cancel_request(exec_generation),
            deadline,
        )?;
        if response.len() != 6
            || response[0] != OP_CANCEL
            || response[1..5] != exec_generation.to_be_bytes()
            || response[5] > 1
        {
            bail!("malformed serial RPC CANCEL acknowledgement");
        }
        Ok(response[5] == 1)
    }

    /// Copy bounded regular-file entries into the guest workspace.
    ///
    /// # Errors
    ///
    /// Returns an error when the entries cannot be encoded (too many, a path
    /// too long, or a blob above the transfer cap), the budget is out of
    /// range, the exchange fails, or the acknowledgement is malformed.
    pub fn copy_in(&self, entries: &[TransferEntry], budget: Duration) -> Result<()> {
        let request = framing::build_copy_in(entries)?;
        let deadline = deadline_after(budget, "serial RPC timeout is out of range")?;
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(&mut stream, &request, deadline)?;
        if response.first() == Some(&OP_ERROR) {
            bail!(
                "serial RPC relay reported an error: {}",
                framing::parse_error_reply(&response)?
            );
        }
        if response != [OP_COPY_IN] {
            bail!("malformed COPY_IN acknowledgement");
        }
        Ok(())
    }

    /// Retrieve the guest workspace snapshot as bounded transfer entries.
    ///
    /// # Errors
    ///
    /// Returns an error when the budget is out of range, the exchange fails,
    /// or the reply is malformed (wrong opcode, oversized blob, trailing
    /// bytes).
    pub fn export_diff(&self, budget: Duration) -> Result<Vec<TransferEntry>> {
        let deadline = deadline_after(budget, "serial RPC timeout is out of range")?;
        let mut stream = self.dialer.dial(deadline)?;
        let response = exchange(&mut stream, &[OP_EXPORT_DIFF], deadline)?;
        if response.first() == Some(&OP_ERROR) {
            bail!(
                "serial RPC relay reported an error: {}",
                framing::parse_error_reply(&response)?
            );
        }
        framing::parse_export_diff(&response)
    }
}

/// One request, one reply, one connection — bounded by `deadline`.
fn exchange<S: ByteStream>(stream: &mut S, request: &[u8], deadline: Instant) -> Result<Vec<u8>> {
    framing::write_frame(stream, request, deadline)?;
    framing::read_frame(stream, deadline)
}

fn deadline_after(budget: Duration, message: &'static str) -> Result<Instant> {
    Instant::now()
        .checked_add(budget)
        .ok_or_else(|| anyhow!(message))
}

/// Experimental authenticated-route extension (not advertised).
pub mod route;
