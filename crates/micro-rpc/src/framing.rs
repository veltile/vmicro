//! v1 wire helpers: opcode bytes, the frame cap, and the exact
//! build/parse routines for one framed request/reply pair.
//!
//! Ported verbatim from `mod serial_rpc` in vmcrate's `src/guest_transport.rs`
//! (modulo transport neutrality: the I/O loops take any [`ByteStream`], and
//! EXEC replies decode into [`ExecOutcome`] instead of a Unix
//! `ExitStatus` so the crate stays host-agnostic).

use crate::ExecLimits;
use crate::dial::ByteStream;
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsString;
use std::io;
use std::time::Instant;

/// Wire opcodes (see the crate doc comment for the full v1 framing).
pub const OP_PING: u8 = b'P';
/// The protocol revision byte carried by a versioned PING request.
///
/// It is `[OP_PING, PROTOCOL_VERSION]` on the wire and is expected in the
/// body check of the versioned PING handler. Both peers use this constant;
/// the wire bytes are unchanged (2 = v2).
pub const PROTOCOL_VERSION: u8 = 2;
/// Execute a guest command using the v1 request and reply body.
pub const OP_EXEC: u8 = b'E';
/// Report a rejected or malformed request with a UTF-8 error message.
pub const OP_ERROR: u8 = b'!';
/// Persistent duplex stream request: u32 stream id, u32 purpose tag, bytes.
///
/// EXPLICIT PROTOCOL DECISION (D8): STREAM stays defined and fail-closed.
/// No peer advertises [`OP_FEATURE_STREAM`] and both the reference relay
/// and vmagent answer a STREAM request with one ERROR frame ("stream op
/// not supported"), so a stream request can never silently half-open. The
/// opcode and feature bit are reserved on the wire — they must not be
/// reused for another meaning — and hosts must never send STREAM. The
/// encode/decode helpers stay for conformance tests only.
pub const OP_STREAM: u8 = b'S';
/// Cancel a stream or exec generation, addressed by a u32 identifier.
pub const OP_CANCEL: u8 = b'X';
/// EXEC request with an absolute guest deadline in Unix milliseconds.
pub const OP_EXEC2: u8 = b'e';
/// Deadline-bearing EXEC request with a typed terminal outcome.
pub const OP_EXEC_RESULT: u8 = b'r';
/// Copy regular file entries into the guest workspace.
pub const OP_COPY_IN: u8 = b'I';
/// Return the guest workspace snapshot.
pub const OP_EXPORT_DIFF: u8 = b'D';
/// Maximum data bytes carried by one transfer entry.
pub const MAX_TRANSFER_BLOB_BYTES: usize = 6 * 1024 * 1024;
/// Advertises support for the v2 feature bitmask.
pub const OP_FEATURE_V2: u8 = 0x01;
/// Advertises support for persistent STREAM connections.
///
/// EXPLICIT PROTOCOL DECISION (D8): this bit is never advertised by any
/// peer; receivers that do implement STREAM only for the broker bridge
/// must still treat an unadvertised STREAM as a protocol error. Unknown
/// feature bits stay reserved and ignored.
pub const OP_FEATURE_STREAM: u8 = 0x02;
/// Advertises support for cancelling an active operation.
pub const OP_FEATURE_CANCEL: u8 = 0x04;
/// Advertises support for deadline-bearing EXEC2 requests.
pub const OP_FEATURE_EXEC2: u8 = 0x08;
/// Linux agent supports flushing its root disk before an orderly stop.
pub const OP_FEATURE_FLUSH_ROOT: u8 = 0x20;
/// The `FLUSH_ROOT` acknowledgement also covers the writable guest workspace.
pub const OP_FEATURE_FLUSH_WORKSPACE: u8 = 0x40;
/// Advertises the typed `EXEC_RESULT` operation.
pub const OP_FEATURE_EXEC_RESULT: u8 = 0x80;
/// Flush root filesystem; one-byte request and one-byte acknowledgement.
pub const OP_FLUSH_ROOT: u8 = b'F';

/// Hard cap for one protocol frame in either direction. The serial RPC
/// channel v1 has no verified bulk design, so anything larger fails closed.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// A successful EXEC outcome. The exit code is the guest process exit code
/// 0..=255; signal conventions (e.g. 128 + N) are the relay's, not ours.
#[derive(Debug)]
pub struct ExecOutcome {
    /// Guest process exit code, including relay signal conventions.
    pub exit_code: u8,
    /// Exact guest signal, present only in a typed `EXEC_RESULT` reply.
    pub signal: Option<u8>,
    /// Bytes captured from guest stdout.
    pub stdout: Vec<u8>,
    /// Bytes captured from guest stderr.
    pub stderr: Vec<u8>,
}

/// STREAM open request body, including opcode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRequest {
    /// Identifier used for subsequent frames on this stream.
    pub stream_id: u32,
    /// Caller-defined purpose tag associated with the stream.
    pub purpose_tag: u32,
    /// Optional bytes following the fixed STREAM request fields.
    pub initial: Vec<u8>,
}

/// Regular file entry encoded by `COPY_IN` or `EXPORT_DIFF`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferEntry {
    /// Guest-relative path bytes for this file.
    pub path: Vec<u8>,
    /// File permission bits carried on the wire.
    pub mode: u32,
    /// Complete file contents, limited by [`MAX_TRANSFER_BLOB_BYTES`].
    pub data: Vec<u8>,
}

fn encode_entries(opcode: u8, entries: &[TransferEntry]) -> Result<Vec<u8>> {
    let mut out = vec![opcode];
    put_u32(
        &mut out,
        u32::try_from(entries.len()).map_err(|_| anyhow!("too many transfer entries"))?,
    );
    for entry in entries {
        if entry.data.len() > MAX_TRANSFER_BLOB_BYTES {
            bail!("transfer blob exceeds 6 MiB");
        }
        put_u32(
            &mut out,
            u32::try_from(entry.path.len()).map_err(|_| anyhow!("transfer path too long"))?,
        );
        out.extend_from_slice(&entry.path);
        out.push(0); // v1 entry kind: regular file
        put_u32(&mut out, entry.mode);
        out.extend_from_slice(&(entry.data.len() as u64).to_be_bytes());
        out.extend_from_slice(&entry.data);
    }
    ensure_payload_size(&out)?;
    Ok(out)
}
fn decode_entries(payload: &[u8], opcode: u8) -> Result<Vec<TransferEntry>> {
    ensure_payload_size(payload)?;
    if payload.first() != Some(&opcode) {
        bail!("unexpected transfer opcode");
    }
    let mut pos = 1;
    let count = take_u32(payload, &mut pos)? as usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    if count > payload.len() / 16 {
        bail!("transfer entry count exceeds payload");
    }
    for _ in 0..count {
        let path_len = take_u32(payload, &mut pos)? as usize;
        let path = take_bytes(payload, &mut pos, path_len)?.to_vec();
        if take_bytes(payload, &mut pos, 1)?[0] != 0 {
            bail!("unsupported transfer entry kind");
        }
        let mode = take_u32(payload, &mut pos)?;
        let len_bytes = take_bytes(payload, &mut pos, 8)?;
        let len = u64::from_be_bytes(
            len_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid transfer length"))?,
        );
        let len: usize = len
            .try_into()
            .map_err(|_| anyhow!("transfer blob length overflows"))?;
        if len > MAX_TRANSFER_BLOB_BYTES {
            bail!("transfer blob exceeds 6 MiB");
        }
        let data = take_bytes(payload, &mut pos, len)?.to_vec();
        entries.push(TransferEntry { path, mode, data });
    }
    if pos != payload.len() {
        bail!("transfer payload has trailing bytes");
    }
    Ok(entries)
}
/// Encode `COPY_IN` entries into a bounded protocol payload.
///
/// # Errors
///
/// Returns an error when there are too many entries, a path is too long, or
/// a blob exceeds [`MAX_TRANSFER_BLOB_BYTES`], or the payload exceeds the
/// frame cap.
pub fn build_copy_in(entries: &[TransferEntry]) -> Result<Vec<u8>> {
    encode_entries(OP_COPY_IN, entries)
}
/// Decode a `COPY_IN` payload, rejecting malformed entries and trailing bytes.
///
/// # Errors
///
/// Returns an error when the opcode is unexpected, the payload exceeds the
/// frame cap, an entry declares an oversized blob, or the payload carries
/// trailing bytes.
pub fn parse_copy_in(payload: &[u8]) -> Result<Vec<TransferEntry>> {
    decode_entries(payload, OP_COPY_IN)
}
/// Encode workspace entries into an `EXPORT_DIFF` reply payload.
///
/// # Errors
///
/// Returns an error when there are too many entries, a path is too long, or
/// a blob exceeds [`MAX_TRANSFER_BLOB_BYTES`], or the payload exceeds the
/// frame cap.
pub fn build_export_diff(entries: &[TransferEntry]) -> Result<Vec<u8>> {
    encode_entries(OP_EXPORT_DIFF, entries)
}
/// Decode an `EXPORT_DIFF` payload, rejecting malformed entries and trailing bytes.
///
/// # Errors
///
/// Returns an error when the opcode is unexpected, the payload exceeds the
/// frame cap, an entry declares an oversized blob, or the payload carries
/// trailing bytes.
pub fn parse_export_diff(payload: &[u8]) -> Result<Vec<TransferEntry>> {
    decode_entries(payload, OP_EXPORT_DIFF)
}

/// Encode a `STREAM` open payload with its id, purpose, and optional initial bytes.
///
/// # Errors
///
/// Returns an error when the assembled payload exceeds the frame cap.
pub fn build_stream_request(stream_id: u32, purpose_tag: u32, initial: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![OP_STREAM];
    put_u32(&mut out, stream_id);
    put_u32(&mut out, purpose_tag);
    out.extend_from_slice(initial);
    ensure_payload_size(&out)?;
    Ok(out)
}

/// Decode a `STREAM` open payload and validate its fixed-width header.
///
/// # Errors
///
/// Returns an error when the opcode is unexpected or the payload is
/// truncated below the fixed-width header.
pub fn parse_stream_request(payload: &[u8]) -> Result<StreamRequest> {
    ensure_payload_size(payload)?;
    if payload.first() != Some(&OP_STREAM) {
        bail!("unexpected serial RPC stream opcode");
    }
    if payload.len() < 9 {
        bail!("serial RPC stream request is truncated");
    }
    let mut cursor = 1;
    let stream_id = take_u32(payload, &mut cursor)?;
    let purpose_tag = take_u32(payload, &mut cursor)?;
    Ok(StreamRequest {
        stream_id,
        purpose_tag,
        initial: payload[cursor..].to_vec(),
    })
}

/// Encode a CANCEL request for the supplied process-group or stream id.
#[must_use]
pub fn build_cancel_request(id: u32) -> Vec<u8> {
    let mut out = vec![OP_CANCEL];
    put_u32(&mut out, id);
    out
}

/// Decode a CANCEL request, rejecting payloads with an invalid size or opcode.
///
/// # Errors
///
/// Returns an error when the payload exceeds the frame cap or has an
/// invalid size or opcode.
pub fn parse_cancel_request(payload: &[u8]) -> Result<u32> {
    ensure_payload_size(payload)?;
    if payload.len() != 5 || payload.first() != Some(&OP_CANCEL) {
        bail!("malformed serial RPC cancel request");
    }
    let mut cursor = 1;
    take_u32(payload, &mut cursor)
}

/// Build EXEC2 with the v1 argv/stdin body followed by u64 `deadline_ms`.
///
/// # Errors
///
/// Returns an error when the underlying v1 body cannot be built or the
/// assembled payload exceeds the frame cap.
pub fn build_exec2_request(argv: &[OsString], input: &[u8], deadline_ms: u64) -> Result<Vec<u8>> {
    let v1 = build_exec_request(argv, input)?;
    let mut out = v1;
    out[0] = OP_EXEC2;
    out.extend_from_slice(&deadline_ms.to_be_bytes());
    ensure_payload_size(&out)?;
    Ok(out)
}

/// Validate and decode an EXEC2 request, returning its deadline and v1 body.
///
/// # Errors
///
/// Returns an error when the payload exceeds the frame cap, the opcode is
/// unexpected, the deadline bytes are missing, or the v1 body is invalid.
pub fn parse_exec2_request(payload: &[u8]) -> Result<(u64, Vec<u8>)> {
    parse_deadline_exec(payload, OP_EXEC2)
}

/// Validate an `EXEC_RESULT` request, returning its deadline and EXEC body.
///
/// # Errors
/// Returns an error for invalid input, a missing deadline, or an invalid body.
pub fn parse_exec_result_request(payload: &[u8]) -> Result<(u64, Vec<u8>)> {
    parse_deadline_exec(payload, OP_EXEC_RESULT)
}

fn parse_deadline_exec(payload: &[u8], expected: u8) -> Result<(u64, Vec<u8>)> {
    ensure_payload_size(payload)?;
    if payload.first() != Some(&expected) || payload.len() < 13 {
        bail!("malformed serial RPC EXEC2 request");
    }
    let split = payload.len() - 8;
    let deadline = u64::from_be_bytes(
        payload[split..]
            .try_into()
            .map_err(|_| anyhow!("malformed EXEC2 deadline"))?,
    );
    let mut body = payload[..split].to_vec();
    body[0] = OP_EXEC;
    validate_exec_body(&body)?;
    Ok((deadline, body))
}

fn validate_exec_body(payload: &[u8]) -> Result<()> {
    parse_exec_body(payload).map(|_| ())
}

/// Decode a v1 EXEC body (`OP_EXEC` + argv entries + stdin) into its argv
/// and stdin parts.
///
/// It accepts exactly the shape the guest peer accepts: argc >= 1, argv
/// entries not truncated, and a stdin length field that accounts for every
/// remaining byte (no trailing bytes are possible — a mismatch fails
/// closed).
///
/// # Errors
///
/// Returns an error when the opcode is unexpected, the payload is
/// truncated, argc is zero, or the stdin length does not match the
/// remaining bytes.
pub fn parse_exec_body(payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    if payload.first() != Some(&OP_EXEC) {
        bail!("malformed serial RPC EXEC body");
    }
    if payload.len() < 5 {
        bail!("EXEC payload too short for argc");
    }
    let mut cursor = 1;
    let arg_count = take_u32(payload, &mut cursor)? as usize;
    if arg_count == 0 {
        bail!("serial RPC EXEC request has empty argv");
    }
    let mut argv = Vec::with_capacity(arg_count.min(4096));
    for _ in 0..arg_count {
        let n = take_u32(payload, &mut cursor)? as usize;
        argv.push(take_bytes(payload, &mut cursor, n)?.to_vec());
    }
    let stdin_len = take_u32(payload, &mut cursor)? as usize;
    if stdin_len != payload.len() - cursor {
        bail!("serial RPC EXEC request stdin length mismatch");
    }
    let stdin = take_bytes(payload, &mut cursor, stdin_len)?.to_vec();
    Ok((argv, stdin))
}

fn ensure_payload_size(payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        bail!("serial RPC request exceeds the {MAX_FRAME_BYTES}-byte protocol cap");
    }
    Ok(())
}

/// Build one EXEC request payload (opcode + argv + stdin), bounds checked.
///
/// # Errors
///
/// Returns an error when argv has too many entries or a component exceeds
/// the frame cap.
pub fn build_exec_request(argv: &[OsString], input: &[u8]) -> Result<Vec<u8>> {
    let mut request = Vec::with_capacity(64);
    request.push(OP_EXEC);
    put_u32(
        &mut request,
        u32::try_from(argv.len())
            .map_err(|_| anyhow!("guest argv is too large for the serial protocol"))?,
    );
    for arg in argv {
        // `as_encoded_bytes` keeps this transport-neutral; Linux guests
        // receive the raw bytes back, so on Unix targets this is the
        // same `OsStrExt::as_bytes` the vmcrate original used.
        put_u32(&mut request, component_len(arg.as_encoded_bytes())?);
        request.extend_from_slice(arg.as_encoded_bytes());
    }
    put_u32(&mut request, component_len(input)?);
    request.extend_from_slice(input);
    Ok(request)
}

/// One argv/stdin component length as a u32, bounded by the frame cap so an
/// oversized component fails closed before any bytes are copied.
fn component_len(bytes: &[u8]) -> Result<u32> {
    let length = bytes.len();
    if length > MAX_FRAME_BYTES {
        bail!(
            "serial RPC component of {length} bytes exceeds the \
             {MAX_FRAME_BYTES}-byte protocol cap — bulk transfers do not \
             belong on the control channel"
        );
    }
    u32::try_from(length).map_err(|_| anyhow!("serial RPC component length overflows u32"))
}

fn put_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

/// Read one `u32` at `cursor`, advancing it. Truncation fails closed.
fn take_u32(payload: &[u8], cursor: &mut usize) -> Result<u32> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| anyhow!("serial RPC reply length overflows"))?;
    if end > payload.len() {
        bail!(
            "serial RPC reply is truncated ({} bytes, wanted {end})",
            payload.len()
        );
    }
    let bytes: [u8; 4] = payload[*cursor..end]
        .try_into()
        .map_err(|_| anyhow!("serial RPC reply framing error"))?;
    *cursor = end;
    Ok(u32::from_be_bytes(bytes))
}

/// Read `length` bytes at `cursor`, advancing it. Truncation fails closed.
fn take_bytes<'a>(payload: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .ok_or_else(|| anyhow!("serial RPC reply length overflows"))?;
    if end > payload.len() {
        bail!(
            "serial RPC reply is truncated ({} bytes, wanted {end})",
            payload.len()
        );
    }
    let bytes = &payload[*cursor..end];
    *cursor = end;
    Ok(bytes)
}

/// Write one framed request. The cap is checked before any byte moves.
///
/// # Errors
///
/// Returns an error when the payload exceeds the frame cap, the length does
/// not fit the u32 wire field, or the stream write fails or times out.
pub fn write_frame<S: ByteStream>(stream: &mut S, payload: &[u8], deadline: Instant) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        bail!(
            "serial RPC request of {} bytes exceeds the {MAX_FRAME_BYTES}-byte \
             protocol cap — bulk transfers do not belong on the control channel",
            payload.len()
        );
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| anyhow!("serial RPC request length overflows the u32 wire field"))?;
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(payload);
    write_exact_deadline(stream, &framed, deadline)
}

/// Read one framed reply, bounded and capped. The announced length is
/// checked before the body buffer is allocated.
///
/// # Errors
///
/// Returns an error when the prefix cannot be read in time, the announced
/// frame exceeds `MAX_FRAME_BYTES`, or the body cannot be read in time.
pub fn read_frame<S: ByteStream>(stream: &mut S, deadline: Instant) -> Result<Vec<u8>> {
    read_frame_bounded(stream, deadline, MAX_FRAME_BYTES)
}

pub(crate) fn read_frame_bounded<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
    cap: usize,
) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    read_exact_deadline(stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > cap {
        bail!(
            "serial RPC reply announces a {length}-byte frame, above the {cap}-byte protocol cap"
        );
    }
    let mut payload = vec![0u8; length];
    read_exact_deadline(stream, &mut payload, deadline)?;
    Ok(payload)
}

/// Parse an EXEC reply into bounded output. Anything but the exact v1
/// shape (opcode, exit code, both byte strings, no trailing bytes) fails
/// closed.
///
/// # Errors
///
/// Returns an error when the reply is empty, carries an ERROR frame, has an
/// unexpected opcode, reports an out-of-range exit code, carries stdout or
/// stderr above the configured caps, or is truncated or carries trailing
/// bytes.
pub fn parse_exec_reply(response: &[u8], limits: &ExecLimits) -> Result<ExecOutcome> {
    parse_exec_reply_for(response, limits, OP_EXEC)
}

/// Decode the terminal outcome of an `EXEC_RESULT` request.
///
/// # Errors
/// Rejects malformed, oversized, or out-of-range terminal results.
pub fn parse_exec_result_reply(response: &[u8], limits: &ExecLimits) -> Result<ExecOutcome> {
    parse_exec_reply_for(response, limits, OP_EXEC_RESULT)
}

fn parse_exec_reply_for(response: &[u8], limits: &ExecLimits, expected: u8) -> Result<ExecOutcome> {
    let opcode = response
        .first()
        .copied()
        .ok_or_else(|| anyhow!("serial RPC reply is empty"))?;
    if opcode == OP_ERROR {
        let message = parse_error_reply(response)?;
        bail!("serial RPC relay reported an error: {message}");
    }
    if opcode != expected {
        bail!("unexpected serial RPC reply opcode 0x{opcode:02X}");
    }
    let mut cursor = 1;
    let code = take_u32(response, &mut cursor)?;
    let (exit_code, signal) = decode_exec_status(code, expected == OP_EXEC_RESULT)?;
    let stdout_length = take_u32(response, &mut cursor)? as usize;
    if stdout_length > limits.max_stdout_bytes {
        bail!(
            "serial RPC stdout of {stdout_length} bytes exceeds the {}-byte exec limit",
            limits.max_stdout_bytes
        );
    }
    let stdout = take_bytes(response, &mut cursor, stdout_length)?.to_vec();
    let stderr_length = take_u32(response, &mut cursor)? as usize;
    if stderr_length > limits.max_stderr_bytes {
        bail!(
            "serial RPC stderr of {stderr_length} bytes exceeds the {}-byte exec limit",
            limits.max_stderr_bytes
        );
    }
    let stderr = take_bytes(response, &mut cursor, stderr_length)?.to_vec();
    if cursor != response.len() {
        bail!(
            "serial RPC exec reply carries {} trailing bytes",
            response.len() - cursor
        );
    }
    Ok(ExecOutcome {
        exit_code,
        signal,
        stdout,
        stderr,
    })
}

fn decode_exec_status(status: u32, typed: bool) -> Result<(u8, Option<u8>)> {
    if let Ok(code) = u8::try_from(status) {
        return Ok((code, None));
    }
    if typed && (257..=383).contains(&status) {
        let signal = u8::try_from(status - 256)?;
        return Ok((128 + signal, Some(signal)));
    }
    bail!("serial RPC relay reported an out-of-range exit code {status}");
}

/// Parse an ERROR reply (`0x21` + u32 length + UTF-8 message).
///
/// # Errors
///
/// Returns an error when the opcode is unexpected, the payload is
/// truncated, trailing bytes follow, or the message is not UTF-8.
pub fn parse_error_reply(response: &[u8]) -> Result<String> {
    if response.first() != Some(&OP_ERROR) {
        bail!("unexpected serial RPC reply opcode for ERROR");
    }
    let mut cursor = 1;
    let length = take_u32(response, &mut cursor)? as usize;
    let bytes = take_bytes(response, &mut cursor, length)?;
    if cursor != response.len() {
        bail!("serial RPC error reply carries trailing bytes");
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("serial RPC error reply is not UTF-8"))
}

fn write_exact_deadline<S: ByteStream>(
    stream: &mut S,
    bytes: &[u8],
    deadline: Instant,
) -> Result<()> {
    stream
        .set_deadline(deadline)
        .context("serial RPC cannot arm the write deadline")?;
    let mut offset = 0;
    while offset < bytes.len() {
        if Instant::now() >= deadline {
            bail!("serial RPC exchange timed out");
        }
        match stream.write(&bytes[offset..]) {
            Ok(0) => bail!("serial RPC endpoint closed the connection mid-exchange"),
            Ok(written) => offset += written,
            // The armed deadline fired (possibly a few milliseconds before
            // the wall clock; the loop-top check above owns the verdict).
            // No re-arm: a socket whose peer closed refuses further arming
            // on macOS (EINVAL), and its pending I/O is already unblocked.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("serial RPC write failed"),
        }
    }
    Ok(())
}

fn read_exact_deadline<S: ByteStream>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    stream
        .set_deadline(deadline)
        .context("serial RPC cannot arm the read deadline")?;
    let mut read = 0;
    while read < buffer.len() {
        if Instant::now() >= deadline {
            bail!("serial RPC exchange timed out");
        }
        match stream.read(&mut buffer[read..]) {
            Ok(0) => bail!("serial RPC endpoint closed the connection mid-exchange"),
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("serial RPC read failed"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    /// An in-memory `ByteStream`: framing helper tests must not depend on
    /// Unix sockets, and the fake wire bytes must not share the client's
    /// code paths (integration tests keep that rule too).
    struct MemStream {
        readable: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl MemStream {
        fn new(readable: Vec<u8>) -> Self {
            Self {
                readable: Cursor::new(readable),
                written: Vec::new(),
            }
        }
    }

    impl Read for MemStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.readable.read(buf)
        }
    }

    impl Write for MemStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ByteStream for MemStream {
        fn set_deadline(&mut self, _deadline: Instant) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_limits() -> ExecLimits {
        ExecLimits {
            timeout: std::time::Duration::from_secs(5),
            max_stdin_bytes: 128 * 1024,
            max_stdout_bytes: 128 * 1024,
            max_stderr_bytes: 4096,
        }
    }

    #[test]
    fn build_exec_request_frames_argv_and_stdin_byte_exact() {
        let argv = [
            OsString::from("relay"),
            OsString::from("two words"),
            OsString::from("bin\0bytes"),
        ];
        let request = build_exec_request(&argv, b"STDIN").unwrap();
        let mut expected = vec![OP_EXEC, 0, 0, 0, 3];
        expected.extend_from_slice(&5u32.to_be_bytes());
        expected.extend_from_slice(b"relay");
        expected.extend_from_slice(&9u32.to_be_bytes());
        expected.extend_from_slice(b"two words");
        expected.extend_from_slice(&9u32.to_be_bytes());
        expected.extend_from_slice(b"bin\0bytes");
        expected.extend_from_slice(&5u32.to_be_bytes());
        expected.extend_from_slice(b"STDIN");
        assert_eq!(request, expected);
    }

    #[test]
    fn copy_in_and_export_wire_round_trip_and_fail_closed() {
        let entry = TransferEntry {
            path: b"a.txt".to_vec(),
            mode: 0o644,
            data: b"hello".to_vec(),
        };
        let payload = build_copy_in(std::slice::from_ref(&entry)).unwrap();
        assert_eq!(parse_copy_in(&payload).unwrap(), vec![entry.clone()]);
        let reply = build_export_diff(std::slice::from_ref(&entry)).unwrap();
        assert_eq!(parse_export_diff(&reply).unwrap(), vec![entry]);
        let mut bad = payload.clone();
        let kind = 1 + 4 + 4 + b"a.txt".len();
        bad[kind] = 7;
        assert!(parse_copy_in(&bad).is_err());
        assert!(parse_copy_in(&payload[..payload.len() - 1]).is_err());
        assert!(
            build_copy_in(&[TransferEntry {
                path: b"x".to_vec(),
                mode: 0,
                data: vec![0; MAX_TRANSFER_BLOB_BYTES + 1]
            }])
            .is_err()
        );
    }

    #[test]
    fn v2_stream_cancel_and_exec2_round_trip_and_reject_malformed_payloads() {
        let stream = build_stream_request(0x0102_0304, 0xA0B0_C0D0, b"init").unwrap();
        assert_eq!(
            parse_stream_request(&stream).unwrap(),
            StreamRequest {
                stream_id: 0x0102_0304,
                purpose_tag: 0xA0B0_C0D0,
                initial: b"init".to_vec()
            }
        );
        assert!(parse_stream_request(&stream[..8]).is_err());

        let cancel = build_cancel_request(0x1122_3344);
        assert_eq!(parse_cancel_request(&cancel).unwrap(), 0x1122_3344);
        assert!(parse_cancel_request(&cancel[..4]).is_err());
        assert!(parse_cancel_request(&[OP_CANCEL, 0, 0, 0, 1, 2]).is_err());

        let argv = [OsString::from("echo"), OsString::from("ok")];
        let exec2 = build_exec2_request(&argv, b"in", 0x0102_0304_0506_0708).unwrap();
        assert_eq!(&exec2[..1], &[OP_EXEC2]);
        assert_eq!(
            &exec2[exec2.len() - 8..],
            &0x0102_0304_0506_0708u64.to_be_bytes()
        );
        let (deadline, body) = parse_exec2_request(&exec2).unwrap();
        assert_eq!(deadline, 0x0102_0304_0506_0708);
        assert_eq!(body, build_exec_request(&argv, b"in").unwrap());
        assert!(parse_exec2_request(&exec2[..exec2.len() - 1]).is_err());
        let mut malformed = vec![OP_EXEC2, 0, 0, 0, 1];
        malformed.extend_from_slice(&[0; 8]);
        assert!(parse_exec2_request(&malformed).is_err());
    }

    /// A deadline comfortably in the future: the deadline loops must never
    /// fire for these in-memory helpers.
    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(60)
    }

    #[test]
    fn write_frame_prefixes_the_big_endian_length() {
        let mut stream = MemStream::new(Vec::new());
        write_frame(&mut stream, b"payload", far_deadline()).unwrap();
        assert_eq!(stream.written, {
            let mut framed = 7u32.to_be_bytes().to_vec();
            framed.extend_from_slice(b"payload");
            framed
        });
    }

    #[test]
    fn write_frame_rejects_payloads_above_the_cap_before_writing() {
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        let mut stream = MemStream::new(Vec::new());
        let error = write_frame(&mut stream, &oversized, far_deadline())
            .unwrap_err()
            .to_string();
        assert!(error.contains("protocol cap"), "{error}");
        assert_eq!(stream.written, [] as [u8; 0]);
    }

    #[test]
    fn read_frame_round_trips_and_rejects_oversize_announcements() {
        let payload = b"reply-body".to_vec();
        let mut framed = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&payload);
        let mut stream = MemStream::new(framed.clone());
        assert_eq!(read_frame(&mut stream, far_deadline()).unwrap(), payload);

        // An announced frame above the cap is rejected before the body
        // buffer would be allocated.
        let mut stream = MemStream::new(u32::MAX.to_be_bytes().to_vec());
        let error = read_frame(&mut stream, far_deadline())
            .unwrap_err()
            .to_string();
        assert!(error.contains("protocol cap"), "{error}");
    }

    #[test]
    fn take_helpers_fail_closed_on_truncation() {
        let payload = [1u8, 2, 3, 4, 5];
        let mut cursor = 0;
        assert_eq!(take_u32(&payload, &mut cursor).unwrap(), 0x0102_0304);
        assert_eq!(cursor, 4);
        let mut cursor = 0;
        let error = take_bytes(&payload, &mut cursor, 6)
            .unwrap_err()
            .to_string();
        assert!(error.contains("truncated"), "{error}");
        let mut cursor = 2;
        let error = take_u32(&payload, &mut cursor).unwrap_err().to_string();
        assert!(error.contains("truncated"), "{error}");
    }

    #[test]
    fn component_len_rejects_oversized_components() {
        // Small components pass through as u32; heap-allocate only the
        // oversized probe (an 8 MiB stack array would overflow the 2 MiB
        // default test-thread stack).
        assert_eq!(component_len(b"one arg").unwrap(), 7);
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        let error = component_len(&oversized).unwrap_err().to_string();
        assert!(error.contains("protocol cap"), "{error}");
    }

    #[test]
    fn parse_exec_reply_decodes_the_exact_v1_shape() {
        let mut reply = vec![OP_EXEC];
        reply.extend_from_slice(&7u32.to_be_bytes());
        reply.extend_from_slice(&5u32.to_be_bytes());
        reply.extend_from_slice(b"out-p");
        reply.extend_from_slice(&4u32.to_be_bytes());
        reply.extend_from_slice(b"err!");
        let outcome = parse_exec_reply(&reply, &test_limits()).unwrap();
        assert_eq!(outcome.exit_code, 7);
        assert_eq!(outcome.stdout, b"out-p");
        assert_eq!(outcome.stderr, b"err!");
    }

    #[test]
    fn parse_exec_reply_fails_closed_on_hostile_replies() {
        let limits = test_limits();

        // empty reply
        assert!(parse_exec_reply(&[], &limits).is_err());

        // protocol-violating opcode
        let error = parse_exec_reply(b"XY", &limits).unwrap_err().to_string();
        assert!(
            error.contains("unexpected serial RPC reply opcode"),
            "{error}"
        );

        // out-of-range exit code
        let mut reply = vec![OP_EXEC];
        reply.extend_from_slice(&256u32.to_be_bytes());
        let error = parse_exec_reply(&reply, &limits).unwrap_err().to_string();
        assert!(error.contains("out-of-range exit code 256"), "{error}");

        // stdout above the exec limit
        let mut reply = vec![OP_EXEC, 0, 0, 0, 0];
        reply.extend_from_slice(&(128 * 1024 + 1u32).to_be_bytes());
        let error = parse_exec_reply(&reply, &limits).unwrap_err().to_string();
        assert!(
            error.contains("exceeds the 131072-byte exec limit"),
            "{error}"
        );

        // trailing bytes after a well-formed body (opcode + three u32 fields)
        let mut reply = vec![OP_EXEC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        reply.push(0);
        let error = parse_exec_reply(&reply, &limits).unwrap_err().to_string();
        assert!(error.contains("trailing bytes"), "{error}");

        // ERROR reply with a non-UTF-8 message
        let mut reply = vec![OP_ERROR];
        reply.extend_from_slice(&2u32.to_be_bytes());
        reply.extend_from_slice(&[0xFF, 0xFE]);
        let error = parse_exec_reply(&reply, &limits).unwrap_err().to_string();
        assert!(error.contains("not UTF-8"), "{error}");
    }

    #[test]
    fn parse_error_reply_carries_the_relay_message() {
        let mut reply = vec![OP_ERROR];
        reply.extend_from_slice(&5u32.to_be_bytes());
        reply.extend_from_slice(b"down!");
        assert_eq!(parse_error_reply(&reply).unwrap(), "down!");

        // ERROR replies include the opcode before the u32 length. Omitting it
        // must not be accepted as an alternate framing shape.
        assert!(parse_error_reply(&reply[1..]).is_err());

        // trailing bytes fail closed
        let error = parse_error_reply(&[OP_ERROR, 0, 0, 0, 1, b'x', b'y'])
            .unwrap_err()
            .to_string();
        assert!(error.contains("trailing bytes"), "{error}");
    }
}
