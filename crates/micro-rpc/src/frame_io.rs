//! Length-prefixed frame I/O over an already connected, deadline-bound stream.

use crate::dial::ByteStream;
use crate::framing::MAX_FRAME_BYTES;
use anyhow::{Context, Result, bail};
use std::io;
use std::time::Instant;

/// Write one framed request. The cap is checked before any byte moves.
pub fn write_frame<S: ByteStream>(stream: &mut S, payload: &[u8], deadline: Instant) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        bail!(
            "serial RPC request of {} bytes exceeds the {MAX_FRAME_BYTES}-byte \
             protocol cap — bulk transfers do not belong on the control channel",
            payload.len()
        );
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    write_exact_deadline(stream, &framed, deadline)
}

/// Read one framed reply, bounded and capped. The announced length is
/// checked before the body buffer is allocated.
pub fn read_frame<S: ByteStream>(stream: &mut S, deadline: Instant) -> Result<Vec<u8>> {
    read_frame_bounded(stream, deadline, MAX_FRAME_BYTES)
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "bounded reads are internal even though the standard frame helpers are public"
)]
pub(super) fn read_frame_bounded<S: ByteStream>(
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
    use super::{ByteStream, Instant, MAX_FRAME_BYTES, io, read_frame, write_frame};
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
        assert!(stream.written.is_empty());
    }

    #[test]
    fn read_frame_round_trips_and_rejects_oversize_announcements() {
        let payload = b"reply-body".to_vec();
        let mut framed = (payload.len() as u32).to_be_bytes().to_vec();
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
}
