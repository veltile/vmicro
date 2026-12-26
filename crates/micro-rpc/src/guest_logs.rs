//! Bounded live agent diagnostics. No guest files or arbitrary text.
use crate::{ByteStream, framing};
use std::{io, time::Instant};

/// Exact versioned feature advertisement.
pub const CAPABILITY: [u8; 2] = [b'l', 1];
/// Fixed request and response prefix.
pub const OP_LOGS: [u8; 2] = [b'L', 1];
/// Maximum retained events per agent.
pub const RETAINED_EVENTS: usize = 128;
const HEADER: usize = 20;
const RECORD: usize = 17;
const MAX_PAYLOAD: usize = HEADER + RECORD * RETAINED_EVENTS;

/// Explicitly permitted event types, excluding user-supplied fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    /// Agent handler initialized.
    Initialized = 1,
    /// Execution returned a reply.
    ExecReplied = 2,
    /// Execution was refused.
    ExecRefused = 3,
    /// Workspace copy completed.
    CopyCompleted = 4,
    /// Workspace copy was refused.
    CopyRefused = 5,
    /// Workspace export completed.
    ExportCompleted = 6,
    /// Workspace export was refused.
    ExportRefused = 7,
}

impl EventKind {
    /// Stable event rendering; no arbitrary diagnostic text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Initialized => "agent_initialized",
            Self::ExecReplied => "exec_replied",
            Self::ExecRefused => "exec_refused",
            Self::CopyCompleted => "copy_completed",
            Self::CopyRefused => "copy_refused",
            Self::ExportCompleted => "export_completed",
            Self::ExportRefused => "export_refused",
        }
    }

    const fn decode(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Initialized,
            2 => Self::ExecReplied,
            3 => Self::ExecRefused,
            4 => Self::CopyCompleted,
            5 => Self::CopyRefused,
            6 => Self::ExportCompleted,
            7 => Self::ExportRefused,
            _ => return None,
        })
    }
}

/// One process-relative monotonic journal record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEvent {
    /// Sequence within the current guest process.
    pub sequence: u64,
    /// Monotonic elapsed milliseconds after initialization.
    pub millis: u64,
    /// Intentional event class.
    pub kind: EventKind,
}

/// Snapshot of the retained interval. Oldest above the request means gap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage {
    /// Earliest retained sequence.
    pub oldest: u64,
    /// Exclusive next sequence.
    pub next: u64,
    /// Requested retained records.
    pub events: Vec<LogEvent>,
}

impl LogPage {
    /// Validate the exact cursor-relative interval.
    #[must_use]
    pub fn valid(&self, cursor: u64) -> bool {
        if self.oldest >= self.next
            || cursor > self.next
            || self.next - self.oldest > RETAINED_EVENTS as u64
            || self.next - self.oldest.max(cursor) != self.events.len() as u64
        {
            return false;
        }
        let first = self.oldest.max(cursor);
        self.events
            .iter()
            .enumerate()
            .all(|(i, e)| e.sequence == first + i as u64)
            && self
                .events
                .windows(2)
                .all(|pair| pair[0].millis <= pair[1].millis)
    }

    /// Encode a valid page without arbitrary strings.
    #[must_use]
    pub fn encode(&self, cursor: u64) -> Option<Vec<u8>> {
        if !self.valid(cursor) {
            return None;
        }
        let mut bytes = OP_LOGS.to_vec();
        bytes.extend(self.oldest.to_be_bytes());
        bytes.extend(self.next.to_be_bytes());
        bytes.extend(u16::try_from(self.events.len()).ok()?.to_be_bytes());
        for event in &self.events {
            bytes.extend(event.sequence.to_be_bytes());
            bytes.extend(event.millis.to_be_bytes());
            bytes.push(event.kind as u8);
        }
        Some(bytes)
    }

    /// Parse only exact bounded shapes and known event classes.
    #[must_use]
    pub fn decode(cursor: u64, bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER || bytes.len() > MAX_PAYLOAD || bytes[..2] != OP_LOGS {
            return None;
        }
        let oldest = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
        let next = u64::from_be_bytes(bytes[10..18].try_into().ok()?);
        let count = usize::from(u16::from_be_bytes(bytes[18..20].try_into().ok()?));
        if count > RETAINED_EVENTS || bytes.len() != HEADER + count * RECORD {
            return None;
        }
        let mut events = Vec::with_capacity(count);
        for entry in bytes[HEADER..].as_chunks::<RECORD>().0 {
            events.push(LogEvent {
                sequence: u64::from_be_bytes(entry[..8].try_into().ok()?),
                millis: u64::from_be_bytes(entry[8..16].try_into().ok()?),
                kind: EventKind::decode(entry[16])?,
            });
        }
        let page = Self {
            oldest,
            next,
            events,
        };
        page.valid(cursor).then_some(page)
    }
}

/// Decode fixed-shape request cursor.
#[must_use]
pub fn request_cursor(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 10 || bytes[..2] != OP_LOGS {
        return None;
    }
    Some(u64::from_be_bytes(bytes[2..].try_into().ok()?))
}

/// Query failure; never an empty successful page.
#[derive(Debug)]
pub enum LogError {
    /// Exact legacy agent rejection of this capability opcode.
    Unsupported,
    /// Failed I/O or expired deadline.
    Transport,
    /// Invalid bounded response.
    Malformed,
}

/// Negotiate and read on the caller-authenticated, already held stream.
/// # Errors
/// The extension is absent, the page malformed, or the deadline/I/O fails.
pub fn read_logs<S: ByteStream>(
    stream: &mut S,
    cursor: u64,
    deadline: Instant,
) -> Result<LogPage, LogError> {
    exchange_write(stream, &CAPABILITY, deadline)?;
    let advertised = read_frame(stream, deadline, MAX_PAYLOAD)?;
    if advertised != CAPABILITY {
        return Err(
            if framing::parse_error_reply(&advertised)
                .is_ok_and(|message| message == "unknown opcode 0x6C")
            {
                LogError::Unsupported
            } else {
                LogError::Malformed
            },
        );
    }
    exchange_write(
        stream,
        &[OP_LOGS.as_slice(), &cursor.to_be_bytes()].concat(),
        deadline,
    )?;
    LogPage::decode(cursor, &read_frame(stream, deadline, MAX_PAYLOAD)?).ok_or(LogError::Malformed)
}

fn exchange_write<S: ByteStream>(
    stream: &mut S,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), LogError> {
    framing::write_frame(stream, bytes, deadline).map_err(|_| LogError::Transport)?;
    if Instant::now() >= deadline {
        return Err(LogError::Transport);
    }
    Ok(())
}

/// Serve exactly one negotiated journal page on an already authenticated stream.
///
/// The caller has admitted the capability frame; this function does not
/// authenticate the peer or serve any other guest operation.
/// # Errors
/// Returns an error on invalid cursor/page, malformed framing, I/O or deadline.
pub fn serve_logs<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
    page: impl FnOnce(u64) -> Option<LogPage>,
) -> Result<(), LogError> {
    exchange_write(stream, &CAPABILITY, deadline)?;
    let request = read_frame(stream, deadline, 10)?;
    let cursor = request_cursor(&request).ok_or(LogError::Malformed)?;
    let response = page(cursor)
        .and_then(|page| page.encode(cursor))
        .ok_or(LogError::Malformed)?;
    exchange_write(stream, &response, deadline)
}

fn read_frame<S: ByteStream>(
    stream: &mut S,
    deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>, LogError> {
    let mut prefix = [0; 4];
    read_exact(stream, &mut prefix, deadline)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > limit || size == 0 {
        return Err(LogError::Malformed);
    }
    let mut bytes = vec![0; size];
    read_exact(stream, &mut bytes, deadline)?;
    Ok(bytes)
}

fn read_exact<S: ByteStream>(
    stream: &mut S,
    bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), LogError> {
    let mut offset = 0;
    while offset < bytes.len() {
        if Instant::now() >= deadline {
            return Err(LogError::Transport);
        }
        stream
            .set_deadline(deadline)
            .map_err(|_| LogError::Transport)?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => return Err(LogError::Transport),
            Ok(count) => offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => return Err(LogError::Transport),
        }
    }
    if Instant::now() >= deadline {
        return Err(LogError::Transport);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    #[derive(Default)]
    struct Wire {
        replies: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Wire {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.replies.read(output)
        }
    }
    impl Write for Wire {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(input);
            Ok(input.len())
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
    fn frame(data: &[u8]) -> Vec<u8> {
        [
            u32::try_from(data.len())
                .unwrap_or_default()
                .to_be_bytes()
                .as_slice(),
            data,
        ]
        .concat()
    }
    fn sample() -> LogPage {
        LogPage {
            oldest: 3,
            next: 4,
            events: vec![LogEvent {
                sequence: 3,
                millis: 5,
                kind: EventKind::ExecReplied,
            }],
        }
    }
    #[test]
    fn exact_page_bound_cursor_and_no_trailing_or_unknown_event() {
        let page = sample();
        let bytes = page.encode(0).unwrap_or_default();
        assert_eq!(LogPage::decode(0, &bytes), Some(page));
        let mut invalid = bytes.clone();
        invalid.push(0);
        assert!(LogPage::decode(0, &invalid).is_none());
        invalid = bytes;
        if let Some(kind) = invalid.last_mut() {
            *kind = 255;
        }
        assert!(LogPage::decode(0, &invalid).is_none());
    }
    #[test]
    fn unadvertised_peer_gets_no_log_operation() {
        let mut wire = Wire {
            replies: Cursor::new(frame(b"!\x00\x00\x00\x13unknown opcode 0x6C")),
            ..Wire::default()
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        assert!(matches!(
            read_logs(&mut wire, 0, deadline),
            Err(LogError::Unsupported)
        ));
        assert_eq!(wire.sent, frame(&CAPABILITY));
    }
    #[test]
    fn bounded_page_from_same_stream() {
        let page = sample();
        let mut wire = Wire {
            replies: Cursor::new(
                [
                    frame(&CAPABILITY),
                    frame(&page.encode(0).unwrap_or_default()),
                ]
                .concat(),
            ),
            ..Wire::default()
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        assert_eq!(read_logs(&mut wire, 0, deadline).ok(), Some(page));
    }

    #[test]
    fn malformed_capability_and_oversized_reply_never_send_log_operation() {
        let mut oversized = u32::try_from(MAX_PAYLOAD + 1)
            .unwrap_or_default()
            .to_be_bytes()
            .to_vec();
        oversized.extend(b"ignored");
        for input in [
            frame(b"l\x01extra"),
            oversized,
            frame(b""),
            frame(b"P\x01"),
            frame(b"l\x02"),
            frame(b"!\x00\x00\x00\x13unknown opcode 0x6D"),
            frame(b"!\x00\x00\x00\x13unknown opcode 0x6Cextra"),
            frame(b"!\x00\x00\x00\x13unknown opcode 0x6"),
            frame(b"!\x00\x00\x00\x01\xFF"),
            frame(b"!\x00\x00\x00\x04busy"),
            frame(b"!"),
        ] {
            let mut wire = Wire {
                replies: Cursor::new(input),
                ..Wire::default()
            };
            let deadline = Instant::now() + std::time::Duration::from_secs(1);
            assert!(matches!(
                read_logs(&mut wire, 0, deadline),
                Err(LogError::Malformed)
            ));
            assert_eq!(wire.sent, frame(&CAPABILITY));
        }
    }

    #[test]
    fn incomplete_page_and_expired_deadline_are_transport_not_unsupported() {
        let mut wire = Wire {
            replies: Cursor::new([frame(&CAPABILITY), vec![0, 0, 0, 20, b'L']].concat()),
            ..Wire::default()
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        assert!(matches!(
            read_logs(&mut wire, 0, deadline),
            Err(LogError::Transport)
        ));
        for input in [vec![], vec![0, 0, 0, 2, b'l']] {
            let mut wire = Wire {
                replies: Cursor::new(input),
                ..Wire::default()
            };
            assert!(matches!(
                read_logs(&mut wire, 0, deadline),
                Err(LogError::Transport)
            ));
            assert_eq!(wire.sent, frame(&CAPABILITY));
        }
        let mut wire = Wire::default();
        assert!(matches!(
            read_logs(&mut wire, 0, Instant::now()),
            Err(LogError::Transport)
        ));
        assert_eq!(wire.sent, [] as [u8; 0]);
    }

    #[test]
    fn negotiated_server_returns_only_valid_page_and_refuses_bad_cursor_frame() {
        let page = sample();
        let request = [OP_LOGS.as_slice(), &0u64.to_be_bytes()].concat();
        let mut wire = Wire {
            replies: Cursor::new(frame(&request)),
            ..Wire::default()
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        assert!(
            serve_logs(&mut wire, deadline, |cursor| (cursor == 0)
                .then(|| page.clone()))
            .is_ok()
        );
        assert_eq!(
            wire.sent,
            [
                frame(&CAPABILITY),
                frame(&page.encode(0).unwrap_or_default())
            ]
            .concat()
        );
        let mut wire = Wire {
            replies: Cursor::new(frame(b"L\x01bad")),
            ..Wire::default()
        };
        let called = std::cell::Cell::new(false);
        assert!(matches!(
            serve_logs(&mut wire, deadline, |_| {
                called.set(true);
                Some(page.clone())
            }),
            Err(LogError::Malformed)
        ));
        assert!(!called.get());
        assert_eq!(wire.sent, frame(&CAPABILITY));
        let mut wire = Wire {
            replies: Cursor::new(frame(&request)),
            ..Wire::default()
        };
        assert!(matches!(
            serve_logs(&mut wire, deadline, |_| None),
            Err(LogError::Malformed)
        ));
        assert_eq!(wire.sent, frame(&CAPABILITY));
    }
}
