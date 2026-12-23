//! Deterministic STATS wire transcripts. Keep protocol bytes independent of client code.
// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]

use micro_rpc::{ByteStream, ByteStreamDialer, SerialRpcClient};
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Transcript {
    dials: usize,
    received: usize,
    deadlines: Vec<Instant>,
    sent: Vec<u8>,
}

#[derive(Clone)]
struct Wire {
    reply: Vec<u8>,
    transcript: Arc<Mutex<Transcript>>,
}

impl Wire {
    fn new(reply: Vec<u8>) -> Self {
        Self {
            reply,
            transcript: Arc::default(),
        }
    }
}

struct FixtureStream {
    reply: Cursor<Vec<u8>>,
    transcript: Arc<Mutex<Transcript>>,
}

impl ByteStreamDialer for Wire {
    type Stream = FixtureStream;

    fn dial(&self, deadline: Instant) -> io::Result<Self::Stream> {
        {
            let mut record = self.transcript.lock().unwrap();
            record.dials += 1;
            record.deadlines.push(deadline);
            if record.dials != 1 {
                return Err(io::Error::other("test peer only allowed one connection"));
            }
        }
        Ok(FixtureStream {
            reply: Cursor::new(self.reply.clone()),
            transcript: self.transcript.clone(),
        })
    }
}

impl Read for FixtureStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.reply.read(out)?;
        self.transcript.lock().unwrap().received += count;
        Ok(count)
    }
}

impl Write for FixtureStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.transcript
            .lock()
            .unwrap()
            .sent
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ByteStream for FixtureStream {
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.transcript.lock().unwrap().deadlines.push(deadline);
        Ok(())
    }
}

const PING: &[u8] = &[0, 0, 0, 2, b'P', 2];
const PING_STATS: &[u8] = &[0, 0, 0, 2, b'P', 2, 0, 0, 0, 1, b'T'];
const BUDGET: Duration = Duration::from_secs(1);

fn verify(wire: &Wire, sent: &[u8], received: usize) {
    let result = wire.transcript.lock().unwrap();
    assert_eq!(result.dials, 1);
    assert_eq!(result.sent, sent);
    assert_eq!(result.received, received);
}

#[test]
fn stats_remains_on_the_negotiated_connection() {
    let mut reply = vec![0, 0, 0, 2, b'P', 0x11, 0, 0, 0, 43, b'T', 1, 1];
    reply.extend_from_slice(&42_u64.to_be_bytes());
    reply.extend_from_slice(&[0; 32]);
    let wire = Wire::new(reply);
    let sample = SerialRpcClient::new(wire.clone())
        .guest_stats(BUDGET)
        .unwrap()
        .unwrap();
    assert_eq!(sample.uptime_ms, Some(42));
    assert_eq!(sample.cpu_ticks, None);
    verify(&wire, PING_STATS, 53);
    let record = wire.transcript.lock().unwrap();
    assert!(record.deadlines.len() > 1);
    assert!(
        record
            .deadlines
            .iter()
            .all(|observed| *observed == record.deadlines[0])
    );
    drop(record);
}

#[test]
fn both_old_peer_profiles_get_only_ping() {
    for reply in [vec![0, 0, 0, 1, b'P'], vec![0, 0, 0, 2, b'P', 0x0d]] {
        let len = reply.len();
        let wire = Wire::new(reply);
        assert!(
            SerialRpcClient::new(wire.clone())
                .guest_stats(BUDGET)
                .unwrap()
                .is_none()
        );
        verify(&wire, PING, len);
    }
}

#[test]
fn malformed_pings_never_send_stats() {
    let wire = Wire::new(vec![0, 0, 0, 2, b'P', 0x10]);
    assert!(
        SerialRpcClient::new(wire.clone())
            .guest_stats(BUDGET)
            .is_err()
    );
    verify(&wire, PING, 6);
    let wire = Wire::new(vec![0, 0, 0, 3, b'P', 0x11, 0]);
    assert!(
        SerialRpcClient::new(wire.clone())
            .guest_stats(BUDGET)
            .is_err()
    );
    verify(&wire, PING, 4);
}

#[test]
fn oversized_stats_body_is_not_read() {
    let mut reply = vec![0, 0, 0, 2, b'P', 0x11, 0, 0, 0, 44];
    reply.extend_from_slice(&[0; 44]);
    let wire = Wire::new(reply);
    assert!(
        SerialRpcClient::new(wire.clone())
            .guest_stats(BUDGET)
            .is_err()
    );
    verify(&wire, PING_STATS, 10);
}
