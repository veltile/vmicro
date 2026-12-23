//! Public-client deadline and connection boundary checks without a hypervisor.
// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]
use micro_rpc::{
    ByteStream, ByteStreamDialer, FlushRootError, SerialRpcClient, flush_root_on_stream,
};
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PING: &[u8] = &[0, 0, 0, 2, b'P', 2];
const PING_AND_FLUSH: &[u8] = &[0, 0, 0, 2, b'P', 2, 0, 0, 0, 1, b'F'];
const FLUSH_SUPPORTED: &[u8] = &[0, 0, 0, 2, b'P', 0x21, 0, 0, 0, 1, b'F'];

#[derive(Default)]
struct DeadlineTrace {
    dials: Vec<Instant>,
    arms: Vec<Instant>,
    sent: Vec<u8>,
    received: usize,
}

struct ScriptDialer {
    trace: Arc<Mutex<DeadlineTrace>>,
    response: Vec<u8>,
    stall_at: Option<usize>,
}
struct ScriptStream {
    trace: Arc<Mutex<DeadlineTrace>>,
    deadline: Instant,
    bytes: Vec<u8>,
    pos: usize,
    stall_at: Option<usize>,
}
impl ByteStreamDialer for ScriptDialer {
    type Stream = ScriptStream;
    fn dial(&self, deadline: Instant) -> io::Result<Self::Stream> {
        {
            let mut trace = self.trace.lock().unwrap();
            trace.dials.push(deadline);
            if trace.dials.len() != 1 {
                return Err(io::Error::other(
                    "script only has one negotiated connection",
                ));
            }
        }
        Ok(ScriptStream {
            trace: self.trace.clone(),
            deadline,
            bytes: self.response.clone(),
            pos: 0,
            stall_at: self.stall_at,
        })
    }
}
impl Read for ScriptStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.stall_at.is_some_and(|offset| self.pos >= offset) {
            std::thread::sleep(
                self.deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(2),
            );
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"));
        }
        let n = out.len().min(self.bytes.len().saturating_sub(self.pos));
        out[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        self.trace.lock().unwrap().received += n;
        Ok(n)
    }
}
impl Write for ScriptStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.trace.lock().unwrap().sent.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl ByteStream for ScriptStream {
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.trace.lock().unwrap().arms.push(deadline);
        self.deadline = deadline;
        Ok(())
    }
}

fn scripted_client(
    response: &[u8],
    stall_at: Option<usize>,
) -> (SerialRpcClient<ScriptDialer>, Arc<Mutex<DeadlineTrace>>) {
    let trace = Arc::new(Mutex::new(DeadlineTrace::default()));
    let client = SerialRpcClient::new(ScriptDialer {
        trace: trace.clone(),
        response: response.to_vec(),
        stall_at,
    });
    (client, trace)
}

// The let-else panic names the offending dial trace on fixture failure.
#[allow(clippy::panic)]
fn assert_one_budget(trace: &DeadlineTrace) {
    let [dial] = trace.dials.as_slice() else {
        panic!("expected one dial: {:?}", trace.dials);
    };
    assert_ne!(trace.arms, [] as [Instant; 0]);
    assert!(trace.arms.iter().all(|armed| armed == dial));
}

#[test]
fn flush_handshake_and_exchange_share_one_deadline_budget() {
    let (client, trace) = scripted_client(FLUSH_SUPPORTED, None);
    client.flush_root(Duration::from_secs(30)).unwrap();
    let trace = trace.lock().unwrap();
    assert_one_budget(&trace);
    assert_eq!(trace.sent, PING_AND_FLUSH);
    assert_eq!(trace.received, FLUSH_SUPPORTED.len());
}

#[test]
fn old_peers_receive_only_the_probe() {
    for response in [
        &[0, 0, 0, 1, b'P'][..],
        &[0, 0, 0, 2, b'P', 0x0d],
        &[0, 0, 0, 2, b'P', 0x20],
    ] {
        let (client, trace) = scripted_client(response, None);
        assert!(matches!(
            client.flush_root(Duration::from_secs(1)),
            Err(FlushRootError::UnsupportedFeature)
        ));
        let trace = trace.lock().unwrap();
        assert_one_budget(&trace);
        assert_eq!(trace.sent, PING);
    }
}

#[test]
fn oversized_negotiation_prefix_is_refused_without_reading_a_body() {
    let (client, trace) = scripted_client(&[0, 0, 0, 3, b'P', 0x21, 0], None);
    assert!(client.flush_root(Duration::from_secs(1)).is_err());
    let trace = trace.lock().unwrap();
    assert_one_budget(&trace);
    assert_eq!(trace.sent, PING);
    assert_eq!(trace.received, 4);
}

#[test]
fn stalled_peer_exhausts_budget_and_returns_typed_deadline() {
    for offset in [0, 6] {
        let (client, trace) = scripted_client(FLUSH_SUPPORTED, Some(offset));
        assert!(matches!(
            client.flush_root(Duration::from_millis(20)),
            Err(FlushRootError::Deadline)
        ));
        let trace = trace.lock().unwrap();
        assert_one_budget(&trace);
        assert_eq!(trace.sent, if offset == 0 { PING } else { PING_AND_FLUSH });
    }
}

#[test]
fn cancel_transport_error_uses_the_original_deadline() {
    let (client, trace) = scripted_client(FLUSH_SUPPORTED, Some(0));
    assert!(client.cancel(7, Duration::from_millis(20)).is_err());
    assert_one_budget(&trace.lock().unwrap());
}

#[test]
fn borrowed_stream_flush_never_dials_or_extends_the_supplied_deadline() {
    let trace = Arc::new(Mutex::new(DeadlineTrace::default()));
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut stream = ScriptStream {
        trace: trace.clone(),
        deadline,
        bytes: FLUSH_SUPPORTED.to_vec(),
        pos: 0,
        stall_at: None,
    };
    flush_root_on_stream(&mut stream, deadline).unwrap();
    let trace = trace.lock().unwrap();
    assert_eq!(trace.dials, [] as [Instant; 0]);
    assert_ne!(trace.arms, [] as [Instant; 0]);
    assert!(trace.arms.iter().all(|&seen| seen == deadline));
    assert_eq!(trace.sent, PING_AND_FLUSH);
}

#[test]
fn elapsed_borrowed_stream_deadline_sends_no_frames() {
    let trace = Arc::new(Mutex::new(DeadlineTrace::default()));
    let deadline = Instant::now();
    let mut stream = ScriptStream {
        trace: trace.clone(),
        deadline,
        bytes: FLUSH_SUPPORTED.to_vec(),
        pos: 0,
        stall_at: None,
    };
    assert!(matches!(
        flush_root_on_stream(&mut stream, deadline),
        Err(FlushRootError::Deadline)
    ));
    assert_eq!(trace.lock().unwrap().sent, [] as [u8; 0]);
}
