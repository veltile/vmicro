//! Ported from vmcrate's (tartctl repo) `tests/guest_transport.rs`
//! serial-RPC suite. The fake relay hard-codes the wire bytes; it must not
//! share the client's code.

#![cfg(unix)]
// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]

use micro_rpc::{ExecLimits, SerialRpcClient, UnixSocketDialer};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static UNIQUE: AtomicU64 = AtomicU64::new(0);

fn unique_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "micro-rpc-{tag}-{}-{}",
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

// Protocol opcode bytes, mirrored from the documented v1 framing.
const WIRE_OP_PING: u8 = b'P';
const WIRE_OP_EXEC: u8 = b'E';
const WIRE_OP_ERROR: u8 = b'!';

/// What the fake relay answers for the next inbound connection.
enum Reply {
    Ping,
    Exec {
        code: u32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    /// EXEC reply echoing the received stdin back as stdout (binary proof).
    Echo,
    /// An arbitrary reply payload (protocol-violating opcode/body).
    Garbage(&'static [u8]),
    /// Announces a frame longer than the protocol cap, sends nothing more.
    Oversize(u32),
    /// Accepts and never replies (bounded-timeout proofs).
    Silence,
    /// Closes right after reading the request (truncated reply).
    Close,
    /// Protocol ERROR reply with a message.
    Error(&'static str),
}

#[derive(Clone)]
struct RequestRecord {
    opcode: u8,
    argv: Vec<Vec<u8>>,
    stdin: Vec<u8>,
}

/// A minimal framed-protocol relay bound at a real Unix socket. The accept
/// loop exits within one poll interval of the stop flag.
struct FakeRpc {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
}

impl FakeRpc {
    fn start(socket: PathBuf, script: Vec<Reply>) -> Self {
        let listener = UnixListener::bind(&socket).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let worker_stop = stop.clone();
        let worker_requests = requests.clone();
        let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
        let worker = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while let Some(stream) = accept_one(&listener, &worker_stop) {
                let reply = script.lock().unwrap().pop_front().unwrap_or(Reply::Silence);
                handle_connection(stream, reply, &worker_requests, &worker_stop);
            }
        });
        Self {
            socket,
            stop,
            worker: Some(worker),
            requests,
        }
    }

    fn requests(&self) -> Vec<RequestRecord> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for FakeRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Poll for one inbound connection until it arrives or the stop flag flips.
fn accept_one(
    listener: &UnixListener,
    stop: &AtomicBool,
) -> Option<std::os::unix::net::UnixStream> {
    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

fn handle_connection(
    mut stream: std::os::unix::net::UnixStream,
    reply: Reply,
    requests: &Mutex<Vec<RequestRecord>>,
    stop: &AtomicBool,
) {
    stream.set_nonblocking(false).unwrap();
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    requests.lock().unwrap().push(request.clone());
    let mut write_reply = |payload: &[u8]| {
        let mut frame = (u32::try_from(payload.len()).unwrap())
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(payload);
        let _ = stream.write_all(&frame);
    };
    match reply {
        Reply::Ping => write_reply(&[WIRE_OP_PING]),
        Reply::Echo => write_reply(&exec_reply_payload(0, &request.stdin, b"")),
        Reply::Exec {
            code,
            stdout,
            stderr,
        } => write_reply(&exec_reply_payload(code, &stdout, &stderr)),
        Reply::Error(message) => {
            let mut payload = vec![WIRE_OP_ERROR];
            payload.extend_from_slice(&(u32::try_from(message.len()).unwrap()).to_be_bytes());
            payload.extend_from_slice(message.as_bytes());
            write_reply(&payload);
        }
        Reply::Garbage(bytes) => write_reply(bytes),
        Reply::Oversize(length) => {
            let _ = stream.write_all(&length.to_be_bytes());
            hold_until_stopped(stop, Ordering::Acquire);
        }
        Reply::Close => {} // dropping `stream` truncates the client's reply
        Reply::Silence => hold_until_stopped(stop, Ordering::Acquire),
    }
}

fn hold_until_stopped(stop: &AtomicBool, ordering: Ordering) {
    while !stop.load(ordering) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Blocking server-side read of one framed EXEC/PING request.
fn read_request(stream: &mut std::os::unix::net::UnixStream) -> Option<RequestRecord> {
    use std::io::Read;
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).ok()?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > 64 * 1024 * 1024 {
        return None; // safety valve: the client itself is capped at 8 MiB
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).ok()?;
    let opcode = payload.first().copied()?;
    let mut record = RequestRecord {
        opcode,
        argv: Vec::new(),
        stdin: Vec::new(),
    };
    if opcode == WIRE_OP_EXEC {
        let mut cursor = 1usize;
        let argc = take_u32(&payload, &mut cursor)?;
        for _ in 0..argc {
            let length = take_u32(&payload, &mut cursor)? as usize;
            record
                .argv
                .push(payload.get(cursor..cursor.checked_add(length)?)?.to_vec());
            cursor += length;
        }
        let stdin_length = take_u32(&payload, &mut cursor)? as usize;
        record.stdin = payload
            .get(cursor..cursor.checked_add(stdin_length)?)?
            .to_vec();
    }
    Some(record)
}

fn take_u32(payload: &[u8], cursor: &mut usize) -> Option<u32> {
    let end = cursor.checked_add(4)?;
    let bytes: [u8; 4] = payload.get(*cursor..end)?.try_into().ok()?;
    *cursor = end;
    Some(u32::from_be_bytes(bytes))
}

fn exec_reply_payload(code: u32, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let mut payload = vec![WIRE_OP_EXEC, 0, 0, 0, 0];
    payload[1..5].copy_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(&(u32::try_from(stdout.len()).unwrap()).to_be_bytes());
    payload.extend_from_slice(stdout);
    payload.extend_from_slice(&(u32::try_from(stderr.len()).unwrap()).to_be_bytes());
    payload.extend_from_slice(stderr);
    payload
}

fn start_fake(root: &std::path::Path, script: Vec<Reply>) -> FakeRpc {
    FakeRpc::start(root.join("rpc.sock"), script)
}

fn serial_rpc(root: &std::path::Path) -> SerialRpcClient<UnixSocketDialer> {
    SerialRpcClient::new(UnixSocketDialer::new(root.join("rpc.sock")).unwrap())
}

const fn exec_limits() -> ExecLimits {
    ExecLimits {
        timeout: Duration::from_secs(5),
        max_stdin_bytes: 128 * 1024,
        max_stdout_bytes: 128 * 1024,
        max_stderr_bytes: 4096,
    }
}

#[test]
fn unix_dialer_rejects_empty_and_nul_paths_before_dialing() {
    assert!(UnixSocketDialer::new("").is_err());
    assert!(UnixSocketDialer::new("a\0b").is_err());
    let root = unique_root("dialer");
    let dialer = UnixSocketDialer::new(root.join("rpc.sock")).unwrap();
    assert_eq!(dialer.socket_path(), root.join("rpc.sock"));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_probe_answers_ping_and_fails_closed_without_a_relay() {
    let root = unique_root("serial");

    // missing endpoint
    let missing = SerialRpcClient::new(UnixSocketDialer::new(root.join("absent.sock")).unwrap());
    let error = missing
        .probe(Duration::from_secs(1))
        .unwrap_err()
        .to_string();
    assert!(error.contains("cannot stat"), "{error}");

    // a regular file is not a working RPC endpoint (fail closed)
    let plain = root.join("regular.file");
    std::fs::write(&plain, b"not-a-socket").unwrap();
    let not_a_socket = SerialRpcClient::new(UnixSocketDialer::new(&plain).unwrap());
    let error = not_a_socket
        .probe(Duration::from_secs(1))
        .unwrap_err()
        .to_string();
    assert!(error.contains("not a Unix socket"), "{error}");

    // a live fake relay answers the ping exactly once
    let fake = start_fake(&root, vec![Reply::Ping]);
    let live = serial_rpc(&root);
    live.probe(Duration::from_secs(2)).unwrap();
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].opcode, WIRE_OP_PING);
    drop(fake);
    let error = live.probe(Duration::from_secs(1)).unwrap_err().to_string();
    assert!(error.contains("cannot stat"), "{error}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exec_round_trips_argv_and_binary_stdin() {
    let root = unique_root("serial");
    let fake = start_fake(&root, vec![Reply::Echo]);
    let rpc = serial_rpc(&root);
    let binary: Vec<u8> = (0..=255).cycle().take(64 * 1024).collect();
    let output = rpc
        .exec(
            &[
                std::ffi::OsString::from("relay"),
                std::ffi::OsString::from("two words"),
            ],
            Some(&binary),
            &exec_limits(),
        )
        .unwrap();
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, binary);
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].opcode, WIRE_OP_EXEC);
    assert_eq!(
        requests[0].argv,
        vec![b"relay".to_vec(), b"two words".to_vec()]
    );
    assert_eq!(requests[0].stdin, binary);
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exec_reports_the_relay_exit_code_and_bounded_output() {
    let root = unique_root("serial");
    let fake = start_fake(
        &root,
        vec![Reply::Exec {
            code: 7,
            stdout: b"relay-out".to_vec(),
            stderr: b"relay-err".to_vec(),
        }],
    );
    let rpc = serial_rpc(&root);
    let output = rpc
        .exec(
            &[std::ffi::OsString::from("anything")],
            None,
            &exec_limits(),
        )
        .unwrap();
    assert_eq!(output.exit_code, 7);
    assert_eq!(output.stdout, b"relay-out");
    assert_eq!(output.stderr, b"relay-err");
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exec_enforces_the_bounded_output_limits() {
    let root = unique_root("serial");
    let fake = start_fake(
        &root,
        vec![Reply::Exec {
            code: 0,
            stdout: vec![0x41; 4096],
            stderr: Vec::new(),
        }],
    );
    let rpc = serial_rpc(&root);
    let error = rpc
        .exec(
            &[std::ffi::OsString::from("x")],
            None,
            &ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 1024,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("exceeds the 1024-byte exec limit"),
        "{error}"
    );
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exec_enforces_the_stdin_limit_before_dialing() {
    let root = unique_root("serial");
    let fake = start_fake(&root, vec![Reply::Echo]);
    let rpc = serial_rpc(&root);
    let oversized = vec![0u8; 2048];
    let error = rpc
        .exec(
            &[std::ffi::OsString::from("x")],
            Some(&oversized),
            &ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 1024,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("stdin of 2048 bytes exceeds the 1024-byte exec limit"),
        "{error}"
    );
    assert!(fake.requests().is_empty());
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exec_rejects_an_empty_argv_before_dialing() {
    let root = unique_root("serial");
    let fake = start_fake(&root, vec![Reply::Echo]);
    let rpc = serial_rpc(&root);
    let error = rpc.exec(&[], None, &exec_limits()).unwrap_err().to_string();
    assert!(error.contains("argv must not be empty"), "{error}");
    assert!(fake.requests().is_empty());
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_fails_closed_on_hostile_or_dead_replies() {
    let root = unique_root("serial");
    let argv = [std::ffi::OsString::from("x")];

    // protocol-violating opcode
    let fake = start_fake(&root, vec![Reply::Garbage(b"XY")]);
    let error = serial_rpc(&root)
        .exec(&argv, None, &exec_limits())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("unexpected serial RPC reply opcode"),
        "{error}"
    );
    drop(fake);

    // truncated reply (server closes right after the request)
    let fake = start_fake(&root, vec![Reply::Close]);
    let error = serial_rpc(&root)
        .exec(&argv, None, &exec_limits())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("closed the connection mid-exchange"),
        "{error}"
    );
    drop(fake);

    // oversized announced frame: rejected before any body is read
    let fake = start_fake(&root, vec![Reply::Oversize(u32::MAX)]);
    let error = serial_rpc(&root)
        .exec(&argv, None, &exec_limits())
        .unwrap_err()
        .to_string();
    assert!(error.contains("protocol cap"), "{error}");
    drop(fake);

    // protocol ERROR reply carries the relay's message
    let fake = start_fake(&root, vec![Reply::Error("relay offline")]);
    let error = serial_rpc(&root)
        .exec(&argv, None, &exec_limits())
        .unwrap_err()
        .to_string();
    assert!(error.contains("relay reported an error"), "{error}");
    assert!(error.contains("relay offline"), "{error}");
    drop(fake);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serial_rpc_exchanges_are_bounded_when_the_relay_never_replies() {
    let root = unique_root("serial");
    let fake = start_fake(&root, vec![Reply::Silence, Reply::Silence]);
    let rpc = serial_rpc(&root);
    let began = Instant::now();
    let error = rpc
        .probe(Duration::from_millis(250))
        .unwrap_err()
        .to_string();
    assert!(error.contains("timed out"), "{error}");
    let error = rpc
        .exec(
            &[std::ffi::OsString::from("x")],
            None,
            &ExecLimits {
                timeout: Duration::from_millis(250),
                max_stdin_bytes: 1024,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("timed out"), "{error}");
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "the exchange must stay bounded (took {:?})",
        began.elapsed()
    );
    drop(fake);
    std::fs::remove_dir_all(root).unwrap();
}
