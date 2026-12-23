//! `FLUSH_ROOT` typed outcomes exercised over real `AF_UNIX` sockets.

#![cfg(unix)]
// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]

use micro_rpc::{
    FlushRootError, OP_FEATURE_FLUSH_ROOT, OP_FEATURE_V2, OP_FLUSH_ROOT, OP_PING, SerialRpcClient,
    UnixSocketDialer,
};
use std::fs::DirBuilder;
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "mrf-{}-{}.sock",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn read_payload(stream: &mut UnixStream) -> Vec<u8> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!(length <= 2, "unexpected fixture request size");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).unwrap();
    payload
}

fn write_payload(stream: &mut UnixStream, payload: &[u8]) {
    stream
        .write_all(&(u32::try_from(payload.len()).unwrap()).to_be_bytes())
        .unwrap();
    stream.write_all(payload).unwrap();
}

// A failed fixture accept aborts the test through the joined worker thread.
#[allow(clippy::panic)]
fn server(
    features: u8,
    accept_flush: bool,
    flush_reply: Option<Vec<u8>>,
) -> (PathBuf, std::thread::JoinHandle<()>) {
    let root = socket_path().with_extension("fixture");
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let path = root.join("rpc.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let thread_path = path.clone();
    let worker = std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(2);
        let mut connection = loop {
            match listener.accept() {
                Ok((connection, _)) => break connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("cannot accept fixture connection: {error}"),
            }
        };
        drop(listener); // A reconnect cannot carry a second request.
        connection.set_nonblocking(false).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        connection
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(read_payload(&mut connection), [OP_PING, 2]);
        write_payload(&mut connection, &[OP_PING, features]);
        if accept_flush {
            assert_eq!(read_payload(&mut connection), [OP_FLUSH_ROOT]);
            if let Some(reply) = flush_reply {
                write_payload(&mut connection, &reply);
            } else {
                std::thread::sleep(Duration::from_millis(100));
            }
        } else {
            assert_eq!(
                connection.read(&mut [0]).unwrap(),
                0,
                "unsupported peer got extra bytes"
            );
        }
        let _ = std::fs::remove_file(thread_path);
        let _ = std::fs::remove_dir(root);
    });
    (path, worker)
}

fn client(path: &PathBuf) -> SerialRpcClient<UnixSocketDialer> {
    SerialRpcClient::new(UnixSocketDialer::new(path).unwrap())
}

#[test]
fn flush_root_acknowledgement_succeeds() {
    let (path, worker) = server(
        OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT,
        true,
        Some(vec![OP_FLUSH_ROOT]),
    );
    client(&path).flush_root(Duration::from_secs(2)).unwrap();
    worker.join().unwrap();
}

#[test]
fn flush_root_requires_advertised_feature() {
    let (path, worker) = server(OP_FEATURE_V2, false, None);
    assert!(matches!(
        client(&path).flush_root(Duration::from_secs(2)),
        Err(FlushRootError::UnsupportedFeature)
    ));
    worker.join().unwrap();
}

#[test]
fn flush_root_rejects_wrong_acknowledgement() {
    let (path, worker) = server(
        OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT,
        true,
        Some(vec![OP_PING]),
    );
    assert!(matches!(
        client(&path).flush_root(Duration::from_secs(2)),
        Err(FlushRootError::WrongReply(reply)) if reply == [OP_PING]
    ));
    worker.join().unwrap();
}

#[test]
fn flush_root_reports_deadline_and_transport_outcomes() {
    let (path, worker) = server(OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT, true, None);
    assert!(matches!(
        client(&path).flush_root(Duration::from_millis(50)),
        Err(FlushRootError::Deadline)
    ));
    worker.join().unwrap();

    let path = socket_path();
    assert!(matches!(
        client(&path).flush_root(Duration::from_secs(1)),
        Err(FlushRootError::Transport(_))
    ));
}

#[test]
fn workspace_flush_refuses_root_only_and_accepts_the_new_capability() {
    let root = OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT;
    let (path, worker) = server(root, false, None);
    assert!(matches!(
        client(&path).flush_root_and_workspace(Duration::from_secs(2)),
        Err(FlushRootError::UnsupportedFeature)
    ));
    worker.join().unwrap();

    let (path, worker) = server(
        root | micro_rpc::OP_FEATURE_FLUSH_WORKSPACE,
        true,
        Some(vec![OP_FLUSH_ROOT]),
    );
    client(&path)
        .flush_root_and_workspace(Duration::from_secs(2))
        .unwrap();
    worker.join().unwrap();
}
