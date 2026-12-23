//! Feature negotiation checks over real `AF_UNIX` sockets.

#![cfg(unix)]
// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]

use micro_rpc::{
    GuestReadiness, NegotiationOutcome, OP_FEATURE_EXEC2, OP_FEATURE_FLUSH_ROOT, OP_FEATURE_V2,
    OP_PING, SerialRpcClient, UnixSocketDialer,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "mrf-{}-{}.sock",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn serve_once(path: PathBuf, reply: Vec<u8>) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let mut request = vec![0; u32::from_be_bytes(header) as usize];
        stream.read_exact(&mut request).unwrap();
        let mut frame = (u32::try_from(reply.len()).unwrap()).to_be_bytes().to_vec();
        frame.extend_from_slice(&reply);
        stream.write_all(&frame).unwrap();
        drop(listener);
        let _ = std::fs::remove_file(path);
    })
}

fn client(path: &PathBuf) -> SerialRpcClient<UnixSocketDialer> {
    SerialRpcClient::new(UnixSocketDialer::new(path).unwrap())
}

#[test]
fn probe_accepts_v1_and_v2_ping_replies() {
    for reply in [
        vec![OP_PING],
        vec![OP_PING, OP_FEATURE_V2 | OP_FEATURE_EXEC2],
    ] {
        let path = socket_path();
        let worker = serve_once(path.clone(), reply);
        client(&path).probe(Duration::from_secs(1)).unwrap();
        worker.join().unwrap();
    }
}

#[test]
fn probe_features_returns_the_v2_feature_mask() {
    let path = socket_path();
    let features = OP_FEATURE_V2 | OP_FEATURE_EXEC2 | OP_FEATURE_FLUSH_ROOT;
    let worker = serve_once(path.clone(), vec![OP_PING, features]);
    assert_eq!(
        client(&path)
            .probe_features(Duration::from_secs(1))
            .unwrap(),
        features
    );
    worker.join().unwrap();
}

#[test]
fn negotiate_and_readiness_reflect_advertised_bits() {
    let path = socket_path();
    let worker = serve_once(path.clone(), vec![OP_PING]);
    let negotiated = client(&path).negotiate(Duration::from_secs(1)).unwrap();
    assert_eq!(negotiated, NegotiationOutcome::V1Peer);
    assert_eq!(
        GuestReadiness::from_negotiation(&negotiated),
        GuestReadiness {
            flush_ready: false,
            exec2_ready: false,
        }
    );
    worker.join().unwrap();

    let path = socket_path();
    let features = OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT | OP_FEATURE_EXEC2;
    let worker = serve_once(path.clone(), vec![OP_PING, features]);
    let negotiated = client(&path).negotiate(Duration::from_secs(1)).unwrap();
    assert_eq!(negotiated, NegotiationOutcome::V2 { features });
    assert_eq!(
        GuestReadiness::from_negotiation(&negotiated),
        GuestReadiness {
            flush_ready: true,
            exec2_ready: true,
        }
    );
    worker.join().unwrap();
}

#[test]
fn flush_readiness_requires_the_v2_and_flush_bits() {
    for features in [
        OP_FEATURE_V2,
        OP_FEATURE_FLUSH_ROOT,
        OP_FEATURE_V2 | OP_FEATURE_EXEC2,
    ] {
        let ready = GuestReadiness::from_negotiation(&NegotiationOutcome::V2 { features });
        assert!(!ready.flush_ready);
    }
}
