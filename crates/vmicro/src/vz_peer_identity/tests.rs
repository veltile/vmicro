//! Test-only module: the fixtures drive deliberately failing inputs, and
//! the fail-fast unwrap/panic keeps a broken fixture loud instead of
//! silently passing. Scoped test allowance sanctioned by the r11-s3 brief.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CHILD_SOCKET: &str = "VMICRO_VZ_PEER_TEST_SOCKET";
const CHILD_FLUSH: &str = "VMICRO_VZ_PEER_TEST_FLUSH";
const CHILD_LOGS: &str = "VMICRO_VZ_PEER_TEST_LOGS";

const BUDGET: Duration = Duration::from_secs(3);

// Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
#[allow(clippy::too_many_lines)]
#[test]
fn exact_identity_is_bracketed_and_unknown_never_falls_back() {
    let want = HelperIdentity {
        pid: 4321,
        birth: 123,
        euid: 501,
    };
    let credential = PeerCredentials {
        pid: want.pid,
        euid: want.euid,
    };
    let mut reads = 0;
    verify_with(
        want,
        |pid| {
            assert_eq!(pid, want.pid);
            reads += 1;
            Ok(want)
        },
        || Ok(credential),
    )
    .unwrap();
    assert_eq!(reads, 2);
    assert!(
        verify_with(
            want,
            |_| Err(denied("unreadable")),
            || panic!("no peer query without the first process proof")
        )
        .is_err()
    );
    for seen in [
        PeerCredentials {
            pid: 4322,
            ..credential
        },
        PeerCredentials {
            euid: 502,
            ..credential
        },
    ] {
        assert!(verify_with(want, |_| Ok(want), || Ok(seen)).is_err());
    }
    assert!(verify_with(want, |_| Ok(want), || Err(denied("unavailable"))).is_err());
    for changed in [
        HelperIdentity { birth: 124, ..want },
        HelperIdentity { euid: 502, ..want },
    ] {
        let mut reads = 0;
        let error = verify_with(
            want,
            |_| {
                reads += 1;
                Ok(if reads == 1 { want } else { changed })
            },
            || Ok(credential),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(reads, 2);
    }
    let mut reads = 0;
    assert!(
        verify_with(
            want,
            |_| {
                reads += 1;
                if reads == 1 {
                    Ok(want)
                } else {
                    Err(denied("exited"))
                }
            },
            || Ok(credential)
        )
        .is_err()
    );
}

#[test]
fn invalid_or_self_pids_are_not_helper_bindings() {
    for pid in [0, 1, std::process::id(), u32::MAX] {
        assert!(HelperIdentity::from_committed_snapshot(pid, 1).is_err());
    }
    assert!(HelperIdentity::from_committed_snapshot(500_000, 0).is_err());
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        loop {
            let nonce = SERIAL.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("vzp-{}-{nonce}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => return Self(root),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create private peer fixture: {error}"),
            }
        }
    }
    fn socket(&self) -> PathBuf {
        self.0.join("peer.sock")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.socket());
        let _ = fs::remove_dir(&self.0);
    }
}

/// The fixture executable is this exact test binary. It accepts a single
/// private local connection and simply waits for EOF or a short timeout.
#[test]
fn kernel_peer_fixture_child() {
    let Some(socket) = std::env::var_os(CHILD_SOCKET) else {
        return;
    };
    let socket = Path::new(&socket);
    assert_eq!(socket.file_name().unwrap(), "peer.sock");
    let parent = socket.parent().unwrap();
    let meta = fs::symlink_metadata(parent).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o700);
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + BUDGET;
    let mut stream = loop {
        match listener.accept() {
            Ok((connection, _)) => break connection,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("cannot accept isolated child connection: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(BUDGET)).unwrap();
    stream.set_write_timeout(Some(BUDGET)).unwrap();
    stream.write_all(&[1]).unwrap();
    if std::env::var_os(CHILD_FLUSH).is_some() {
        fixture_exchange(&mut stream, deadline, true);
    }
    if std::env::var_os(CHILD_LOGS).is_some() {
        serve_fixture_logs(&mut stream, deadline);
    }
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

fn with_owned_peer(
    flush: bool,
    check: impl FnOnce(&mut UnixStream, HelperIdentity, Instant) + std::panic::UnwindSafe,
) {
    with_owned_peer_mode(flush, false, check);
}
fn with_owned_peer_mode(
    flush: bool,
    logs: bool,
    check: impl FnOnce(&mut UnixStream, HelperIdentity, Instant) + std::panic::UnwindSafe,
) {
    let fixture = Fixture::new();
    let socket = fixture.socket();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "vz_peer_identity::tests::kernel_peer_fixture_child",
            "--exact",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CHILD_SOCKET, &socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    if flush {
        command.env(CHILD_FLUSH, "1");
    }
    if logs {
        command.env(CHILD_LOGS, "1");
    }
    let mut child = command.spawn().unwrap();
    let pid = child.id();
    let proof = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + BUDGET;
        let mut stream = loop {
            match UnixStream::connect(&socket) {
                Ok(stream) => break stream,
                // The freshly bound test socket may be visible before
                // listen has completed. Retry only startup states on this
                // private fixture, under the existing deadline.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("isolated child socket did not become available: {error}"),
            }
        };
        stream.set_read_timeout(Some(BUDGET)).unwrap();
        let mut ready = [0];
        stream.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [1]);
        let birth = crate::process_start_token(pid).unwrap();
        let expected = HelperIdentity::from_committed_snapshot(pid, birth).unwrap();
        check(&mut stream, expected, deadline);
    });
    // The local stream is dropped even on a failed assertion. The only
    // spawned child exits via EOF/timeout; no process is signaled here.
    let status = child.wait().unwrap();
    if let Err(failure) = proof {
        std::panic::resume_unwind(failure);
    }
    assert!(status.success());
}

#[test]
fn kernel_credentials_match_only_the_owned_child_connection() {
    with_owned_peer(false, |stream, expected, _| {
        let observation = PeerCheckpoint::observe(stream, expected).unwrap();
        assert!(std::ptr::eq(observation.stream(), stream));
        observation.require_current().unwrap();
        let changed_birth = HelperIdentity {
            birth: expected.birth + 1,
            ..expected
        };
        assert!(PeerCheckpoint::observe(stream, changed_birth).is_err());
        let (unrelated, _other_end) = UnixStream::pair().unwrap();
        assert!(PeerCheckpoint::observe(&unrelated, expected).is_err());
    });
}

fn fixture_exchange(stream: &mut UnixStream, deadline: Instant, support: bool) {
    use micro_rpc::ByteStream;
    use micro_rpc::framing::write_frame;
    use micro_rpc::{OP_FEATURE_FLUSH_ROOT, OP_FEATURE_V2, OP_FLUSH_ROOT, OP_PING};
    let mut ping = [0; 6];
    stream.set_deadline(deadline).unwrap();
    stream.read_exact(&mut ping).unwrap();
    assert_eq!(ping, [0, 0, 0, 2, OP_PING, 2]);
    let features = if support {
        OP_FEATURE_V2 | OP_FEATURE_FLUSH_ROOT
    } else {
        OP_FEATURE_V2
    };
    write_frame(stream, &[OP_PING, features], deadline).unwrap();
    if support {
        let mut flush = [0; 5];
        stream.set_deadline(deadline).unwrap();
        stream.read_exact(&mut flush).unwrap();
        assert_eq!(flush, [0, 0, 0, 1, OP_FLUSH_ROOT]);
        write_frame(stream, &[OP_FLUSH_ROOT], deadline).unwrap();
    }
}

#[test]
fn kernel_peer_and_birth_bracket_one_flush_on_owned_child_connection() {
    with_owned_peer(true, |stream, expected, deadline| {
        // Refused before touching the wire; child still expects just one
        // handshake and one FLUSH frame on this sole accepted connection.
        let wrong = HelperIdentity {
            birth: expected.birth + 1,
            ..expected
        };
        assert!(
            matches!(PeerCheckpoint::flush_exact(stream, wrong, deadline),
            Err(PeerFlushError::Before(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        PeerCheckpoint::flush_exact(stream, expected, deadline).unwrap();
    });
}

#[test]
fn exact_ack_does_not_survive_changed_post_exchange_peer_observation() {
    let (mut owner, mut other) = UnixStream::pair().unwrap();
    let deadline = Instant::now() + BUDGET;
    let worker = std::thread::spawn(move || fixture_exchange(&mut other, deadline, true));
    let expected = HelperIdentity {
        pid: 42,
        birth: 7,
        euid: 0,
    };
    let fd = owner.as_raw_fd();
    let object = &raw const owner;
    let mut calls = 0;
    let result = flush_exact_with(&mut owner, expected, deadline, |seen, identity| {
        assert_eq!(seen.as_raw_fd(), fd);
        assert!(std::ptr::eq(seen, object));
        assert_eq!(identity, expected);
        calls += 1;
        if calls == 1 {
            Ok(())
        } else {
            Err(denied("synthetic post-ACK birth mismatch"))
        }
    });
    assert_eq!(calls, 2);
    assert!(matches!(result, Err(PeerFlushError::After(error))
        if error.kind() == io::ErrorKind::PermissionDenied));
    worker.join().unwrap();
}

#[test]
fn deadline_and_ordinary_protocol_failure_never_return_a_peer_flush_proof() {
    let (mut owner, mut other) = UnixStream::pair().unwrap();
    let expected = HelperIdentity {
        pid: 42,
        birth: 7,
        euid: 0,
    };
    assert!(matches!(
        flush_exact_with(&mut owner, expected, Instant::now(), |_, _| {
            panic!("elapsed deadline must precede peer observation")
        }),
        Err(PeerFlushError::Deadline)
    ));
    let deadline = Instant::now() + BUDGET;
    let worker = std::thread::spawn(move || {
        fixture_exchange(&mut other, deadline, false);
        // The peer can already be closed here. The real UnixStream RPC
        // deadline adapter handles Darwin's EINVAL on that expected EOF.
        micro_rpc::ByteStream::set_deadline(&mut other, deadline).unwrap();
        assert_eq!(other.read(&mut [0]).unwrap(), 0);
    });
    let mut calls = 0;
    let result = flush_exact_with(&mut owner, expected, deadline, |_, _| {
        calls += 1;
        Ok(())
    });
    assert_eq!(calls, 1);
    assert!(matches!(
        result,
        Err(PeerFlushError::Exchange(
            micro_rpc::FlushRootError::UnsupportedFeature
        ))
    ));
    drop(owner);
    worker.join().unwrap();
}

fn serve_fixture_logs(stream: &mut UnixStream, deadline: Instant) {
    use micro_rpc::ByteStream as _;
    use micro_rpc::guest_logs::{CAPABILITY, EventKind, LogEvent, LogPage, serve_logs};
    stream.set_deadline(deadline).unwrap();
    let mut capability = [0_u8; 6];
    stream.read_exact(&mut capability).unwrap();
    assert_eq!(&capability[..4], &[0, 0, 0, 2]);
    assert_eq!(&capability[4..], &CAPABILITY);
    serve_logs(stream, deadline, |cursor| {
        assert_eq!(cursor, 4);
        Some(LogPage {
            oldest: 3,
            next: 5,
            events: vec![LogEvent {
                sequence: 4,
                millis: 7,
                kind: EventKind::ExecReplied,
            }],
        })
    })
    .unwrap();
}

#[test]
fn kernel_peer_journal_requires_exact_birth_before_bytes_and_reads_same_stream() {
    use micro_rpc::guest_logs::{EventKind, LogError};
    with_owned_peer_mode(false, true, |stream, expected, deadline| {
        let pid = u32::try_from(expected.pid).unwrap();
        assert!(matches!(
            read_logs_exact(stream, pid, expected.birth + 1, 4, deadline),
            Err(LogError::Transport)
        ));
        // A refused birth check sent no capability: the inert server sees
        // exactly one valid request when the same actual peer is admitted.
        let page = read_logs_exact(stream, pid, expected.birth, 4, deadline).unwrap();
        assert_eq!((page.oldest, page.next), (3, 5));
        assert_eq!(page.events[0].kind, EventKind::ExecReplied);
    });
}

#[test]
fn journal_page_and_unsupported_require_post_exchange_peer_observation() {
    use micro_rpc::guest_logs::{CAPABILITY, LogError};
    let expected = HelperIdentity {
        pid: 4321,
        birth: 123,
        euid: 501,
    };
    for supported in [false, true] {
        let (mut caller, mut server) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + BUDGET;
        let worker = std::thread::spawn(move || {
            if supported {
                serve_fixture_logs(&mut server, deadline);
            } else {
                use micro_rpc::ByteStream as _;
                server.set_deadline(deadline).unwrap();
                let mut capability = [0_u8; 6];
                server.read_exact(&mut capability).unwrap();
                assert_eq!(&capability[4..], &CAPABILITY);
                micro_rpc::framing::write_frame(
                    &mut server,
                    b"!\x00\x00\x00\x13unknown opcode 0x6C",
                    deadline,
                )
                .unwrap();
            }
        });
        let mut checkpoints = 0;
        let result = read_logs_exact_with(&mut caller, expected, 4, deadline, |_, _| {
            checkpoints += 1;
            if checkpoints == 2 {
                Err(denied("peer changed"))
            } else {
                Ok(())
            }
        });
        assert_eq!(checkpoints, 2);
        assert!(matches!(result, Err(LogError::Transport)));
        worker.join().unwrap();
    }
}
