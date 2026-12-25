//! End-to-end tests of the NATIVE vmagent build in the default stdio mode,
//! driven over a Unix socketpair wired to its stdin/stdout (the console
//! stand-in). The wire bytes are built and checked with the L1 framing
//! helpers, reusing the python-relay test patterns from
//! crates/micro-rpc/tests/relay_v2.rs — that relay remains the reference
//! peer; this suite proves the Rust agent speaks the identical protocol.

#![cfg(unix)]

use micro_rpc::ExecLimits;
use micro_rpc::framing::{
    MAX_FRAME_BYTES, MAX_TRANSFER_BLOB_BYTES, OP_CANCEL, OP_COPY_IN, OP_ERROR, OP_EXEC,
    OP_EXEC_RESULT, OP_EXEC2, OP_EXPORT_DIFF, OP_PING, OP_STREAM, TransferEntry, build_copy_in,
    build_exec_request, build_exec2_request, parse_error_reply, parse_exec_reply,
    parse_exec_result_reply,
};
use std::io::{Read, Write};
use std::os::unix::io::{FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// One vmagent process in stdio mode with a socketpair console. The console
/// end is an Option so a test can close it to prove the clean-EOF exit.
struct VmAgent {
    console: Option<UnixStream>,
    child: Child,
    workspace: PathBuf,
}

impl VmAgent {
    // Test fixture setup: a failure here must fail the test loudly (spawn
    // failure, socketpair failure), so the fixture keeps its `unwrap` /
    // `expect` with their invariant messages.
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn start() -> Self {
        let workspace = std::env::temp_dir().join(format!(
            "vmagent-stdio-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let (parent, agent_end) = UnixStream::pair().unwrap();
        // Hand the agent side to the child as both stdin and stdout so the
        // test solely owns the parent end: closing it then EOFs the agent's
        // stdin. The UnixStream fds become owned Files, which Stdio accepts.
        let agent_end_dup = agent_end.try_clone().unwrap();
        let child_stdin = unsafe { std::fs::File::from_raw_fd(agent_end.into_raw_fd()) };
        let child_stdout = unsafe { std::fs::File::from_raw_fd(agent_end_dup.into_raw_fd()) };
        let child = Command::new(env!("CARGO_BIN_EXE_vmagent"))
            .arg("--stdio")
            .arg("--workspace")
            .arg(&workspace)
            .stdin(Stdio::from(child_stdin))
            .stdout(Stdio::from(child_stdout))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the native vmagent build");
        Self {
            console: Some(parent),
            child,
            workspace,
        }
    }

    /// One framed exchange over the console.
    // Test fixture: console I/O failures must fail the test, and the
    // announced length is a protocol frame (capped far below u32::MAX).
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::cast_possible_truncation
    )]
    fn exchange(&mut self, request: &[u8]) -> Vec<u8> {
        let console = self.console.as_mut().expect("console already closed");
        console
            .write_all(&(request.len() as u32).to_be_bytes())
            .unwrap();
        console.write_all(request).unwrap();
        let mut prefix = [0u8; 4];
        console.read_exact(&mut prefix).unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
        console.read_exact(&mut body).unwrap();
        body
    }

    /// Close the host end of the console (agent sees EOF).
    fn close_console(&mut self) {
        self.console = None;
    }

    /// Wait for the agent to exit and return its exit code.
    // Test fixture: a reaping failure or a signal exit must fail the test.
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn exit_code(&mut self) -> i32 {
        self.child
            .wait()
            .unwrap()
            .code()
            .expect("vmagent exited by signal")
    }
}

impl Drop for VmAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.workspace);
    }
}

fn bin(name: &str) -> String {
    // /bin exists on macOS and Linux (usrmerge) alike; probe /usr/bin as fallback.
    let p = format!("/bin/{name}");
    if std::path::Path::new(&p).exists() {
        return p;
    }
    format!("/usr/bin/{name}")
}

const fn exec_limits() -> ExecLimits {
    ExecLimits {
        timeout: Duration::from_secs(10),
        max_stdin_bytes: MAX_FRAME_BYTES,
        max_stdout_bytes: MAX_FRAME_BYTES,
        max_stderr_bytes: MAX_FRAME_BYTES,
    }
}

// Test fixture: the hand-built request fixtures are valid, so a build
// failure must fail the test.
#[allow(clippy::unwrap_used)]
fn raw_exec(argv: &[&str], stdin: &[u8]) -> Vec<u8> {
    let os_argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
    build_exec_request(&os_argv, stdin).unwrap()
}

// Test fixture: a wall clock before the epoch cannot happen here, so a
// failure must fail the test.
#[allow(clippy::unwrap_used)]
fn deadline_ms(from_now: Duration) -> u64 {
    u64::try_from(
        (SystemTime::now() + from_now)
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[test]
fn native_agent_answers_ping_v1_and_v2_identically_to_the_relay() {
    let mut agent = VmAgent::start();
    assert_eq!(agent.exchange(&[OP_PING]), vec![OP_PING]);
    assert_eq!(
        agent.exchange(&[OP_PING, 2]),
        vec![OP_PING, guest_agent::OP_FEATURES]
    );
    // PING with a body is refused, and the loop keeps serving.
    let error = agent.exchange(&[OP_PING, 3]);
    assert_eq!(error[0], OP_ERROR);
    assert_eq!(parse_error_reply(&error).unwrap(), "PING carries a body");
    assert_eq!(agent.exchange(&[OP_PING]), vec![OP_PING]);
}

#[test]
fn native_agent_v1_exec_compat_binary_stdin_and_exit_codes() {
    let mut agent = VmAgent::start();
    // v1 compat: the L1 client parser decodes the reply of a v1 EXEC.
    let input: Vec<u8> = (0..=255).cycle().take(8192).collect();
    let reply = agent.exchange(&raw_exec(&[&bin("cat")], &input));
    let outcome = parse_exec_reply(&reply, &exec_limits()).unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.stdout, input, "binary stdin must round-trip");

    let reply = agent.exchange(&raw_exec(&[&bin("sh"), "-c", "exit 7"], &[]));
    let outcome = parse_exec_reply(&reply, &exec_limits()).unwrap();
    assert_eq!(outcome.exit_code, 7);

    // Signal convention 128 + N: SIGKILL -> 137.
    let reply = agent.exchange(&raw_exec(&[&bin("sh"), "-c", "kill -9 $$"], &[]));
    let outcome = parse_exec_reply(&reply, &exec_limits()).unwrap();
    assert_eq!(outcome.exit_code, 137);

    // Refusals keep the loop alive.
    let mut request = vec![OP_EXEC, 0, 0, 0, 0];
    request.extend_from_slice(&0u32.to_be_bytes());
    let reply = agent.exchange(&request);
    assert_eq!(
        parse_error_reply(&reply).unwrap(),
        "serial RPC EXEC request has empty argv"
    );
    assert_eq!(agent.exchange(&[OP_PING]), vec![OP_PING]);
}

#[test]
fn native_agent_exec2_deadline_refuses_without_a_result() {
    let mut agent = VmAgent::start();
    // Comfortable deadline: cat round-trips under opcode 0x65.
    let argv = [std::ffi::OsString::from(bin("cat"))];
    let request =
        build_exec2_request(&argv, b"ping", deadline_ms(Duration::from_secs(10))).unwrap();
    let reply = agent.exchange(&request);
    assert_eq!(reply[0], OP_EXEC2);
    let mut body = reply;
    body[0] = OP_EXEC;
    let outcome = parse_exec_reply(&body, &exec_limits()).unwrap();
    assert_eq!(outcome.stdout, b"ping");

    // A deadline the child cannot meet: ERROR 'deadline exceeded'.
    let argv = [
        std::ffi::OsString::from(bin("sleep")),
        std::ffi::OsString::from("2"),
    ];
    let request = build_exec2_request(&argv, b"", deadline_ms(Duration::from_millis(200))).unwrap();
    let began = SystemTime::now();
    let error = agent.exchange(&request);
    assert!(
        began.elapsed().unwrap() < Duration::from_secs(2),
        "the deadline must fire early"
    );
    assert_eq!(
        parse_error_reply(&error).unwrap(),
        "EXEC2 deadline exceeded; no complete child result"
    );

    // An already-expired deadline refuses immediately too.
    let request = build_exec2_request(&argv, b"", 0).unwrap();
    let error = agent.exchange(&request);
    assert!(
        parse_error_reply(&error)
            .unwrap()
            .contains("deadline exceeded")
    );
}

#[test]
fn native_agent_exec_result_separates_signal_and_high_code() {
    let mut agent = VmAgent::start();
    let features = agent.exchange(&[OP_PING, 2]);
    assert_ne!(features[1] & micro_rpc::OP_FEATURE_EXEC_RESULT, 0);
    for (script, expected_signal) in [("exit 143", None), ("kill -TERM $$", Some(15))] {
        let argv = [bin("sh").into(), "-c".into(), script.into()];
        let mut request =
            build_exec2_request(&argv, b"", deadline_ms(Duration::from_secs(2))).unwrap();
        request[0] = OP_EXEC_RESULT;
        let reply = agent.exchange(&request);
        let result = parse_exec_result_reply(&reply, &exec_limits()).unwrap();
        assert_eq!(result.exit_code, 143);
        assert_eq!(result.signal, expected_signal);
    }
}

#[test]
fn native_agent_cancel_acks_absent_groups_with_status_zero() {
    let mut agent = VmAgent::start();
    let mut request = vec![OP_CANCEL];
    request.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    let ack = agent.exchange(&request);
    let mut expected = vec![OP_CANCEL];
    expected.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    expected.push(0);
    assert_eq!(ack, expected);
}

// One linear end-to-end scenario: the refusal table, the round trip, the
// symlink refusal, and the blob cap share one workspace and one agent in a
// fixed order, so the test stays whole.
#[allow(clippy::too_many_lines)]
#[test]
fn native_agent_copy_in_refusals_and_export_diff_round_trip() {
    let mut agent = VmAgent::start();
    // Path refusals (relay semantics + the agent's hidden-entry rule).
    for path in [
        "/absolute".to_string(),
        "../escape".to_string(),
        ".git/hooks/x".to_string(),
        ".secret".to_string(),
    ] {
        let entry = TransferEntry {
            path: path.clone().into_bytes(),
            mode: 0o644,
            data: b"x".to_vec(),
        };
        let error = agent.exchange(&build_copy_in(&[entry]).unwrap());
        assert_eq!(error[0], OP_ERROR, "{path}");
        let message = parse_error_reply(&error).unwrap();
        assert!(
            message.contains("unsafe transfer path")
                || message.contains(".git/hooks is not allowed")
                || message.contains("allow-hidden"),
            "{path}: {message}"
        );
    }

    // Success: nested entries write, then EXPORT_DIFF round-trips them.
    let entries = vec![
        TransferEntry {
            path: b"docs/readme.md".to_vec(),
            mode: 0o644,
            data: b"# workspace".to_vec(),
        },
        TransferEntry {
            path: b"run.sh".to_vec(),
            mode: 0o755,
            data: b"#!/does/not/exist".to_vec(),
        },
    ];
    let ack = agent.exchange(&build_copy_in(&entries).unwrap());
    assert_eq!(ack, vec![OP_COPY_IN]);
    assert_eq!(
        std::fs::read(agent.workspace.join("docs/readme.md")).unwrap(),
        b"# workspace"
    );

    let snapshot = agent.exchange(&[OP_EXPORT_DIFF]);
    assert_eq!(snapshot[0], OP_EXPORT_DIFF);
    let exported = micro_rpc::framing::parse_export_diff(&snapshot).unwrap();
    assert_eq!(exported.len(), 2);
    assert_eq!(exported[0].path, b"docs/readme.md");
    assert_eq!(exported[1].path, b"run.sh");
    assert_eq!(exported[1].mode, 0o755);

    // Symlink refusal: a link under the workspace pointing at a real file
    // (placed after the round trip, since a symlink file also refuses
    // EXPORT_DIFF's walk — exactly like the relay).
    std::fs::write(agent.workspace.join("real.txt"), b"real").unwrap();
    std::os::unix::fs::symlink("real.txt", agent.workspace.join("link.txt")).unwrap();
    let entry = TransferEntry {
        path: b"link.txt".to_vec(),
        mode: 0o644,
        data: b"x".to_vec(),
    };
    let error = agent.exchange(&build_copy_in(&[entry]).unwrap());
    assert_eq!(parse_error_reply(&error).unwrap(), "symlink path component");
    let error = agent.exchange(&[OP_EXPORT_DIFF]);
    assert_eq!(parse_error_reply(&error).unwrap(), "symlink in workspace");

    // Per-blob cap: a single file above 6 MiB refuses the whole snapshot.
    std::fs::write(
        agent.workspace.join("big.bin"),
        vec![0u8; MAX_TRANSFER_BLOB_BYTES + 1],
    )
    .unwrap();
    let error = agent.exchange(&[OP_EXPORT_DIFF]);
    assert_eq!(
        parse_error_reply(&error).unwrap(),
        "diff too large; narrow the workspace"
    );
}

#[test]
fn native_agent_stream_fails_closed_like_the_relay() {
    let mut agent = VmAgent::start();
    let mut request = vec![OP_STREAM, 0, 0, 0, 1];
    request.extend_from_slice(&[0, 0, 0, 2]);
    let error = agent.exchange(&request);
    assert_eq!(error[0], OP_ERROR);
    assert!(
        parse_error_reply(&error)
            .unwrap()
            .contains("stream op not supported by agent v2.0"),
        "the agent names itself, not the relay"
    );
}

#[test]
fn native_agent_stops_nonzero_after_unknown_opcode() {
    let mut agent = VmAgent::start();
    let error = agent.exchange(&[0x7F]);
    assert_eq!(parse_error_reply(&error).unwrap(), "unknown opcode 0x7F");
    assert_eq!(agent.exit_code(), 1, "unknown opcodes must exit non-zero");
}

#[test]
fn native_agent_stops_nonzero_on_an_oversize_frame_announcement() {
    let mut agent = VmAgent::start();
    let mut announcement = (u32::try_from(MAX_FRAME_BYTES).unwrap() + 1)
        .to_be_bytes()
        .to_vec();
    announcement.extend_from_slice(b"payload that will never be read");
    let console = agent.console.as_mut().unwrap();
    console.write_all(&announcement).unwrap();
    let mut prefix = [0u8; 4];
    console.read_exact(&mut prefix).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
    console.read_exact(&mut body).unwrap();
    let error = parse_error_reply(&body).unwrap();
    assert!(
        error.contains("exceeds the 8388608-byte protocol cap"),
        "{error}"
    );
    assert_eq!(agent.exit_code(), 1);
}

#[test]
fn native_agent_exits_zero_at_a_clean_frame_boundary() {
    let mut agent = VmAgent::start();
    assert_eq!(agent.exchange(&[OP_PING]), vec![OP_PING]);
    agent.close_console();
    assert_eq!(agent.exit_code(), 0, "EOF at a frame boundary is clean");
}

#[test]
fn native_agent_parses_usage_and_flags_fail_closed() {
    // Unrecognized arguments are usage errors (exit 2), never silent runs.
    for bad in [
        vec!["--nonsense"],
        vec!["--listen"],
        vec!["--workspace"],
        vec!["--stdio", "--listen", "/tmp/vmagent-usage-test.sock"],
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_vmagent"))
            .args(&bad)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2), "{bad:?}");
    }
    // --help exits zero.
    let output = Command::new(env!("CARGO_BIN_EXE_vmagent"))
        .arg("--help")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--listen"));
}

#[test]
fn native_agent_vsock_listen_usage_conflicts_fail_closed() {
    // --vsock-listen shares the --vsock option grammar and the transport
    // conflict rules: an invalid port is a usage error, --stdio plus the
    // transport flag is a usage error, and off linux the mode itself is
    // refused up front. Every case here exits 2 BEFORE the mode can bind
    // or serve — that is also what makes the suite safe on a linux host,
    // where a well-formed --vsock-listen run would listen forever.
    for bad in [
        vec!["--vsock-listen", "abc"],
        vec!["--vsock-listen", "0"],
        vec!["--vsock-listen", "--stdio"],
        vec!["--vsock-listen", "--nonsense"],
        vec!["--vsock", "--stdio"],
        vec!["--stdio", "--vsock-listen", "2048"],
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_vmagent"))
            .args(&bad)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2), "{bad:?}");
    }
    // The bare flag parses to the default port, so on linux it would bind
    // and serve; off linux it is the unsupported-host refusal. Gate it to
    // the hosts where it exits instead of serving.
    #[cfg(not(target_os = "linux"))]
    {
        let status = Command::new(env!("CARGO_BIN_EXE_vmagent"))
            .arg("--vsock-listen")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2));
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn native_console_never_advertises_managed_guest_shutdown() {
    let mut vmagent = VmAgent::start();
    let reply = vmagent.exchange(b"q\x01");
    assert_eq!(reply.first(), Some(&OP_ERROR));
    assert!(
        parse_error_reply(&reply)
            .unwrap()
            .contains("unknown opcode")
    );
    assert_eq!(vmagent.exit_code(), 1);
}

#[test]
#[allow(clippy::unwrap_used)]
fn native_console_refuses_a_direct_shutdown_request() {
    let mut vmagent = VmAgent::start();
    let body = [
        b"Q\x01".as_slice(),
        &[1; 16],
        &[2; 16],
        &[3; 16],
        &1000u32.to_be_bytes(),
    ]
    .concat();
    let reply = vmagent.exchange(&body);
    assert_eq!(reply.first(), Some(&OP_ERROR));
    assert!(
        parse_error_reply(&reply)
            .unwrap()
            .contains("unknown opcode")
    );
    assert_eq!(vmagent.exit_code(), 1);
}

#[test]
#[allow(clippy::unwrap_used)]
fn native_agent_log_journal_records_real_ops_without_command_contents() {
    use micro_rpc::guest_logs::{CAPABILITY, EventKind, LogPage, OP_LOGS};
    let mut agent = VmAgent::start();
    assert_eq!(agent.exchange(&CAPABILITY), CAPABILITY);
    let req = [OP_LOGS.as_slice(), &0u64.to_be_bytes()].concat();
    let before = LogPage::decode(0, &agent.exchange(&req)).unwrap();
    assert_eq!(before.events.len(), 1);
    assert_eq!(before.events[0].kind, EventKind::Initialized);
    let _reply = agent.exchange(&raw_exec(&[&bin("echo"), "private-workload-value"], &[]));
    let bytes = agent.exchange(&req);
    let page = LogPage::decode(0, &bytes).unwrap();
    assert_eq!(
        page.events.last().map(|record| record.kind),
        Some(EventKind::ExecReplied)
    );
    assert!(
        !bytes
            .windows(22)
            .any(|part| part == b"private-workload-value")
    );
}
