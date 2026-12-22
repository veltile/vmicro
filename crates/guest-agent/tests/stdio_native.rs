//! End-to-end tests of the NATIVE vmagent build in the default stdio mode,
//! driven over a Unix socketpair wired to its stdin/stdout (the console
//! stand-in). The wire bytes are built and checked with the L1 framing
//! helpers, reusing the python-relay test patterns from
//! crates/micro-rpc/tests/relay_v2.rs — that relay remains the reference
//! peer; this suite proves the Rust agent speaks the identical protocol.

#![cfg(unix)]

use micro_rpc::ExecLimits;
use micro_rpc::framing::{
    MAX_FRAME_BYTES, MAX_TRANSFER_BLOB_BYTES, OP_CANCEL, OP_COPY_IN, OP_ERROR, OP_EXEC, OP_EXEC2,
    OP_EXPORT_DIFF, OP_PING, OP_STREAM, TransferEntry, build_copy_in, build_exec_request,
    build_exec2_request, parse_error_reply, parse_exec_reply,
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

fn exec_limits() -> ExecLimits {
    ExecLimits {
        timeout: Duration::from_secs(10),
        max_stdin_bytes: MAX_FRAME_BYTES,
        max_stdout_bytes: MAX_FRAME_BYTES,
        max_stderr_bytes: MAX_FRAME_BYTES,
    }
}

fn raw_exec(argv: &[&str], stdin: &[u8]) -> Vec<u8> {
    let os_argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
    build_exec_request(&os_argv, stdin).unwrap()
}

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
fn native_agent_exec2_deadline_kills_the_group() {
    let mut agent = VmAgent::start();
    // Comfortable deadline: cat round-trips under opcode 0x65.
    let argv = [std::ffi::OsString::from(bin("cat"))];
    let request =
        build_exec2_request(&argv, b"ping", deadline_ms(Duration::from_secs(10))).unwrap();
    let reply = agent.exchange(&request);
    assert_eq!(reply[0], OP_EXEC2);
    let mut body = reply.clone();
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
        "EXEC2 deadline exceeded; child process group killed"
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
    let mut announcement = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes().to_vec();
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
    // Neither vsock mode may consume the next flag as an optional port.
    // Invalid combinations must refuse before a socket can bind or dial.
    for option in ["--vsock", "--vsock-listen"] {
        for (bad, diagnostic) in [
            (vec![option, "abc"], "not a decimal u32"),
            (vec![option, "0"], "port 0"),
            (vec![option, "--stdio"], "cannot be combined"),
            (vec!["--stdio", option], "cannot be combined"),
            (vec!["--stdio", option, "2048"], "cannot be combined"),
            (vec![option, "--unknown"], "unrecognized argument"),
        ] {
            assert_vsock_usage_refusal(&bad, diagnostic);
        }
    }
    #[cfg(not(target_os = "linux"))]
    assert_vsock_usage_refusal(&["--vsock-listen"], "");
}

fn assert_vsock_usage_refusal(args: &[&str], diagnostic: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vmagent"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            // Only the test-owned subprocess can be running here; do not
            // leave a listener or a connection retry behind on regression.
            let _ = child.kill();
            let _ = child.wait();
            panic!("expected a prompt usage refusal: {args:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = child.wait_with_output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
    let diagnostic = if cfg!(target_os = "linux") {
        diagnostic
    } else {
        "requires a linux guest"
    };
    assert!(error.contains(diagnostic), "{args:?}: {error}");
}

#[test]
fn native_console_has_no_shutdown_capability_or_dispatch() {
    use micro_rpc::{OP_FEATURE_SHUTDOWN, ShutdownPhase, ShutdownRequest};
    let mut agent = VmAgent::start();
    let ping = agent.exchange(&[OP_PING, 2]);
    assert_eq!(ping[1] & OP_FEATURE_SHUTDOWN, 0);
    let reply = agent.exchange(
        &ShutdownRequest::new([1; 16], [2; 16])
            .unwrap()
            .encode(ShutdownPhase::Prepare),
    );
    assert_eq!(reply[0], OP_ERROR);
    assert_eq!(agent.exit_code(), 1);
}

#[test]
fn opting_in_through_stdio_cannot_enable_a_shutdown_controller() {
    let child = Command::new(env!("CARGO_BIN_EXE_vmagent"))
        .args(["--stdio", "--shutdown-attempt", &"01".repeat(16)])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(2));
    assert!(child.stdout.is_empty());
    assert!(String::from_utf8_lossy(&child.stderr).contains("shutdown requires Linux PID 1"));
}
