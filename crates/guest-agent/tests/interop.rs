//! Protocol interop: the host client (`SerialRpcClient` from micro-rpc, the
//! reference client of docs/protocol.md) driven against the NATIVE vmagent
//! build in `--listen` mode — the same shape as the python-relay interop in
//! crates/micro-rpc/tests/relay_v2.rs, with the python relay swapped for
//! vmagent (which additionally allows `COPY_IN/EXPORT_DIFF` via a workspace
//! override the relay never had). The python-relay tests stay untouched;
//! the relay remains a reference peer.

#![cfg(unix)]

use micro_rpc::{ExecLimits, SerialRpcClient, TransferEntry, UnixSocketDialer};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct VmAgent {
    child: Child,
    root: PathBuf,
    stderr_path: PathBuf,
}

impl VmAgent {
    // Test fixture setup: a failure here must fail the test loudly, and the
    // readiness panics below are the deliberate test-failure signal (the
    // agent must be serving before the scenario proceeds).
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    fn start() -> Self {
        // Keep the whole socket path well under the 104-byte sun_path limit
        // on macOS (an over-long path makes bind fail silently to a nulled
        // stderr), hence the short tag and per-process counter.
        let root = std::env::temp_dir().join(format!(
            "vmi-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let socket = root.join("vmagent.sock");
        let _ = std::fs::remove_file(&socket);
        let stderr_path = root.join("vmagent.stderr");
        let stderr = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_vmagent"))
            .arg("--listen")
            .arg(&socket)
            .arg("--workspace")
            .arg(root.join("workspace"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn the native vmagent build");
        let mut agent = Self {
            child,
            root,
            stderr_path,
        };
        // bind can publish the socket before listen. Keep the existing
        // startup budget and retry only the readiness PING during that gap.
        let probe = agent.client();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Some(status)) = agent.child.try_wait() {
                panic!(
                    "vmagent exited ({status}) before serving {}:\n{}",
                    socket.display(),
                    agent.stderr_tail()
                );
            }
            match probe.probe(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok(()) => return agent,
                Err(error)
                    if error.downcast_ref::<std::io::Error>().is_some_and(|io| {
                        matches!(
                            io.kind(),
                            ErrorKind::NotFound | ErrorKind::ConnectionRefused
                        )
                    }) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        Duration::from_millis(10)
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                }
                Err(error) => panic!(
                    "vmagent did not answer PING on {}: {error}:\n{}",
                    socket.display(),
                    agent.stderr_tail()
                ),
            }
        }
    }

    fn stderr_tail(&self) -> String {
        let text = std::fs::read_to_string(&self.stderr_path)
            .unwrap_or_else(|error| format!("<could not read stderr: {error}>"));
        text.lines()
            .rev()
            .take(40)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn socket(&self) -> PathBuf {
        self.root.join("vmagent.sock")
    }

    // Test fixture: the dialer is constructed from a fixed socket path, so
    // a construction failure must fail the test.
    #[allow(clippy::unwrap_used)]
    fn client(&self) -> SerialRpcClient<UnixSocketDialer> {
        SerialRpcClient::new(UnixSocketDialer::new(self.socket()).unwrap())
    }
}

impl Drop for VmAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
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

const fn limits() -> ExecLimits {
    ExecLimits {
        timeout: Duration::from_secs(4),
        max_stdin_bytes: 1024 * 1024,
        max_stdout_bytes: 1024 * 1024,
        max_stderr_bytes: 4096,
    }
}

fn first_child_pid(parent: u32) -> Option<u32> {
    let output = Command::new("pgrep")
        .arg("-P")
        .arg(parent.to_string())
        .stdin(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8(output.stdout)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

// One linear end-to-end protocol scenario: PING, stats, EXEC, EXEC2,
// transfers, STREAM, and CANCEL share one agent and a fixed server-side
// state sequence, so the test stays whole.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn vmagent_v2_client_interop() {
    let agent = VmAgent::start();
    let rpc = agent.client();

    // Versioned PING reports the capabilities of this vmagent build.
    assert_eq!(
        rpc.probe_features(Duration::from_secs(2)).unwrap(),
        guest_agent::OP_FEATURES
    );
    #[cfg(target_os = "linux")]
    assert_eq!(guest_agent::OP_FEATURES, 0x3d);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(guest_agent::OP_FEATURES, 0x0d);
    rpc.probe(Duration::from_secs(2)).unwrap();

    let stats = rpc.guest_stats(Duration::from_secs(2)).unwrap();
    #[cfg(target_os = "linux")]
    {
        let sample = stats.expect("Linux vmagent advertises guest stats");
        assert!(
            sample
                .cpu_ticks
                .is_some_and(|(total, busy)| total > 0 && busy <= total)
        );
        assert!(sample.uptime_ms.is_some());
        assert!(sample.mem_total_bytes.is_some_and(|bytes| bytes > 0));
    }
    #[cfg(not(target_os = "linux"))]
    assert!(stats.is_none());

    // EXEC: binary stdin round trip and exit codes.
    let input: Vec<u8> = (0..=255).cycle().take(8192).collect();
    let out = rpc
        .exec2(
            &[bin("cat").into()],
            Some(&input),
            SystemTime::now() + Duration::from_secs(4),
        )
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, input);
    let out = rpc.exec(&[bin("true").into()], None, &limits()).unwrap();
    assert_eq!(out.exit_code, 0);

    // EXEC2 deadline: the guest-side kill surfaces as an ERROR.
    let error = rpc
        .exec2(
            &[bin("sleep").into(), "2".into()],
            None,
            SystemTime::now() + Duration::from_millis(100),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("deadline exceeded"), "{error}");

    // COPY_IN + EXPORT_DIFF round trip against the same client.
    let entries = vec![
        TransferEntry {
            path: b"one.txt".to_vec(),
            mode: 0o644,
            data: b"first".to_vec(),
        },
        TransferEntry {
            path: b"nested/deep/two.bin".to_vec(),
            mode: 0o755,
            data: vec![9, 8, 7],
        },
    ];
    rpc.copy_in(&entries, Duration::from_secs(4)).unwrap();
    assert_eq!(
        std::fs::read(agent.root.join("workspace/one.txt")).unwrap(),
        b"first"
    );
    let exported = rpc.export_diff(Duration::from_secs(4)).unwrap();
    assert_eq!(exported.len(), 2);
    assert_eq!(exported[0].path, b"nested/deep/two.bin");
    assert_eq!(exported[0].mode, 0o755);
    assert_eq!(exported[1].path, b"one.txt");
    assert_eq!(exported[1].data, b"first");

    // COPY_IN path refusals come back as relay-reported errors.
    let error = rpc
        .copy_in(
            &[TransferEntry {
                path: b"../escape".to_vec(),
                mode: 0o644,
                data: b"x".to_vec(),
            }],
            Duration::from_secs(4),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("unsafe transfer path"), "{error}");
    let error = rpc
        .copy_in(
            &[TransferEntry {
                path: b".hidden".to_vec(),
                mode: 0o644,
                data: b"x".to_vec(),
            }],
            Duration::from_secs(4),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("allow-hidden"), "{error}");

    // STREAM fails closed on the raw socket.
    let mut socket = std::os::unix::net::UnixStream::connect(agent.socket()).unwrap();
    let request = [0, 0, 0, 9, b'S', 0, 0, 0, 1, 0, 0, 0, 2];
    socket.write_all(&request).unwrap();
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
    socket.read_exact(&mut body).unwrap();
    assert_eq!(body[0], b'!');
    assert!(String::from_utf8_lossy(&body).contains("stream op not supported by agent v2.0"));
    drop(socket);

    // CANCEL of a live group: exec2 sleeps on one connection while a second
    // connection cancels it. vmagent runs one thread per connection, so —
    // unlike the sequential console loop — the cancel lands mid-exec.
    let client = agent.client();
    let exec = std::thread::spawn(move || {
        client.exec2(
            &[bin("sleep").into(), "10".into()],
            None,
            SystemTime::now() + Duration::from_secs(20),
        )
    });
    let mut group = None;
    for _ in 0..200 {
        if let Some(pid) = first_child_pid(agent.child.id()) {
            group = Some(pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let group = group.expect("vmagent did not start a child process group");
    // The child called setsid, so its pid is its process-group id.
    assert!(
        agent
            .client()
            .cancel(group, Duration::from_secs(2))
            .unwrap(),
        "cancelling a live group must report status 1"
    );
    let result = exec.join().unwrap().unwrap();
    assert_eq!(result.exit_code, 137, "SIGKILL must surface as 128 + 9");

    // An absent group acks with status 0.
    assert!(
        !agent
            .client()
            .cancel(0x5150_1515, Duration::from_secs(2))
            .unwrap()
    );
}
