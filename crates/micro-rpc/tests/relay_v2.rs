#![cfg(unix)]
//! Interoperability checks between the Rust client and the v2 reference relay.

// Fixture helpers are test assertions, not production code: `#[test]`
// bodies already unwrap under clippy.toml's allow-unwrap-in-tests, and
// these helpers sit just outside that scope.
#![allow(clippy::unwrap_used)]

use micro_rpc::{ExecLimits, SerialRpcClient, UnixSocketDialer};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime};

struct Relay {
    child: Child,
    root: PathBuf,
    stderr_path: PathBuf,
}
impl Relay {
    fn diagnostics(&self, status: &str) -> String {
        format!(
            "relay status: {status}\nrelay stderr:\n{}",
            std::fs::read_to_string(&self.stderr_path)
                .unwrap_or_else(|e| format!("<unreadable: {e}>"))
        )
    }
    // A relay that never serves aborts the test with its captured stderr.
    #[allow(clippy::panic)]
    fn start() -> Self {
        let root = std::env::temp_dir().join(format!(
            "relay-v2-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let python = Command::new("which").arg("python3").output().unwrap();
        let python = String::from_utf8(python.stdout).unwrap().trim().to_owned();
        let relay_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/agent-linux-x86_64/serial_relay.py");
        let stderr_path = root.join("relay.stderr");
        let stderr = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(python)
            .arg(relay_script)
            .arg("--listen")
            .arg(root.join("relay.sock"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        let mut relay = Self {
            child,
            root,
            stderr_path,
        };
        for _ in 0..600 {
            if relay.root.join("relay.sock").exists() {
                return relay;
            }
            if let Ok(Some(status)) = relay.child.try_wait() {
                panic!(
                    "relay exited before socket appeared:\n{}",
                    relay.diagnostics(&status.to_string())
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = match relay.child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            Ok(None) => "still running".to_owned(),
            Err(error) => format!("status check failed: {error}"),
        };
        panic!(
            "relay socket did not appear:\n{}",
            relay.diagnostics(&status)
        )
    }
    fn client(&self) -> SerialRpcClient<UnixSocketDialer> {
        SerialRpcClient::new(UnixSocketDialer::new(self.root.join("relay.sock")).unwrap())
    }
}
impl Drop for Relay {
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

/// The raw `STREAM` opcode stays relay-side: the relay must refuse it.
fn stream_probe_is_refused(relay: &Relay) {
    let mut socket =
        std::os::unix::net::UnixStream::connect(relay.root.join("relay.sock")).unwrap();
    let request = [0, 0, 0, 9, b'S', 0, 0, 0, 1, 0, 0, 0, 2];
    socket.write_all(&request).unwrap();
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
    socket.read_exact(&mut body).unwrap();
    assert_eq!(body[0], b'!');
    assert!(String::from_utf8_lossy(&body).contains("stream op not supported"));
}

#[test]
fn python_relay_v2_client_interop() {
    let relay = Relay::start();
    let rpc = relay.client();
    assert_eq!(rpc.probe_features(Duration::from_secs(2)).unwrap(), 0x0d);
    assert!(rpc.guest_stats(Duration::from_secs(2)).unwrap().is_none());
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
    let error = rpc
        .exec2(
            &[bin("sleep").into(), "2".into()],
            None,
            SystemTime::now() + Duration::from_millis(100),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("deadline exceeded"), "{error}");
    let error = rpc.exec(&[bin("true").into()], None, &limits()).unwrap();
    assert_eq!(error.exit_code, 0);
    stream_probe_is_refused(&relay);

    #[cfg(target_os = "linux")]
    {
        // Deterministic pgid discovery: the child shell writes its own pid
        // (== pgid, since the relay spawns children with start_new_session)
        // to a file before exec'ing the long sleep. /proc children listings
        // and argv-marker scans proved unreliable on CI runners.
        let pgid_file = relay.root.join("child-pgid");
        let script = format!("echo $$ > {}; exec sleep 30", pgid_file.display());
        let client = relay.client();
        let exec = std::thread::spawn(move || {
            client.exec2(
                &[bin("sh").into(), "-c".into(), script.into()],
                None,
                SystemTime::now() + Duration::from_secs(60),
            )
        });
        let mut group = None;
        for _ in 0..300 {
            if let Ok(Ok(pgid)) =
                std::fs::read_to_string(&pgid_file).map(|text| text.trim().parse::<u32>())
            {
                group = Some(pgid);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let group = group.expect("relay did not start a child process group");
        assert!(
            relay
                .client()
                .cancel(group, Duration::from_secs(2))
                .unwrap()
        );
        let result = exec.join().unwrap().unwrap();
        assert_ne!(result.exit_code, 0);
    }
}
