#![cfg(unix)]
//! CLI contract checks against a local reference relay process.

use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Monotonic per-process relay counter. Both tests in this binary run as
/// threads of the SAME process (same `std::process::id()`), and the
/// nanosecond bucket in the root name (`suffix % 100_000`) repeats every
/// 100 µs: two `Relay::start()` calls landing in the same bucket used to
/// share one root. The losing relay then died on `bind: EADDRINUSE` and the
/// loser's `Drop` (`remove_dir_all`) tore the shared state down under the
/// winner, so `vmicro status` failed with 129 (unknown instance) — an
/// intermittent ~1-in-5 failure. The counter makes roots unique within the
/// process no matter how close the start timestamps land.
static RELAY_SEQ: AtomicU64 = AtomicU64::new(0);

/// One deadline covers all accepts and frame I/O for a mock peer. A
/// frontend that refuses before dialing must fail the test, not strand the
/// job joining a listener which will never see a connection.
struct FixturePeer {
    stream: UnixStream,
    deadline: std::time::Instant,
}

impl FixturePeer {
    fn accept(listener: &UnixListener, deadline: std::time::Instant) -> Self {
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    return Self { stream, deadline };
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("test peer did not accept before its deadline: {error}"),
            }
        }
    }

    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "test peer deadline elapsed")
            })
    }
}

impl Read for FixturePeer {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for FixturePeer {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

struct Relay {
    child: std::process::Child,
    root: PathBuf,
    state: PathBuf,
    stderr_path: PathBuf,
}
fn reap_relay(relay_pid: i32) {
    loop {
        let reaped = unsafe { libc::waitpid(relay_pid, std::ptr::null_mut(), 0) };
        if reaped == relay_pid
            || (reaped == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            break;
        }
    }
}

impl Relay {
    /// Relay location and captured stderr for panic messages. `Drop` deletes
    /// the root, so callers must embed the text itself, not just the path.
    fn diagnostics(&self) -> String {
        format!(
            "relay root: {}\nrelay stderr:\n{}",
            self.root.display(),
            std::fs::read_to_string(&self.stderr_path)
                .unwrap_or_else(|e| format!("<unreadable: {e}>"))
        )
    }
    #[cfg(target_os = "linux")]
    fn start_idle_terminal_fixture() -> Self {
        // This test only needs an exact process identity, not an RPC
        // server. Its one child is never used to emulate a guest.
        let root = std::env::temp_dir().join(format!(
            "vmc-idle-{}-{}",
            std::process::id(),
            RELAY_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let state = root.join("state");
        std::fs::create_dir_all(state.join("test")).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let fixture = Self {
            child,
            stderr_path: root.join("relay.stderr"),
            root,
            state,
        };
        let pid = fixture.child.id();
        std::fs::write(
            fixture.state.join("test/instance.json"),
            serde_json::to_vec(&json!({
                "pid": pid, "proc_start": fixture_process_start_token(pid),
                "socket_path": fixture.state.join("test/relay.sock"), "image": "fixture",
                "created_unix": 1, "generation": "aaaa1111bbbb",
                "attempt_id": "0123456789abcdef0123456789abcdef"
            }))
            .unwrap(),
        )
        .unwrap();
        fixture
    }

    fn start() -> Self {
        Self::start_configured(None)
    }
    fn start_configured(flush_mode: Option<&str>) -> Self {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Keep the AF_UNIX socket path well under macOS's 104-char sun_path limit.
        let root = PathBuf::from("/tmp").join(format!(
            "vmc-{}-{}-{}",
            std::process::id(),
            RELAY_SEQ.fetch_add(1, Ordering::Relaxed),
            suffix % 100_000
        ));
        let state = root.join("state");
        std::fs::create_dir_all(state.join("test")).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let relay_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/agent-linux-x86_64/serial_relay.py");
        let script = if flush_mode.is_some() {
            let path = root.join("flush-shim.py");
            std::fs::write(
                &path,
                r#"import os, socket, struct, sys
path = sys.argv[sys.argv.index('--listen') + 1]
mode = os.environ['VMICRO_TEST_FLUSH']
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen()
def exact(stream, size):
    data = b''
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part: raise EOFError()
        data += part
    return data
while True:
    conn, _ = server.accept()
    with conn:
        try:
            versioned = False
            while True:
                size = struct.unpack('!I', exact(conn, 4))[0]
                if size > 2: break
                request = exact(conn, size)
                if request == b'P\x02':
                    versioned = True
                    reply = b'P\x2d'
                elif request == b'F' and versioned and mode == 'confirmed': reply = b'F'
                elif request == b'F' and versioned and mode == 'failed': reply = b'X'
                else: reply = b'P'
                conn.sendall(struct.pack('!I', len(reply)) + reply)
        except (EOFError, OSError): pass
"#,
            )
            .unwrap();
            path
        } else {
            relay_script
        };
        let python = Command::new("which").arg("python3").output().unwrap();
        let python = String::from_utf8(python.stdout).unwrap().trim().to_owned();
        let socket = state.join("test/relay.sock");
        // A stale socket left by a crashed earlier run would fail the bind or
        // let the wait below accept a dead endpoint; start clean.
        let _ = std::fs::remove_file(&socket);
        let stderr_path = root.join("relay.stderr");
        let stderr = std::fs::File::create(&stderr_path).unwrap();
        let mut cmd = Command::new(python);
        cmd.arg(script)
            .arg("--listen")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        if let Some(mode) = flush_mode {
            cmd.env("VMICRO_TEST_FLUSH", mode);
        }
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut relay = Self {
            child: cmd.spawn().unwrap(),
            root,
            state,
            stderr_path,
        };
        // Model launchd: reap the relay as soon as it dies. A zombie answers
        // kill(pid, 0) exactly like a live process, so without this reaper a
        // stopping `vmicro stop` could never confirm the teardown (only the
        // parent's waitpid clears the zombie). `Drop`'s own reap then gets
        // ECHILD, which it ignores.
        let relay_pid = relay.child.id() as i32;
        std::thread::spawn(move || reap_relay(relay_pid));
        // Wait for the socket AND relay liveness: a relay that dies before
        // (or right after) binding must fail here with its stderr instead of
        // surfacing later as a confusing 129.
        let mut bound = false;
        for _ in 0..300 {
            if socket.exists() {
                bound = true;
                break;
            }
            if let Ok(Some(status)) = relay.child.try_wait() {
                panic!(
                    "relay exited ({status}) before binding {}:\n{}",
                    socket.display(),
                    relay.diagnostics()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            bound,
            "relay socket did not appear:\n{}",
            relay.diagnostics()
        );
        if let Ok(Some(status)) = relay.child.try_wait() {
            panic!(
                "relay exited ({status}) right after binding:\n{}",
                relay.diagnostics()
            );
        }
        std::fs::write(
            relay.state.join("test/instance.json"),
            serde_json::to_vec(&json!({
                "pid": relay.child.id(), "socket_path": &socket, "image": "test-image", "created_unix": 1,
                "transport":"unix",
                "proc_start": fixture_process_start_token(relay.child.id())
                ,"generation":"aaaa1111bbbb", "attempt_id":"0123456789abcdef0123456789abcdef", "owner_run_id":"run-1"
            }))
            .unwrap(),
        )
        .unwrap();
        // Gate on the same contract `vmicro status` applies (dial + PING
        // probe), so "socket file exists but nothing serves it" fails loudly
        // here rather than as an intermittent 129 in the assertions.
        let client =
            micro_rpc::SerialRpcClient::new(micro_rpc::UnixSocketDialer::new(&socket).unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match client.probe(remaining) {
                Ok(()) => break,
                // bind makes the test socket visible before listen. Retry
                // only the fixture's read-only readiness probe on refusal,
                // under the original single probe budget.
                Err(error)
                    if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                        error.kind() == std::io::ErrorKind::ConnectionRefused
                    }) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        Duration::from_millis(10)
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                }
                Err(error) => panic!(
                    "relay did not answer PING on {}: {error}:\n{}",
                    socket.display(),
                    relay.diagnostics()
                ),
            }
        }
        relay.publish_terminal_checkpoint("test");
        relay
    }
    fn make_standalone(&self, name: &str) {
        let path = self.state.join(name).join("instance.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let fields = record.as_object_mut().unwrap();
        for field in ["owner_run_id", "attempt_id", "spawn_claim_id"] {
            fields.remove(field);
        }
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        self.publish_terminal_checkpoint(name);
    }

    /// Terminal-only reconciliation starts with an exited fixture process.
    /// It must not use that process's exit as a substitute for an attempt.
    fn retire_fixture_process(&mut self) {
        self.child.kill().unwrap();
        let _ = self.child.wait();
    }

    fn stage_linux_terminal_layout(&self, name: &str, disk: &str) -> PathBuf {
        // A standalone terminal fixture has exact native layout but no
        // managed guest shutdown proof. V2 history is never forged from
        // a reference relay's exit.
        let marker = self.state.join(name).join("instance.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
        assert_eq!(record["attempt_id"], "0123456789abcdef0123456789abcdef");
        // First 16 hex digits of SHA-256 of the exact fixture attempt.
        let run = self.state.join("firecracker/3eb1bd439947eb76/root/run");
        std::fs::create_dir_all(&run).unwrap();
        let socket = run.join("vsock.sock");
        record["socket_path"] = json!(socket);
        record["transport"] = json!("vsock");
        record["vsock_cid"] = json!(3);
        record["spawn_claim_id"] = serde_json::Value::Null;
        record["owner_run_id"] = serde_json::Value::Null;
        record["disk_id"] = json!(disk);
        let dir = marker.parent().unwrap();
        std::fs::write(
            dir.join("disk.json"),
            serde_json::to_vec(&json!({"disk_id":disk})).unwrap(),
        )
        .unwrap();
        std::fs::write(&marker, serde_json::to_vec(&record).unwrap()).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        for path in [&marker, &dir.join("disk.json")] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        socket
    }

    fn publish_committed_claim(&self, name: &str, disk: Option<&str>) {
        let path = self.state.join(name).join("instance.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(record["generation"].is_string());
        assert!(record["attempt_id"].is_string());
        assert!(record["owner_run_id"].is_string());
        assert!(
            record["proc_start"]
                .as_u64()
                .is_some_and(|birth| birth != 0)
        );
        record["spawn_claim_id"] = json!("cccccccccccccccccccccccccccccccc");
        record["disk_id"] = json!(disk);
        if let Some(disk) = disk {
            std::fs::write(
                self.state.join(name).join("disk.json"),
                serde_json::to_vec(&json!({"disk_id": disk})).unwrap(),
            )
            .unwrap();
        }
        assert!(
            !self
                .state
                .join("reservations")
                .join(format!("{name}.json"))
                .exists()
        );
        std::fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
        self.publish_terminal_checkpoint(name);
    }

    fn vmicro(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
        command.env("VMICRO_STATE_DIR", &self.state);
        if cfg!(target_os = "linux") {
            command.env("VMICRO_FC_BIN", self.root.join("firecracker"));
        }
        command
    }
    /// The VZ helper publishes a terminal checkpoint when it tears its VM
    /// down, and the runner finish consumes it (absence refuses the finish,
    /// keeping every file). The fixture models a helper-managed instance
    /// whose helper already exited, so the checkpoint mirrors the CURRENT
    /// record: call this again after mutating the marker.
    fn publish_terminal_checkpoint(&self, name: &str) {
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(self.state.join(name).join("instance.json")).unwrap(),
        )
        .unwrap();
        let dir = self.state.join("terminals").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let terminal = json!({
            "schema": 1,
            "name": name,
            "generation": record.get("generation").cloned().unwrap_or(json!(null)),
            "attempt_id": record.get("attempt_id").cloned().unwrap_or(json!(null)),
            "monotonic_ns": 1,
            "stop_reason": "requested",
            "provider_state": "stopped",
            "spawn_claim_id": record.get("spawn_claim_id").cloned().unwrap_or(json!(null)),
            "flush_outcome": "unknown",
        });
        let leaf = match record.get("attempt_id").and_then(|v| v.as_str()) {
            Some(attempt) => dir.join(format!("{attempt}.json")),
            None => self.state.join("terminals").join(format!("{name}.json")),
        };
        std::fs::write(leaf, serde_json::to_vec(&terminal).unwrap()).unwrap();
    }
    fn reservation(&self, name: &str, generation: &str) -> PathBuf {
        let dir = self.state.join("reservations");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.json"));
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({
                "name": name, "generation": generation, "created_unix": 1
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }
}
#[cfg(target_os = "linux")]
fn fixture_process_start_token(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let end = stat.rfind(')').unwrap();
    Some(
        stat[end + 2..]
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap(),
    )
}
#[cfg(target_os = "macos")]
fn fixture_process_start_token(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut libc::proc_bsdinfo as *mut libc::c_void,
            size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    (bytes as usize >= size_of::<libc::proc_bsdinfo>())
        .then_some(info.pbi_start_tvsec * 1_000_000_000 + info.pbi_start_tvusec * 1_000)
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn protected_bytes(relay: &Relay, names: &[&str]) -> Vec<(String, Vec<u8>)> {
    names
        .iter()
        .map(|name| {
            let path = relay.state.join(name);
            (name.to_string(), std::fs::read(path).unwrap())
        })
        .collect()
}

fn assert_purge_proof_refusal(field: &str, value: &str, reason: &str) {
    let mut relay = Relay::start();
    let record_path = relay.state.join("test/instance.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let owner = "run-1";
    let disk_id = "0123456789abcdef0123456789abcdef";
    record["generation"] = json!(generation);
    record["attempt_id"] = json!(attempt);
    record["owner_run_id"] = json!(owner);
    record["disk_id"] = json!(disk_id);
    std::fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
    std::fs::write(
        relay.state.join("test/disk.json"),
        serde_json::to_vec(&json!({"disk_id":disk_id})).unwrap(),
    )
    .unwrap();
    std::fs::write(relay.state.join("test/overlay.img"), b"protected overlay").unwrap();
    let reservation = relay.reservation("test", generation);
    let names = [
        "test/instance.json",
        "test/disk.json",
        "test/overlay.img",
        "reservations/test.json",
    ];
    let before = protected_bytes(&relay, &names);
    let mut command = relay.vmicro();
    command.args(["purge", "--name", "test"]);
    if field != "generation" {
        command.args(["--generation", generation]);
    }
    if field != "owner" {
        command.args(["--owner", owner]);
    }
    if field != "attempt" {
        command.args(["--attempt", attempt]);
    }
    if field != "disk-id" {
        command.args(["--disk-id", disk_id]);
    }
    command.arg(format!("--{field}")).arg(value);
    let output = command.output().unwrap();
    let reason = if cfg!(target_os = "linux") {
        "exact prior guest shutdown proof required"
    } else {
        reason
    };
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(reason),
        "expected {reason:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        protected_bytes(&relay, &names),
        before,
        "refusal changed protected bytes"
    );
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "refusal must not signal provider"
    );
    assert!(reservation.exists());
}

// This fake helper is a portable Unix executable; only process-start token
// collection below is OS-specific.
#[cfg(unix)]
fn ownership_fake_helper(root: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let helper = root.join("ownership-helper.sh");
    let script = r##"#!/bin/sh
spec="$VMICRO_STATE_DIR/last-helper-spec.json"
cat > "$spec"
python3 - "$VMICRO_STATE_DIR" "$spec" <<'PY'
import json, os, sys
state, spec_path = sys.argv[1:]
spec = json.load(open(spec_path))
if spec['intent'] in ('create', 'resume'):
    name = spec['name']
    directory = os.path.join(state, name)
    os.makedirs(directory, exist_ok=True)
    if spec['intent'] == 'create':
        disk_id = 'fedcba9876543210fedcba9876543210'
        json.dump({'disk_id': disk_id}, open(os.path.join(directory, 'disk.json'), 'w'))
    disk = json.load(open(os.path.join(directory, 'disk.json')))['disk_id']
    claim = spec['attempt_id']  # deterministic test-only claim per attempt
    record = {
        'pid': os.getppid(), 'socket_path': spec['vsock_socket'], 'image': 'fake-image',
        'created_unix': 1, 'generation': spec['generation'], 'attempt_id': spec['attempt_id'],
        'disk_id': disk, 'owner_run_id': spec['owner_run_id'], 'proc_start': 1, 'spawn_claim_id': claim, 'forwards': []
    }
    json.dump(record, open(os.path.join(directory, 'instance.json'), 'w'))
    if spec['attempt_id'] is not None:
        terminal_dir = os.path.join(state, 'terminals', name)
        os.makedirs(terminal_dir, exist_ok=True)
        terminal = {
            'schema': 1, 'name': name, 'generation': spec['generation'],
            'attempt_id': spec['attempt_id'], 'monotonic_ns': 1,
            'stop_reason': 'requested', 'provider_state': 'stopped', 'flush_outcome': 'unknown', 'spawn_claim_id': claim
        }
        json.dump(terminal, open(os.path.join(terminal_dir, spec['attempt_id'] + '.json'), 'w'))
PY
exit 0
"##;
    std::fs::write(&helper, script).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    helper
}

/// The same contract as `ownership_fake_helper`, but the create branch
/// records the attempt id as the attached disk identity, so consecutive
/// lifecycles of one name mint distinct disks.
#[cfg(target_os = "macos")]
fn attempt_disk_fake_helper(root: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let helper = root.join("attempt-disk-helper.sh");
    let script = r##"#!/bin/sh
spec="$VMICRO_STATE_DIR/last-helper-spec.json"
cat > "$spec"
python3 - "$VMICRO_STATE_DIR" "$spec" <<'PY'
import json, os, sys
state, spec_path = sys.argv[1:]
spec = json.load(open(spec_path))
if spec['intent'] in ('create', 'resume'):
    name = spec['name']
    directory = os.path.join(state, name)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if spec['intent'] == 'create':
        disk_path = os.path.join(directory, 'disk.json')
        json.dump({'disk_id': spec['attempt_id']}, open(disk_path, 'w'))
        os.chmod(disk_path, 0o600)
        overlay_path = os.path.join(directory, 'overlay.img')
        open(overlay_path, 'wb').write(b'overlay')
        os.chmod(overlay_path, 0o600)
    disk = json.load(open(os.path.join(directory, 'disk.json')))['disk_id']
    claim = spec['attempt_id']  # deterministic test-only claim per attempt
    record = {
        'pid': os.getppid(), 'socket_path': spec['vsock_socket'], 'image': 'fake-image',
        'created_unix': 1, 'generation': spec['generation'], 'attempt_id': spec['attempt_id'],
        'disk_id': disk, 'owner_run_id': spec['owner_run_id'], 'proc_start': 1, 'spawn_claim_id': claim, 'forwards': []
    }
    json.dump(record, open(os.path.join(directory, 'instance.json'), 'w'))
    if spec['attempt_id'] is not None:
        terminal_dir = os.path.join(state, 'terminals', name)
        os.makedirs(terminal_dir, exist_ok=True)
        terminal = {
            'schema': 1, 'name': name, 'generation': spec['generation'],
            'attempt_id': spec['attempt_id'], 'monotonic_ns': 1,
            'stop_reason': 'requested', 'provider_state': 'stopped', 'flush_outcome': 'unknown', 'spawn_claim_id': claim
        }
        json.dump(terminal, open(os.path.join(terminal_dir, spec['attempt_id'] + '.json'), 'w'))
PY
exit 0
"##;
    std::fs::write(&helper, script).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    helper
}

#[cfg(unix)]
fn spawn_with_fake_helper(
    relay: &Relay,
    helper: &std::path::Path,
    spec: &serde_json::Value,
) -> std::process::Output {
    let mut command = relay.vmicro();
    let home = relay.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    command
        .arg("spawn")
        .env("VMICRO_VZ_HELPER", helper)
        .env("VMICRO_CONFIG", relay.root.join("missing-config.toml"))
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Selecting the explicit Linux resume path lets proof validation run on
    // Linux runners without a VMM. Even on regression neither test path
    // can launch a provider: both runtime paths below are nonexistent.
    command.env_remove("VMICRO_FC_BIN");
    if cfg!(target_os = "linux") && spec["intent"] == "resume" {
        command.env("VMICRO_FC_BIN", relay.root.join("no-firecracker-fixture"));
        command.env("VMICRO_FC_JAILER", relay.root.join("no-jailer-fixture"));
    }
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), spec).unwrap();
    child.wait_with_output().unwrap()
}

struct RecordedStop<'a> {
    name: &'a str,
    generation: &'a str,
    owner: &'a str,
    disk: &'a str,
    attempt: &'a str,
}

/// Serialized test input for Linux's historical-receipt reader, not a
/// provider launch or assertion that a real guest shut down.
fn write_linux_stop_history(relay: &Relay, binding: RecordedStop<'_>) -> PathBuf {
    let RecordedStop {
        name,
        generation,
        owner,
        disk,
        attempt,
    } = binding;
    use std::os::unix::fs::OpenOptionsExt as _;
    let receipts = relay.state.join("receipts");
    let scope = receipts.join(name);
    std::fs::create_dir_all(&scope).unwrap();
    for dir in [&receipts, &scope] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = scope.join(format!("{attempt}.json"));
    let content = json!({
        "name": name, "schema": 1, "generation": generation, "owner_run_id": owner,
        "disk_id": disk, "attempt_id": attempt, "stopped_unix": 1, "flush": "confirmed",
        "firecracker_stop_mode": "guest_shutdown_accepted_and_terminal_observed",
    });
    for (file, value) in [
        (&path, content),
        (&scope.join("resume.json"), json!({"attempt_id":attempt})),
    ] {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(file)
            .unwrap();
        serde_json::to_writer(&mut file, &value).unwrap();
    }
    path
}

#[cfg(unix)]
fn stopped_owned_disk_fixture(
    relay: &Relay,
    helper: &std::path::Path,
    bundle: &std::path::Path,
) -> (&'static str, &'static str, &'static str, &'static str) {
    let name = "resume-vm";
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let owner = "run-owner";
    let disk_id = "fedcba9876543210fedcba9876543210";
    let state_dir = relay.state.join(name);
    if cfg!(target_os = "linux") {
        // Build stopped-state inputs directly. The VZ helper below is not
        // an emulated Firecracker worker.
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let disk_path = state_dir.join("disk.json");
        std::fs::write(
            &disk_path,
            serde_json::to_vec(&json!({"disk_id":disk_id})).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(disk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_linux_stop_history(
            relay,
            RecordedStop {
                name,
                generation,
                owner,
                disk: disk_id,
                attempt,
            },
        );
        return (name, generation, owner, disk_id);
    }
    let created = spawn_with_fake_helper(
        relay,
        helper,
        &json!({
            "intent":"create", "name":name, "image":bundle,
            "overlay":state_dir.join("overlay.img"), "generation":generation,
            "attempt_id":attempt, "owner_run_id":owner,
            "cpu":2, "memory_mb":1024, "vsock_socket":state_dir.join("rpc.sock")
        }),
    );
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let create_spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(relay.state.join("last-helper-spec.json")).unwrap())
            .unwrap();
    assert_eq!(create_spec["intent"], "create");
    let stop = relay
        .vmicro()
        .args([
            "stop",
            "--name",
            name,
            "--generation",
            generation,
            "--attempt",
            attempt,
            "--owner",
            owner,
        ])
        .output()
        .unwrap();
    assert_eq!(
        stop.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    (name, generation, owner, disk_id)
}
fn bin(name: &str) -> String {
    let path = format!("/bin/{name}");
    if std::path::Path::new(&path).exists() {
        path
    } else {
        format!("/usr/bin/{name}")
    }
}

#[test]
fn exec_status_stop_and_deadline_contract() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let status = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(
        status.status.code(),
        Some(0),
        "status exited {:?}: stdout={:?} stderr={:?}\n{}",
        status.status.code(),
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr),
        relay.diagnostics()
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&status.stdout).unwrap()["state"],
        "running",
        "status body: {:?}\n{}",
        String::from_utf8_lossy(&status.stdout),
        relay.diagnostics()
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["agent"]["peer"], "v2");
    assert_eq!(status_json["agent"]["features"], "0x0d");
    assert_eq!(status_json["agent"]["exec2"], true);
    assert_eq!(status_json["agent"]["flush"], false);

    let exec = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--",
            &bin("sh"),
            "-c",
            "printf hello; printf err >&2; exit 23",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exec.status.code(),
        Some(23),
        "{:?}",
        String::from_utf8_lossy(&exec.stderr)
    );
    assert_eq!(exec.stdout, b"hello");
    assert_eq!(exec.stderr, b"err");

    let timeout = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--timeout-ms",
            "100",
            "--",
            &bin("sleep"),
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(timeout.status.code(), Some(128));

    if cfg!(target_os = "linux") {
        // The relay supplied guest RPC above, not a Firecracker attempt.
        assert_attemptless_stop_refused(&relay, "test", &["stop", "--name", "test"]);
        assert!(
            relay.child.try_wait().unwrap().is_none(),
            "malformed stop must not signal the fixture process"
        );
        return;
    }

    let stop = relay
        .vmicro()
        .args(["stop", "--name", "test"])
        .status()
        .unwrap();
    assert_eq!(stop.code(), Some(0));
    let missing_status = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(missing_status.status.code(), Some(129));
    let status: serde_json::Value = serde_json::from_slice(&missing_status.stdout).unwrap();
    assert_eq!(status["schema_version"], 2);
    assert_eq!(status["state"], "absent");
    assert_eq!(
        relay
            .vmicro()
            .args(["stop", "--name", "test"])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
}

fn assert_attemptless_stop_refused(relay: &Relay, name: &str, args: &[&str]) {
    let marker = relay.state.join(name).join("instance.json");
    let before = std::fs::read(&marker).unwrap();
    let binding: serde_json::Value = serde_json::from_slice(&before).unwrap();
    let socket = PathBuf::from(binding["socket_path"].as_str().unwrap());
    let reservation = relay.reservation(name, binding["generation"].as_str().unwrap());
    let reservation_before = std::fs::read(&reservation).unwrap();
    let stopped = relay.vmicro().args(args).output().unwrap();
    let diagnostic = String::from_utf8_lossy(&stopped.stderr);
    assert_eq!(stopped.status.code(), Some(1), "{diagnostic}");
    assert!(
        diagnostic.contains("record has no attempt binding"),
        "{diagnostic}"
    );
    assert_eq!(std::fs::read(marker).unwrap(), before);
    assert!(socket.exists(), "refusal cannot remove the socket");
    assert_eq!(std::fs::read(reservation).unwrap(), reservation_before);
    assert!(!relay.state.join("receipts").exists());
    assert!(!relay.state.join("shutdown-requests").exists());
}

/// A stop bound to a generation is only allowed to tear down exactly that
/// generation: a foreign binding refuses before any signal or cleanup and
/// preserves the record for reconciliation.
#[test]
fn stop_with_a_foreign_generation_preserves_the_record() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let socket = PathBuf::from(data["socket_path"].as_str().unwrap());
    data["generation"] = json!("aaaa1111bbbb");
    data["proc_start"] = json!(fixture_process_start_token(relay.child.id()).unwrap());
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();

    let refused = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "cccc2222dddd"])
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{:?}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("generation mismatch"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(record.exists(), "the record must be preserved");
    assert!(socket.exists(), "the socket must be preserved");
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "a foreign-generation stop must not signal the instance"
    );

    // status reports the record's generation when it carries one.
    let status = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["generation"], "aaaa1111bbbb");

    if cfg!(target_os = "linux") {
        assert_attemptless_stop_refused(
            &relay,
            "test",
            &["stop", "--name", "test", "--generation", "aaaa1111bbbb"],
        );
        assert!(
            relay.child.try_wait().unwrap().is_none(),
            "malformed stop must not signal the fixture process"
        );
        return;
    }
    // The VZ helper's exact generation tears down its attempt-less record.
    let owned = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "aaaa1111bbbb"])
        .status()
        .unwrap();
    assert_eq!(owned.code(), Some(0));
    assert!(!record.exists(), "the owned stop removes the record");
    assert!(!socket.exists(), "the owned stop removes the socket");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_stop_refuses_incomplete_native_records_before_signaling() {
    use std::os::unix::fs::PermissionsExt as _;
    struct IdleFixture(std::process::Child, PathBuf);
    impl Drop for IdleFixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    let state = std::env::temp_dir().join(format!(
        "vmstop-{}-{}",
        std::process::id(),
        RELAY_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let mut fixture = IdleFixture(child, state.clone());
    let slot = state.join("demo");
    let run = state.join("firecracker/3eb1bd439947eb76/root/run");
    for dir in [&slot, &run, &state.join("reservations")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let marker = slot.join("instance.json");
    let disk = slot.join("disk.json");
    let socket = run.join("vsock.sock");
    let reservation = state.join("reservations/demo.json");
    let disk_bytes = br#"{"disk_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let reservation_bytes = br#"{"name":"demo","generation":"aaaa1111bbbb","created_unix":1}"#;
    std::fs::write(&socket, b"retained test artifact").unwrap();
    std::fs::write(&disk, disk_bytes).unwrap();
    std::fs::write(&reservation, reservation_bytes).unwrap();
    for path in [&socket, &disk, &reservation] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let base = json!({
        "pid": fixture.0.id(), "proc_start": fixture_process_start_token(fixture.0.id()),
        "socket_path": socket, "image": "fixture", "created_unix": 1, "generation": "aaaa1111bbbb",
        "attempt_id":"0123456789abcdef0123456789abcdef", "transport":"vsock",
        "vsock_cid":3, "disk_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    });
    for (key, value, expected) in [
        (
            "attempt_id",
            serde_json::Value::Null,
            "record has no attempt binding",
        ),
        (
            "attempt_id",
            json!("invalid"),
            "record has an invalid attempt binding",
        ),
        (
            "generation",
            json!("invalid"),
            "lacks a valid Firecracker generation",
        ),
        (
            "disk_id",
            json!("cccccccccccccccccccccccccccccccc"),
            "disk differs",
        ),
        (
            "vsock_cid",
            json!(2),
            "requires the exact Firecracker vsock endpoint",
        ),
        (
            "transport",
            json!("unix"),
            "requires the exact Firecracker vsock endpoint",
        ),
        (
            "socket_path",
            json!(state.join("foreign.sock")),
            "outside the exact attempt layout",
        ),
    ] {
        let mut altered = base.clone();
        altered[key] = value;
        let marker_bytes = serde_json::to_vec(&altered).unwrap();
        std::fs::write(&marker, &marker_bytes).unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        for flush in [false, true] {
            let mut cli = Command::new(env!("CARGO_BIN_EXE_vmicro"));
            cli.args(["stop", "--name", "demo"])
                .env("VMICRO_STATE_DIR", &state)
                .env("VMICRO_CONFIG", state.join("missing-config.toml"))
                .env("VMICRO_FC_BIN", state.join("firecracker"));
            // A malformed attempt cannot be submitted as a CLI argument.
            // A valid generation still sends --flush-guest through admission.
            if flush {
                let generation = altered["generation"].as_str().unwrap();
                cli.args(["--flush-guest", "--generation", generation]);
            }
            let refused = cli.output().unwrap();
            let diagnostic = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(1), "{key}: {diagnostic}");
            assert!(diagnostic.contains(expected), "{key}: {diagnostic}");
            assert!(
                fixture.0.try_wait().unwrap().is_none(),
                "{key}: fixture was signaled"
            );
            assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
            assert_eq!(std::fs::read(&disk).unwrap(), disk_bytes);
            assert_eq!(std::fs::read(&reservation).unwrap(), reservation_bytes);
            assert_eq!(std::fs::read(&socket).unwrap(), b"retained test artifact");
            assert!(!state.join("receipts").exists());
            assert!(!state.join("shutdown-requests").exists());
        }
    }
    let mut owned = base;
    owned["owner_run_id"] = json!("run-1");
    let marker_bytes = serde_json::to_vec(&owned).unwrap();
    std::fs::write(&marker, &marker_bytes).unwrap();
    let attempt = "0123456789abcdef0123456789abcdef";
    for (extra, expected) in [
        (vec![], "requires exact generation, attempt and owner"),
        (
            vec!["--attempt", attempt],
            "requires exact generation, attempt and owner",
        ),
        (
            vec!["--owner", "run-1"],
            "requires exact generation, attempt and owner",
        ),
        (
            vec!["--owner", "wrong-owner", "--attempt", attempt],
            "owner mismatch",
        ),
    ] {
        for flush in [false, true] {
            let mut cli = Command::new(env!("CARGO_BIN_EXE_vmicro"));
            cli.args(["stop", "--name", "demo", "--generation", "aaaa1111bbbb"])
                .args(&extra)
                .env("VMICRO_STATE_DIR", &state)
                .env("VMICRO_CONFIG", state.join("missing-config.toml"))
                .env("VMICRO_FC_BIN", state.join("firecracker"));
            if flush {
                cli.arg("--flush-guest");
            }
            let refused = cli.output().unwrap();
            let diagnostic = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(1), "{extra:?}: {diagnostic}");
            assert!(diagnostic.contains(expected), "{extra:?}: {diagnostic}");
            assert!(fixture.0.try_wait().unwrap().is_none());
            assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
            assert_eq!(std::fs::read(&disk).unwrap(), disk_bytes);
            assert_eq!(std::fs::read(&reservation).unwrap(), reservation_bytes);
            assert_eq!(std::fs::read(&socket).unwrap(), b"retained test artifact");
            assert!(!state.join("receipts").exists());
            assert!(!state.join("shutdown-requests").exists());
        }
    }
}

#[test]
fn stop_with_matching_generation_removes_socket_and_record() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let socket = PathBuf::from(data["socket_path"].as_str().unwrap());
    let generation = "aaaa1111bbbb";
    data["generation"] = json!(generation);
    data["proc_start"] = json!(fixture_process_start_token(relay.child.id()).unwrap());
    let reservation = relay.reservation("test", generation);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(socket.exists());
    if cfg!(target_os = "linux") {
        assert_attemptless_stop_refused(
            &relay,
            "test",
            &["stop", "--name", "test", "--generation", generation],
        );
        assert!(
            relay.child.try_wait().unwrap().is_none(),
            "malformed stop must not signal the fixture process"
        );
        return;
    }
    let stopped = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", generation])
        .status()
        .unwrap();
    assert_eq!(stopped.code(), Some(0));
    assert!(!socket.exists(), "the matching stop removes the socket");
    assert!(!record.exists(), "the matching stop removes the record");
    assert!(
        !reservation.exists(),
        "the matching stop releases its reservation"
    );
}

#[test]
fn stop_refuses_wrong_process_identity_without_signaling_or_cleanup() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let socket = PathBuf::from(data["socket_path"].as_str().unwrap());
    let token = fixture_process_start_token(relay.child.id()).unwrap();
    data["proc_start"] = json!(token + 1);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("process identity does not match"));
    assert!(record.exists() && socket.exists());
    assert!(relay.child.try_wait().unwrap().is_none());
}

#[test]
fn stop_refuses_live_legacy_record_without_process_identity() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data.as_object_mut().unwrap().remove("proc_start");
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("record predates process-identity binding")
    );
    assert!(record.exists());
    assert!(relay.child.try_wait().unwrap().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn historical_managed_stop_without_committed_claim_remains_hold() {
    let mut relay = Relay::start();
    let marker = relay.state.join("test/instance.json");
    let before = std::fs::read(&marker).unwrap();
    let socket = relay.state.join("test/relay.sock");
    let result = relay
        .vmicro()
        .args([
            "stop",
            "--name",
            "test",
            "--generation",
            "aaaa1111bbbb",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--owner",
            "run-1",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("requires a committed claim"),
        "{:?}",
        result.stderr
    );
    assert!(relay.child.try_wait().unwrap().is_none());
    assert!(socket.exists());
    assert_eq!(std::fs::read(&marker).unwrap(), before);
    assert!(!relay.state.join("receipts/test").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn stop_flush_shim_confirmed_skipped_and_failed_outcomes() {
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let owner = "run-1";

    let confirmed = Relay::start_configured(Some("confirmed"));
    let confirmed_record = confirmed.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&confirmed_record).unwrap()).unwrap();
    data["generation"] = json!(generation);
    data["attempt_id"] = json!(attempt);
    data["owner_run_id"] = json!(owner);
    std::fs::write(&confirmed_record, serde_json::to_vec(&data).unwrap()).unwrap();
    confirmed.publish_committed_claim("test", None);
    let output = confirmed
        .vmicro()
        .args([
            "stop",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            attempt,
            "--owner",
            owner,
            "--flush-guest",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            confirmed
                .state
                .join(format!("receipts/test/{attempt}.json")),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["flush"], "confirmed");

    let skipped = Relay::start();
    let skipped_record = skipped.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&skipped_record).unwrap()).unwrap();
    data["generation"] = json!(generation);
    data.as_object_mut().unwrap().remove("attempt_id");
    std::fs::write(&skipped_record, serde_json::to_vec(&data).unwrap()).unwrap();
    // True standalone legacy checkpoint has no owner or attempt.
    skipped.make_standalone("test");
    let output = skipped
        .vmicro()
        .args(["stop", "--name", "test", "--generation", generation])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(skipped.state.join("receipts/test.json")).unwrap())
            .unwrap();
    assert_eq!(receipt["flush"], "skipped");

    let mut failed = Relay::start_configured(Some("failed"));
    let failed_record = failed.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&failed_record).unwrap()).unwrap();
    data["generation"] = json!(generation);
    data["attempt_id"] = json!(attempt);
    data["owner_run_id"] = json!(owner);
    std::fs::write(&failed_record, serde_json::to_vec(&data).unwrap()).unwrap();
    failed.publish_committed_claim("test", None);
    let before = std::fs::read(&failed_record).unwrap();
    let output = failed
        .vmicro()
        .args([
            "stop",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            attempt,
            "--owner",
            owner,
            "--flush-guest",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("guest flush refused for test"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected FLUSH_ROOT reply"));
    assert_eq!(std::fs::read(failed_record).unwrap(), before);
    assert!(failed.child.try_wait().unwrap().is_none());
    assert!(
        !failed
            .state
            .join(format!("receipts/test/{attempt}.json"))
            .exists()
    );
    assert!(!failed.state.join("receipts/test.json").exists());
}

#[test]
fn absent_record_matching_receipt_releases_reservation() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let socket = PathBuf::from(data["socket_path"].as_str().unwrap());
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let receipts = relay.state.join("receipts");
    std::fs::create_dir_all(&receipts).unwrap();
    std::fs::write(receipts.join("test.json"), br#"{"name":"test","generation":"aaaa1111bbbb","owner_run_id":null,"stopped_unix":1,"flush":false}"#).unwrap();
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "aaaa1111bbbb"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    assert!(!reservation.exists());
    assert!(socket.exists());
}

#[test]
fn absent_record_without_receipt_preserves_reservation() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "aaaa1111bbbb"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(reservation.exists());
}

#[test]
fn absent_record_foreign_reservation_is_preserved() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let reservation = relay.reservation("test", "foreign");
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "expected"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(reservation.exists());
}

#[test]
fn purge_removes_only_allowlisted_instance_artifacts_after_confirmed_stop() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let generation = "aaaa1111bbbb";
    data["generation"] = json!(generation);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    std::fs::write(dir.join("instance.conf"), b"provider=vz\n").unwrap();
    std::fs::write(dir.join("overlay.img"), b"overlay").unwrap();
    std::fs::write(
        dir.join("disk.json"),
        br#"{"disk_id":"0123456789abcdef0123456789abcdef","image_digest":"sha256:test"}"#,
    )
    .unwrap();
    let disk = "0123456789abcdef0123456789abcdef";
    relay.publish_committed_claim("test", Some(disk));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    for path in ["disk.json", "instance.json", "instance.conf", "overlay.img"] {
        std::fs::set_permissions(dir.join(path), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let names = [
        "test/instance.json",
        "test/disk.json",
        "test/instance.conf",
        "test/overlay.img",
    ];
    let before = protected_bytes(&relay, &names);
    let result = relay
        .vmicro()
        .args([
            "purge",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            disk,
            "--owner",
            "run-1",
            "--disk-id",
            disk,
        ])
        .output()
        .unwrap();
    if cfg!(target_os = "linux") {
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{diagnostic}");
        assert!(
            diagnostic.contains("exact prior guest shutdown proof required"),
            "{diagnostic}"
        );
        assert_eq!(protected_bytes(&relay, &names), before);
        assert!(dir.join("relay.sock").exists());
        assert!(relay.child.try_wait().unwrap().is_none());
        assert!(!relay.state.join("receipts").exists());
        return;
    }
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !dir.exists(),
        "purge must remove the entire instance directory"
    );
    let receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            relay
                .state
                .join("receipts/test/0123456789abcdef0123456789abcdef.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["generation"], generation);
}

#[test]
fn purge_refuses_unknown_instance_artifact_without_mutating_disk() {
    let relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let generation = "aaaa1111bbbb";
    data["generation"] = json!(generation);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    std::fs::write(dir.join("overlay.img"), b"keep").unwrap();
    std::fs::write(
        dir.join("disk.json"),
        br#"{"disk_id":"0123456789abcdef0123456789abcdef","image_digest":"sha256:test"}"#,
    )
    .unwrap();
    std::fs::write(dir.join("user-data"), b"valuable").unwrap();
    let before_record = std::fs::read(&record).unwrap();
    let before_disk = std::fs::read(dir.join("disk.json")).unwrap();

    let result = relay
        .vmicro()
        .args([
            "purge",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            "0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(std::fs::read(dir.join("user-data")).unwrap(), b"valuable");
    assert_eq!(std::fs::read(dir.join("overlay.img")).unwrap(), b"keep");
    assert_eq!(std::fs::read(dir.join("disk.json")).unwrap(), before_disk);
    assert_eq!(std::fs::read(record).unwrap(), before_record);
}

#[test]
fn purge_foreign_generation_preserves_instance_files() {
    let mut relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["generation"] = json!("foreign");
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let overlay = dir.join("overlay.img");
    std::fs::write(&overlay, b"overlay").unwrap();
    let result = relay
        .vmicro()
        .args(["purge", "--name", "test", "--generation", "aaaa1111bbbb"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(record.exists() && overlay.exists());
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "foreign generation must not signal"
    );
}

#[test]
fn purge_receipt_mismatch_preserves_instance_files() {
    let mut relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let generation = "aaaa1111bbbb";
    data["generation"] = json!(generation);
    data.as_object_mut().unwrap().remove("attempt_id");
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let overlay = dir.join("overlay.img");
    std::fs::write(&overlay, b"overlay").unwrap();
    let receipts = relay.state.join("receipts");
    std::fs::create_dir_all(&receipts).unwrap();
    std::fs::write(
        receipts.join("test.json"),
        br#"{"name":"test","generation":"foreign","stopped_unix":1,"flush":false}"#,
    )
    .unwrap();
    let result = relay
        .vmicro()
        .args(["purge", "--name", "test", "--generation", generation])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(record.exists() && overlay.exists());
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "receipt mismatch must not signal"
    );
}

#[test]
fn purge_owner_or_disk_mismatch_preserves_instance_files() {
    let relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["generation"] = json!("aaaa1111bbbb");
    data["owner_run_id"] = json!("run-real");
    data["disk_id"] = json!("0123456789abcdef0123456789abcdef");
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    std::fs::write(
        dir.join("disk.json"),
        br#"{"disk_id":"0123456789abcdef0123456789abcdef"}"#,
    )
    .unwrap();
    let overlay = dir.join("overlay.img");
    std::fs::write(&overlay, b"overlay").unwrap();
    for args in [
        vec![
            "purge",
            "--name",
            "test",
            "--generation",
            "aaaa1111bbbb",
            "--owner",
            "foreign",
            "--disk-id",
            "0123456789abcdef0123456789abcdef",
        ],
        vec![
            "purge",
            "--name",
            "test",
            "--generation",
            "aaaa1111bbbb",
            "--owner",
            "run-real",
            "--disk-id",
            "ffffffffffffffffffffffffffffffff",
        ],
    ] {
        let result = relay.vmicro().args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(record.exists() && overlay.exists());
    }
}

#[test]
fn ownership_validator_refuses_owner_mismatch_without_side_effects() {
    assert_purge_proof_refusal("owner", "foreign", "owner mismatch");
}

#[test]
fn ownership_validator_refuses_generation_mismatch_without_side_effects() {
    assert_purge_proof_refusal("generation", "cccc2222dddd", "generation mismatch");
}

#[test]
fn ownership_validator_refuses_attempt_mismatch_without_side_effects() {
    assert_purge_proof_refusal(
        "attempt",
        "ffffffffffffffffffffffffffffffff",
        "attempt mismatch",
    );
}

#[test]
fn ownership_validator_refuses_disk_mismatch_without_side_effects() {
    assert_purge_proof_refusal(
        "disk-id",
        "ffffffffffffffffffffffffffffffff",
        "record disk identity mismatch",
    );
}

#[test]
fn corrupt_receipt_and_disk_proofs_refuse_without_mutating_files() {
    for corrupt in ["receipt", "disk"] {
        let mut relay = Relay::start();
        let record = relay.state.join("test/instance.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
        value["generation"] = json!("aaaa1111bbbb");
        value["attempt_id"] = json!("0123456789abcdef0123456789abcdef");
        value["owner_run_id"] = json!("run-1");
        value["disk_id"] = json!("0123456789abcdef0123456789abcdef");
        std::fs::write(&record, serde_json::to_vec(&value).unwrap()).unwrap();
        std::fs::write(
            relay.state.join("test/disk.json"),
            if corrupt == "disk" {
                b"{bad".as_slice()
            } else {
                br#"{"disk_id":"0123456789abcdef0123456789abcdef"}"#.as_slice()
            },
        )
        .unwrap();
        std::fs::write(relay.state.join("test/overlay.img"), b"protected overlay").unwrap();
        let receipt_dir = relay.state.join("receipts");
        std::fs::create_dir_all(&receipt_dir).unwrap();
        let receipt = receipt_dir.join("test.json");
        std::fs::write(&receipt, serde_json::to_vec(&json!({"name":"test","generation":"aaaa1111bbbb","attempt_id":"0123456789abcdef0123456789abcdef","owner_run_id":"run-1","disk_id":"0123456789abcdef0123456789abcdef","stopped_unix":1,"flush":"skipped","schema":1})).unwrap()).unwrap();
        if corrupt == "receipt" {
            std::fs::write(&receipt, b"{bad").unwrap();
        }
        let names = [
            "test/instance.json",
            "test/disk.json",
            "test/overlay.img",
            "receipts/test.json",
        ];
        let before = protected_bytes(&relay, &names);
        let output = relay
            .vmicro()
            .args([
                "purge",
                "--name",
                "test",
                "--generation",
                "aaaa1111bbbb",
                "--attempt",
                "0123456789abcdef0123456789abcdef",
                "--owner",
                "run-1",
                "--disk-id",
                "0123456789abcdef0123456789abcdef",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        if cfg!(target_os = "linux") {
            assert!(
                stderr.contains("exact prior guest shutdown proof required"),
                "{stderr}"
            );
        } else if corrupt == "receipt" {
            assert!(
                stderr.contains("stop receipt unreadable or identity mismatch"),
                "{stderr}"
            );
        } else {
            assert!(stderr.contains("disk proof unknown"), "{stderr}");
        }
        assert_eq!(
            protected_bytes(&relay, &names),
            before,
            "{corrupt} proof refusal changed files"
        );
        assert!(relay.child.try_wait().unwrap().is_none());
    }
}

#[test]
fn legacy_receipt_acknowledges_only_matching_generation_without_rewrite() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let receipt_dir = relay.state.join("receipts");
    std::fs::create_dir_all(&receipt_dir).unwrap();
    let receipt = receipt_dir.join("test.json");
    let original = br#"{"name":"test","generation":"aaaa1111bbbb","owner_run_id":null,"stopped_unix":1,"flush":false}"#;
    std::fs::write(&receipt, original).unwrap();
    let refused = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "cccc2222dddd"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(reservation.exists());
    assert_eq!(std::fs::read(&receipt).unwrap(), original);
    let accepted = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", "aaaa1111bbbb"])
        .output()
        .unwrap();
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(
        String::from_utf8_lossy(&accepted.stderr)
            .contains("legacy stop receipt acknowledged by generation only")
    );
    assert!(!reservation.exists());
    assert_eq!(
        std::fs::read(&receipt).unwrap(),
        original,
        "legacy acknowledgement must not migrate receipt"
    );
}

#[test]
fn purge_absent_marker_without_receipt_refuses() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let dir = relay.state.join("test");
    let overlay = dir.join("overlay.img");
    std::fs::write(&overlay, b"keep").unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let before = std::fs::read(&overlay).unwrap();
    let result = relay
        .vmicro()
        .args(["purge", "--name", "test", "--generation", "aaaa1111bbbb"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(dir.exists() && overlay.exists());
    assert!(reservation.exists());
    assert_eq!(std::fs::read(&overlay).unwrap(), before);
}

#[test]
fn purge_after_marker_deletion_uses_receipt_and_preserves_receipt() {
    let mut relay = Relay::start();
    let dir = relay.state.join("test");
    let record = dir.join("instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    std::fs::remove_file(dir.join("relay.sock")).unwrap();
    let disk_id = "0123456789abcdef0123456789abcdef";
    std::fs::write(
        dir.join("disk.json"),
        serde_json::to_vec(&json!({"disk_id":disk_id})).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("overlay.img"), b"overlay").unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let receipt_dir = relay.state.join("receipts");
    std::fs::create_dir_all(&receipt_dir).unwrap();
    let receipt = receipt_dir.join("test.json");
    std::fs::write(&receipt, serde_json::to_vec(&json!({"name":"test","generation":"aaaa1111bbbb","owner_run_id":"run-1","attempt_id":"0123456789abcdef0123456789abcdef","disk_id":disk_id,"stopped_unix":1,"flush":"skipped","schema":1})).unwrap()).unwrap();
    let receipt_bytes = std::fs::read(&receipt).unwrap();
    let names = [
        "test/disk.json",
        "test/overlay.img",
        "reservations/test.json",
    ];
    let before = protected_bytes(&relay, &names);
    let output = relay
        .vmicro()
        .args([
            "purge",
            "--name",
            "test",
            "--generation",
            "aaaa1111bbbb",
            "--owner",
            "run-1",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--disk-id",
            disk_id,
        ])
        .output()
        .unwrap();
    if cfg!(target_os = "linux") {
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{diagnostic}");
        assert!(
            diagnostic.contains("exact prior guest shutdown proof required"),
            "{diagnostic}"
        );
        assert_eq!(protected_bytes(&relay, &names), before);
        assert_eq!(std::fs::read(receipt).unwrap(), receipt_bytes);
        return;
    }
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.exists());
    assert!(!reservation.exists());
    assert_eq!(std::fs::read(receipt).unwrap(), receipt_bytes);
}

#[test]
fn confirmed_finished_stop_writes_receipt() {
    #[cfg(target_os = "linux")]
    let mut relay = Relay::start_idle_terminal_fixture();
    #[cfg(not(target_os = "linux"))]
    let mut relay = Relay::start();
    let generation = "aaaa1111bbbb";
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["generation"] = json!(generation);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let disk_id = "0123456789abcdef0123456789abcdef";
    std::fs::write(
        relay.state.join("test/disk.json"),
        serde_json::to_vec(&json!({"disk_id":disk_id})).unwrap(),
    )
    .unwrap();
    if cfg!(target_os = "linux") {
        relay.stage_linux_terminal_layout("test", disk_id);
    } else {
        relay.publish_committed_claim("test", Some(disk_id));
    }
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    let mut stop = relay.vmicro();
    stop.args([
        "stop",
        "--name",
        "test",
        "--generation",
        generation,
        "--attempt",
        "0123456789abcdef0123456789abcdef",
    ]);
    if !cfg!(target_os = "linux") {
        stop.args(["--owner", "run-1"]);
    }
    let result = stop.output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            relay
                .state
                .join("receipts/test/0123456789abcdef0123456789abcdef.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["generation"], generation);
    assert_eq!(receipt["disk_id"], disk_id);
    assert!(receipt["stopped_unix"].as_u64().unwrap() > 0);
    assert_eq!(receipt["flush"], "skipped");
    assert_eq!(receipt["schema"], 1);
    if cfg!(target_os = "linux") {
        assert!(receipt["owner_run_id"].is_null());
        assert!(receipt["firecracker_stop_mode"].is_null());
        assert!(!relay.state.join("test/provider.json").exists());
    }
    assert!(!record.exists());
}

#[test]
fn stop_checkpoint_refusal_preserves_metadata_then_a_normal_retry_finishes() {
    #[cfg(target_os = "linux")]
    let mut relay = Relay::start_idle_terminal_fixture();
    #[cfg(not(target_os = "linux"))]
    let mut relay = Relay::start();
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    if !cfg!(target_os = "linux") {
        relay.publish_committed_claim("test", None);
    }
    let reservation = relay.state.join("reservations/test.json");
    let marker = relay.state.join("test/instance.json");
    let socket = if cfg!(target_os = "linux") {
        let socket = relay.stage_linux_terminal_layout("test", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        // Terminal cleanup may remove the bound vsock leaf, but not a
        // different transport path. Non-socket contents are not real peers.
        std::fs::write(&socket, b"retained test artifact").unwrap();
        socket
    } else {
        relay.state.join("test/relay.sock")
    };
    let overlay = relay.state.join("test/overlay.img");
    std::fs::write(&overlay, b"fixture disk").unwrap();
    let marker_before = std::fs::read(&marker).unwrap();
    assert!(!reservation.exists(), "handoff was already committed");
    let scope = relay.state.join("receipts/test");
    let reference = scope.join("resume.json");
    std::fs::create_dir_all(&reference).unwrap(); // Local mock storage refusal.
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    let stop = || {
        let mut stop = relay.vmicro();
        stop.args([
            "stop",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            attempt,
        ]);
        if !cfg!(target_os = "linux") {
            stop.args(["--owner", "run-1"]);
        }
        stop.output().unwrap()
    };

    let refused = stop();
    assert_eq!(refused.status.code(), Some(1));
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert!(
        diagnostic.contains("stop checkpoint not committed"),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("no runner cleanup"), "{diagnostic}");
    assert_eq!(std::fs::read(&marker).unwrap(), marker_before);
    assert!(!reservation.exists());
    assert!(reference.is_dir());
    assert!(socket.exists());
    assert_eq!(std::fs::read(&overlay).unwrap(), b"fixture disk");

    std::fs::remove_dir(&reference).unwrap();
    let completed = stop();
    assert!(
        completed.status.success(),
        "{}",
        String::from_utf8_lossy(&completed.stderr)
    );
    assert!(!marker.exists());
    assert!(!socket.exists());
    assert!(!reservation.exists());
    assert_eq!(std::fs::read(&overlay).unwrap(), b"fixture disk");
    assert!(scope.join(format!("{attempt}.json")).is_file());
    let reference: serde_json::Value =
        serde_json::from_slice(&std::fs::read(reference).unwrap()).unwrap();
    assert_eq!(reference["attempt_id"], attempt);
}

#[test]
fn observed_vz_binding_survives_owned_stop_as_an_exact_receipt() {
    let mut relay = Relay::start();
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let claim = "cccccccccccccccccccccccccccccccc";
    let marker = relay.state.join("test/instance.json");
    let mut runtime: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    runtime["disk_id"] = json!(disk);
    runtime["spawn_claim_id"] = json!(claim);
    let marker_bytes = serde_json::to_vec(&runtime).unwrap();
    std::fs::write(&marker, &marker_bytes).unwrap();
    let disk_file = relay.state.join("test/disk.json");
    let disk_bytes = serde_json::to_vec(&json!({"disk_id": disk})).unwrap();
    std::fs::write(&disk_file, &disk_bytes).unwrap();
    // The helper checkpoint must corroborate the mutated binding.
    relay.publish_terminal_checkpoint("test");

    // Publication may already have written a marker while the same pending
    // claim has not been removed. This is still not a runtime observation.
    let reservations = relay.state.join("reservations");
    std::fs::create_dir_all(&reservations).unwrap();
    let reservation = reservations.join("test.json");
    let handoff = serde_json::to_vec(&json!({
        "schema":2, "claim_id":claim, "created_unix":1,
        "binding":{"name":"test", "generation":generation, "owner_run_id":"run-1",
                   "attempt_id":attempt, "disk_id":disk}
    }))
    .unwrap();
    std::fs::write(&reservation, &handoff).unwrap();
    let status = relay
        .vmicro()
        .args(["status", "--name", "test", "--read-only"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status.status.code(), Some(0));
    assert_eq!(report["state"], "process_unknown");
    assert_eq!(report["pending_spawn"]["attempt_id"], attempt);
    assert_eq!(std::fs::read(&reservation).unwrap(), handoff);
    assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
    std::fs::remove_file(&reservation).unwrap();
    let status = relay
        .vmicro()
        .args(["status", "--name", "test", "--read-only"])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        report["state"],
        if cfg!(target_os = "linux") {
            "agent_unreachable"
        } else {
            "running"
        }
    );
    assert_eq!(report["generation"], generation);
    assert_eq!(report["owner_run_id"], "run-1");
    assert_eq!(report["attempt_id"], attempt);
    assert_eq!(report["disk_id"], disk);
    assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
    assert!(!relay.state.join("vmicro.log").exists());

    let stop = || {
        relay
            .vmicro()
            .args([
                "stop",
                "--name",
                "test",
                "--generation",
                generation,
                "--attempt",
                attempt,
                "--owner",
                "run-1",
            ])
            .output()
            .unwrap()
    };
    let stopped = stop();
    if cfg!(target_os = "linux") {
        let diagnostic = String::from_utf8_lossy(&stopped.stderr);
        assert_eq!(stopped.status.code(), Some(1), "{diagnostic}");
        assert!(
            diagnostic.contains("stop requires the exact Firecracker vsock endpoint"),
            "{diagnostic}"
        );
        assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
        assert_eq!(std::fs::read(disk_file).unwrap(), disk_bytes);
        assert!(relay.child.try_wait().unwrap().is_none());
        assert!(!relay.state.join("receipts").exists());
        assert!(!reservation.exists());
        return;
    }
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(!marker.exists());
    assert_eq!(std::fs::read(disk_file).unwrap(), disk_bytes);
    let receipt_path = relay.state.join(format!("receipts/test/{attempt}.json"));
    let receipt_bytes = std::fs::read(&receipt_path).unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt["disk_id"], disk);
    assert_eq!(receipt["attempt_id"], attempt);
    assert!(stop().status.success());
    assert_eq!(std::fs::read(&receipt_path).unwrap(), receipt_bytes);

    // A subsequent resume can reserve the name before it has a live marker.
    // Even the old exact acknowledgement cannot clear that distinct claim.
    let pending = serde_json::to_vec(&json!({
        "schema": 2, "claim_id": "dddddddddddddddddddddddddddddddd",
        "binding": {"name":"test", "generation":generation, "owner_run_id":"run-1",
                    "attempt_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "disk_id":disk},
        "created_unix": 1
    }))
    .unwrap();
    std::fs::write(&reservation, &pending).unwrap();
    let status = relay
        .vmicro()
        .args(["status", "--name", "test", "--read-only"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status.status.code(), Some(0));
    assert_eq!(report["state"], "process_unknown");
    assert!(report["pid"].is_null());
    for key in ["owner_run_id", "generation", "attempt_id", "disk_id"] {
        assert!(report.get(key).is_none(), "{report}");
    }
    assert_eq!(
        report["pending_spawn"],
        json!({"schema_version":1, "name":"test", "owner_run_id":"run-1",
               "generation":generation, "attempt_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
               "disk_id":disk})
    );
    assert_eq!(stop().status.code(), Some(1));
    assert_eq!(
        relay
            .vmicro()
            .args(["stop", "--name", "test"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(std::fs::read(&reservation).unwrap(), pending);
    assert_eq!(std::fs::read(receipt_path).unwrap(), receipt_bytes);
    let legacy =
        serde_json::to_vec(&json!({"name":"test","generation":generation,"created_unix":1}))
            .unwrap();
    std::fs::write(&reservation, &legacy).unwrap();
    let status = relay
        .vmicro()
        .args(["status", "--name", "test", "--read-only"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["state"], "process_unknown");
    assert!(report.get("pending_spawn").is_none());
    assert_eq!(std::fs::read(reservation).unwrap(), legacy);
}

#[test]
fn confirmed_finished_stop_omits_disk_id_for_legacy_instance() {
    let mut relay = Relay::start();
    relay.make_standalone("test");
    let generation = "aaaa1111bbbb";
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["generation"] = json!(generation);
    data.as_object_mut().unwrap().remove("attempt_id");
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    // Legacy flat checkpoint for the attempt-less record shape.
    relay.publish_terminal_checkpoint("test");
    relay.retire_fixture_process();
    if cfg!(target_os = "linux") {
        assert_attemptless_stop_refused(
            &relay,
            "test",
            &["stop", "--name", "test", "--generation", generation],
        );
        return;
    }
    let result = relay
        .vmicro()
        .args(["stop", "--name", "test", "--generation", generation])
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(relay.state.join("receipts/test.json")).unwrap())
            .unwrap();
    assert!(receipt.get("disk_id").is_none());
}

#[cfg(unix)]
#[test]
fn create_repeat_on_existing_slot_refuses_before_helper_mutation() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let state_dir = relay.state.join("create-repeat");
    let spec = json!({"intent":"create","name":"create-repeat","image":bundle,"overlay":state_dir.join("overlay.img"),"generation":"aaaa1111bbbb","attempt_id":"0123456789abcdef0123456789abcdef","owner_run_id":"run-1","cpu":2,"memory_mb":1024,"vsock_socket":state_dir.join("rpc.sock")});
    if cfg!(target_os = "linux") {
        // A VZ fixture is not a Linux runtime, regardless of whether its
        // target name is free or occupied. Preserve the existing slot bytewise.
        let existing = relay.state.join("test/instance.json");
        let before = std::fs::read(&existing).unwrap();
        let mut occupied = spec.clone();
        occupied["name"] = json!("test");
        occupied["overlay"] = json!(relay.state.join("test/overlay.img"));
        occupied["vsock_socket"] = json!(relay.state.join("test/rpc.sock"));
        for request in [spec, occupied] {
            let refused = spawn_with_fake_helper(&relay, &helper, &request);
            let diagnostic = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(2), "{diagnostic}");
            assert!(
                diagnostic.contains("no platform runtime for this host yet"),
                "{diagnostic}"
            );
        }
        assert!(!state_dir.exists());
        assert!(!relay.state.join("last-helper-spec.json").exists());
        assert!(!relay.state.join("reservations").exists());
        assert!(!relay.state.join("managed-starts").exists());
        assert_eq!(std::fs::read(existing).unwrap(), before);
        return;
    }
    let first = spawn_with_fake_helper(&relay, &helper, &spec);
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let helper_spec = relay.state.join("last-helper-spec.json");
    let before = std::fs::read(&helper_spec).unwrap();
    let record = std::fs::read(state_dir.join("instance.json")).unwrap();
    let second = spawn_with_fake_helper(&relay, &helper, &spec);
    assert_ne!(second.status.code(), Some(0));
    assert_eq!(
        std::fs::read(&helper_spec).unwrap(),
        before,
        "repeat create reached helper"
    );
    assert_eq!(
        std::fs::read(state_dir.join("instance.json")).unwrap(),
        record
    );
}

/// The only process in this fixture is a local reference relay. A foreign
/// historical directory remains ordinary data; no actual provider can run.
#[cfg(target_os = "linux")]
#[test]
fn firecracker_resume_preserves_historical_jails_and_refuses_unbound_footprints() {
    let mut relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk) = stopped_owned_disk_fixture(&relay, &helper, &bundle);
    let attempt = "0123456789abcdef0123456789abcdef";
    let mut spec = json!({
        "intent":"resume", "name":name, "image":bundle, "disk_id":disk,
        "generation":generation, "owner_run_id":owner, "resume_from_attempt":attempt,
        "attempt_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cpu":2, "memory_mb":1024,
        "overlay":relay.state.join(name).join("overlay.img"),
        "vsock_socket":relay.state.join(name).join("rpc.sock")
    });
    let root = relay.state.join(name);
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let manifest = root.join("provider.json");
    let receipt = relay.state.join(format!("receipts/{name}/{attempt}.json"));
    let managed_receipt = std::fs::read(&receipt).unwrap();
    let original_disk = std::fs::read(root.join("disk.json")).unwrap();
    let jail = "no-firecracker-fixture/3eb1bd439947eb76";
    let other = "no-firecracker-fixture/ffffffffffffffff";
    let sentinel = relay.state.join(other).join("root/marker");
    std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
    std::fs::write(&sentinel, b"unrelated").unwrap();
    let workspace = format!("workspace-{name}-{generation}.ext4");
    let record = |jails: &[&str], ws: &str| {
        serde_json::to_vec(&json!({
            "provider":"firecracker", "jails":jails, "workspace":ws
        }))
        .unwrap()
    };
    for managed in [true, false] {
        if !managed {
            let mut standalone: serde_json::Value =
                serde_json::from_slice(&managed_receipt).unwrap();
            let fields = standalone.as_object_mut().unwrap();
            fields.remove("owner_run_id");
            fields.remove("firecracker_stop_mode");
            std::fs::write(&receipt, serde_json::to_vec(&standalone).unwrap()).unwrap();
            spec.as_object_mut().unwrap().remove("owner_run_id");
        }
        for (bytes, expected) in [
            (None, "cannot open resume provider manifest"),
            (Some(b"{".to_vec()), "invalid provider.json"),
            (Some(record(&[other], &workspace)), "exactly one prior jail"),
            (
                Some(record(&[other, jail], &workspace)),
                "exactly one prior jail",
            ),
            (
                Some(record(&[jail], &format!("workspace-{name}-beef.ext4"))),
                "exactly one prior jail",
            ),
            (
                Some(record(&["other-executable/3eb1bd439947eb76"], &workspace)),
                "exactly one prior jail",
            ),
        ] {
            if let Some(bytes) = &bytes {
                std::fs::write(&manifest, bytes).unwrap();
                std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            } else if manifest.exists() {
                std::fs::remove_file(&manifest).unwrap();
            }
            let output = spawn_with_fake_helper(&relay, &helper, &spec);
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{error}");
            let expected = if managed {
                if bytes.is_some() {
                    "invalid or unsupported Firecracker footprint"
                } else {
                    "missing durable Firecracker footprint"
                }
            } else {
                expected
            };
            assert!(error.contains(expected), "{error}");
            assert_eq!(std::fs::read(&manifest).ok(), bytes);
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated");
            assert_eq!(
                std::fs::read(root.join("disk.json")).unwrap(),
                original_disk
            );
            assert!(
                relay.child.try_wait().unwrap().is_none(),
                "fixture process must survive"
            );
            assert!(!root.join("instance.json").exists());
            assert!(!relay.state.join("managed-starts").exists());
        }
    }
    // A valid ownerless footprint passes admission; the deliberately nonexistent
    // executable is the next refusal, not a launch or a substitute provider.
    std::fs::write(&manifest, record(&[jail], &workspace)).unwrap();
    let output = spawn_with_fake_helper(&relay, &helper, &spec);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(error.contains("firecracker binary is missing"), "{error}");
    assert_eq!(
        std::fs::read(&manifest).unwrap(),
        record(&[jail], &workspace)
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated");
}

#[cfg(target_os = "linux")]
#[test]
fn firecracker_purge_cannot_borrow_the_recorded_owner_or_omit_the_disk() {
    let relay = Relay::start();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk) = stopped_owned_disk_fixture(&relay, &helper, &relay.root);
    let attempt = "0123456789abcdef0123456789abcdef";
    let instance = relay.state.join(name);
    let footprint = instance.join("provider.json");
    let workspace = format!("workspace-{name}-{generation}.ext4");
    std::fs::write(&footprint, serde_json::to_vec(&json!({
        "provider":"firecracker", "jails":["firecracker/3eb1bd439947eb76"], "workspace": workspace
    })).unwrap()).unwrap();
    std::fs::write(relay.state.join(&workspace), b"retain").unwrap();
    let paths = [
        format!("receipts/{name}/{attempt}.json"),
        format!("receipts/{name}/resume.json"),
        format!("{name}/disk.json"),
        format!("{name}/provider.json"),
        workspace,
    ];
    let names = paths.each_ref().map(String::as_str);
    let before = protected_bytes(&relay, &names);
    for args in [
        vec!["--disk-id", disk],
        vec!["--owner", "foreign", "--disk-id", disk],
        vec!["--owner", owner],
    ] {
        let outcome = relay
            .vmicro()
            .args([
                "purge",
                "--name",
                name,
                "--generation",
                generation,
                "--attempt",
                attempt,
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(!outcome.status.success(), "unexpected purge success");
        assert_eq!(protected_bytes(&relay, &names), before);
    }
}

#[cfg(unix)]
#[test]
fn stop_resume_stop_retains_two_exact_receipts_and_the_same_disk() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) = stopped_owned_disk_fixture(&relay, &helper, &bundle);
    let first_attempt = "0123456789abcdef0123456789abcdef";
    let second_attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let first_receipt = relay
        .state
        .join(format!("receipts/{name}/{first_attempt}.json"));
    let second_receipt = relay
        .state
        .join(format!("receipts/{name}/{second_attempt}.json"));
    if cfg!(target_os = "linux") {
        // Deliberately inject two closed historical attempts to exercise
        // exact acknowledgements and stale-chain refusal, not provider stop.
        let second = write_linux_stop_history(
            &relay,
            RecordedStop {
                name,
                generation,
                owner,
                disk: disk_id,
                attempt: second_attempt,
            },
        );
        assert_eq!(second, second_receipt);
        let receipt_names = [
            format!("receipts/{name}/{first_attempt}.json"),
            format!("receipts/{name}/{second_attempt}.json"),
            format!("receipts/{name}/resume.json"),
            format!("{name}/disk.json"),
        ];
        let names = receipt_names.each_ref().map(String::as_str);
        let before = protected_bytes(&relay, &names);
        for attempt in [second_attempt, second_attempt, first_attempt] {
            let exact = relay
                .vmicro()
                .args([
                    "stop",
                    "--name",
                    name,
                    "--generation",
                    generation,
                    "--attempt",
                    attempt,
                    "--owner",
                    owner,
                    "--flush-guest",
                ])
                .output()
                .unwrap();
            assert!(
                exact.status.success(),
                "{}",
                String::from_utf8_lossy(&exact.stderr)
            );
        }
        let stale = relay
            .vmicro()
            .args([
                "purge",
                "--name",
                name,
                "--generation",
                generation,
                "--attempt",
                first_attempt,
                "--owner",
                owner,
                "--disk-id",
                disk_id,
            ])
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&stale.stderr);
        assert_eq!(stale.status.code(), Some(1), "{diagnostic}");
        assert!(
            diagnostic.contains("exact prior guest shutdown proof required"),
            "{diagnostic}"
        );
        let resume = spawn_with_fake_helper(
            &relay,
            &helper,
            &json!({
                "intent":"resume", "name":name, "image":bundle, "disk_id":disk_id,
                "generation":generation, "owner_run_id":owner,
                "attempt_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "resume_from_attempt":first_attempt,
                "overlay":relay.state.join(name).join("overlay.img"),
                "cpu":2, "memory_mb":1024, "vsock_socket":relay.state.join(name).join("rpc.sock")
            }),
        );
        let diagnostic = String::from_utf8_lossy(&resume.stderr);
        assert_eq!(resume.status.code(), Some(2), "{diagnostic}");
        assert!(
            diagnostic.contains("exact prior guest shutdown proof required"),
            "{diagnostic}"
        );
        assert_eq!(protected_bytes(&relay, &names), before);
        assert!(!relay.state.join(name).join("instance.json").exists());
        assert!(!relay.state.join("last-helper-spec.json").exists());
        assert!(!relay.state.join("managed-starts").exists());
        return;
    }
    let first_terminal = relay
        .state
        .join(format!("terminals/{name}/{first_attempt}.json"));
    let second_terminal = relay
        .state
        .join(format!("terminals/{name}/{second_attempt}.json"));
    let first_bytes = std::fs::read(&first_receipt).unwrap();
    let first_terminal_bytes = std::fs::read(&first_terminal).unwrap();
    let disk_path = relay.state.join(name).join("disk.json");
    let disk_before = std::fs::read(&disk_path).unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(receipt["disk_id"], disk_id);
    let spawned = spawn_with_fake_helper(
        &relay,
        &helper,
        &json!({
            "intent":"resume", "name":name, "image":bundle,
            "overlay":relay.state.join(name).join("overlay.img"),
            "disk_id":disk_id, "generation":generation, "owner_run_id":owner,
            "attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "cpu":2, "memory_mb":1024, "vsock_socket":relay.state.join(name).join("rpc.sock")
        }),
    );
    assert_eq!(
        spawned.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&spawned.stderr)
    );
    let runtime_spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(relay.state.join("last-helper-spec.json")).unwrap())
            .unwrap();
    assert_eq!(runtime_spec["intent"], "resume");
    assert_eq!(runtime_spec["expected_disk_id"], disk_id);
    assert_eq!(runtime_spec["generation"], generation);
    assert_eq!(runtime_spec["owner_run_id"], owner);
    assert!(!second_receipt.exists());
    let second_terminal_bytes = std::fs::read(&second_terminal).unwrap();
    let stop_exact = |attempt| {
        relay
            .vmicro()
            .args([
                "stop",
                "--name",
                name,
                "--generation",
                generation,
                "--attempt",
                attempt,
                "--owner",
                owner,
            ])
            .output()
            .unwrap()
    };
    for attempt in [second_attempt, second_attempt, first_attempt] {
        let output = stop_exact(attempt);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let second: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_receipt).unwrap()).unwrap();
    assert_eq!(second["attempt_id"], second_attempt);
    assert_eq!(second["disk_id"], disk_id);
    assert_eq!(second["flush"], "skipped");
    assert_eq!(std::fs::read(&first_receipt).unwrap(), first_bytes);
    assert_eq!(
        std::fs::read(&first_terminal).unwrap(),
        first_terminal_bytes
    );
    assert_eq!(
        std::fs::read(&second_terminal).unwrap(),
        second_terminal_bytes
    );
    assert_eq!(std::fs::read(&disk_path).unwrap(), disk_before);
    let pointer: serde_json::Value = serde_json::from_slice(
        &std::fs::read(relay.state.join(format!("receipts/{name}/resume.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(pointer["attempt_id"], second_attempt);
    let old_purge = relay
        .vmicro()
        .args([
            "purge",
            "--name",
            name,
            "--generation",
            generation,
            "--attempt",
            first_attempt,
            "--owner",
            owner,
            "--disk-id",
            disk_id,
        ])
        .output()
        .unwrap();
    assert_eq!(old_purge.status.code(), Some(1));
    assert_eq!(std::fs::read(&disk_path).unwrap(), disk_before);
    assert_eq!(std::fs::read(&first_receipt).unwrap(), first_bytes);
    assert!(second_receipt.exists());
}

/// A purged resume chain keeps its pointer as retained history: the next
/// lifecycle of the same name must still be stoppable (the journal records
/// that chain as retired), its bound purge must succeed, and the retirement
/// it leaves behind must admit a third create. The journal and the VZ
/// runtime exist only on macOS, like the journal-dependent tests elsewhere.
#[cfg(target_os = "macos")]
#[test]
fn a_fresh_lifecycle_after_a_purged_resume_chain_is_stoppable() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = attempt_disk_fake_helper(&relay.root);
    let name = "resume-vm";
    let owner = "run-owner";
    // The helper derives each create's disk from its attempt id, so every
    // lifecycle below mints a distinct disk.
    let (first_generation, first_attempt) = ("aaaa1111bbbb", "0123456789abcdef0123456789abcdef");
    let second_attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (second_generation, third_attempt) = ("bbbb2222cccc", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let (third_generation, fourth_attempt) = ("cccc3333dddd", "cccccccccccccccccccccccccccccccc");
    let spawn = |intent: &str, generation: &str, attempt: &str, disk: Option<&str>| {
        let mut spec = json!({
            "intent": intent, "name": name, "image": bundle,
            "overlay": relay.state.join(name).join("overlay.img"),
            "generation": generation, "owner_run_id": owner,
            "attempt_id": attempt, "cpu": 2, "memory_mb": 1024,
            "vsock_socket": relay.state.join(name).join("rpc.sock")
        });
        if let Some(disk) = disk {
            spec["disk_id"] = json!(disk);
        }
        spawn_with_fake_helper(&relay, &helper, &spec)
    };
    let stop = |generation: &str, attempt: &str| {
        relay
            .vmicro()
            .args([
                "stop",
                "--name",
                name,
                "--generation",
                generation,
                "--attempt",
                attempt,
                "--owner",
                owner,
            ])
            .output()
            .unwrap()
    };
    let purge = |generation: &str, attempt: &str, disk: &str| {
        relay
            .vmicro()
            .args([
                "purge",
                "--name",
                name,
                "--generation",
                generation,
                "--attempt",
                attempt,
                "--owner",
                owner,
                "--disk-id",
                disk,
            ])
            .output()
            .unwrap()
    };
    let expect_ok = |output: &std::process::Output| {
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    // First lifecycle: create (G1, A1, D1) -> stop -> resume (A2) -> stop
    // -> purge bound to (G1, A2, D1). The purge keeps the receipts and the
    // resume pointer as retained history and journals the retirement.
    expect_ok(&spawn("create", first_generation, first_attempt, None));
    expect_ok(&stop(first_generation, first_attempt));
    let resumed = spawn(
        "resume",
        first_generation,
        second_attempt,
        Some(first_attempt),
    );
    expect_ok(&resumed);
    expect_ok(&stop(first_generation, second_attempt));
    expect_ok(&purge(first_generation, second_attempt, first_attempt));
    // Second lifecycle: the pointer still names the retired chain.
    let pointer: serde_json::Value = serde_json::from_slice(
        &std::fs::read(relay.state.join(format!("receipts/{name}/resume.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(pointer["attempt_id"], second_attempt);
    expect_ok(&spawn("create", second_generation, third_attempt, None));
    // THE WEDGE: this stop used to refuse because the pointer's receipt
    // belongs to the retired first lifecycle.
    let stopped = stop(second_generation, third_attempt);
    expect_ok(&stopped);
    let receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            relay
                .state
                .join(format!("receipts/{name}/{third_attempt}.json")),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["attempt_id"], third_attempt);
    assert_eq!(receipt["generation"], second_generation);
    assert_eq!(receipt["disk_id"], third_attempt);
    let pointer: serde_json::Value = serde_json::from_slice(
        &std::fs::read(relay.state.join(format!("receipts/{name}/resume.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(pointer["attempt_id"], third_attempt);
    expect_ok(&purge(second_generation, third_attempt, third_attempt));
    // The retirement the second purge left behind admits a third create.
    let status = relay
        .vmicro()
        .args(["status", "--name", name])
        .output()
        .unwrap();
    assert_eq!(
        status.status.code(),
        Some(129),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["state"], "absent");
    // The two fields vmcrate's `require_project_create_history_absent`
    // admits the next create on, pinned next to the rest of the record.
    assert_eq!(status["retired"]["schema_version"], 1);
    assert_eq!(status["retired"]["owner_run_id"], owner);
    assert_eq!(status["retired"]["attempt_id"], third_attempt);
    assert_eq!(status["retired"]["generation"], second_generation);
    assert_eq!(status["retired"]["disk_id"], third_attempt);
    let third = spawn("create", third_generation, fourth_attempt, None);
    expect_ok(&third);
}

#[cfg(unix)]
#[test]
fn resume_after_stop_without_receipt_refuses_and_preserves_disk() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) = stopped_owned_disk_fixture(&relay, &helper, &bundle);
    let receipt = relay.state.join(format!(
        "receipts/{name}/0123456789abcdef0123456789abcdef.json"
    ));
    std::fs::remove_file(receipt).unwrap();
    let disk_path = relay.state.join(name).join("disk.json");
    let disk_bytes = std::fs::read(&disk_path).unwrap();
    let _ = std::fs::remove_file(relay.state.join("last-helper-spec.json"));
    let output = spawn_with_fake_helper(
        &relay,
        &helper,
        &json!({"intent":"resume","name":name,"image":bundle,"overlay":relay.state.join(name).join("overlay.img"),"disk_id":disk_id,"generation":generation,"owner_run_id":owner,"attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cpu":2,"memory_mb":1024,"vsock_socket":relay.state.join(name).join("rpc.sock")}),
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("resume ownership proof missing or mismatched")
    );
    assert_eq!(std::fs::read(disk_path).unwrap(), disk_bytes);
    assert!(!relay.state.join("last-helper-spec.json").exists());
}

#[cfg(unix)]
#[test]
fn resume_after_stop_with_wrong_disk_id_still_refuses() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, _) = stopped_owned_disk_fixture(&relay, &helper, &bundle);
    let disk_path = relay.state.join(name).join("disk.json");
    let disk_before = std::fs::read(&disk_path).unwrap();
    let _ = std::fs::remove_file(relay.state.join("last-helper-spec.json"));
    let output = spawn_with_fake_helper(
        &relay,
        &helper,
        &json!({
            "intent":"resume", "name":name, "image":bundle,
            "overlay":relay.state.join(name).join("overlay.img"),
            "disk_id":"00000000000000000000000000000000", "generation":generation,
            "owner_run_id":owner, "attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "cpu":2, "memory_mb":1024, "vsock_socket":relay.state.join(name).join("rpc.sock")
        }),
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("resume ownership proof missing or mismatched")
    );
    assert!(
        !relay.state.join("last-helper-spec.json").exists(),
        "wrong disk identity must fail before runtime dispatch"
    );
    assert_eq!(std::fs::read(disk_path).unwrap(), disk_before);
}

#[cfg(unix)]
#[test]
fn resume_requires_absence_exact_owner_and_a_new_attempt_before_dispatch() {
    let relay = Relay::start();
    let bundle = relay.root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) = stopped_owned_disk_fixture(&relay, &helper, &bundle);
    let slot = relay.state.join(name);
    let disk_before = std::fs::read(slot.join("disk.json")).unwrap();
    let spec = json!({
        "intent":"resume", "name":name, "image":bundle,
        "overlay":slot.join("overlay.img"), "disk_id":disk_id, "generation":generation,
        "owner_run_id":owner, "attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "cpu":2, "memory_mb":1024, "vsock_socket":slot.join("rpc.sock")
    });
    let helper_log = relay.state.join("last-helper-spec.json");
    if helper_log.exists() {
        std::fs::remove_file(&helper_log).unwrap();
    }
    for (field, value) in [
        ("owner_run_id", serde_json::Value::Null),
        ("owner_run_id", json!("foreign-owner")),
        ("attempt_id", serde_json::Value::Null),
        ("attempt_id", json!("0123456789abcdef0123456789abcdef")),
    ] {
        let mut request = spec.clone();
        request[field] = value;
        let output = spawn_with_fake_helper(&relay, &helper, &request);
        assert_eq!(output.status.code(), Some(2));
        assert!(!helper_log.exists());
    }
    let reservation = relay
        .state
        .join("reservations")
        .join(format!("{name}.json"));
    std::fs::create_dir_all(reservation.parent().unwrap()).unwrap();
    std::fs::write(&reservation, b"unresolved claim").unwrap();
    let output = spawn_with_fake_helper(&relay, &helper, &spec);
    assert_eq!(output.status.code(), Some(2));
    assert!(!helper_log.exists());
    assert_eq!(std::fs::read(&reservation).unwrap(), b"unresolved claim");
    std::fs::remove_file(&reservation).unwrap();
    let marker = slot.join("instance.json");
    let record = serde_json::to_vec(&json!({
        "pid":123, "socket_path":slot.join("rpc.sock"), "image":slot.join("overlay.img"),
        "created_unix":1, "generation":generation, "owner_run_id":owner,
        "attempt_id":"0123456789abcdef0123456789abcdef", "disk_id":disk_id
    }))
    .unwrap();
    std::fs::write(&marker, &record).unwrap();
    let output = spawn_with_fake_helper(&relay, &helper, &spec);
    assert_eq!(output.status.code(), Some(2));
    assert!(!helper_log.exists());
    assert_eq!(std::fs::read(marker).unwrap(), record);
    assert_eq!(std::fs::read(slot.join("disk.json")).unwrap(), disk_before);
}

#[test]
fn attempt_receipt_ack_is_keyed_and_flush_authoritative() {
    let mut relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    std::fs::remove_file(record).unwrap();
    let receipts = relay.state.join("receipts");
    std::fs::create_dir_all(&receipts).unwrap();
    let path = receipts.join("test.json");
    let receipt = |flush: &str| json!({"name":"test","owner_run_id":"run-1","disk_id":null,"attempt_id":"0123456789abcdef0123456789abcdef","generation":"aaaa1111bbbb","stopped_unix":1,"flush":flush,"schema":1});
    // W0-B shared golden schema fixture (schema 1; no sequence/revision field exists in StopReceipt yet).
    let golden = r#"{"name":"test","owner_run_id":"run-1","disk_id":null,"attempt_id":"0123456789abcdef0123456789abcdef","generation":"aaaa1111bbbb","stopped_unix":1,"flush":"confirmed","schema":1}"#;
    assert_eq!(
        serde_json::to_value(receipt("confirmed")).unwrap(),
        serde_json::from_str::<serde_json::Value>(golden).unwrap()
    );
    std::fs::write(&path, serde_json::to_vec(&receipt("skipped")).unwrap()).unwrap();
    let reservation = relay.reservation("test", "aaaa1111bbbb");
    let refused = relay
        .vmicro()
        .args([
            "stop",
            "--name",
            "test",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--owner",
            "run-1",
            "--flush-guest",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    let expected = if cfg!(target_os = "linux") {
        "receipt_invalid"
    } else {
        "flush_not_confirmed"
    };
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert!(diagnostic.contains(expected), "{diagnostic}");
    let confirmed = serde_json::to_vec(&receipt("confirmed")).unwrap();
    std::fs::write(&path, &confirmed).unwrap();
    let exact = if cfg!(target_os = "linux") {
        // A legacy "confirmed" bit is insufficient on Linux even without
        // a reservation. An exact typed receipt is required instead.
        let untyped = relay
            .vmicro()
            .args([
                "stop",
                "--name",
                "test",
                "--attempt",
                "0123456789abcdef0123456789abcdef",
                "--owner",
                "run-1",
                "--flush-guest",
            ])
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&untyped.stderr);
        assert_eq!(untyped.status.code(), Some(1), "{diagnostic}");
        assert!(diagnostic.contains("receipt_invalid"), "{diagnostic}");
        assert_eq!(std::fs::read(&path).unwrap(), confirmed);
        write_linux_stop_history(
            &relay,
            RecordedStop {
                name: "test",
                generation: "aaaa1111bbbb",
                owner: "run-1",
                disk: "0123456789abcdef0123456789abcdef",
                attempt: "0123456789abcdef0123456789abcdef",
            },
        )
    } else {
        path.clone()
    };
    let exact_before = std::fs::read(&exact).unwrap();
    let replay = || {
        relay
            .vmicro()
            .args([
                "stop",
                "--name",
                "test",
                "--attempt",
                "0123456789abcdef0123456789abcdef",
                "--owner",
                "run-1",
                "--flush-guest",
            ])
            .output()
            .unwrap()
    };
    let guarded = replay();
    assert_eq!(guarded.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&guarded.stderr).contains("reservation retained"));
    assert!(
        reservation.exists(),
        "generation-only reservation is not proof of the exact attempt"
    );
    // Separate fixture state: no outstanding reservation, same exact receipt.
    std::fs::remove_file(&reservation).unwrap();
    assert_eq!(replay().status.code(), Some(0));
    assert_eq!(std::fs::read(&path).unwrap(), confirmed);
    assert_eq!(std::fs::read(&exact).unwrap(), exact_before);
    assert!(
        !relay.state.join("last-helper-spec.json").exists(),
        "absent-instance receipt acknowledgement must not dispatch a provider call"
    );
    let foreign = relay
        .vmicro()
        .args([
            "stop",
            "--name",
            "test",
            "--attempt",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--owner",
            "run-1",
        ])
        .output()
        .unwrap();
    assert_eq!(foreign.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&foreign.stderr).contains("terminal_proof_missing"));
    assert!(
        !reservation.exists(),
        "foreign attempt must not alter reservation"
    );
}

#[test]
fn reserved_service_names_are_rejected_as_instances() {
    for name in ["locks", "receipts", "images", "reservations", "terminals"] {
        let result = Relay::start()
            .vmicro()
            .args(["status", "--name", name])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "reserved name {name}");
    }
}

fn run_capabilities_helper(body: &str) -> std::process::Output {
    let relay = Relay::start();
    let helper = relay.root.join("capabilities-helper.sh");
    let invocation_log = relay.root.join("helper-invocations");
    let state = relay.root.join("capabilities-must-not-create-state");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\n[ \"$#\" -eq 1 ] && [ \"$1\" = capabilities ] || exit 9\nprintf 'probe\\n' >> \"$CAPABILITY_INVOCATIONS\"\n{body}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = relay
        .vmicro()
        .env_remove("VMICRO_FC_BIN")
        .env("VMICRO_CONFIG", relay.root.join("absent-config"))
        .env("VMICRO_STATE_DIR", &state)
        .env("VMICRO_VZ_HELPER", &helper)
        .env("CAPABILITY_INVOCATIONS", &invocation_log)
        .arg("capabilities")
        .output()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(invocation_log).unwrap(),
        "probe\n",
        "exactly one helper invocation per capability document"
    );
    assert!(!state.exists(), "capabilities must remain read-only");
    output
}

fn capabilities_document(output: &std::process::Output) -> serde_json::Value {
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["schema_version"], 1);
    payload
}

#[test]
fn capabilities_forwards_helper_identity_disk_and_intent_fields() {
    let current = run_capabilities_helper(
        r#"printf '%s\n' '{"schema_version":1,"owner_generation":true,"process_identity":true,"disk_id":true,"intent":true}'"#,
    );
    assert!(current.stderr.is_empty());
    let current = capabilities_document(&current);
    assert_eq!(
        current["helpers"],
        json!({"process_identity":true,"disk_id":true,"intent":true})
    );
    let supports_vz = cfg!(target_os = "macos");
    assert_eq!(current["delegated_spawn"], supports_vz);
    assert_eq!(current["project_flush"], supports_vz);

    let legacy =
        run_capabilities_helper(r#"printf '%s\n' '{"schema_version":1,"owner_generation":true}'"#);
    assert!(legacy.stderr.is_empty());
    let legacy = capabilities_document(&legacy);
    assert_eq!(
        legacy["helpers"],
        json!({"process_identity":false,"disk_id":false,"intent":false})
    );
    assert_eq!(legacy["delegated_spawn"], supports_vz);
    assert_eq!(legacy["project_flush"], supports_vz);

    let unsupported = run_capabilities_helper(
        r#"printf '%s\n' '{"schema_version":1,"owner_generation":false,"process_identity":true,"disk_id":true,"intent":true}'"#,
    );
    assert!(unsupported.stderr.is_empty());
    assert_unavailable_capabilities(&unsupported);
}

fn assert_unavailable_capabilities(output: &std::process::Output) {
    let payload = capabilities_document(output);
    assert_eq!(
        payload["helpers"],
        json!({"process_identity":false,"disk_id":false,"intent":false})
    );
    assert_eq!(payload["delegated_spawn"], false);
    assert_eq!(payload["project_flush"], false);
}

#[test]
fn capability_observation_failures_are_reported_without_claiming_support() {
    for (body, reason) in [
        (
            "printf '%s' '{not json'",
            "invalid helper capabilities JSON object",
        ),
        (
            r#"printf '%s' '{"schema_version":1,"owner_generation":true,"process_identity":"true"}'"#,
            "invalid helper capabilities JSON object",
        ),
        (
            "echo private-helper-message >&2; exit 9",
            "helper exited unsuccessfully",
        ),
        (
            "printf '%20000s' x",
            "helper stdout exceeded the 16 KiB limit",
        ),
    ] {
        let result = run_capabilities_helper(body);
        assert_unavailable_capabilities(&result);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains("helper observation failed"), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!stderr.contains("private-helper-message"), "{stderr}");
    }
}

#[test]
fn capability_observation_deadline_bounds_a_slow_helper() {
    let started = std::time::Instant::now();
    let result = run_capabilities_helper("exec /bin/sleep 15");
    assert_unavailable_capabilities(&result);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("timed out (2-second deadline)"), "{stderr}");
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn stop_accepts_a_helper_that_has_already_cleaned_its_record() {
    let relay = Relay::start();
    let dir = relay.state.join("self-cleanup");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir_all(relay.state.join("terminals")).unwrap();
    let record = dir.join("instance.json");
    let socket = dir.join("old.sock");
    let ready = dir.join("ready");
    std::fs::write(&socket, b"sentinel").unwrap();
    let mut helper = Command::new("python3")
        .args([
            "-c",
            r#"
import os, signal, sys
import json, time
def finish(*_):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    terminal = {
        "schema": 1, "name": "self-cleanup", "generation": "1234abcd",
        "attempt_id": None, "spawn_claim_id": "c" * 32, "monotonic_ns": time.monotonic_ns(),
        "stop_reason": "requested", "provider_state": "stopped", "flush_outcome": "unknown"
    }
    with open(sys.argv[2], "w") as event:
        json.dump(terminal, event)
    os.unlink(sys.argv[1])
    sys.exit(0)
signal.signal(signal.SIGTERM, finish)
open(sys.argv[3], "w").close()
while True:
    signal.pause()
"#,
        ])
        .arg(&record)
        .arg(relay.state.join("terminals/self-cleanup.json"))
        .arg(&ready)
        .process_group(0)
        .spawn()
        .unwrap();
    let binding = json!({
        "pid": helper.id(), "socket_path": socket, "image": "fake",
        "created_unix": 1, "generation": "1234abcd", "spawn_claim_id": "c".repeat(32),
        "proc_start": fixture_process_start_token(helper.id())
    });
    std::fs::write(&record, serde_json::to_vec(&binding).unwrap()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !ready.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !ready.exists() {
        let _ = helper.kill();
        let _ = helper.wait();
        panic!("the fake helper did not become ready");
    }
    let waiter = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if let Some(status) = helper.try_wait().unwrap() {
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = helper.kill();
        let _ = helper.wait();
        false
    });
    if cfg!(target_os = "linux") {
        // A VZ-only terminal checkpoint cannot authorize Linux cleanup.
        // First let the test child exit without letting the CLI signal it.
        assert_eq!(
            unsafe { libc::kill(binding["pid"].as_u64().unwrap() as i32, libc::SIGTERM) },
            0
        );
        assert!(
            waiter.join().unwrap(),
            "the fake helper should finish gracefully"
        );
        assert!(!record.exists());
        let checkpoint = relay.state.join("terminals/self-cleanup.json");
        let checkpoint_bytes = std::fs::read(&checkpoint).unwrap();
        let refused = relay
            .vmicro()
            .args([
                "stop",
                "--name",
                "self-cleanup",
                "--generation",
                "1234abcd",
                "--attempt",
                "0123456789abcdef0123456789abcdef",
                "--owner",
                "run-1",
            ])
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(1), "{diagnostic}");
        assert!(
            diagnostic.contains("terminal_proof_missing"),
            "{diagnostic}"
        );
        assert_eq!(std::fs::read(checkpoint).unwrap(), checkpoint_bytes);
        assert_eq!(std::fs::read(socket).unwrap(), b"sentinel");
        assert!(!relay.state.join("receipts").exists());
        return;
    }
    let result = relay
        .vmicro()
        .args(["stop", "--name", "self-cleanup", "--generation", "1234abcd"])
        .output()
        .unwrap();
    assert!(
        waiter.join().unwrap(),
        "the fake helper should finish gracefully"
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!record.exists());
    assert!(
        !socket.exists(),
        "the terminal event authorizes socket cleanup"
    );
}

#[test]
fn exec_unknown_name_is_129() {
    let relay = Relay::start();
    assert_eq!(
        relay
            .vmicro()
            .args(["exec", "--name", "missing", "--", &bin("true")])
            .status()
            .unwrap()
            .code(),
        Some(129)
    );
}

#[test]
fn exec_owner_attempt_binding_checks_before_dial_and_legacy_exec_still_works() {
    let relay = Relay::start();
    let record_path = relay.state.join("test/instance.json");
    let record_before = std::fs::read(&record_path).unwrap();
    let socket = relay.state.join("test/relay.sock");
    let socket_before = std::fs::metadata(&socket).unwrap();
    let owner = "run-1";
    let attempt = "0123456789abcdef0123456789abcdef";

    let matching = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--owner",
            owner,
            "--attempt",
            attempt,
            "--",
            "/bin/echo",
            "bound",
        ])
        .output()
        .unwrap();
    assert_eq!(
        matching.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&matching.stderr)
    );
    assert_eq!(matching.stdout, b"bound\n");

    for (args, reason) in [
        (
            vec![
                "exec",
                "--name",
                "test",
                "--owner",
                owner,
                "--attempt",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--",
                "/bin/true",
            ],
            "attempt mismatch",
        ),
        (
            vec![
                "exec",
                "--name",
                "test",
                "--owner",
                "another-run",
                "--attempt",
                attempt,
                "--",
                "/bin/true",
            ],
            "owner mismatch",
        ),
    ] {
        let before = std::fs::read(&record_path).unwrap();
        // Point the record at a dead socket for the refusal cases. A 126
        // binding refusal proves validation completed before transport setup;
        // a dial attempt would instead fail with exec's 127 transport code.
        let mut record: serde_json::Value = serde_json::from_slice(&before).unwrap();
        record["socket_path"] = json!(relay.state.join("test/no-such.sock"));
        std::fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
        // Build each full argument set from scratch: clap 4 rejects repeated flags; last-wins does not apply.
        let refused = relay.vmicro().args(args).output().unwrap();
        assert_eq!(refused.status.code(), Some(126));
        assert!(String::from_utf8_lossy(&refused.stderr).contains(reason));
        std::fs::write(&record_path, &before).unwrap();
        assert_eq!(std::fs::read(&record_path).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&socket).unwrap().len(),
            socket_before.len()
        );
    }

    assert_eq!(std::fs::read(&record_path).unwrap(), record_before);
    let legacy = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", "/bin/echo", "legacy"])
        .output()
        .unwrap();
    assert_eq!(
        legacy.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    assert_eq!(legacy.stdout, b"legacy\n");
}

#[test]
fn exec_dead_agent_fails_during_negotiation() {
    let relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let missing = relay.state.join("test/dead.sock");
    data["socket_path"] = json!(missing);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(if cfg!(target_os = "linux") { 126 } else { 127 })
    );
    assert!(output.stdout.is_empty());
    assert!(!relay.state.join("test/dead.sock").exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("negotiation failed"), "{stderr}");
    assert!(
        stderr.contains("No such file") || stderr.contains("not found"),
        "{stderr}"
    );
}

#[test]
fn exec_v1_peer_falls_back_to_v1_exec() {
    let relay = Relay::start();
    let socket = relay.state.join("test/v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        for reply in [vec![b'P'], {
            let mut response = vec![b'E'];
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            response
        }] {
            let mut stream = FixturePeer::accept(&listener, deadline);
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).unwrap();
            let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut request).unwrap();
            let _ = request;
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", "/bin/true"])
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn status_reports_a_v1_agent_without_v2_capabilities() {
    let relay = Relay::start();
    // Status for an owned Linux run requires the verified Firecracker
    // endpoint; here the subject is a standalone Unix RPC peer.
    relay.make_standalone("test");
    let socket = relay.state.join("test/status-v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = FixturePeer::accept(&listener, deadline);
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(&1_u32.to_be_bytes()).unwrap();
        stream.write_all(b"P").unwrap();
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    server.join().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "running");
    assert_eq!(status["agent"]["peer"], "v1");
    assert_eq!(status["agent"]["exec2"], false);
    assert_eq!(status["agent"]["flush"], false);
}

#[test]
fn status_reports_advertised_flush_root_capability() {
    let relay = Relay::start();
    // Status for an owned Linux run requires the verified Firecracker
    // endpoint; here the subject is a standalone Unix RPC peer.
    relay.make_standalone("test");
    let socket = relay.state.join("test/status-flush.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = FixturePeer::accept(&listener, deadline);
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(&2_u32.to_be_bytes()).unwrap();
        stream.write_all(&[b'P', 0x21]).unwrap();
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    server.join().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "running");
    assert_eq!(status["agent"]["features"], "0x21");
    assert_eq!(status["agent"]["flush"], true);
    assert_eq!(status["agent"]["exec2"], false);
}

#[test]
fn exec2_stalled_exchange_uses_remaining_timeout_budget() {
    let relay = Relay::start();
    let socket = relay.state.join("test/stalled.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        for reply in [vec![b'P', 0x09], Vec::new()] {
            let mut stream = FixturePeer::accept(&listener, deadline);
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).unwrap();
            let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut request).unwrap();
            if reply.is_empty() {
                std::thread::sleep(Duration::from_secs(2));
                break;
            }
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let started = std::time::Instant::now();
    let output = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--timeout-ms",
            "150",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(128));
    assert!(elapsed < Duration::from_secs(1));
}

#[test]
fn status_distinguishes_unreachable_agent_from_invalid_record() {
    let relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(relay.state.join("test/missing.sock"));
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "agent_unreachable");

    std::fs::write(&record, b"invalid json").unwrap();
    let output = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "record_error");
}

#[test]
fn exec_version_arguments_after_delimiter_reach_guest_unchanged() {
    let relay = Relay::start();
    let output = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--",
            &bin("sh"),
            "-c",
            r#"printf '%s %s' "$1" "$2""#,
            "printf-argv",
            "--version",
            "-V",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"--version -V");

    for flag in ["--version", "-V"] {
        let output = relay.vmicro().arg(flag).output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with("vmicro "));
        assert_eq!(stdout.trim().rsplit_once(" sha256-").unwrap().1.len(), 64);
    }
}

#[test]
fn stats_distinguishes_older_peer_and_missing_record() {
    let relay = Relay::start();
    for (name, expected) in [("test", "unsupported"), ("missing", "absent")] {
        let output = relay
            .vmicro()
            .args(["stats", "--name", name])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            json!({
                "schema_version":1, "name":name, "source":"guest", "status":expected, "sample":null,
            })
        );
    }
    std::fs::write(relay.state.join("test/instance.json"), b"invalid").unwrap();
    let output = relay
        .vmicro()
        .args(["stats", "--name", "test"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["status"],
        "record_error"
    );
}

#[test]
fn bound_stats_refuses_foreign_attempt_and_unconfirmed_process() {
    let relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    let original = std::fs::read(&record).unwrap();
    let invoke = |attempt: &str| {
        let output = relay
            .vmicro()
            .args([
                "stats",
                "--name",
                "test",
                "--owner",
                "run-1",
                "--attempt",
                attempt,
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let matching = "0123456789abcdef0123456789abcdef";
    assert_eq!(invoke(matching)["status"], "unsupported");
    let wrong = invoke("ffffffffffffffffffffffffffffffff");
    assert_eq!(wrong["status"], "record_error");
    assert!(wrong["sample"].is_null());
    let mut changed: serde_json::Value = serde_json::from_slice(&original).unwrap();
    changed["proc_start"] = serde_json::Value::Null;
    let changed = serde_json::to_vec(&changed).unwrap();
    std::fs::write(&record, &changed).unwrap();
    let unconfirmed = invoke(matching);
    assert_eq!(unconfirmed["status"], "record_error");
    assert!(unconfirmed["sample"].is_null());
    assert_eq!(std::fs::read(record).unwrap(), changed);
}

#[cfg(target_os = "macos")]
#[test]
fn modern_bound_guest_operations_reuse_the_existing_lifecycle_lock() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let relay = Relay::start();
    let marker = relay.state.join("test/instance.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    record["spawn_claim_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let record = serde_json::to_vec(&record).unwrap();
    std::fs::write(&marker, &record).unwrap();
    let attempt = "0123456789abcdef0123456789abcdef";
    let stats = || {
        let result = relay
            .vmicro()
            .args([
                "stats",
                "--name",
                "test",
                "--owner",
                "run-1",
                "--attempt",
                attempt,
            ])
            .output()
            .unwrap();
        assert!(result.status.success());
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
    };
    let exec = || {
        relay
            .vmicro()
            .args([
                "exec",
                "--name",
                "test",
                "--owner",
                "run-1",
                "--attempt",
                attempt,
                "--",
                "/bin/echo",
                "bound",
            ])
            .output()
            .unwrap()
    };
    let locks = relay.state.join("locks");
    assert_eq!(stats()["status"], "record_error");
    assert!(
        !locks.exists(),
        "bound guest reads must not recreate the lock"
    );
    std::fs::create_dir(&locks).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(locks.join("test.lifecycle"))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(stats()["status"], "record_error");
    let refused = exec();
    assert_eq!(refused.status.code(), Some(126));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("cannot hold existing lifecycle lock")
    );
    assert!(refused.stdout.is_empty());
    // A parallel test may fork before exec closes its inherited descriptor.
    // Explicitly release the flock before asserting that readers are admitted.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
    drop(lock);
    assert_eq!(stats()["status"], "unsupported");
    let admitted = exec();
    assert_eq!(
        admitted.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    assert_eq!(admitted.stdout, b"bound\n");
    assert_eq!(std::fs::read(marker).unwrap(), record);
}

#[test]
fn stats_projects_a_negotiated_sample() {
    let relay = Relay::start();
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let socket = relay.root.join("stats.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let worker = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut connection = FixturePeer::accept(&listener, deadline);
        // No second connection can carry STATS after this one is accepted.
        drop(listener);
        fn reply(connection: &mut FixturePeer, request: &[u8], response: &[u8]) {
            let mut frame = vec![0; 4 + request.len()];
            connection.read_exact(&mut frame).unwrap();
            assert_eq!(&frame[..4], &(request.len() as u32).to_be_bytes());
            assert_eq!(&frame[4..], request);
            connection
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            connection.write_all(response).unwrap();
        }
        reply(&mut connection, &[b'P', 2], &[b'P', 0x1d]);
        let mut sample = [0; 43];
        sample[..3].copy_from_slice(&[b'T', 1, 0b00011]);
        sample[3..11].copy_from_slice(&700_u64.to_be_bytes());
        sample[11..19].copy_from_slice(&4096_u64.to_be_bytes());
        reply(&mut connection, b"T", &sample);
    });
    let output = relay
        .vmicro()
        .args([
            "stats",
            "--name",
            "test",
            "--owner",
            "run-1",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    worker.join().unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        json!({
            "schema_version":1, "name":"test", "source":"guest", "status":"ok",
            "sample": {"cpu_total_ticks":null,"cpu_busy_ticks":null,"uptime_ms":700,
                       "mem_total_bytes":4096,"mem_available_bytes":null},
        })
    );
}

#[test]
fn exec_does_not_wait_for_terminal_stdin() {
    use std::os::fd::FromRawFd as _;
    let relay = Relay::start();
    let (mut master, mut slave) = (-1, -1);
    // Null optional output parameters keep the system defaults; openpty
    // transfers two fresh descriptors to the caller on success.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, 0);
    let _master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    let mut child = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", &bin("cat")])
        .stdin(slave)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("non-interactive exec waited on terminal stdin");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn exec_refuses_oversize_piped_stdin_before_sending() {
    use std::io::Write as _;
    let relay = Relay::start();
    let mut child = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", &bin("cat")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let chunk = [0xff_u8; 8192];
    for _ in 0..micro_rpc::MAX_FRAME_BYTES / chunk.len() {
        input.write_all(&chunk).unwrap();
    }
    input.write_all(&[0xff]).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(126));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("guest stdin exceeds"));
}

#[test]
fn exec_preserves_small_binary_pipe() {
    use std::io::Write as _;
    let relay = Relay::start();
    let mut child = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", &bin("cat")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = [0x00, 0xff, b'\n', 0x80, b'x'];
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, input);
}

#[test]
fn read_only_stats_and_status_do_not_create_state_or_append_logs() {
    let relay = Relay::start();
    let missing = relay.root.join("read-only-missing-state");
    let log = relay.state.join("vmicro.log");
    std::fs::write(&log, b"sentinel\n").unwrap();
    for (args, present_exit, absent_exit) in [
        (&["stats", "--name", "test"][..], 0, 0),
        (&["status", "--read-only", "--name", "test"][..], 0, 129),
    ] {
        let absent = relay
            .vmicro()
            .args(args)
            .env("VMICRO_STATE_DIR", &missing)
            .output()
            .unwrap();
        assert_eq!(absent.status.code(), Some(absent_exit));
        assert!(!missing.exists());
        let present = relay.vmicro().args(args).output().unwrap();
        assert_eq!(present.status.code(), Some(present_exit));
        assert_eq!(std::fs::read(&log).unwrap(), b"sentinel\n");
    }
}

#[test]
fn exec_times_out_with_a_stalled_pipe_still_open() {
    use std::io::Write as _;
    let relay = Relay::start();
    let started = std::time::Instant::now();
    let mut child = relay
        .vmicro()
        .args([
            "exec",
            "--name",
            "test",
            "--timeout-ms",
            "150",
            "--",
            &bin("cat"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"partial").unwrap();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() >= Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("exec did not respect timeout while pipe remained open");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(128));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("waiting for stdin"));
}

#[test]
fn state_root_validation_refuses_unsafe_roots_and_preserves_service_spaces() {
    let relay = Relay::start();
    let base = relay.root.join("root-validation");
    std::fs::create_dir_all(&base).unwrap();
    let sentinel = b"leave me alone";

    let bad_mode = base.join("bad-mode");
    std::fs::create_dir(&bad_mode).unwrap();
    std::fs::set_permissions(&bad_mode, std::fs::Permissions::from_mode(0o777)).unwrap();
    for space in ["locks", "receipts", "images", "reservations"] {
        std::fs::create_dir_all(bad_mode.join(space)).unwrap();
        std::fs::write(bad_mode.join(space).join("sentinel"), sentinel).unwrap();
    }
    std::fs::create_dir_all(bad_mode.join("demo")).unwrap();
    std::fs::write(bad_mode.join("demo/unknown-entry"), sentinel).unwrap();
    let refused = relay
        .vmicro()
        .args(["status", "--name", "demo"])
        .env("VMICRO_STATE_DIR", &bad_mode)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("private mode 0700"));
    for space in ["locks", "receipts", "images", "reservations"] {
        assert_eq!(
            std::fs::read(bad_mode.join(space).join("sentinel")).unwrap(),
            sentinel
        );
    }
    assert_eq!(
        std::fs::read(bad_mode.join("demo/unknown-entry")).unwrap(),
        sentinel
    );

    let valid = base.join("valid");
    std::fs::create_dir(&valid).unwrap();
    std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        relay
            .vmicro()
            .args(["status", "--name", "absent"])
            .env("VMICRO_STATE_DIR", &valid)
            .output()
            .unwrap()
            .status
            .code(),
        Some(129)
    );

    let file = base.join("file-root");
    std::fs::write(&file, sentinel).unwrap();
    let file_result = relay
        .vmicro()
        .args(["status", "--name", "demo"])
        .env("VMICRO_STATE_DIR", &file)
        .output()
        .unwrap();
    assert_eq!(file_result.status.code(), Some(2));
    assert_eq!(std::fs::read(&file).unwrap(), sentinel);

    let target = base.join("symlink-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let symlink = base.join("symlink-root");
    std::os::unix::fs::symlink(&target, &symlink).unwrap();
    assert_eq!(
        relay
            .vmicro()
            .args(["status", "--name", "demo"])
            .env("VMICRO_STATE_DIR", &symlink)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert!(target.is_dir());

    let machine = valid.join("demo");
    let locks = valid.join("locks/demo.lifecycle");
    let receipt = valid.join("receipts/demo.json");
    let image = valid.join("images/manifest.json");
    let reservation = valid.join("reservations/demo.json");
    assert_ne!(machine, valid.join("locks"));
    assert_ne!(locks, receipt);
    assert_ne!(receipt, image);
    assert_ne!(image, reservation);
}

#[test]
fn status_and_exec_refuse_regular_file_at_recorded_socket_path() {
    let relay = Relay::start();
    let file = relay.state.join("foreign-endpoint");
    std::fs::write(&file, b"sentinel").unwrap();
    let record = json!({
        "pid": relay.child.id(), "socket_path": file, "image": "test-image", "created_unix": 1,
        "transport": "unix",
        "generation": "aaaa1111bbbb"
    });
    std::fs::write(
        relay.state.join("test/instance.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();

    let status = relay
        .vmicro()
        .args(["status", "--name", "test"])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["state"], "agent_unreachable");

    let exec = relay
        .vmicro()
        .args(["exec", "--name", "test", "--", "true"])
        .output()
        .unwrap();
    assert_eq!(
        exec.status.code(),
        Some(if cfg!(target_os = "linux") { 126 } else { 127 })
    );
    assert!(exec.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&exec.stderr)
            .to_lowercase()
            .contains("socket")
    );
    assert_eq!(std::fs::read(file).unwrap(), b"sentinel");
}
