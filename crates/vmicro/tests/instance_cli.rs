#![cfg(unix)]
//! CLI contract checks against a local reference relay process.

use serde_json::json;
use std::os::unix::fs::PermissionsExt;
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

/// The flush-mode relay shim: answers PING and models the three flush
/// outcomes (`confirmed`, `skipped`, `failed`) the stop path must handle.
const FLUSH_SHIM: &str = r"import os, socket, struct, sys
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
";

/// Test-only same-process carrier for the D4 wire. No VM or guest
/// filesystem exists: this checks the host CLI/peer identity, checked ARM,
/// exact q/Q acknowledgement, terminal publication and normal process exit.
const CHECKED_STOP_SHIM: &str = r"import json, os, socket, struct, sys, threading, time
os.umask(0o077)
path = sys.argv[sys.argv.index('--listen') + 1]
slot = os.path.dirname(path)
state = os.path.dirname(slot)
control_path = os.path.join(slot, 'ctl', 'stop')
os.mkdir(os.path.dirname(control_path), 0o700)
ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ctl.bind(control_path)
ctl.listen()
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen()
armed = threading.Event()
mode = os.environ['VMICRO_TEST_FLUSH']
def record():
    with open(os.path.join(slot, 'instance.json')) as f:
        return json.load(f)
def event(value):
    with open(os.path.join(slot, '..', 'checked-wire.trace'), 'a') as f:
        f.write(value + '\n')
def arm():
    with ctl.accept()[0] as c:
        c.settimeout(5)
        frame = b''
        while True:
            data = c.recv(512)
            if not data: break
            frame += data
            if len(frame) > 1024: return
        r = record()
        expected = '|'.join(['VZCT2', 'ARM', 'test', r['generation'], r['owner_run_id'],
            r['attempt_id'], r['disk_id'], r['spawn_claim_id'], str(r['pid']), str(r['proc_start'])])
        if frame != (expected + '\n').encode(): return
        event('ARM')
        armed.set()
        c.sendall(b'VZCT2|ARMED\n')
ctl_thread = threading.Thread(target=arm, daemon=True)
ctl_thread.start()
def exact(c, n):
    data = b''
    while len(data) < n:
        part = c.recv(n - len(data))
        if not part: raise EOFError()
        data += part
    return data
def frame(c, data):
    c.sendall(struct.pack('!I', len(data)) + data)
def publish_terminal(r):
    d = os.path.join(state, 'terminals', 'test')
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(os.path.join(state, 'terminals'), 0o700)
    os.chmod(d, 0o700)
    target = os.path.join(d, r['attempt_id'] + '.json')
    terminal = {'schema':1, 'name':'test', 'generation':r['generation'],
        'attempt_id':r['attempt_id'], 'monotonic_ns':time.monotonic_ns(),
        'stop_reason':'requested', 'provider_state':'stopped', 'flush_outcome':'unknown',
        'spawn_claim_id':r['spawn_claim_id'], 'stop_control_claim_id':r['spawn_claim_id']}
    with open(target, 'x') as f:
        json.dump(terminal, f)
        f.flush()
        os.fsync(f.fileno())
while True:
    c, _ = server.accept()
    with c:
        try:
            negotiated = False
            while True:
                n = struct.unpack('!I', exact(c, 4))[0]
                if n > 64: break
                req = exact(c, n)
                if req == b'P\x02': frame(c, b'P\x2d')
                elif req == b'P': frame(c, b'P')
                elif req == b'q\x01':
                    event('q')
                    negotiated = True
                    frame(c, req)
                elif req[:2] == b'Q\x01' and len(req) == 54 and negotiated and armed.is_set():
                    r = record()
                    if req[2:18] != bytes.fromhex(r['attempt_id']) or req[18:34] != bytes.fromhex(r['spawn_claim_id']) or not any(req[34:50]):
                        break
                    event('Q')
                    if mode == 'd4-failed':
                        frame(c, b'!')
                        break
                    frame(c, req[:50])
                    publish_terminal(r)
                    ctl_thread.join(timeout=2)
                    ctl.close()
                    os.unlink(control_path)
                    sys.exit(0)
                else:
                    event('unexpected-opcode')
                    break
        except (EOFError, OSError): pass
";

/// Model launchd: reap the relay as soon as it dies. A zombie answers
/// kill(pid, 0) exactly like a live process, so without this reaper a
/// stopping `vmicro stop` could never confirm the teardown (only the
/// parent's waitpid clears the zombie). `Drop`'s own reap then gets
/// ECHILD, which it ignores.
fn reap_relay_promptly(pid: libc::pid_t) {
    loop {
        let reaped = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        if reaped == pid
            || (reaped == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            break;
        }
    }
}

struct Relay {
    child: std::process::Child,
    root: PathBuf,
    state: PathBuf,
    stderr_path: PathBuf,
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
    fn start() -> Self {
        Self::start_configured(None)
    }
    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): setup failures must abort the test loudly, and the
    // pre-bind exit checks below panic on purpose with the relay's stderr.
    #[allow(clippy::unwrap_used, clippy::panic)]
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
            let source = if flush_mode.is_some_and(|mode| mode.starts_with("d4-")) {
                CHECKED_STOP_SHIM
            } else {
                FLUSH_SHIM
            };
            std::fs::write(&path, source).unwrap();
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
        let mut cmd = relay_command(&python, &socket, script, flush_mode, stderr);
        let mut relay = Self {
            child: cmd.spawn().unwrap(),
            root,
            state,
            stderr_path,
        };
        // Model launchd: reap the relay as soon as it dies so a stopping
        // `vmicro stop` can confirm the teardown.
        let relay_pid = relay.child.id().cast_signed();
        std::thread::spawn(move || reap_relay_promptly(relay_pid));
        // Wait for the socket AND relay liveness: a relay that dies before
        // (or right after) binding must fail here with its stderr instead of
        // surfacing later as a confusing 129.
        wait_until_relay_binds(&mut relay, &socket);
        write_initial_instance_record(&relay, &socket);
        wait_until_relay_answers(&relay, &socket);
        if !flush_mode.is_some_and(|mode| mode.starts_with("d4-")) {
            relay.publish_terminal_checkpoint("test");
        }
        relay
    }
    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): a failed record surgery must abort the test loudly.
    #[allow(clippy::unwrap_used)]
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

    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): a failed record surgery must abort the test loudly.
    #[allow(clippy::unwrap_used)]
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
        command
    }
    /// The VZ helper publishes a terminal checkpoint when it tears its VM
    /// down, and the runner finish consumes it (absence refuses the finish,
    /// keeping every file). The fixture models a helper-managed instance
    /// whose helper already exited, so the checkpoint mirrors the CURRENT
    /// record: call this again after mutating the marker.
    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): a failed checkpoint write must abort the test loudly.
    #[allow(clippy::unwrap_used)]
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
        let leaf = record
            .get("attempt_id")
            .and_then(|v| v.as_str())
            .map_or_else(
                || self.state.join("terminals").join(format!("{name}.json")),
                |attempt| dir.join(format!("{attempt}.json")),
            );
        std::fs::write(leaf, serde_json::to_vec(&terminal).unwrap()).unwrap();
    }
    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): a failed reservation write must abort the test loudly.
    #[allow(clippy::unwrap_used)]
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
// Fixture helper outside a #[test] body (clippy's test exemption does not
// apply): a failed /proc read must abort the test loudly. The Option return
// keeps one call-site shape with the macOS twin below, which can
// legitimately fail; on Linux every step here aborts instead.
#[cfg(target_os = "linux")]
#[allow(clippy::unwrap_used)]
#[allow(clippy::unnecessary_wraps)]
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
// Fixture helper outside a #[test] body (clippy's test exemption does not
// apply); a pid or read that cannot serve the token yields None.
#[cfg(target_os = "macos")]
fn fixture_process_start_token(pid: u32) -> Option<u64> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast::<libc::c_void>(),
            libc::c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?,
        )
    };
    usize::try_from(bytes)
        .ok()
        .filter(|read| *read >= size_of::<libc::proc_bsdinfo>())
        .map(|_| info.pbi_start_tvsec * 1_000_000_000 + info.pbi_start_tvusec * 1_000)
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// The helpers below are the `Relay::start_configured` phases. They live
// outside #[test] bodies, where clippy's `allow-unwrap-in-tests` exemption
// does not apply; setup failures abort the test loudly with the relay's
// captured stderr, and the readiness checks panic on purpose.
#[allow(clippy::unwrap_used)]
fn relay_command(
    python: &str,
    socket: &std::path::Path,
    script: PathBuf,
    flush_mode: Option<&str>,
    stderr: std::fs::File,
) -> Command {
    let mut cmd = Command::new(python);
    cmd.arg(script)
        .arg("--listen")
        .arg(socket)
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
    cmd
}

#[allow(clippy::unwrap_used, clippy::panic)]
fn wait_until_relay_binds(relay: &mut Relay, socket: &std::path::Path) {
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
}

#[allow(clippy::unwrap_used)]
fn write_initial_instance_record(relay: &Relay, socket: &std::path::Path) {
    std::fs::write(
        relay.state.join("test/instance.json"),
        serde_json::to_vec(&json!({
            "pid": relay.child.id(), "socket_path": socket, "image": "test-image", "created_unix": 1,
            "proc_start": fixture_process_start_token(relay.child.id())
            ,"generation":"aaaa1111bbbb", "attempt_id":"0123456789abcdef0123456789abcdef", "owner_run_id":"run-1"
        }))
        .unwrap(),
    )
    .unwrap();
}

#[allow(clippy::unwrap_used, clippy::panic)]
fn wait_until_relay_answers(relay: &Relay, socket: &std::path::Path) {
    // Gate on the same contract `vmicro status` applies (dial + PING
    // probe), so "socket file exists but nothing serves it" fails loudly
    // here rather than as an intermittent 129 in the assertions.
    let client = micro_rpc::SerialRpcClient::new(micro_rpc::UnixSocketDialer::new(socket).unwrap());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match client.probe(remaining) {
            Ok(()) => break,
            // bind makes the test socket visible before listen. Retry
            // only the fixture's read-only readiness probe on refusal,
            // under the original single probe budget.
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused)
                    && std::time::Instant::now() < deadline =>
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
}

// Fixture helper outside a #[test] body (clippy's test exemption does not
// apply): an unreadable protected file must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn protected_bytes(relay: &Relay, names: &[&str]) -> Vec<(String, Vec<u8>)> {
    names
        .iter()
        .map(|name| {
            let path = relay.state.join(name);
            (name.to_string(), std::fs::read(path).unwrap())
        })
        .collect()
}

/// Stage the purge-proof fixture: the committed-identity record, the disk
/// proof, the protected overlay, and the reservation. Returns the
/// reservation path. Fixture helper outside a #[test] body (clippy's test
/// exemption does not apply): setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn purge_proof_fixture(relay: &Relay) -> PathBuf {
    edit_instance_record(relay, |record| {
        record["generation"] = json!("aaaa1111bbbb");
        record["attempt_id"] = json!("0123456789abcdef0123456789abcdef");
        record["owner_run_id"] = json!("run-1");
        record["disk_id"] = json!("0123456789abcdef0123456789abcdef");
    });
    std::fs::write(
        relay.state.join("test/disk.json"),
        serde_json::to_vec(&json!({"disk_id":"0123456789abcdef0123456789abcdef"})).unwrap(),
    )
    .unwrap();
    std::fs::write(relay.state.join("test/overlay.img"), b"protected overlay").unwrap();
    relay.reservation("test", "aaaa1111bbbb")
}

// Fixture-driven assertion helper outside a #[test] body (clippy's test
// exemption does not apply): setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
#[cfg(not(target_os = "macos"))]
fn assert_purge_proof_refusal(field: &str, value: &str, reason: &str) {
    let mut relay = Relay::start();
    let reservation = purge_proof_fixture(&relay);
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
        command.args(["--generation", "aaaa1111bbbb"]);
    }
    if field != "owner" {
        command.args(["--owner", "run-1"]);
    }
    if field != "attempt" {
        command.args(["--attempt", "0123456789abcdef0123456789abcdef"]);
    }
    if field != "disk-id" {
        command.args(["--disk-id", "0123456789abcdef0123456789abcdef"]);
    }
    command.arg(format!("--{field}")).arg(value);
    let output = command.output().unwrap();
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

#[cfg(target_os = "macos")]
const PURGE_GEN: &str = "aaaa1111bbbb";
#[cfg(target_os = "macos")]
const PURGE_ATTEMPT: &str = "0123456789abcdef0123456789abcdef";
#[cfg(target_os = "macos")]
const PURGE_DISK: &str = "0123456789abcdef0123456789abcdef";

/// Exact stopped state created by the checked-wire CLI shim. No VM exists,
/// but the actual managed Stop emits its own D4 linked proof and removes
/// only this fixture's control directory.
#[cfg(target_os = "macos")]
struct ModernPurgeFixture {
    relay: Relay,
}

#[cfg(target_os = "macos")]
impl ModernPurgeFixture {
    #[allow(clippy::unwrap_used)] // fixture initialization must fail loudly
    fn new() -> Self {
        let relay = Relay::start_configured(Some("d4-confirmed"));
        relay.publish_committed_claim("test", Some(PURGE_DISK));
        let slot = relay.state.join("test");
        std::fs::set_permissions(&slot, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["instance.json", "disk.json"] {
            std::fs::set_permissions(slot.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        write_modern_purge_file(&relay, "test/overlay.img", b"protected overlay");
        checked_wire_stop_receipt(&relay, PURGE_GEN, PURGE_ATTEMPT, PURGE_DISK);
        assert!(!slot.join("instance.json").exists());
        assert!(!slot.join("relay.sock").exists());
        assert!(!slot.join("ctl").exists());
        Self { relay }
    }

    fn purge(&self, wrong: Option<(&str, &str)>) -> std::process::Output {
        run_modern_purge(&self.relay, wrong)
    }

    fn complete_names() -> Vec<String> {
        vec![
            "test/overlay.img".into(),
            "test/disk.json".into(),
            "receipts/test/resume.json".into(),
            format!("receipts/test/{PURGE_ATTEMPT}.json"),
            format!("terminals/test/{PURGE_ATTEMPT}.json"),
            format!("vz-stop/test/{PURGE_ATTEMPT}.intent.json"),
            format!("vz-stop/test/{PURGE_ATTEMPT}.flush.json"),
        ]
    }

    #[allow(clippy::unwrap_used)] // protect exact fixture bytes + filesystem identities
    fn snapshot(&self, extra: &[String]) -> Vec<(String, (u64, u64), Vec<u8>)> {
        use std::os::unix::fs::MetadataExt as _;
        Self::complete_names()
            .iter()
            .chain(extra)
            .map(|name| {
                let path = self.relay.state.join(name);
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                (
                    name.clone(),
                    (metadata.dev(), metadata.ino()),
                    std::fs::read(path).unwrap(),
                )
            })
            .collect()
    }

    #[allow(clippy::unwrap_used)] // no pending or retirement checkpoint can appear
    fn assert_no_retirement(&self) {
        assert!(self.relay.state.join("test").is_dir());
        assert!(!self.relay.state.join("locks/test.purge-pending").exists());
        assert!(!self.relay.state.join("reservations/test.json").exists());
        assert!(
            std::fs::read_dir(self.relay.state.join("receipts/test"))
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("purge."))
        );
        assert_file_bytes(self.relay.state.join("checked-wire.trace"), b"q\nARM\nQ\n");
    }

    fn assert_refusal(&self, wrong: Option<(&str, &str)>, extra: &[String], reason: &str) {
        let before = self.snapshot(extra);
        let output = self.purge(wrong);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "expected {reason:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            self.snapshot(extra),
            before,
            "refusal changed protected filesystem identity or bytes"
        );
        self.assert_no_retirement();
    }

    /// The wrong requested attempt has readable files under its own names,
    /// but those raw bytes identify the already-stopped original attempt.
    /// This reaches exact identity validation rather than a missing-file guard.
    #[allow(clippy::unwrap_used)]
    fn stage_foreign_attempt_alias(&self, attempt: &str) -> Vec<String> {
        let mut aliases = Vec::new();
        for name in Self::complete_names()
            .into_iter()
            .filter(|path| path.contains(PURGE_ATTEMPT))
        {
            let alias = name.replace(PURGE_ATTEMPT, attempt);
            let old = std::fs::read(self.relay.state.join(name)).unwrap();
            write_modern_purge_file(&self.relay, &alias, &old);
            aliases.push(alias);
        }
        aliases
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::unwrap_used)]
fn write_modern_purge_file(relay: &Relay, leaf: &str, bytes: &[u8]) {
    let path = relay.state.join(leaf);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(target_os = "macos")]
fn run_modern_purge(relay: &Relay, wrong: Option<(&str, &str)>) -> std::process::Output {
    let mut args = vec!["purge", "--name", "test", "--flush-guest"];
    for (field, flag, value) in [
        ("generation", "--generation", PURGE_GEN),
        ("owner", "--owner", "run-1"),
        ("attempt", "--attempt", PURGE_ATTEMPT),
        ("disk-id", "--disk-id", PURGE_DISK),
    ] {
        args.extend([
            flag,
            wrong
                .filter(|(key, _)| *key == field)
                .map_or(value, |(_, v)| v),
        ]);
    }
    run(relay, &args)
}

#[cfg(target_os = "macos")]
#[allow(clippy::unwrap_used)]
fn assert_live_purge_no_effect(field: &str, value: &str) {
    let mut relay = Relay::start();
    let reservation = purge_proof_fixture(&relay);
    let names = [
        "test/instance.json",
        "test/disk.json",
        "test/overlay.img",
        "reservations/test.json",
    ];
    let before = protected_bytes(&relay, &names);
    let result = run_modern_purge(&relay, Some((field, value)));
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, [] as [u8; 0]);
    assert_eq!(protected_bytes(&relay, &names), before);
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "refusal must not signal a live relay"
    );
    assert!(reservation.exists());
}

#[cfg(target_os = "macos")]
fn assert_purge_proof_refusal(field: &str, value: &str, _legacy_reason: &str) {
    // First ensure the active marker stays untouched. Then exercise the
    // claimed mismatch with a genuinely checked synthetic stopped state.
    assert_live_purge_no_effect(field, value);
    let fixture = ModernPurgeFixture::new();
    let extra = if field == "attempt" {
        fixture.stage_foreign_attempt_alias(value)
    } else {
        Vec::new()
    };
    fixture.assert_refusal(
        Some((field, value)),
        &extra,
        "positive exact VZ stop/flush/custody proof missing or mismatched",
    );
}

// This fake helper is a portable Unix executable; only process-start token
// collection below is OS-specific. Fixture helper outside a #[test] body
// (clippy's test exemption does not apply): a failed script write must
// abort the test loudly.
#[cfg(unix)]
#[allow(clippy::unwrap_used)]
fn ownership_fake_helper(root: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let helper = root.join("ownership-helper.sh");
    let script = r#"#!/bin/sh
spec="$VMICRO_STATE_DIR/last-helper-spec.json"
cat > "$spec"
python3 - "$VMICRO_STATE_DIR" "$spec" <<'PY'
import json, os, sys
os.umask(0o077)
state, spec_path = sys.argv[1:]
spec = json.load(open(spec_path))
if spec['intent'] in ('create', 'resume'):
    name = spec['name']
    directory = os.path.join(state, name)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if spec['intent'] == 'create':
        # Model the real helper's durable owner-private lifecycle lock.
        # No fake Stop or resume-side creation of a missing lock.
        locks = os.path.join(state, 'locks')
        os.makedirs(locks, mode=0o700, exist_ok=True)
        lock = os.path.join(locks, name + '.lifecycle')
        os.close(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        disk_id = 'fedcba9876543210fedcba9876543210'
        json.dump({'disk_id': disk_id}, open(os.path.join(directory, 'disk.json'), 'w'))
        with open(os.path.join(directory, 'overlay.img'), 'xb') as overlay:
            overlay.write(b'fixture overlay')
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
exit $?
"#;
    std::fs::write(&helper, script).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    helper
}

// Fixture helper outside a #[test] body (clippy's test exemption does not
// apply): spawn and handshake failures must abort the test loudly.
#[cfg(unix)]
#[allow(clippy::unwrap_used)]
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
    let mut child = command.spawn().unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), spec).unwrap();
    child.wait_with_output().unwrap()
}

// Fixture helper outside a #[test] body (clippy's test exemption does not
// apply): lifecycle setup failures must abort the test loudly.
#[cfg(unix)]
#[allow(clippy::unwrap_used)]
fn create_then_seed_stopped_disk(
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
    let create_spec = read_json(relay.state.join("last-helper-spec.json"));
    assert_eq!(create_spec["intent"], "create");
    seed_linked_stopped_fixture(relay, name, generation, attempt, owner);
    (name, generation, owner, disk_id)
}

/// Downstream Resume tests seed synthetic linked D4 prior-state records:
/// this is input data, NOT observed guest shutdown. The real CLI must first
/// refuse the fake unquiesced marker; actual checked Stop is a separate test.
#[allow(clippy::unwrap_used)]
fn seed_linked_stopped_fixture(
    relay: &Relay,
    name: &str,
    generation: &str,
    attempt: &str,
    owner: &str,
) {
    let slot = relay.state.join(name);
    let marker = slot.join("instance.json");
    let record = read_json(&marker);
    let before = std::fs::read(&marker).unwrap();
    let stopped = stop_exact(relay, name, generation, attempt, owner);
    assert_eq!(stopped.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&stopped.stderr)
            .contains("requires authenticated guest quiescence")
    );
    assert_file_bytes(&marker, &before);
    let path = receipt_path(relay, name, attempt);
    assert!(!path.exists());
    let scope = path.parent().unwrap();
    std::fs::create_dir_all(scope).unwrap();
    std::fs::set_permissions(scope, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(
        scope.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let linked = seed_linked_receipt_witnesses(relay, (name, generation, attempt, owner), &record);
    let receipt = json!({
        "name":name,"owner_run_id":owner,"generation":generation,"attempt_id":attempt,
        "disk_id":record["disk_id"],"stopped_unix":1,"flush":"confirmed","schema":1,
        "vz_retirement_proof":linked
    });
    std::fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pointer = resume_pointer(relay, name);
    std::fs::write(
        &pointer,
        serde_json::to_vec(&json!({"attempt_id":attempt})).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Only the deliberately synthetic marker inside this fixture is removed.
    std::fs::remove_file(marker).unwrap();
}
#[allow(clippy::unwrap_used)]
fn seed_linked_receipt_witnesses(
    relay: &Relay,
    binding: (&str, &str, &str, &str),
    record: &serde_json::Value,
) -> serde_json::Value {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let (name, generation, attempt, owner) = binding;
    let slot = relay.state.join(name);
    let ctl = slot.join("ctl");
    std::fs::DirBuilder::new().mode(0o700).create(&ctl).unwrap();
    let identity = |path| {
        let meta = std::fs::symlink_metadata(path).unwrap();
        json!({"device":meta.dev(),"inode":meta.ino()})
    };
    let control = json!({"instance":identity(slot),"control":identity(ctl.clone())});
    // Test-only synthetic predecessor identity; no actual VM ever ran.
    std::fs::remove_dir(ctl).unwrap();
    let terminal = attempt_terminal(relay, name, attempt);
    let intent = relay
        .state
        .join(format!("vz-stop/{name}/{attempt}.intent.json"));
    let flush = relay
        .state
        .join(format!("vz-stop/{name}/{attempt}.flush.json"));
    let write = |path: &std::path::Path, value: &serde_json::Value| {
        let parent = path.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        for dir in [parent, parent.parent().unwrap()] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(
        &terminal,
        &json!({
            "schema":1,"name":name,"generation":generation,"attempt_id":attempt,
            "monotonic_ns":1,"stop_reason":"requested","provider_state":"stopped",
            "flush_outcome":"unknown","spawn_claim_id":record["spawn_claim_id"],
            "stop_control_claim_id":record["spawn_claim_id"]
        }),
    );
    for (path, phase) in [(&intent, "intent"), (&flush, "confirmed")] {
        write(
            path,
            &json!({
                "schema":1,"phase":phase,"name":name,"owner_run_id":owner,
                "generation":generation,"attempt_id":attempt,"disk_id":record["disk_id"],
                "spawn_claim_id":record["spawn_claim_id"],"helper_pid":record["pid"],
                "helper_proc_start":record["proc_start"],"guest_shutdown_request_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "control_scope":control
            }),
        );
    }
    json!({"schema":1,"spawn_claim_id":record["spawn_claim_id"],
        "helper_pid":record["pid"],"helper_proc_start":record["proc_start"],
        "terminal_sha256":checked_fixture_sha256(&terminal),
        "stop_intent_sha256":checked_fixture_sha256(&intent),
        "flush_witness_sha256":checked_fixture_sha256(&flush)})
}

fn bin(name: &str) -> String {
    let path = format!("/bin/{name}");
    if std::path::Path::new(&path).exists() {
        path
    } else {
        format!("/usr/bin/{name}")
    }
}

// The helpers below are fixture glue used by the tests. They live outside
// #[test] bodies, where clippy's `allow-unwrap-in-tests` exemption does not
// apply; every failure must abort the test loudly with its context.
fn receipt_path(relay: &Relay, name: &str, attempt: &str) -> PathBuf {
    relay.state.join(format!("receipts/{name}/{attempt}.json"))
}

fn resume_pointer(relay: &Relay, name: &str) -> PathBuf {
    relay.state.join(format!("receipts/{name}/resume.json"))
}

#[allow(clippy::unwrap_used)]
fn run(relay: &Relay, args: &[&str]) -> std::process::Output {
    relay.vmicro().args(args).output().unwrap()
}

#[allow(clippy::unwrap_used)]
fn run_status(relay: &Relay, args: &[&str]) -> std::process::ExitStatus {
    relay.vmicro().args(args).status().unwrap()
}

#[allow(clippy::unwrap_used)]
fn json_stdout(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[allow(clippy::unwrap_used)]
fn read_json(path: impl AsRef<std::path::Path>) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Read the fixture instance record, apply `edit`, and write it back in place.
#[allow(clippy::unwrap_used)]
fn edit_instance_record(relay: &Relay, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = relay.state.join("test/instance.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut record);
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
}

/// Run `vmicro status` on the fixture instance and assert the running v2
/// report the relay fixture must produce. Fixture assertion helper outside
/// a #[test] body (clippy's test exemption does not apply).
#[allow(clippy::unwrap_used)]
fn assert_running_v2_status(relay: &Relay) {
    let status = run(relay, &["status", "--name", "test"]);
    assert_eq!(
        status.status.code(),
        Some(0),
        "status exited {:?}: stdout={:?} stderr={:?}\n{}",
        status.status.code(),
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr),
        relay.diagnostics()
    );
    let status_json = json_stdout(&status);
    assert_eq!(
        status_json["state"],
        "running",
        "status body: {:?}\n{}",
        String::from_utf8_lossy(&status.stdout),
        relay.diagnostics()
    );
    assert_eq!(status_json["agent"]["peer"], "v2");
    assert_eq!(status_json["agent"]["features"], "0x0d");
    assert_eq!(status_json["agent"]["exec2"], true);
    assert_eq!(status_json["agent"]["flush"], false);
}

/// Run `vmicro exec` and assert the exact exit code, stdout, and stderr the
/// contract pins. Fixture assertion helper outside a #[test] body.
fn assert_exec_exit(relay: &Relay, args: &[&str], code: i32, stdout: &[u8], stderr: &[u8]) {
    let output = run(relay, args);
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, stdout);
    assert_eq!(output.stderr, stderr);
}

/// The exact four-flag stop binding. Fixture helper outside a #[test] body.
fn stop_exact(
    relay: &Relay,
    name: &str,
    generation: &str,
    attempt: &str,
    owner: &str,
) -> std::process::Output {
    run(
        relay,
        &[
            "stop",
            "--name",
            name,
            "--generation",
            generation,
            "--attempt",
            attempt,
            "--owner",
            owner,
        ],
    )
}

/// The exact purge binding. Fixture helper outside a #[test] body.
#[allow(clippy::too_many_arguments)]
fn purge_exact(
    relay: &Relay,
    name: &str,
    generation: &str,
    attempt: &str,
    owner: &str,
    disk_id: &str,
) -> std::process::Output {
    run(
        relay,
        &[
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
            disk_id,
            "--flush-guest",
        ],
    )
}

/// Run `vmicro status --read-only` on the fixture instance and return the
/// parsed report. Fixture helper outside a #[test] body.
#[allow(clippy::unwrap_used)]
#[cfg(target_os = "macos")]
fn read_only_status(relay: &Relay) -> serde_json::Value {
    json_stdout(&run(relay, &["status", "--name", "test", "--read-only"]))
}

/// Assert the file at `path` still holds exactly `expected`. Fixture
/// assertion helper outside a #[test] body.
#[allow(clippy::unwrap_used)]
fn assert_file_bytes(path: impl AsRef<std::path::Path>, expected: &[u8]) {
    assert_eq!(std::fs::read(path).unwrap(), expected);
}

/// The per-attempt terminal checkpoint path. Fixture helper.
fn attempt_terminal(relay: &Relay, name: &str, attempt: &str) -> PathBuf {
    relay.state.join(format!("terminals/{name}/{attempt}.json"))
}

/// Stage the observed-vz-binding fixture: the record bound to `disk` and
/// `claim`, the corroborating terminal checkpoint, and a pending handoff
/// reservation. Returns the marker, disk and handoff bytes. Fixture helper
/// outside a #[test] body (clippy's test exemption does not apply): setup
/// failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
#[cfg(target_os = "macos")]
fn observed_binding_fixture(relay: &Relay, claim: &str, disk: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    edit_instance_record(relay, |runtime| {
        runtime["disk_id"] = json!(disk);
        runtime["spawn_claim_id"] = json!(claim);
    });
    let marker_bytes = std::fs::read(relay.state.join("test/instance.json")).unwrap();
    let disk_bytes = serde_json::to_vec(&json!({"disk_id": disk})).unwrap();
    std::fs::write(relay.state.join("test/disk.json"), &disk_bytes).unwrap();
    // The helper checkpoint must corroborate the mutated binding.
    relay.publish_terminal_checkpoint("test");
    // Publication may already have written a marker while the same pending
    // claim has not been removed. This is still not a runtime observation.
    let reservations = relay.state.join("reservations");
    std::fs::create_dir_all(&reservations).unwrap();
    let handoff = serde_json::to_vec(&json!({
        "schema":2, "claim_id":claim, "created_unix":1,
        "binding":{"name":"test", "generation":"aaaa1111bbbb", "owner_run_id":"run-1",
                   "attempt_id":"0123456789abcdef0123456789abcdef", "disk_id":disk}
    }))
    .unwrap();
    std::fs::write(reservations.join("test.json"), &handoff).unwrap();
    (marker_bytes, disk_bytes, handoff)
}

/// Run `vmicro status --read-only` and assert the live running report with
/// the exact binding fields. Fixture assertion helper outside a #[test] body.
#[cfg(target_os = "macos")]
fn assert_running_report(
    relay: &Relay,
    generation: &str,
    attempt: &str,
    disk: &str,
    marker_bytes: &[u8],
) {
    let status = run(relay, &["status", "--name", "test", "--read-only"]);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report = json_stdout(&status);
    assert_eq!(report["state"], "running");
    assert_eq!(report["generation"], generation);
    assert_eq!(report["owner_run_id"], "run-1");
    assert_eq!(report["attempt_id"], attempt);
    assert_eq!(report["disk_id"], disk);
    assert_file_bytes(relay.state.join("test/instance.json"), marker_bytes);
    assert!(!relay.state.join("vmicro.log").exists());
}

/// The subsequent resume's pending claim bytes (claim id `dddd…`, binding
/// attempt `eeee…`). Fixture helper outside a #[test] body (clippy's test
/// exemption does not apply).
#[allow(clippy::unwrap_used)]
#[cfg(target_os = "macos")]
fn pending_claim_bytes(generation: &str, attempt: &str, disk: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": 2, "claim_id": "dddddddddddddddddddddddddddddddd",
        "binding": {"name":"test", "generation":generation, "owner_run_id":"run-1",
                    "attempt_id":attempt, "disk_id":disk},
        "created_unix": 1
    }))
    .unwrap()
}

/// Run `vmicro status --read-only` and assert the `process_unknown`
/// report that still names the pending claim attempt. Fixture assertion
/// helper outside a #[test] body.
#[cfg(target_os = "macos")]
fn assert_process_unknown_with_pending_claim(relay: &Relay, attempt: &str) {
    let status = run(relay, &["status", "--name", "test", "--read-only"]);
    assert_eq!(status.status.code(), Some(0));
    let report = json_stdout(&status);
    assert_eq!(report["state"], "process_unknown");
    assert_eq!(report["pending_spawn"]["attempt_id"], attempt);
}

/// Run `vmicro status --read-only` and assert the `process_unknown`
/// report that still carries the pending claim. Fixture assertion helper outside
/// a #[test] body.
#[cfg(target_os = "macos")]
fn assert_pending_spawn_report(
    relay: &Relay,
    owner: &str,
    generation: &str,
    attempt: &str,
    disk: &str,
) {
    let status = run(relay, &["status", "--name", "test", "--read-only"]);
    assert_eq!(status.status.code(), Some(0));
    let report = json_stdout(&status);
    assert_eq!(report["state"], "process_unknown");
    assert!(report["pid"].is_null());
    for key in ["owner_run_id", "generation", "attempt_id", "disk_id"] {
        assert!(report.get(key).is_none(), "{report}");
    }
    assert_eq!(
        report["pending_spawn"],
        json!({"schema_version":1, "name":"test", "owner_run_id":owner,
               "generation":generation, "attempt_id":attempt, "disk_id":disk})
    );
}

#[test]
fn exec_status_stop_and_deadline_contract() {
    let relay = Relay::start();
    relay.make_standalone("test");
    assert_running_v2_status(&relay);
    assert_exec_exit(
        &relay,
        &[
            "exec",
            "--name",
            "test",
            "--",
            &bin("sh"),
            "-c",
            "printf hello; printf err >&2; exit 23",
        ],
        23,
        b"hello",
        b"err",
    );

    let timeout = run(
        &relay,
        &[
            "exec",
            "--name",
            "test",
            "--timeout-ms",
            "100",
            "--",
            &bin("sleep"),
            "2",
        ],
    );
    assert_eq!(timeout.status.code(), Some(128));

    let stop = run_status(&relay, &["stop", "--name", "test"]);
    assert_eq!(stop.code(), Some(0));
    let missing_status = run(&relay, &["status", "--name", "test"]);
    assert_eq!(missing_status.status.code(), Some(129));
    let status = json_stdout(&missing_status);
    assert_eq!(status["schema_version"], 2);
    assert_eq!(status["state"], "absent");
    assert_eq!(
        run_status(&relay, &["stop", "--name", "test"]).code(),
        Some(0)
    );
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

    let refused = run(
        &relay,
        &["stop", "--name", "test", "--generation", "cccc2222dddd"],
    );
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
    let status = run(&relay, &["status", "--name", "test"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["generation"], "aaaa1111bbbb");

    // The owner's binding tears the instance down and removes the record.
    let owned = run_status(
        &relay,
        &["stop", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
    assert_eq!(owned.code(), Some(0));
    assert!(!record.exists(), "the owned stop removes the record");
    assert!(!socket.exists(), "the owned stop removes the socket");
}

#[test]
fn stop_with_matching_generation_removes_socket_and_record() {
    let relay = Relay::start();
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
    let stopped = run_status(
        &relay,
        &["stop", "--name", "test", "--generation", generation],
    );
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
    let result = run(&relay, &["stop", "--name", "test"]);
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
    let result = run(&relay, &["stop", "--name", "test"]);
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
    let result = run(
        &relay,
        &[
            "stop",
            "--name",
            "test",
            "--generation",
            "aaaa1111bbbb",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--owner",
            "run-1",
        ],
    );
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
fn stop_flush_exact(
    relay: &Relay,
    name: &str,
    generation: &str,
    attempt: &str,
    owner: &str,
) -> std::process::Output {
    run(
        relay,
        &[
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
        ],
    )
}

/// The attempt-bound stop with `--flush-guest` and no generation. Fixture
/// helper outside a #[test] body.
fn stop_flush_attempt(
    relay: &Relay,
    name: &str,
    attempt: &str,
    owner: &str,
) -> std::process::Output {
    run(
        relay,
        &[
            "stop",
            "--name",
            name,
            "--attempt",
            attempt,
            "--owner",
            owner,
            "--flush-guest",
        ],
    )
}

#[cfg(target_os = "macos")]
#[test]
fn legacy_flush_shim_never_authorizes_managed_shutdown() {
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let owner = "run-1";
    let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    for mode in ["confirmed", "failed"] {
        let mut relay = Relay::start_configured(Some(mode));
        relay.publish_committed_claim("test", Some(disk));
        std::fs::remove_file(attempt_terminal(&relay, "test", attempt)).unwrap();
        let marker = relay.state.join("test/instance.json");
        let before = std::fs::read(&marker).unwrap();
        let output = stop_flush_exact(&relay, "test", generation, attempt, owner);
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("peer does not advertise shutdown v1"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_file_bytes(&marker, &before);
        assert!(relay.child.try_wait().unwrap().is_none());
        assert!(!receipt_path(&relay, "test", attempt).exists());
        assert!(!relay.state.join("vz-stop/test").exists());
    }
    let skipped = Relay::start();
    skipped.make_standalone("test");
    let output = run(
        &skipped,
        &["stop", "--name", "test", "--generation", generation],
    );
    expect_success(&output);
    let receipt = read_json(skipped.state.join("receipts/test.json"));
    assert_eq!(receipt["flush"], "skipped");
}

#[cfg(target_os = "macos")]
#[test]
fn checked_guest_refusal_holds_marker_control_scope_and_intent() {
    let mut relay = Relay::start_configured(Some("d4-failed"));
    let attempt = "0123456789abcdef0123456789abcdef";
    relay.publish_committed_claim("test", Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    std::fs::remove_file(attempt_terminal(&relay, "test", attempt)).unwrap();
    let marker = relay.state.join("test/instance.json");
    let original = std::fs::read(&marker).unwrap();
    let refused = stop_flush_exact(&relay, "test", "aaaa1111bbbb", attempt, "run-1");
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("guest refused the shutdown request")
    );
    assert_file_bytes(&marker, &original);
    assert!(relay.child.try_wait().unwrap().is_none());
    assert!(relay.state.join("test/ctl/stop").exists());
    assert!(
        relay
            .state
            .join(format!("vz-stop/test/{attempt}.intent.json"))
            .is_file()
    );
    assert!(
        !relay
            .state
            .join(format!("vz-stop/test/{attempt}.flush.json"))
            .exists()
    );
    assert!(!receipt_path(&relay, "test", attempt).exists());
    assert_file_bytes(relay.state.join("checked-wire.trace"), b"q\nARM\nQ\n");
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
    let result = run(
        &relay,
        &["stop", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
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
    let result = run(
        &relay,
        &["stop", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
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
    let result = run(
        &relay,
        &["stop", "--name", "test", "--generation", "expected"],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(reservation.exists());
}

#[cfg(target_os = "macos")]
#[allow(clippy::unwrap_used)] // synthetic fixture must preserve its known disk
fn assert_unqualified_purge_preserved(
    relay: &Relay,
    directory: &std::path::Path,
    result: &std::process::Output,
) {
    assert_ne!(result.status.code(), Some(0));
    assert!(directory.join("instance.json").is_file());
    assert_eq!(
        std::fs::read(directory.join("overlay.img")).unwrap(),
        b"overlay"
    );
    assert!(!relay.state.join("locks/test.purge-pending").exists());
}
#[cfg(not(target_os = "macos"))]
#[allow(clippy::unwrap_used)] // fixture receipt must be readable
fn assert_fixture_purge_completed(
    relay: &Relay,
    dir: &std::path::Path,
    result: &std::process::Output,
    generation: &str,
) {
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
fn purge_removes_only_allowlisted_instance_artifacts_after_confirmed_stop() {
    use std::os::unix::fs::PermissionsExt as _;
    let relay = Relay::start();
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
    let result = run(
        &relay,
        &[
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
        ],
    );
    #[cfg(target_os = "macos")]
    assert_unqualified_purge_preserved(&relay, &dir, &result);
    #[cfg(not(target_os = "macos"))]
    assert_fixture_purge_completed(&relay, &dir, &result, generation);
}

#[cfg(not(target_os = "macos"))]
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

    let result = run(
        &relay,
        &[
            "purge",
            "--name",
            "test",
            "--generation",
            generation,
            "--attempt",
            "0123456789abcdef0123456789abcdef",
        ],
    );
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
    let result = run(
        &relay,
        &["purge", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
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
    let result = run(
        &relay,
        &["purge", "--name", "test", "--generation", generation],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(record.exists() && overlay.exists());
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "receipt mismatch must not signal"
    );
}

#[cfg(not(target_os = "macos"))]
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
        let result = run(&relay, &args);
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

/// Stage the corrupt-proof fixture: a committed claim record, a valid or
/// corrupted disk proof, a matching receipt (corrupted for the "receipt"
/// case), and the protected overlay. Returns the protected bytes. Fixture
/// helper outside a #[test] body (clippy's test exemption does not apply):
/// setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
#[cfg(not(target_os = "macos"))]
fn corrupt_proof_fixture(relay: &Relay, corrupt_disk_proof: bool) -> Vec<(String, Vec<u8>)> {
    edit_instance_record(relay, |value| {
        value["generation"] = json!("aaaa1111bbbb");
        value["attempt_id"] = json!("0123456789abcdef0123456789abcdef");
        value["owner_run_id"] = json!("run-1");
        value["disk_id"] = json!("0123456789abcdef0123456789abcdef");
    });
    std::fs::write(
        relay.state.join("test/disk.json"),
        if corrupt_disk_proof {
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
    if !corrupt_disk_proof {
        std::fs::write(&receipt, b"{bad").unwrap();
    }
    let names = [
        "test/instance.json",
        "test/disk.json",
        "test/overlay.img",
        "receipts/test.json",
    ];
    protected_bytes(relay, &names)
}

#[cfg(not(target_os = "macos"))]
#[test]
fn corrupt_receipt_and_disk_proofs_refuse_without_mutating_files() {
    for corrupt in ["receipt", "disk"] {
        let mut relay = Relay::start();
        let before = corrupt_proof_fixture(&relay, corrupt == "disk");
        let names = [
            "test/instance.json",
            "test/disk.json",
            "test/overlay.img",
            "receipts/test.json",
        ];
        let output = run(
            &relay,
            &[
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
            ],
        );
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        if corrupt == "receipt" {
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
    let refused = run(
        &relay,
        &["stop", "--name", "test", "--generation", "cccc2222dddd"],
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(reservation.exists());
    assert_eq!(std::fs::read(&receipt).unwrap(), original);
    let accepted = run(
        &relay,
        &["stop", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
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
    let result = run(
        &relay,
        &["purge", "--name", "test", "--generation", "aaaa1111bbbb"],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(dir.exists() && overlay.exists());
    assert!(reservation.exists());
    assert_eq!(std::fs::read(&overlay).unwrap(), before);
}

#[cfg(not(target_os = "macos"))]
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
    let output = run(
        &relay,
        &[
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
        ],
    );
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

#[cfg(target_os = "macos")]
#[test]
fn managed_finished_stop_without_checked_ack_does_not_write_receipt() {
    let mut relay = Relay::start();
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let record = relay.state.join("test/instance.json");
    let disk_id = "0123456789abcdef0123456789abcdef";
    relay.publish_committed_claim("test", Some(disk_id));
    let before = std::fs::read(&record).unwrap();
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    let noflush = stop_exact(&relay, "test", generation, attempt, "run-1");
    assert_eq!(noflush.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&noflush.stderr)
            .contains("requires authenticated guest quiescence")
    );
    let flush = stop_flush_exact(&relay, "test", generation, attempt, "run-1");
    assert_eq!(flush.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&flush.stderr)
            .contains("helper was already gone before requested flush")
    );
    assert_file_bytes(&record, &before);
    assert!(!receipt_path(&relay, "test", attempt).exists());
}

#[cfg(target_os = "macos")]
#[test]
fn checked_stop_checkpoint_refusal_preserves_metadata_and_requires_reconciliation() {
    let relay = Relay::start_configured(Some("d4-confirmed"));
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    relay.publish_committed_claim("test", Some(disk));
    std::fs::remove_file(attempt_terminal(&relay, "test", attempt)).unwrap();
    let reservation = relay.state.join("reservations/test.json");
    let marker = relay.state.join("test/instance.json");
    let socket = relay.state.join("test/relay.sock");
    let overlay = relay.state.join("test/overlay.img");
    std::fs::write(&overlay, b"fixture disk").unwrap();
    let marker_before = std::fs::read(&marker).unwrap();
    let scope = relay.state.join("receipts/test");
    let reference = scope.join("resume.json");
    std::fs::create_dir_all(&reference).unwrap();
    for dir in [scope.parent().unwrap(), &scope, &reference] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let refused = stop_flush_exact(&relay, "test", generation, attempt, "run-1");
    assert_eq!(refused.status.code(), Some(1));
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert!(
        diagnostic.contains("stop checkpoint not committed"),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("no runner cleanup"), "{diagnostic}");
    assert_file_bytes(&marker, &marker_before);
    assert!(!reservation.exists());
    assert!(reference.is_dir());
    assert!(socket.exists());
    assert_file_bytes(&overlay, b"fixture disk");
    assert!(!relay.state.join("test/ctl").exists());
    assert_file_bytes(relay.state.join("checked-wire.trace"), b"q\nARM\nQ\n");

    std::fs::remove_dir(&reference).unwrap();
    let retried = stop_flush_exact(&relay, "test", generation, attempt, "run-1");
    assert_eq!(retried.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&retried.stderr).contains("shutdown intent exists"));
    assert_file_bytes(&marker, &marker_before);
    assert!(socket.exists());
    assert_file_bytes(&overlay, b"fixture disk");
    assert!(!receipt_path(&relay, "test", attempt).exists());
    assert_file_bytes(relay.state.join("checked-wire.trace"), b"q\nARM\nQ\n");
}

/// Independently digest the exact fixture bytes through the existing
/// Python test dependency rather than calling the writer's hash function.
#[allow(clippy::unwrap_used)]
fn checked_fixture_sha256(path: &std::path::Path) -> String {
    let output = Command::new("python3")
        .args([
            "-c",
            "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Host CLI proof fixture, not a native guest poweroff claim.
#[allow(clippy::unwrap_used)]
#[cfg(target_os = "macos")]
fn checked_wire_stop_receipt(
    relay: &Relay,
    generation: &str,
    attempt: &str,
    disk: &str,
) -> (PathBuf, Vec<u8>) {
    use std::os::unix::fs::MetadataExt as _;
    let identity = |path| {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        json!({"device":metadata.dev(),"inode":metadata.ino()})
    };
    let ctl = relay.state.join("test/ctl");
    let scope =
        json!({"instance":identity(relay.state.join("test")),"control":identity(ctl.clone())});
    let terminal = attempt_terminal(relay, "test", attempt);
    std::fs::remove_file(&terminal).unwrap();
    expect_success(&stop_flush_exact(
        relay, "test", generation, attempt, "run-1",
    ));
    assert!(!ctl.exists());
    assert_file_bytes(relay.state.join("checked-wire.trace"), b"q\nARM\nQ\n");
    let exact_receipt = receipt_path(relay, "test", attempt);
    let receipt = read_json(&exact_receipt);
    assert_eq!(receipt["disk_id"], disk);
    assert_eq!(receipt["attempt_id"], attempt);
    assert_eq!(receipt["flush"], "confirmed");
    let proof = &receipt["vz_retirement_proof"];
    assert_eq!(proof["terminal_sha256"], checked_fixture_sha256(&terminal));
    let intent = relay
        .state
        .join(format!("vz-stop/test/{attempt}.intent.json"));
    let flush = relay
        .state
        .join(format!("vz-stop/test/{attempt}.flush.json"));
    assert_eq!(proof["stop_intent_sha256"], checked_fixture_sha256(&intent));
    assert_eq!(
        proof["flush_witness_sha256"],
        checked_fixture_sha256(&flush)
    );
    let intent = read_json(intent);
    let flush = read_json(flush);
    assert_eq!(intent["control_scope"], scope);
    assert_eq!(flush["control_scope"], scope);
    assert_eq!(
        intent["guest_shutdown_request_id"],
        flush["guest_shutdown_request_id"]
    );
    let bytes = std::fs::read(&exact_receipt).unwrap();
    (exact_receipt, bytes)
}

#[cfg(target_os = "macos")]
#[test]
fn observed_vz_binding_survives_checked_wire_stop_as_an_exact_receipt() {
    let relay = Relay::start_configured(Some("d4-confirmed"));
    let generation = "aaaa1111bbbb";
    let attempt = "0123456789abcdef0123456789abcdef";
    let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let marker = relay.state.join("test/instance.json");
    let (marker_bytes, disk_bytes, handoff) =
        observed_binding_fixture(&relay, "cccccccccccccccccccccccccccccccc", disk);
    let reservation = relay.state.join("reservations/test.json");

    assert_process_unknown_with_pending_claim(&relay, attempt);
    assert_file_bytes(&reservation, &handoff);
    assert_file_bytes(&marker, &marker_bytes);
    std::fs::remove_file(&reservation).unwrap();
    assert_running_report(&relay, generation, attempt, disk, &marker_bytes);

    let (exact_receipt, receipt_bytes) =
        checked_wire_stop_receipt(&relay, generation, attempt, disk);
    assert!(!marker.exists());
    assert_file_bytes(relay.state.join("test/disk.json"), &disk_bytes);
    assert!(
        stop_exact(&relay, "test", generation, attempt, "run-1")
            .status
            .success()
    );
    assert_file_bytes(&exact_receipt, &receipt_bytes);

    // A subsequent resume can reserve the name before it has a live marker.
    // Even the old exact acknowledgement cannot clear that distinct claim.
    let pending = pending_claim_bytes(generation, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", disk);
    std::fs::write(&reservation, &pending).unwrap();
    assert_pending_spawn_report(
        &relay,
        "run-1",
        generation,
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        disk,
    );
    assert_eq!(
        stop_exact(&relay, "test", generation, attempt, "run-1")
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run(&relay, &["stop", "--name", "test"]).status.code(),
        Some(1)
    );
    assert_file_bytes(&reservation, &pending);
    assert_file_bytes(&exact_receipt, &receipt_bytes);
    let legacy =
        serde_json::to_vec(&json!({"name":"test","generation":generation,"created_unix":1}))
            .unwrap();
    std::fs::write(&reservation, &legacy).unwrap();
    let report = read_only_status(&relay);
    assert_eq!(report["state"], "process_unknown");
    assert!(report.get("pending_spawn").is_none());
    assert_file_bytes(&reservation, &legacy);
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
    relay.child.kill().unwrap();
    let _ = relay.child.wait();
    let result = run(
        &relay,
        &["stop", "--name", "test", "--generation", generation],
    );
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
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let state_dir = relay.state.join("create-repeat");
    let spec = json!({"intent":"create","name":"create-repeat","image":bundle,"overlay":state_dir.join("overlay.img"),"generation":"aaaa1111bbbb","attempt_id":"0123456789abcdef0123456789abcdef","owner_run_id":"run-1","cpu":2,"memory_mb":1024,"vsock_socket":state_dir.join("rpc.sock")});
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

/// A minimal fake image bundle under `root`. Fixture helper outside a
/// #[test] body (clippy's test exemption does not apply): setup failures
/// must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn image_bundle(root: &std::path::Path) -> PathBuf {
    let bundle = root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    bundle
}

/// Assert the CLI run exited 0, printing stderr as the failure context.
/// Fixture assertion helper outside a #[test] body.
fn expect_success(output: &std::process::Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Assert a resume spawn succeeded and the runtime received exactly the
/// expected disk binding. Fixture assertion helper outside a #[test] body.
#[allow(clippy::unwrap_used)]
fn assert_resume_served_expected_spec(
    relay: &Relay,
    output: &std::process::Output,
    disk_id: &str,
    generation: &str,
    owner: &str,
) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let runtime_spec = read_json(relay.state.join("last-helper-spec.json"));
    assert_eq!(runtime_spec["intent"], "resume");
    assert_eq!(runtime_spec["expected_disk_id"], disk_id);
    assert_eq!(runtime_spec["generation"], generation);
    assert_eq!(runtime_spec["owner_run_id"], owner);
    assert_eq!(
        runtime_spec["resume_from_attempt_id"],
        "0123456789abcdef0123456789abcdef"
    );
}

#[allow(clippy::unwrap_used)]
fn resume_fixture_lock_identity(path: &std::path::Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o777, 0o600);
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
#[test]
fn resume_preserves_two_seeded_exact_history_records_and_the_same_disk() {
    let relay = Relay::start();
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) =
        create_then_seed_stopped_disk(&relay, &helper, &bundle);
    let lifecycle = relay.state.join("locks").join(format!("{name}.lifecycle"));
    let lock_before = resume_fixture_lock_identity(&lifecycle);
    let first_attempt = "0123456789abcdef0123456789abcdef";
    let second_attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let first_receipt = receipt_path(&relay, name, first_attempt);
    let second_receipt = receipt_path(&relay, name, second_attempt);
    let first_terminal = attempt_terminal(&relay, name, first_attempt);
    let second_terminal = attempt_terminal(&relay, name, second_attempt);
    let first_bytes = std::fs::read(&first_receipt).unwrap();
    let first_terminal_bytes = std::fs::read(&first_terminal).unwrap();
    let disk_path = relay.state.join(name).join("disk.json");
    let disk_before = std::fs::read(&disk_path).unwrap();
    let receipt = read_json(&first_receipt);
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
    assert_resume_served_expected_spec(&relay, &spawned, disk_id, generation, owner);
    assert_eq!(lock_before, resume_fixture_lock_identity(&lifecycle));
    assert!(!second_receipt.exists());
    seed_linked_stopped_fixture(&relay, name, generation, second_attempt, owner);
    let second_terminal_bytes = std::fs::read(&second_terminal).unwrap();
    for attempt in [second_attempt, second_attempt, first_attempt] {
        expect_success(&stop_exact(&relay, name, generation, attempt, owner));
    }
    let second = read_json(&second_receipt);
    assert_eq!(second["attempt_id"], second_attempt);
    assert_eq!(second["disk_id"], disk_id);
    assert_eq!(second["flush"], "confirmed");
    assert_file_bytes(&first_receipt, &first_bytes);
    assert_file_bytes(&first_terminal, &first_terminal_bytes);
    assert_file_bytes(&second_terminal, &second_terminal_bytes);
    assert_file_bytes(&disk_path, &disk_before);
    let pointer = read_json(resume_pointer(&relay, name));
    assert_eq!(pointer["attempt_id"], second_attempt);
    let old_purge = purge_exact(&relay, name, generation, first_attempt, owner, disk_id);
    assert_eq!(old_purge.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&old_purge.stderr)
            .contains("latest stop reference no longer names"),
        "{}",
        String::from_utf8_lossy(&old_purge.stderr)
    );
    assert_file_bytes(&disk_path, &disk_before);
    assert_file_bytes(&first_receipt, &first_bytes);
    assert!(second_receipt.exists());
}

#[cfg(target_os = "macos")]
#[allow(clippy::unwrap_used)] // fixture setup must fail loudly
fn write_legacy_purge_fixture(relay: &Relay, leaf: &str, data: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = relay.state.join(leaf);
    std::fs::write(&path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(target_os = "macos")]
#[allow(clippy::unwrap_used)] // exact synthetic disk remains the expected bytes
fn assert_legacy_purge_refusals(relay: &Relay, tuple: (&str, &str, &str, &str, &str)) {
    let (name, owner, generation, attempt, disk) = tuple;
    for omitted in [
        None,
        Some("--owner"),
        Some("--attempt"),
        Some("--disk-id"),
        Some("all"),
    ] {
        let mut args = vec![
            "purge",
            "--name",
            name,
            "--generation",
            generation,
            "--flush-guest",
        ];
        for (flag, value) in [
            ("--owner", owner),
            ("--attempt", attempt),
            ("--disk-id", disk),
        ] {
            if omitted != Some(flag) && omitted != Some("all") {
                args.extend([flag, value]);
            }
        }
        let result = run(relay, &args);
        assert_ne!(result.status.code(), Some(0));
        assert_eq!(result.stdout, [] as [u8; 0]);
        assert_eq!(
            std::fs::read(relay.state.join("resume-vm/overlay.img")).unwrap(),
            b"retained old disk"
        );
        assert!(!relay.state.join("locks/resume-vm.purge-pending").exists());
        assert!(
            !relay
                .state
                .join("receipts/resume-vm/purge.aaaa1111bbbb.completed.json")
                .exists()
        );
    }
}

/// A legacy fixture cannot manufacture the new linked managed stop receipt.
#[cfg(target_os = "macos")]
#[test]
fn legacy_managed_receipt_cannot_retire_or_recreate_a_disk() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let relay = Relay::start();
    let name = "resume-vm";
    let owner = "run-owner";
    let generation = "aaaa1111bbbb";
    let attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let disk = "0123456789abcdef0123456789abcdef";
    for path in [name, "receipts", "receipts/resume-vm", "locks"] {
        let dir = relay.state.join(path);
        if !dir.exists() {
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_legacy_purge_fixture(&relay, "locks/resume-vm.lifecycle", b"");
    write_legacy_purge_fixture(&relay, "resume-vm/overlay.img", b"retained old disk");
    write_legacy_purge_fixture(
        &relay,
        "resume-vm/disk.json",
        &serde_json::to_vec(&json!({"disk_id":disk})).unwrap(),
    );
    write_legacy_purge_fixture(
        &relay,
        "receipts/resume-vm/resume.json",
        &serde_json::to_vec(&json!({"attempt_id":attempt})).unwrap(),
    );
    write_legacy_purge_fixture(&relay, &format!("receipts/resume-vm/{attempt}.json"),&serde_json::to_vec(&json!({
        "schema":1,"name":name,"owner_run_id":owner,"generation":generation,"attempt_id":attempt,
        "disk_id":disk,"stopped_unix":1,"flush":"confirmed","vz_retirement_proof":{
            "schema":1,"spawn_claim_id":"33333333333333333333333333333333","helper_pid":4312,
            "helper_proc_start":20,"terminal_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    })).unwrap());
    assert_legacy_purge_refusals(&relay, (name, owner, generation, attempt, disk));
}

#[cfg(target_os = "macos")]
#[test]
fn managed_resume_refuses_unlinked_mismatched_or_retained_control_before_dispatch() {
    let relay = Relay::start();
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) =
        create_then_seed_stopped_disk(&relay, &helper, &bundle);
    let prior = "0123456789abcdef0123456789abcdef";
    let next = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let slot = relay.state.join(name);
    let receipt = receipt_path(&relay, name, prior);
    let original = std::fs::read(&receipt).unwrap();
    let disk = slot.join("disk.json");
    let disk_before = std::fs::read(&disk).unwrap();
    let spec = json!({"intent":"resume","name":name,"image":bundle,"overlay":slot.join("overlay.img"),
        "disk_id":disk_id,"generation":generation,"owner_run_id":owner,"attempt_id":next,
        "cpu":2,"memory_mb":1024,"vsock_socket":slot.join("rpc.sock")});
    let helper_log = relay.state.join("last-helper-spec.json");
    std::fs::remove_file(&helper_log).unwrap();
    let refuse = || {
        let output = spawn_with_fake_helper(&relay, &helper, &spec);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("managed VZ Resume proof refused")
        );
        assert!(!helper_log.exists());
        assert_file_bytes(&disk, &disk_before);
    };
    for change in ["unlinked", "skipped", "wrong-digest"] {
        let mut altered: serde_json::Value = serde_json::from_slice(&original).unwrap();
        match change {
            "unlinked" => {
                altered
                    .as_object_mut()
                    .unwrap()
                    .remove("vz_retirement_proof");
            }
            "skipped" => altered["flush"] = json!("skipped"),
            _ => altered["vz_retirement_proof"]["flush_witness_sha256"] = json!("0".repeat(64)),
        }
        std::fs::write(&receipt, serde_json::to_vec(&altered).unwrap()).unwrap();
        refuse();
    }
    std::fs::write(&receipt, &original).unwrap();
    std::fs::create_dir(slot.join("ctl")).unwrap();
    refuse();
    assert!(slot.join("ctl").is_dir());
    std::fs::remove_dir(slot.join("ctl")).unwrap();
    let stale = relay
        .state
        .join(format!("vz-stop/{name}/{next}.intent.json"));
    std::fs::write(&stale, b"stale evidence").unwrap();
    refuse();
    assert_file_bytes(stale, b"stale evidence");
    assert_file_bytes(receipt, &original);
}

#[cfg(unix)]
#[test]
fn resume_after_stop_without_receipt_refuses_and_preserves_disk() {
    let relay = Relay::start();
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) =
        create_then_seed_stopped_disk(&relay, &helper, &bundle);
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
            .contains("resume ownership proof missing or mismatched"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(disk_path).unwrap(), disk_bytes);
    assert!(!relay.state.join("last-helper-spec.json").exists());
}

#[cfg(unix)]
#[test]
fn resume_after_stop_with_wrong_disk_id_still_refuses() {
    let relay = Relay::start();
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, _) = create_then_seed_stopped_disk(&relay, &helper, &bundle);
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
            .contains("resume ownership proof missing or mismatched"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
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
    let bundle = image_bundle(&relay.root);
    let helper = ownership_fake_helper(&relay.root);
    let (name, generation, owner, disk_id) =
        create_then_seed_stopped_disk(&relay, &helper, &bundle);
    let slot = relay.state.join(name);
    let disk_before = std::fs::read(slot.join("disk.json")).unwrap();
    let spec = json!({
        "intent":"resume", "name":name, "image":bundle,
        "overlay":slot.join("overlay.img"), "disk_id":disk_id, "generation":generation,
        "owner_run_id":owner, "attempt_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "cpu":2, "memory_mb":1024, "vsock_socket":slot.join("rpc.sock")
    });
    let helper_log = relay.state.join("last-helper-spec.json");
    std::fs::remove_file(&helper_log).unwrap();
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
    let refused = stop_flush_attempt(&relay, "test", "0123456789abcdef0123456789abcdef", "run-1");
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("flush_not_confirmed"));
    std::fs::write(&path, serde_json::to_vec(&receipt("confirmed")).unwrap()).unwrap();
    let flush_replay =
        || stop_flush_attempt(&relay, "test", "0123456789abcdef0123456789abcdef", "run-1");
    let guarded = flush_replay();
    assert_eq!(guarded.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&guarded.stderr).contains("reservation retained"));
    assert!(
        reservation.exists(),
        "generation-only reservation is not proof of the exact attempt"
    );
    // Separate fixture state: no outstanding reservation, same exact receipt.
    std::fs::remove_file(&reservation).unwrap();
    assert_eq!(flush_replay().status.code(), Some(0));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        serde_json::to_vec(&receipt("confirmed")).unwrap()
    );
    assert!(
        !relay.state.join("last-helper-spec.json").exists(),
        "absent-instance receipt acknowledgement must not dispatch a provider call"
    );
    let foreign = run(
        &relay,
        &[
            "stop",
            "--name",
            "test",
            "--attempt",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--owner",
            "run-1",
        ],
    );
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
        let result = run(&Relay::start(), &["status", "--name", name]);
        assert_eq!(result.status.code(), Some(2), "reserved name {name}");
    }
}

#[test]
fn capabilities_forwards_helper_identity_disk_and_intent_fields() {
    use std::os::unix::fs::PermissionsExt;
    let relay = Relay::start();
    let helper = relay.root.join("fake-helper.sh");
    let run_capabilities = |payload: &str| {
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{}'\n",
                payload.replace('\'', "'\\''")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        relay
            .vmicro()
            .env("VMICRO_VZ_HELPER", &helper)
            .arg("capabilities")
            .output()
            .unwrap()
    };
    let current = run_capabilities(
        r#"{"schema_version":1,"owner_generation":true,"process_identity":true,"disk_id":true,"intent":true}"#,
    );
    assert!(current.status.success());
    let current: serde_json::Value = serde_json::from_slice(&current.stdout).unwrap();
    assert_eq!(current["helpers"]["process_identity"], true);
    assert_eq!(current["helpers"]["disk_id"], true);
    assert_eq!(current["helpers"]["intent"], true);
    assert_eq!(current["schema_version"], 1);
    assert!(current.get("delegated_spawn").is_some());
    assert!(current.get("project_flush").is_some());

    let legacy = run_capabilities(r#"{"schema_version":1,"owner_generation":true}"#);
    assert!(legacy.status.success());
    let legacy: serde_json::Value = serde_json::from_slice(&legacy.stdout).unwrap();
    assert_eq!(legacy["helpers"]["process_identity"], false);
    assert_eq!(legacy["helpers"]["disk_id"], false);
    assert_eq!(legacy["helpers"]["intent"], false);
}

#[test]
// Deliberate fixture-failure guard: the panic fires only when the fake
// helper never becomes ready, so the test cannot proceed.
#[allow(clippy::panic)]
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
        .args(["-c", SELF_CLEANING_HELPER_PY])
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
    let waiter = wait_helper_exit_gracefully(helper);
    let result = run(
        &relay,
        &["stop", "--name", "self-cleanup", "--generation", "1234abcd"],
    );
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

/// The already-cleaned-record helper: SIGTERM publishes the terminal event,
/// unlinks its record, and exits 0; the `ready` file marks it as serving.
const SELF_CLEANING_HELPER_PY: &str = r#"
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
"#;

/// Give the fake helper a grace period to finish gracefully, killing it at
/// the deadline. Returns whether it exited successfully. Fixture helper
/// outside a #[test] body (clippy's test exemption does not apply): a
/// failed poll must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn wait_helper_exit_gracefully(mut helper: std::process::Child) -> std::thread::JoinHandle<bool> {
    std::thread::spawn(move || {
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
    })
}

#[test]
fn exec_unknown_name_is_129() {
    let relay = Relay::start();
    assert_eq!(
        run_status(&relay, &["exec", "--name", "missing", "--", &bin("true")]).code(),
        Some(129)
    );
}

/// Point the record at a dead socket, run the refusal argv, and assert the
/// 126 binding refusal fired before transport setup without mutating the
/// record or socket. Fixture helper outside a #[test] body (clippy's test
/// exemption does not apply): setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn assert_exec_binding_refusals(
    relay: &Relay,
    owner: &str,
    attempt: &str,
    socket: &std::path::Path,
    socket_before_len: u64,
) {
    // Build each full argument set from scratch: clap 4 rejects repeated
    // flags; last-wins does not apply.
    let refusals = [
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
    ];
    let record_path = relay.state.join("test/instance.json");
    for (args, reason) in &refusals {
        let before = std::fs::read(&record_path).unwrap();
        // Point the record at a dead socket for the refusal cases. A 126
        // binding refusal proves validation completed before transport setup;
        // a dial attempt would instead fail with exec's 127 transport code.
        edit_instance_record(relay, |record| {
            record["socket_path"] = json!(relay.state.join("test/no-such.sock"));
        });
        // Build each full argument set from scratch: clap 4 rejects repeated flags; last-wins does not apply.
        let refused = run(relay, args);
        assert_eq!(refused.status.code(), Some(126));
        assert!(String::from_utf8_lossy(&refused.stderr).contains(reason));
        std::fs::write(&record_path, &before).unwrap();
        assert_file_bytes(&record_path, &before);
        assert_eq!(std::fs::metadata(socket).unwrap().len(), socket_before_len);
    }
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

    assert_exec_exit(
        &relay,
        &[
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
        ],
        0,
        b"bound\n",
        b"",
    );

    assert_exec_binding_refusals(&relay, owner, attempt, &socket, socket_before.len());

    assert_file_bytes(&record_path, &record_before);
    assert_exec_exit(
        &relay,
        &["exec", "--name", "test", "--", "/bin/echo", "legacy"],
        0,
        b"legacy\n",
        b"",
    );
}

#[test]
fn bound_exec_result_frame_refuses_exec2_only_relay() {
    let relay = Relay::start();
    let output = run(
        &relay,
        &[
            "exec",
            "--name",
            "test",
            "--owner",
            "run-1",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--result-frame",
            "--",
            "/bin/sh",
            "-c",
            r"printf '\377\000'; printf '\200' >&2; exit 200",
        ],
    );
    assert_eq!(output.status.code(), Some(131), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("no command was dispatched"));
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
    let output = run(&relay, &["exec", "--name", "test", "--", "/bin/true"]);
    assert_eq!(output.status.code(), Some(127));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("negotiation failed"), "{stderr}");
    assert!(
        stderr.contains("No such file") || stderr.contains("not found"),
        "{stderr}"
    );
}

#[test]
fn exec_v1_peer_falls_back_to_v1_exec() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let relay = Relay::start();
    let socket = relay.state.join("test/v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        for reply in [vec![b'P'], {
            let mut response = vec![b'E'];
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            response
        }] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).unwrap();
            let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut request).unwrap();
            let _ = request;
            stream
                .write_all(&u32::try_from(reply.len()).unwrap().to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let output = run(&relay, &["exec", "--name", "test", "--", "/bin/true"]);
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
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let relay = Relay::start();
    let socket = relay.state.join("test/status-v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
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
    let output = run(&relay, &["status", "--name", "test"]);
    server.join().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "running");
    assert_eq!(status["agent"]["peer"], "v1");
    assert_eq!(status["agent"]["exec2"], false);
    assert_eq!(status["agent"]["flush"], false);
}

#[test]
fn status_reports_advertised_flush_root_capability() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let relay = Relay::start();
    let socket = relay.state.join("test/status-flush.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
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
    let output = run(&relay, &["status", "--name", "test"]);
    server.join().unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "running");
    assert_eq!(status["agent"]["features"], "0x21");
    assert_eq!(status["agent"]["flush"], true);
    assert_eq!(status["agent"]["exec2"], false);
}

#[test]
fn exec2_stalled_exchange_uses_remaining_timeout_budget() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    let relay = Relay::start();
    let socket = relay.state.join("test/stalled.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        for reply in [vec![b'P', 0x09], Vec::new()] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).unwrap();
            let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut request).unwrap();
            if reply.is_empty() {
                std::thread::sleep(Duration::from_secs(2));
                break;
            }
            stream
                .write_all(&u32::try_from(reply.len()).unwrap().to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    let record = relay.state.join("test/instance.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    data["socket_path"] = json!(socket);
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let started = Instant::now();
    let output = run(
        &relay,
        &[
            "exec",
            "--name",
            "test",
            "--timeout-ms",
            "150",
            "--",
            "/bin/true",
        ],
    );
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
    let output = run(&relay, &["status", "--name", "test"]);
    assert!(output.status.success());
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "agent_unreachable");

    std::fs::write(&record, b"invalid json").unwrap();
    let output = run(&relay, &["status", "--name", "test"]);
    assert_eq!(output.status.code(), Some(2));
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["state"], "record_error");
}

#[test]
fn exec_version_arguments_after_delimiter_reach_guest_unchanged() {
    let relay = Relay::start();
    let output = run(
        &relay,
        &[
            "exec",
            "--name",
            "test",
            "--",
            &bin("printf"),
            "%s %s",
            "--version",
            "-V",
        ],
    );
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
        let output = run(&relay, &["stats", "--name", name]);
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            json!({
                "schema_version":1, "name":name, "source":"guest", "status":expected, "sample":null,
            })
        );
    }
    std::fs::write(relay.state.join("test/instance.json"), b"invalid").unwrap();
    let output = run(&relay, &["stats", "--name", "test"]);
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
        let output = run(
            &relay,
            &[
                "stats",
                "--name",
                "test",
                "--owner",
                "run-1",
                "--attempt",
                attempt,
            ],
        );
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
fn bound_stats(relay: &Relay, attempt: &str) -> std::process::Output {
    run(
        relay,
        &[
            "stats",
            "--name",
            "test",
            "--owner",
            "run-1",
            "--attempt",
            attempt,
        ],
    )
}

#[cfg(target_os = "macos")]
fn bound_exec(relay: &Relay, attempt: &str) -> std::process::Output {
    run(
        relay,
        &[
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
        ],
    )
}

#[cfg(target_os = "macos")]
#[test]
fn modern_bound_guest_operations_reuse_the_existing_lifecycle_lock() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let relay = Relay::start();
    let marker = relay.state.join("test/instance.json");
    edit_instance_record(&relay, |record| {
        record["spawn_claim_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    });
    let record = std::fs::read(&marker).unwrap();
    let attempt = "0123456789abcdef0123456789abcdef";
    let stats = || {
        let result = bound_stats(&relay, attempt);
        assert!(result.status.success());
        json_stdout(&result)
    };
    let exec = || bound_exec(&relay, attempt);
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
    assert_eq!(refused.stdout, b"");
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

/// The fixture STATS peer: negotiates v2, serves exactly one STATS exchange
/// with a 700 ms / 4096 B sample, and refuses any second connection by
/// closing the listener after the first accept. Fixture helper outside a
/// #[test] body (clippy's test exemption does not apply): a peer failure
/// must abort the test loudly.
#[allow(clippy::unwrap_used, clippy::panic)]
fn stats_fixture_peer(listener: std::os::unix::net::UnixListener) {
    use std::io::{Read as _, Write as _};

    fn reply(connection: &mut std::os::unix::net::UnixStream, request: &[u8], response: &[u8]) {
        let mut frame = vec![0; 4 + request.len()];
        connection.read_exact(&mut frame).unwrap();
        assert_eq!(
            &frame[..4],
            &u32::try_from(request.len()).unwrap().to_be_bytes()
        );
        assert_eq!(&frame[4..], request);
        connection
            .write_all(&u32::try_from(response.len()).unwrap().to_be_bytes())
            .unwrap();
        connection.write_all(response).unwrap();
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut connection = loop {
        match listener.accept() {
            Ok((connection, _)) => break connection,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("stats accept: {error}"),
        }
    };
    // No second connection can carry STATS after this one is accepted.
    drop(listener);
    connection.set_nonblocking(false).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    connection
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    reply(&mut connection, &[b'P', 2], &[b'P', 0x1d]);
    let mut sample = [0; 43];
    sample[..3].copy_from_slice(&[b'T', 1, 0b00011]);
    sample[3..11].copy_from_slice(&700_u64.to_be_bytes());
    sample[11..19].copy_from_slice(&4096_u64.to_be_bytes());
    reply(&mut connection, b"T", &sample);
}

#[test]
fn stats_projects_a_negotiated_sample() {
    let relay = Relay::start();
    edit_instance_record(&relay, |data| {
        data["socket_path"] = json!(relay.root.join("stats.sock"));
    });
    let listener = std::os::unix::net::UnixListener::bind(relay.root.join("stats.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let worker = std::thread::spawn(move || stats_fixture_peer(listener));
    let output = run(
        &relay,
        &[
            "stats",
            "--name",
            "test",
            "--owner",
            "run-1",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
        ],
    );
    worker.join().unwrap();
    assert!(output.status.success());
    assert_eq!(
        json_stdout(&output),
        json!({
            "schema_version":1, "name":"test", "source":"guest", "status":"ok",
            "sample": {"cpu_total_ticks":null,"cpu_busy_ticks":null,"uptime_ms":700,
                       "mem_total_bytes":4096,"mem_available_bytes":null},
        })
    );
}

#[test]
// Deliberate fixture-failure guard: the panic fires only when the child
// ignores the deadline, so the test cannot proceed.
#[allow(clippy::panic)]
fn exec_does_not_wait_for_terminal_stdin() {
    use std::os::fd::FromRawFd as _;
    let relay = Relay::start();
    let (mut master, mut slave) = (-1, -1);
    // Null optional output parameters keep the system defaults; openpty
    // transfers two fresh descriptors to the caller on success.
    let result = unsafe {
        libc::openpty(
            std::ptr::from_mut(&mut master),
            std::ptr::from_mut(&mut slave),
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
    assert_eq!(output.stdout, b"");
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
    assert_eq!(output.stdout, b"");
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
        let present = run(&relay, args);
        assert_eq!(present.status.code(), Some(present_exit));
        assert_eq!(std::fs::read(&log).unwrap(), b"sentinel\n");
    }
}

#[test]
// Deliberate fixture-failure guard: the panic fires only when the child
// ignores the timeout, so the test cannot proceed.
#[allow(clippy::panic)]
fn exec_times_out_with_a_stalled_pipe_still_open() {
    use std::io::Write as _;
    use std::time::Instant;
    let relay = Relay::start();
    let started = Instant::now();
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
    assert_eq!(output.stdout, b"");
    assert!(String::from_utf8_lossy(&output.stderr).contains("waiting for stdin"));
}

/// Run `vmicro status` against an explicit `VMICRO_STATE_DIR`. Fixture
/// helper outside a #[test] body (clippy's test exemption does not apply):
/// a failed run must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn status_with_state_dir(
    relay: &Relay,
    name: &str,
    state_dir: &std::path::Path,
) -> std::process::Output {
    relay
        .vmicro()
        .args(["status", "--name", name])
        .env("VMICRO_STATE_DIR", state_dir)
        .output()
        .unwrap()
}

/// A state root with a writable (mode 0777) directory, sentinels in every
/// service space, and an unknown entry in the instance space. Fixture
/// helper outside a #[test] body (clippy's test exemption does not apply):
/// setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn writable_state_root(base: &std::path::Path) -> PathBuf {
    let bad_mode = base.join("bad-mode");
    std::fs::create_dir(&bad_mode).unwrap();
    std::fs::set_permissions(&bad_mode, std::fs::Permissions::from_mode(0o777)).unwrap();
    for space in ["locks", "receipts", "images", "reservations"] {
        std::fs::create_dir_all(bad_mode.join(space)).unwrap();
        std::fs::write(bad_mode.join(space).join("sentinel"), b"leave me alone").unwrap();
    }
    std::fs::create_dir_all(bad_mode.join("demo")).unwrap();
    std::fs::write(bad_mode.join("demo/unknown-entry"), b"leave me alone").unwrap();
    bad_mode
}

#[test]
fn state_root_validation_refuses_unsafe_roots_and_preserves_service_spaces() {
    let relay = Relay::start();
    let base = relay.root.join("root-validation");
    std::fs::create_dir_all(&base).unwrap();
    let sentinel = b"leave me alone";

    let bad_mode = writable_state_root(&base);
    let refused = status_with_state_dir(&relay, "demo", &bad_mode);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("private mode 0700"));
    for space in ["locks", "receipts", "images", "reservations"] {
        assert_file_bytes(bad_mode.join(space).join("sentinel"), sentinel);
    }
    assert_file_bytes(bad_mode.join("demo/unknown-entry"), sentinel);

    let valid = base.join("valid");
    std::fs::create_dir(&valid).unwrap();
    std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        status_with_state_dir(&relay, "absent", &valid)
            .status
            .code(),
        Some(129)
    );

    let file = base.join("file-root");
    std::fs::write(&file, sentinel).unwrap();
    let file_result = status_with_state_dir(&relay, "demo", &file);
    assert_eq!(file_result.status.code(), Some(2));
    assert_file_bytes(&file, sentinel);

    let target = base.join("symlink-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let symlink = base.join("symlink-root");
    std::os::unix::fs::symlink(&target, &symlink).unwrap();
    assert_eq!(
        status_with_state_dir(&relay, "demo", &symlink)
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
        "generation": "aaaa1111bbbb"
    });
    std::fs::write(
        relay.state.join("test/instance.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();

    let status = run(&relay, &["status", "--name", "test"]);
    assert_eq!(status.status.code(), Some(0));
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["state"], "agent_unreachable");

    let exec = run(&relay, &["exec", "--name", "test", "--", "true"]);
    assert_eq!(exec.status.code(), Some(127));
    assert!(
        String::from_utf8_lossy(&exec.stderr)
            .to_lowercase()
            .contains("socket")
    );
    assert_eq!(std::fs::read(file).unwrap(), b"sentinel");
}

#[cfg(target_os = "macos")]
#[test]
fn purge_refuses_unknown_instance_artifact_without_mutating_disk() {
    let fixture = ModernPurgeFixture::new();
    write_modern_purge_file(&fixture.relay, "test/user-data", b"valuable");
    fixture.assert_refusal(
        None,
        &["test/user-data".into()],
        "purge found an unfamiliar slot entry",
    );
}

#[cfg(target_os = "macos")]
#[test]
fn purge_owner_or_disk_mismatch_preserves_instance_files() {
    let fixture = ModernPurgeFixture::new();
    for (field, wrong) in [
        ("owner", "foreign"),
        ("disk-id", "ffffffffffffffffffffffffffffffff"),
    ] {
        fixture.assert_refusal(
            Some((field, wrong)),
            &[],
            "positive exact VZ stop/flush/custody proof missing or mismatched",
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn corrupt_receipt_and_disk_proofs_refuse_without_mutating_files() {
    for path in [
        format!("receipts/test/{PURGE_ATTEMPT}.json"),
        "test/disk.json".into(),
    ] {
        let fixture = ModernPurgeFixture::new();
        write_modern_purge_file(&fixture.relay, &path, b"{bad");
        fixture.assert_refusal(None, &[], "key must be a string");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn purge_after_marker_deletion_uses_receipt_and_preserves_receipt() {
    let fixture = ModernPurgeFixture::new();
    let receipt = receipt_path(&fixture.relay, "test", PURGE_ATTEMPT);
    let exact_receipt = std::fs::read(&receipt).unwrap();
    let output = fixture.purge(None);
    expect_success(&output);
    let typed = json_stdout(&output);
    assert_eq!(typed["schema"], "veltile.dev/vz-purge-completion/v1");
    assert_eq!(typed["name"], "test");
    assert_eq!(typed["owner_run_id"], "run-1");
    assert_eq!(typed["generation"], PURGE_GEN);
    assert_eq!(typed["attempt_id"], PURGE_ATTEMPT);
    assert_eq!(typed["disk_id"], PURGE_DISK);
    for (field, path) in [
        (
            "prepared_sha256",
            format!("receipts/test/purge.{PURGE_GEN}.prepared.json"),
        ),
        (
            "completed_sha256",
            format!("receipts/test/purge.{PURGE_GEN}.completed.json"),
        ),
        (
            "stop_receipt_sha256",
            format!("receipts/test/{PURGE_ATTEMPT}.json"),
        ),
        (
            "terminal_sha256",
            format!("terminals/test/{PURGE_ATTEMPT}.json"),
        ),
        (
            "stop_intent_sha256",
            format!("vz-stop/test/{PURGE_ATTEMPT}.intent.json"),
        ),
        (
            "flush_witness_sha256",
            format!("vz-stop/test/{PURGE_ATTEMPT}.flush.json"),
        ),
    ] {
        assert_eq!(
            typed[field],
            checked_fixture_sha256(&fixture.relay.state.join(path))
        );
    }
    assert!(!fixture.relay.state.join("test").exists());
    assert!(
        !fixture
            .relay
            .state
            .join("locks/test.purge-pending")
            .exists()
    );
    assert_file_bytes(&receipt, &exact_receipt);
    let replay = fixture.purge(None);
    expect_success(&replay);
    assert_eq!(replay.stdout, output.stdout);
    assert_file_bytes(&receipt, &exact_receipt);
    assert_file_bytes(
        fixture.relay.state.join("checked-wire.trace"),
        b"q\nARM\nQ\n",
    );
}

/// The merged platform dispatcher must never reinterpret VZ retirement
/// records as Firecracker ownership. Use a private regular-file fixture
/// without a provider or a listening guest socket.
#[cfg(target_os = "linux")]
struct VzOnlyFixture {
    root: PathBuf,
    state: PathBuf,
}

#[cfg(target_os = "linux")]
const VZ_ONLY_OWNER: &str = "p1111111111111111111111111111111111111111111111111111111111111111";
#[cfg(target_os = "linux")]
const VZ_ONLY_GENERATION: &str = "22222222222222222222222222222222";
#[cfg(target_os = "linux")]
const VZ_ONLY_ATTEMPT: &str = "33333333333333333333333333333333";
#[cfg(target_os = "linux")]
const VZ_ONLY_DISK: &str = "44444444444444444444444444444444";

#[cfg(target_os = "linux")]
impl VzOnlyFixture {
    fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        let serial = RELAY_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir()
            .canonicalize()?
            .join(format!("vz-only-{}-{serial}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        let fixture = Self {
            state: root.join("state"),
            root,
        };
        for path in [
            "",
            "locks",
            "demo",
            "receipts",
            "receipts/demo",
            "terminals",
            "terminals/demo",
            "vz-stop",
            "vz-stop/demo",
        ] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.state.join(path))?;
        }
        fixture.write("locks/demo.lifecycle", b"")?;
        fixture.write("locks/vsock-cid.lock", b"")?;
        fixture.seed_vz_records()?;
        Ok(fixture)
    }

    fn write(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.state.join(path))?
            .write_all(bytes)
    }

    fn seed_vz_records(&self) -> std::io::Result<()> {
        let tuple = json!({
            "name":"demo", "owner_run_id":VZ_ONLY_OWNER,
            "generation":VZ_ONLY_GENERATION, "attempt_id":VZ_ONLY_ATTEMPT,
            "disk_id":VZ_ONLY_DISK,
        });
        let mut instance = tuple.clone();
        instance["transport"] = "unix".into();
        self.write(
            "demo/instance.json",
            &serde_json::to_vec(&instance).map_err(std::io::Error::other)?,
        )?;
        self.write(
            "demo/disk.json",
            &serde_json::to_vec(&tuple).map_err(std::io::Error::other)?,
        )?;
        let mut receipt = tuple.clone();
        receipt["schema"] = 1.into();
        receipt["flush"] = "confirmed".into();
        receipt["vz_retirement_proof"] = json!({"schema":1,"terminal_sha256":"a".repeat(64)});
        self.write(
            &format!("receipts/demo/{VZ_ONLY_ATTEMPT}.json"),
            &serde_json::to_vec(&receipt).map_err(std::io::Error::other)?,
        )?;
        self.write(
            "receipts/demo/resume.json",
            &serde_json::to_vec(&tuple).map_err(std::io::Error::other)?,
        )?;
        self.write(
            &format!("terminals/demo/{VZ_ONLY_ATTEMPT}.json"),
            &serde_json::to_vec(&tuple).map_err(std::io::Error::other)?,
        )?;
        for phase in ["intent", "flush"] {
            self.write(
                &format!("vz-stop/demo/{VZ_ONLY_ATTEMPT}.{phase}.json"),
                &serde_json::to_vec(&tuple).map_err(std::io::Error::other)?,
            )?;
        }
        Ok(())
    }

    fn command(&self, verb: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
        command
            .env("VMICRO_CONFIG", self.root.join("absent.toml"))
            .env("VMICRO_STATE_DIR", &self.state)
            .env("VMICRO_FC_BIN", "/not-a-provider/firecracker")
            .args([
                verb,
                "--name",
                "demo",
                "--owner",
                VZ_ONLY_OWNER,
                "--generation",
                VZ_ONLY_GENERATION,
                "--attempt",
                VZ_ONLY_ATTEMPT,
                "--flush-guest",
            ]);
        command
    }
}

#[cfg(target_os = "linux")]
impl Drop for VzOnlyFixture {
    fn drop(&mut self) {
        // The exclusively created per-test root is fixture-only, never a VM.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Eq, PartialEq)]
struct VzOnlyEntry {
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    bytes: Option<Vec<u8>>,
}

#[cfg(target_os = "linux")]
fn vz_only_snapshot(root: &std::path::Path) -> std::io::Result<Vec<VzOnlyEntry>> {
    use std::os::unix::fs::MetadataExt as _;
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(path) = pending.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        let bytes = if metadata.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
            None
        } else {
            Some(std::fs::read(&path)?)
        };
        entries.push(VzOnlyEntry {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            bytes,
        });
    }
    entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

#[cfg(target_os = "linux")]
#[test]
fn linux_stop_never_uses_vz_only_terminal_records() -> std::io::Result<()> {
    let fixture = VzOnlyFixture::new()?;
    let before = vz_only_snapshot(&fixture.root)?;
    let result = fixture.command("stop").output()?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert_eq!(result.stdout, b"");
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    assert!(
        diagnostic.contains("Linux Stop evidence unavailable")
            && diagnostic.contains("no launch history"),
        "{diagnostic}"
    );
    assert_eq!(vz_only_snapshot(&fixture.root)?, before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_purge_never_uses_vz_only_retirement_records() -> std::io::Result<()> {
    let fixture = VzOnlyFixture::new()?;
    let before = vz_only_snapshot(&fixture.root)?;
    let result = fixture
        .command("purge")
        .args(["--disk-id", VZ_ONLY_DISK])
        .output()?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert_eq!(result.stdout, b"");
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    assert!(
        diagnostic.contains("Purge does not address current generation"),
        "{diagnostic}"
    );
    assert_eq!(vz_only_snapshot(&fixture.root)?, before);
    Ok(())
}
