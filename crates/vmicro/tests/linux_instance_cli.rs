//! Public Linux CLI rejects VZ-only or historical records before any effect.
//! The real Firecracker positive lifecycle is covered separately by its
//! committed journal/provider fixture and native nested acceptance.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const OWNER: &str = "p1111111111111111111111111111111111111111111111111111111111111111";
const GENERATION: &str = "22222222222222222222222222222222";
const ATTEMPT: &str = "33333333333333333333333333333333";
const DISK: &str = "44444444444444444444444444444444";
const FOREIGN: &str = "55555555555555555555555555555555";
const FOREIGN_OWNER: &str = "p6666666666666666666666666666666666666666666666666666666666666666";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const LIMIT: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug)]
enum Evidence {
    Complete,
    MissingInstance,
    CorruptInstance,
    ForeignOwner,
    ForeignGeneration,
    ForeignAttempt,
    ForeignDisk,
    MissingReceipt,
    CorruptReceipt,
    LiveSocket,
}

#[derive(Clone, Copy, Debug)]
enum Operation {
    Status,
    Exec,
    Stats,
    Stop,
    Purge,
}

struct Fixture {
    root: PathBuf,
    state: PathBuf,
    peer: Option<UnixListener>,
    child: Option<Child>,
}
impl Fixture {
    fn clean() -> std::io::Result<Self> {
        let root = std::env::temp_dir().canonicalize()?.join(format!(
            "vmc-linux-cli-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let fixture = Self {
            state: root.join("state"),
            root,
            peer: None,
            child: None,
        };
        for dir in ["state", "capture"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.root.join(dir))?;
        }
        Ok(fixture)
    }
    fn new(evidence: Evidence) -> std::io::Result<Self> {
        let mut fixture = Self::clean()?;
        for path in [
            "locks",
            "demo",
            "receipts",
            "receipts/demo",
            "terminals",
            "terminals/demo",
            "vz-stop",
            "vz-stop/demo",
        ] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.state.join(path))?;
        }
        fixture.write("locks/demo.lifecycle", b"")?;
        fixture.write("locks/vsock-cid.lock", b"")?;
        fixture.seed_vz(evidence)?;
        Ok(fixture)
    }
    fn write(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.state.join(path))?
            .write_all(bytes)
    }
    fn write_json(&self, path: &str, document: &Value) -> std::io::Result<()> {
        self.write(
            path,
            &serde_json::to_vec(document).map_err(std::io::Error::other)?,
        )
    }
    fn seed_vz(&mut self, evidence: Evidence) -> std::io::Result<()> {
        let tuple = json!({"name":"demo","owner_run_id":OWNER,"generation":GENERATION,"attempt_id":ATTEMPT,"disk_id":DISK});
        let mut instance = tuple.clone();
        instance["transport"] = "unix".into();
        instance["pid"] = json!(u32::MAX); // stale fixture, no real process can be signalled
        instance["image"] = "fixture-image".into();
        instance["created_unix"] = 1.into();
        instance["socket_path"] = json!(self.state.join("demo/relay.sock"));
        instance["proc_start"] = 1.into();
        match evidence {
            Evidence::ForeignOwner => instance["owner_run_id"] = FOREIGN_OWNER.into(),
            Evidence::ForeignGeneration => instance["generation"] = FOREIGN.into(),
            Evidence::ForeignAttempt => instance["attempt_id"] = FOREIGN.into(),
            Evidence::ForeignDisk => instance["disk_id"] = FOREIGN.into(),
            Evidence::LiveSocket => self.seed_live_peer(&mut instance)?,
            _ => (),
        }
        self.seed_marker(evidence, &instance)?;
        self.seed_receipts(evidence, &tuple)
    }
    fn seed_marker(&self, evidence: Evidence, instance: &Value) -> std::io::Result<()> {
        match evidence {
            Evidence::MissingInstance => Ok(()),
            Evidence::CorruptInstance => self.write("demo/instance.json", b"{invalid"),
            _ => self.write_json("demo/instance.json", instance),
        }
    }
    fn seed_receipts(&self, evidence: Evidence, tuple: &Value) -> std::io::Result<()> {
        self.write_json("demo/disk.json", tuple)?;
        self.write("demo/overlay.img", b"unchanged VZ disk fixture")?;
        let mut receipt = tuple.clone();
        receipt["schema"] = 1.into();
        receipt["flush"] = "confirmed".into();
        receipt["vz_retirement_proof"] = json!({"schema":1,"terminal_sha256":"a".repeat(64)});
        let path = format!("receipts/demo/{ATTEMPT}.json");
        match evidence {
            Evidence::MissingReceipt => (),
            Evidence::CorruptReceipt => self.write(&path, b"{corrupt receipt")?,
            _ => self.write_json(&path, &receipt)?,
        }
        self.write_json("receipts/demo/resume.json", tuple)?;
        self.write_json(&format!("terminals/demo/{ATTEMPT}.json"), tuple)?;
        for phase in ["intent", "flush"] {
            self.write_json(&format!("vz-stop/demo/{ATTEMPT}.{phase}.json"), tuple)?;
        }
        Ok(())
    }
    fn seed_live_peer(&mut self, instance: &mut Value) -> std::io::Result<()> {
        let peer = UnixListener::bind(self.state.join("demo/relay.sock")).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("live AF_UNIX fixture bind before CLI: {error}"),
            )
        })?;
        peer.set_nonblocking(true)?;
        // Solely fixture-owned child, never a provider or another user's PID.
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();
        self.child = Some(child);
        let proc_stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let start = proc_stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| std::io::Error::other("fixture start identity missing"))?;
        instance["pid"] = pid.into();
        instance["proc_start"] = start.into();
        self.peer = Some(peer);
        Ok(())
    }
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("VMICRO_CONFIG", self.root.join("absent.toml"))
            .env("VMICRO_STATE_DIR", &self.state)
            .env("VMICRO_FC_BIN", "/unqualified/firecracker")
            .env("VMICRO_VZ_HELPER", "/unqualified/vz-helper")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        command
    }
    fn run(&self, args: &[&str]) -> std::io::Result<Output> {
        let out = self.root.join("capture/stdout");
        let err = self.root.join("capture/stderr");
        let mut child = self
            .command()
            .args(args)
            .stdout(fs::File::create(&out)?)
            .stderr(fs::File::create(&err)?)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() >= deadline {
                // Exact child started by this fixture only. No VM process.
                child.kill()?;
                child.wait()?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("CLI did not finish: {args:?}"),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        Ok(Output {
            status,
            stdout: read_capture(&out)?,
            stderr: read_capture(&err)?,
        })
    }
    fn unchanged(&mut self, before: &[Entry]) -> std::io::Result<()> {
        assert_eq!(snapshot(&self.state)?, before);
        assert!(!self.root.join("absent.toml").exists());
        assert_eq!(
            fs::read_dir(&self.root)?.count(),
            2,
            "unexpected root output"
        );
        if let Some(peer) = &self.peer {
            assert!(
                matches!(peer.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock),
                "unbound VZ endpoint was contacted"
            );
        }
        if let Some(child) = &mut self.child {
            assert!(
                child.try_wait()?.is_none(),
                "foreign relay process was signalled"
            );
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn read_capture(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut out)?;
    if out.len() > usize::try_from(LIMIT).unwrap_or(0) {
        return Err(std::io::Error::other("oversized CLI diagnostic"));
    }
    Ok(out)
}
#[derive(Debug, Eq, PartialEq)]
struct Entry {
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    bytes: Option<Vec<u8>>,
}
fn snapshot(root: &Path) -> std::io::Result<Vec<Entry>> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(path) = pending.pop() {
        let m = fs::symlink_metadata(&path)?;
        let bytes = if m.is_dir() {
            for child in fs::read_dir(&path)? {
                pending.push(child?.path());
            }
            None
        } else if m.file_type().is_socket() {
            None
        } else if m.is_file() {
            Some(fs::read(&path)?)
        } else {
            return Err(std::io::Error::other("unexpected fixture object"));
        };
        entries.push(Entry {
            path,
            device: m.dev(),
            inode: m.ino(),
            mode: m.mode(),
            bytes,
        });
    }
    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}
fn operands(op: Operation) -> Vec<&'static str> {
    let verb = match op {
        Operation::Status => return vec!["status", "--name", "demo", "--read-only"],
        Operation::Exec => "exec",
        Operation::Stats => "stats",
        Operation::Stop => "stop",
        Operation::Purge => "purge",
    };
    let mut args = vec![
        verb,
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--attempt",
        ATTEMPT,
    ];
    if matches!(op, Operation::Stop | Operation::Purge) {
        args.extend(["--generation", GENERATION]);
    }
    if matches!(op, Operation::Stop | Operation::Purge) {
        args.push("--flush-guest");
    }
    if matches!(op, Operation::Purge) {
        args.extend(["--disk-id", DISK]);
    }
    if matches!(op, Operation::Exec) {
        args.extend(["--timeout-ms", "100", "--", "/bin/true"]);
    }
    args
}
fn assert_diagnostic(output: &Output, code: i32, message: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert_eq!(output.stdout, b"", "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{output:?}"
    );
}
fn assert_outcome(op: Operation, output: &Output) -> std::io::Result<()> {
    match op {
        Operation::Status => {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let json: Value =
                serde_json::from_slice(&output.stdout).map_err(std::io::Error::other)?;
            assert_eq!(
                json,
                json!({"schema_version":2,"name":"demo","state":"process_unknown","pid":null,"image":null,"agent":{"peer":"unknown","exec2":false,"flush":false}})
            );
        }
        Operation::Stats => {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let json: Value =
                serde_json::from_slice(&output.stdout).map_err(std::io::Error::other)?;
            assert_eq!(
                json,
                json!({"schema_version":1,"name":"demo","source":"guest","status":"record_error","sample":null})
            );
        }
        Operation::Exec => assert_diagnostic(output, 126, "no committed launch history"),
        Operation::Stop => assert_diagnostic(output, 1, "no launch history"),
        Operation::Purge => {
            assert_diagnostic(output, 1, "Purge does not address current generation");
        }
    }
    Ok(())
}
fn matrix(evidence: Evidence, op: Operation) -> std::io::Result<()> {
    let mut fixture = Fixture::new(evidence)?;
    let before = snapshot(&fixture.state)?;
    let args = operands(op);
    let output = fixture.run(&args)?;
    assert_outcome(op, &output)?;
    fixture.unchanged(&before)
}

macro_rules! evidence_cases {
    ($evidence:ident, $status:ident, $exec:ident, $stats:ident, $stop:ident, $purge:ident) => {
        #[test]
        fn $status() -> std::io::Result<()> {
            matrix(Evidence::$evidence, Operation::Status)
        }
        #[test]
        fn $exec() -> std::io::Result<()> {
            matrix(Evidence::$evidence, Operation::Exec)
        }
        #[test]
        fn $stats() -> std::io::Result<()> {
            matrix(Evidence::$evidence, Operation::Stats)
        }
        #[test]
        fn $stop() -> std::io::Result<()> {
            matrix(Evidence::$evidence, Operation::Stop)
        }
        #[test]
        fn $purge() -> std::io::Result<()> {
            matrix(Evidence::$evidence, Operation::Purge)
        }
    };
}
evidence_cases!(
    Complete,
    status_vz_only,
    exec_vz_only,
    stats_vz_only,
    linux_stop_never_uses_vz_only_terminal_records,
    linux_purge_never_uses_vz_only_retirement_records
);
evidence_cases!(
    MissingInstance,
    status_missing_vz_marker,
    exec_missing_vz_marker,
    stats_missing_vz_marker,
    stop_missing_vz_marker,
    purge_missing_vz_marker
);
evidence_cases!(
    CorruptInstance,
    status_corrupt_vz_marker,
    exec_corrupt_vz_marker,
    stats_corrupt_vz_marker,
    stop_corrupt_vz_marker,
    purge_corrupt_vz_marker
);
evidence_cases!(
    ForeignOwner,
    status_foreign_vz_owner,
    exec_foreign_vz_owner,
    stats_foreign_vz_owner,
    stop_foreign_vz_owner,
    purge_foreign_vz_owner
);
evidence_cases!(
    ForeignGeneration,
    status_foreign_vz_generation,
    exec_foreign_vz_generation,
    stats_foreign_vz_generation,
    stop_foreign_vz_generation,
    purge_foreign_vz_generation
);
evidence_cases!(
    ForeignAttempt,
    status_foreign_vz_attempt,
    exec_foreign_vz_attempt,
    stats_foreign_vz_attempt,
    stop_foreign_vz_attempt,
    purge_foreign_vz_attempt
);
evidence_cases!(
    ForeignDisk,
    status_foreign_vz_disk,
    exec_foreign_vz_disk,
    stats_foreign_vz_disk,
    stop_foreign_vz_disk,
    purge_foreign_vz_disk
);
evidence_cases!(
    MissingReceipt,
    status_missing_vz_receipt,
    exec_missing_vz_receipt,
    stats_missing_vz_receipt,
    stop_missing_vz_receipt,
    purge_missing_vz_receipt
);
evidence_cases!(
    CorruptReceipt,
    status_corrupt_vz_receipt,
    exec_corrupt_vz_receipt,
    stats_corrupt_vz_receipt,
    stop_corrupt_vz_receipt,
    purge_corrupt_vz_receipt
);
evidence_cases!(
    LiveSocket,
    status_never_dials_unowned_live_socket,
    exec_never_dials_unowned_live_socket,
    stats_never_dials_unowned_live_socket,
    stop_never_signals_unowned_live_socket,
    purge_never_removes_unowned_live_socket
);

fn invalid_operands(args: &[&str]) -> std::io::Result<()> {
    let mut fixture = Fixture::new(Evidence::Complete)?;
    let before = snapshot(&fixture.state)?;
    let result = fixture.run(args)?;
    assert_diagnostic(
        &result,
        2,
        "invalid or missing exact managed Linux operands",
    );
    fixture.unchanged(&before)
}
#[test]
fn name_only_exec_refuses() -> std::io::Result<()> {
    invalid_operands(&["exec", "--name", "demo", "--", "/bin/true"])
}
#[test]
fn name_only_stats_refuses() -> std::io::Result<()> {
    invalid_operands(&["stats", "--name", "demo"])
}
#[test]
fn name_only_stop_refuses() -> std::io::Result<()> {
    invalid_operands(&["stop", "--name", "demo"])
}
#[test]
fn stop_without_flush_refuses() -> std::io::Result<()> {
    invalid_operands(&[
        "stop",
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--attempt",
        ATTEMPT,
        "--generation",
        GENERATION,
    ])
}
#[test]
fn purge_without_disk_refuses() -> std::io::Result<()> {
    invalid_operands(&[
        "purge",
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--attempt",
        ATTEMPT,
        "--generation",
        GENERATION,
        "--flush-guest",
    ])
}
#[test]
fn malformed_exec_attempt_refuses() -> std::io::Result<()> {
    invalid_operands(&[
        "exec",
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--attempt",
        "legacy",
        "--",
        "/bin/true",
    ])
}
#[test]
fn malformed_stats_owner_refuses() -> std::io::Result<()> {
    invalid_operands(&[
        "stats",
        "--name",
        "demo",
        "--owner",
        "legacy",
        "--attempt",
        ATTEMPT,
    ])
}
#[test]
fn never_created_status_is_absent_without_writes() -> std::io::Result<()> {
    let mut fixture = Fixture::clean()?;
    let before = snapshot(&fixture.state)?;
    let out = fixture.run(&["status", "--name", "demo", "--read-only"])?;
    assert_eq!(out.status.code(), Some(129), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).map_err(std::io::Error::other)?;
    assert_eq!(json["state"], "absent");
    assert_eq!(json["pid"], Value::Null);
    fixture.unchanged(&before)
}

#[test]
fn log_operands_wrong_owner_generation_or_attempt_refuse_before_state() -> std::io::Result<()> {
    for (owner, generation, attempt) in [
        ("by-name", GENERATION, ATTEMPT),
        (OWNER, "legacy", ATTEMPT),
        (OWNER, GENERATION, "legacy"),
    ] {
        invalid_operands(&[
            "guest-logs",
            "--name",
            "demo",
            "--owner",
            owner,
            "--generation",
            generation,
            "--attempt",
            attempt,
        ])?;
    }
    Ok(())
}

#[test]
fn guest_logs_never_dials_unowned_live_socket_or_returns_fake_empty_page() -> std::io::Result<()> {
    let mut fixture = Fixture::new(Evidence::LiveSocket)?;
    let before = snapshot(&fixture.state)?;
    let output = fixture.run(&[
        "guest-logs",
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--generation",
        GENERATION,
        "--attempt",
        ATTEMPT,
    ])?;
    assert_diagnostic(&output, 2, "bound guest logs unavailable or unconfirmed");
    fixture.unchanged(&before)
}

#[test]
fn missing_guest_logs_generation_refuses_without_writes() -> std::io::Result<()> {
    let mut fixture = Fixture::new(Evidence::Complete)?;
    let before = snapshot(&fixture.state)?;
    let output = fixture.run(&[
        "guest-logs",
        "--name",
        "demo",
        "--owner",
        OWNER,
        "--attempt",
        ATTEMPT,
    ])?;
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, [] as [u8; 0]);
    fixture.unchanged(&before)
}

#[test]
fn hidden_worker_cli_never_accepts_caller_argv_env_or_old_stdin_entry() -> std::io::Result<()> {
    let mut fixture = Fixture::clean()?;
    let before = snapshot(&fixture.state)?;
    for command in [
        vec!["__firecracker-supervisor"],
        vec!["__firecracker-supervisor", "--version"],
        vec!["__host-worker-v3"],
        vec!["__host-worker-v3", "--version"],
    ] {
        let output = fixture.run(&command)?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(String::from_utf8_lossy(&output.stderr).contains("HOLD"));
        fixture.unchanged(&before)?;
    }
    // Even an explicitly empty environment with no real broker is refused.
    let output = Command::new(env!("CARGO_BIN_EXE_vmicro"))
        .arg("__host-worker-v3")
        .env_clear()
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    fixture.unchanged(&before)
}
