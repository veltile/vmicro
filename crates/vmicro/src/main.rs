//! vmicro local instance operations. `exec` returns the guest exit code for
//! values 0..=125; vmicro reserves 126..=130 for transport and tool errors:
//!
//! | Code | Meaning |
//! |---|---|
//! | 126 | Frame or protocol violation |
//! | 127 | Dial or connect failure |
//! | 128 | Deadline timeout |
//! | 129 | Unknown instance |
//! | 130 | Cancelled |
//!
//! The adopted contract is documented in `docs/contract.md`.

use clap::Parser;
use cli::{Cli, Command, ImageCommand};
use lifecycle::FirecrackerStopMode;
use lifecycle::{
    Binding as StopBinding, Flush as StopFlush, LifecycleAction, ProofVerdict,
    Receipt as StopReceiptProof, ReceiptState, RunProof, StopAction, StopReceipt,
    acknowledge_absent_stop, classify_lifecycle, validate_run_proof,
};
#[cfg(unix)]
use lifecycle::{Runtime as StopRuntime, plan_stop};
#[cfg(not(target_os = "linux"))]
use micro_rpc::DialerKind;
#[cfg(unix)]
use micro_rpc::UnixSocketDialer;
use micro_rpc::{ExecLimits, SerialRpcClient};
use receipt_storage::{ReceiptArtifact, ReceiptStore};
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod cli;

// Keep native providers out of unrelated production builds. Pure Firecracker
// fixtures still run on Unix without compiling the provider into builds for
// other hosts.
#[cfg(any(target_os = "linux", all(test, unix)))]
mod firecracker;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod firecracker_artifacts;
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
mod firecracker_footprint_storage;
#[cfg(target_os = "linux")]
mod firecracker_history;
#[cfg(target_os = "linux")]
mod firecracker_purge_v2;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod firecracker_retirement;
mod guest_boot;
mod helper_capabilities;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod hyperv;
mod lifecycle;
#[cfg(target_os = "linux")]
mod linux_process;
#[cfg(unix)]
mod purge_guard;
#[cfg(unix)]
mod purge_history;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod purge_journal;
mod receipt_storage;
#[cfg_attr(target_os = "linux", allow(dead_code))]
mod transfer;
#[cfg(target_os = "macos")]
mod vz_launch;
#[cfg(all(test, target_os = "macos"))]
mod vz_peer_identity;
#[cfg(all(test, unix))]
mod vz_stop_evidence;
#[cfg(target_os = "macos")]
use vz_launch::spawn;

#[derive(Debug, Default, Deserialize)]
struct Config {
    platform_runtime: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    fc_bin: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    fc_jailer: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    fc_uid: Option<u32>,
    #[cfg(target_os = "linux")]
    fc_gid: Option<u32>,
    // Gated for test builds too: `hyperv_powershell` resolution is
    // unit-tested off-Windows (spawn and stop must read the same key).
    #[cfg(any(windows, test))]
    hyperv_powershell: Option<PathBuf>,
    #[serde(flatten)]
    unknown: std::collections::BTreeMap<String, toml::Value>,
}

#[derive(Debug)]
struct ResolvedPaths {
    config_path: PathBuf,
    config: Config,
    state_dir: PathBuf,
}

fn resolve_paths(write_log: bool) -> Result<ResolvedPaths, String> {
    let config_path = if let Some(path) = std::env::var_os("VMICRO_CONFIG") {
        PathBuf::from(path)
    } else if let Some(path) = std::env::var_os("XDG_CONFIG_HOME") {
        PathBuf::from(path).join("vmicro/config.toml")
    } else {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join(".config/vmicro/config.toml")
    };
    let (config, config_loaded) = if config_path.exists() {
        let contents = std::fs::read_to_string(&config_path)
            .map_err(|e| format!("cannot read config {}: {e}", config_path.display()))?;
        let config: Config = toml::from_str(&contents)
            .map_err(|e| format!("invalid config {}: {e}", config_path.display()))?;
        if !config.unknown.is_empty() {
            let warning = format!(
                "vmicro: warning: unknown config keys in {}: {}",
                config_path.display(),
                config
                    .unknown
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            eprintln!("{warning}");
        }
        (config, true)
    } else {
        (Config::default(), false)
    };
    let (state_dir, state_source) = if let Some(path) = std::env::var_os("VMICRO_STATE_DIR") {
        (PathBuf::from(path), "env")
    } else if let Some(path) = &config.state_dir {
        (path.clone(), "config")
    } else {
        (PathBuf::from("/tmp/vmicro"), "default")
    };
    if write_log {
        validate_state_root(&state_dir, true)?;
    }
    if write_log {
        append_log(
            &state_dir,
            &format!(
                "vmicro: config={} ({})",
                config_path.display(),
                if config_loaded { "loaded" } else { "absent" }
            ),
        );
        append_log(
            &state_dir,
            &format!(
                "vmicro: state={} (source={state_source})",
                state_dir.display()
            ),
        );
    }
    Ok(ResolvedPaths {
        config_path,
        config,
        state_dir,
    })
}

fn append_log(state_dir: &std::path::Path, line: &str) {
    use std::fs::OpenOptions;
    if std::fs::create_dir_all(state_dir).is_err() {
        return;
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir.join("vmicro.log"))
    {
        let _ = writeln!(file, "{line}");
    }
}

#[cfg(unix)]
fn validate_state_root(path: &std::path::Path, create: bool) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| format!("cannot create state root {}: {e}", path.display()))?;
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect state root {}: {error}",
                path.display()
            ));
        }
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect state root {}: {e}", path.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "state root {} must be a real directory; symlinks and files are refused",
            path.display()
        ));
    }
    let current_uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|output| output.trim().parse::<u32>().ok());
    if current_uid != Some(meta.uid()) {
        return Err(format!(
            "state root {} must be owned by the current user",
            path.display()
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        return Err(format!(
            "state root {} must have private mode 0700",
            path.display()
        ));
    }
    Ok(())
}

/// D4: the refusal for hosts with no protected state root. The message
/// names the missing protected state root so the platform boundary is
/// visible: every VM-affecting command validates the state root before any
/// effect and refuses here, while `capabilities`/`--version`/`--help` and
/// other read-only surface still work.
#[cfg_attr(unix, allow(dead_code))]
fn state_root_unavailable(path: &std::path::Path) -> String {
    format!(
        "no protected state root implementation on this platform: {} cannot be validated \
         as an owner-private state root; VM-affecting commands are refused",
        path.display()
    )
}
#[cfg(not(unix))]
fn validate_state_root(path: &std::path::Path, _create: bool) -> Result<(), String> {
    Err(state_root_unavailable(path))
}

fn version_line() -> String {
    let digest = sha256_hex(
        &std::fs::read(std::env::current_exe().expect("current executable path"))
            .expect("read current executable for version checksum"),
    );
    format!("vmicro {} sha256-{digest}", env!("CARGO_PKG_VERSION"))
}

/// Return a terminal exit code when the request belongs to an existing
/// purge transaction; otherwise let the caller proceed with a fresh purge.
#[cfg(target_os = "macos")]
fn reconcile_macos_purge(
    name: &str,
    generation: &str,
    paths: &ResolvedPaths,
    binding: &purge_history::PurgeBinding,
    flush_guest: bool,
) -> Option<u8> {
    if let Err(error) = binding.validate(name, generation) {
        eprintln!("purge binding refused: {error}");
        return Some(2);
    }
    let pending = paths
        .state_dir
        .join("locks")
        .join(format!("{name}.purge-pending"));
    if !matches!(std::fs::symlink_metadata(pending), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Some(
            match purge_journal::retry(&paths.state_dir, binding, flush_guest) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("purge reconciliation refused: {error}");
                    1
                }
            },
        );
    }
    if !matches!(std::fs::symlink_metadata(paths.state_dir.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        || !matches!(receipt_scope(name, paths), Ok(Some(_)))
    {
        return None;
    }
    match purge_journal::acknowledge_completed(&paths.state_dir, binding, flush_guest) {
        Ok(true) => Some(0),
        Ok(false) => None,
        Err(error) => {
            eprintln!("completed purge acknowledgement refused: {error}");
            Some(1)
        }
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Some(args) = std::env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .strip_prefix(&["__hyperv-bridge".into()])
    {
        if args.len() == 2 {
            let name = args[0].to_string_lossy();
            let text = args[1].to_string_lossy();
            let bytes = match parse_guid(&text) {
                Some(v) => v,
                None => return ExitCode::from(2),
            };
            // Internal entry points must not bypass the protected-state
            // prerequisite enforced on the public VM-affecting commands.
            if let Err(error) =
                resolve_paths(false).and_then(|paths| validate_state_root(&paths.state_dir, false))
            {
                eprintln!("vmicro bridge: {error}");
                return ExitCode::from(2);
            }
            if let Err(error) = hyperv::bridge_main(&name, &bytes) {
                eprintln!("vmicro bridge: {error}");
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
    }
    let mut args = std::env::args_os().skip(1).peekable();
    let is_version = |arg: std::ffi::OsString| arg == "--version" || arg == "-V";
    let show_version = if args.peek().is_some_and(|arg| arg == "stop") {
        // Keep the documented per-verb version by itself, but never report
        // successful version output for a malformed lifecycle request.
        args.next();
        args.next().is_some_and(is_version) && args.next().is_none()
    } else {
        args.take_while(|arg| arg != "--").any(is_version)
    };
    if show_version {
        println!("{}", version_line());
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    ExitCode::from(run(cli.command))
}

/// The guest control transport of one instance, written by the spawn path
/// that created the record. Dialer selection reads only this field — socket
/// file names are never sniffed (D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    /// AF_UNIX control socket (macOS VZ helper default).
    Unix,
    /// Firecracker host-side vsock packet socket (CONNECT handshake).
    Vsock,
    /// Hyper-V named pipe (Windows).
    NamedPipe,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Instance {
    pid: u32,
    socket_path: PathBuf,
    image: String,
    created_unix: u64,
    /// Opaque generation owning this record. Teardown decisions key on it:
    /// a stop that names a different generation must not touch this
    /// instance, and an unconfirmed teardown leaves the record for
    /// reconciliation. Records written before the field existed read as
    /// `None` and keep their legacy stop semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disk_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spawn_claim_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hyperv_vmid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proc_start: Option<u64>,
    /// How the host reaches this instance's guest agent. Written by the
    /// spawn path; a record without it fails closed for guest operations,
    /// except the documented VZ helper default (see `guest_transport`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<Transport>,
    /// The vsock CID allocated for this attempt (D6); present only for
    /// `transport: "vsock"` records and dialed from the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vsock_cid: Option<u32>,
    #[serde(default)]
    forwards: Vec<ForwardSpec>,
}

/// The transport for a guest operation, read from the record only. A record
/// without the field is refused — unless its socket path is exactly the VZ
/// helper default `<state_dir>/<name>/relay.sock`, in which case the record
/// predates the field on the macOS helper path and dials unix. Every other
/// legacy shape (including every Firecracker record) fails closed.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn guest_transport(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<Transport, String> {
    if let Some(transport) = instance.transport {
        return Ok(transport);
    }
    if instance.socket_path == paths.state_dir.join(name).join("relay.sock") {
        return Ok(Transport::Unix);
    }
    Err(format!(
        "instance {name} record predates the transport binding and its socket path is not \
         the VZ helper default; guest operations are refused"
    ))
}

#[cfg(target_os = "linux")]
fn process_start_token(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let end = stat.rfind(')')?;
    stat[end + 2..].split_whitespace().nth(19)?.parse().ok()
}
#[cfg(target_os = "macos")]
fn process_start_token(pid: u32) -> Option<u64> {
    // libproc's PROC_PIDTBSDINFO carries the same kernel start time the
    // Swift helper reads from kinfo_proc.p_starttime; libc 0.2 does not
    // expose kinfo_proc for macOS, so the BSD struct comes through
    // proc_bsdinfo instead. Token units are nanos since the epoch at
    // process start, identical to the Swift side.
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
    if (bytes as usize) < size_of::<libc::proc_bsdinfo>() {
        return None;
    }
    Some(info.pbi_start_tvsec * 1_000_000_000 + info.pbi_start_tvusec * 1_000)
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_start_token(_pid: u32) -> Option<u64> {
    None
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
struct ForwardSpec {
    port: u16,
    guest_socket: String,
}

#[cfg(windows)]
fn parse_guid(value: &str) -> Option<[u8; 16]> {
    let compact = value.replace('-', "");
    if compact.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn instance_dir(name: &str, state_dir: &std::path::Path) -> Result<PathBuf, String> {
    validate_name(name)?;
    Ok(state_dir.join(name))
}
/// Provably dead: the pid is gone (ESRCH), or — Linux only — it is a
/// zombie whose parent has not reaped it yet. A zombie answers
/// kill(pid, 0) exactly like a live process, so kill alone can never
/// confirm a teardown; signal delivery is not death.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
#[cfg(unix)]
fn process_confirmed_dead(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(paren) = stat.rfind(')')
            && let Some(state) = stat[paren + 2..].chars().next()
        {
            return state == 'Z';
        }
    }
    false
}

#[cfg(unix)]
fn signal_after_recheck<T>(alive: bool, send: impl FnOnce() -> T) -> Option<T> {
    alive.then(send)
}

/// A generation is opaque but bounded: hex only, so it stays safe inside
/// registry file names.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn is_valid_generation(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn is_valid_attempt_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
/// 12 random hex digits identifying one spawn attempt. Generation-keyed
/// working files (Firecracker workspace, jail, vsock socket) isolate the
/// disks and names of different generations from each other.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn fresh_generation() -> String {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; 6];
        if let Ok(mut urandom) = std::fs::File::open("/dev/urandom")
            && Read::read_exact(&mut urandom, &mut bytes).is_ok()
        {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    format!(
        "{:012x}",
        nanos.rotate_left(17) ^ ((std::process::id() as u64) << 32)
    )
}
/// The caller's generation when valid, a fresh one otherwise. An invalid
/// explicit generation is a refused spawn, never a silent replacement.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn spawn_generation(spec_generation: Option<&str>) -> Result<String, String> {
    match spec_generation {
        Some(g) if is_valid_generation(g) => Ok(g.to_string()),
        Some(_) => Err("invalid generation: expected up to 64 hex digits".into()),
        None => Ok(fresh_generation()),
    }
}
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || name == "."
        || name == ".."
        || ["locks", "receipts", "images", "reservations", "terminals"].contains(&name)
    {
        return Err("invalid instance name".into());
    }
    Ok(())
}
fn read_instance(name: &str, paths: &ResolvedPaths) -> Result<(PathBuf, Instance), String> {
    let dir = instance_dir(name, &paths.state_dir)?;
    let path = dir.join("instance.json");
    let bytes = std::fs::read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("unknown instance: {e}")
        } else {
            format!("cannot read instance metadata: {e}")
        }
    })?;
    let instance: Instance =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid instance metadata: {e}"))?;
    if instance.pid <= 1 || instance.pid > i32::MAX as u32 || instance.pid == std::process::id() {
        return Err("invalid instance process id".into());
    }
    Ok((dir, instance))
}
fn run(command: Command) -> u8 {
    // Resolve never creates or appends anything: it is the read-only
    // manifest lookup delegated admissions rely on.
    let write_log = !matches!(
        &command,
        Command::Capabilities
            | Command::Stats { .. }
            | Command::Status {
                read_only: true,
                ..
            }
            | Command::Image {
                command: ImageCommand::Resolve { .. },
            }
    );
    let paths = match resolve_paths(write_log) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    run_resolved(command, paths)
}

fn run_resolved(command: Command, paths: ResolvedPaths) -> u8 {
    match command {
        Command::Capabilities => {
            println!("{}", capabilities_document(&paths));
            0
        }
        Command::Exec {
            name,
            owner,
            attempt,
            timeout_ms,
            argv,
        } => exec(
            &name,
            GuestBinding {
                owner: owner.as_deref(),
                attempt: attempt.as_deref(),
            },
            timeout_ms,
            argv,
            &paths,
        ),
        Command::Status { name, .. } => status(&name, &paths),
        Command::Stats {
            name,
            owner,
            attempt,
        } => stats(&name, owner.as_deref(), attempt.as_deref(), &paths),
        Command::Stop {
            name,
            generation,
            attempt,
            owner,
            flush_guest,
        } => {
            if attempt.as_deref().is_some_and(|v| !is_valid_attempt_id(v)) {
                eprintln!("invalid attempt_id");
                return 2;
            }
            if let Some(attempt) = attempt.as_deref()
                && matches!(read_instance(&name, &paths), Err(error) if error.starts_with("unknown instance:"))
            {
                return stop_absent_attempt(
                    &name,
                    StopBinding {
                        owner: owner.as_deref(),
                        generation: generation.as_deref(),
                        disk_id: None,
                        attempt_id: attempt,
                    },
                    flush_guest,
                    true,
                    &paths,
                );
            }
            let flushed = if cfg!(target_os = "linux") && flush_guest && owner.is_some() {
                true
            } else if flush_guest {
                if let Err(error) = flush_bound_guest(
                    &name,
                    generation.as_deref(),
                    attempt.as_deref(),
                    owner.as_deref(),
                    &paths,
                ) {
                    eprintln!("guest flush refused for {name}: {error}");
                    return 1;
                }
                true
            } else {
                false
            };
            stop(
                &name,
                RequestedStop {
                    generation: generation.as_deref(),
                    guest: GuestBinding {
                        owner: owner.as_deref(),
                        attempt: attempt.as_deref(),
                    },
                },
                StopOptions {
                    flush: flushed,
                    retain_reservation: false,
                },
                &paths,
            )
        }
        Command::Purge {
            name,
            generation,
            attempt,
            owner,
            disk_id,
            flush_guest,
        } => {
            if let Err(error) = validate_name(&name) {
                eprintln!("{error}");
                return 2;
            }
            if attempt.as_deref().is_some_and(|v| !is_valid_attempt_id(v)) {
                eprintln!("invalid attempt_id");
                return 2;
            }
            if !is_valid_generation(&generation) {
                eprintln!("invalid generation");
                return 2;
            }
            #[cfg(target_os = "linux")]
            if owner.is_none()
                && let Err(error) = require_standalone_firecracker_purge_receipt(
                    &name,
                    &generation,
                    attempt.as_deref(),
                    disk_id.as_deref(),
                    &paths,
                )
            {
                eprintln!("purge refused: {error}");
                return 1;
            }
            #[cfg(target_os = "linux")]
            if let Some(owner) = owner.as_deref() {
                let target = purge_guard::PurgeTarget {
                    name: &name,
                    generation: &generation,
                    owner: Some(owner),
                    attempt: attempt.as_deref(),
                    disk_id: disk_id.as_deref(),
                    flushed: flush_guest,
                };
                return match firecracker_history::purge_owned(&paths, &target) {
                    Ok(()) => 0,
                    Err(error) => {
                        eprintln!("purge refused or incomplete: {error}");
                        1
                    }
                };
            }
            #[cfg(target_os = "macos")]
            let modern_binding = match (&owner, &attempt, &disk_id) {
                (Some(owner), Some(attempt), Some(disk)) => Some(purge_history::PurgeBinding {
                    name: name.clone(),
                    owner_run_id: owner.clone(),
                    generation: generation.clone(),
                    attempt_id: attempt.clone(),
                    disk_id: disk.clone(),
                }),
                _ => None,
            };
            #[cfg(target_os = "macos")]
            if let Some(code) = modern_binding.as_ref().and_then(|binding| {
                reconcile_macos_purge(&name, &generation, &paths, binding, flush_guest)
            }) {
                return code;
            }
            #[cfg(unix)]
            if let Err(error) =
                purge_history::require_no_pending_purge(&paths.state_dir, &name, true)
            {
                eprintln!("purge refused before stop or flush: {error}");
                return 1;
            }
            let receipt_present = match attempt.as_deref() {
                Some(attempt) => read_exact_receipt(&name, attempt, &paths).map(|r| r.is_some()),
                None => receipt_scope(&name, &paths).and_then(|dir| {
                    if dir.is_some()
                        || read_instance(&name, &paths)
                            .is_ok_and(|(_, record)| record.attempt_id.is_some())
                    {
                        return Err("attempt-bound proof requires --attempt".into());
                    }
                    let path = evidence_path(&paths.state_dir, "receipts", &name, None)?;
                    evidence_bytes(&path).map(|bytes| bytes.is_some())
                }),
            };
            match receipt_present {
                Ok(true)
                    if !stop_receipt_matches(
                        &name,
                        &generation,
                        attempt.as_deref(),
                        owner.as_deref(),
                        &paths,
                    ) =>
                {
                    eprintln!("stop receipt unreadable or identity mismatch; purge refused");
                    return 1;
                }
                Err(error) => {
                    eprintln!(
                        "stop receipt unreadable or identity mismatch; purge refused: {error}"
                    );
                    return 1;
                }
                _ => {}
            }
            if !verify_ownership(
                &name,
                &OwnershipExpected {
                    generation: Some(&generation),
                    attempt_id: attempt.as_deref(),
                    owner_run_id: owner.as_deref(),
                    disk_id: disk_id.as_deref(),
                },
                &paths,
            ) {
                eprintln!(
                    "{}; purge refused",
                    ownership_refusal_reason(
                        &name,
                        &OwnershipExpected {
                            generation: Some(&generation),
                            attempt_id: attempt.as_deref(),
                            owner_run_id: owner.as_deref(),
                            disk_id: disk_id.as_deref()
                        },
                        &paths
                    )
                );
                return 1;
            }
            let dir = match instance_dir(&name, &paths.state_dir) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            };
            if let Err(error) = validate_instance_directory(&dir) {
                eprintln!("purge refused or failed: {error}");
                return 1;
            }
            let flushed = if cfg!(target_os = "linux") && flush_guest && owner.is_some() {
                true
            } else if flush_guest {
                if let Err(error) = flush_bound_guest(
                    &name,
                    Some(&generation),
                    attempt.as_deref(),
                    owner.as_deref(),
                    &paths,
                ) {
                    eprintln!("guest flush refused for {name}: {error}");
                    return 1;
                }
                true
            } else {
                false
            };
            let result = stop(
                &name,
                RequestedStop {
                    generation: Some(&generation),
                    guest: GuestBinding {
                        owner: owner.as_deref(),
                        attempt: attempt.as_deref(),
                    },
                },
                StopOptions {
                    flush: flushed,
                    retain_reservation: true,
                },
                &paths,
            );
            if result != 0 {
                return result;
            }
            let dir = match instance_dir(&name, &paths.state_dir) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            };
            if !stop_receipt_matches(
                &name,
                &generation,
                attempt.as_deref(),
                owner.as_deref(),
                &paths,
            ) {
                eprintln!("stop receipt mismatch; purge refused");
                return 1;
            }
            #[cfg(unix)]
            let purge_target = purge_guard::PurgeTarget {
                name: &name,
                generation: &generation,
                attempt: attempt.as_deref(),
                owner: owner.as_deref(),
                disk_id: disk_id.as_deref(),
                flushed,
            };
            #[cfg(unix)]
            let purge_stop = match purge_guard::snapshot_purge_stop(&paths.state_dir, &purge_target)
            {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    eprintln!("purge refused before cleanup: {error}");
                    return 1;
                }
            };
            #[cfg(target_os = "macos")]
            if let Some(binding) = &modern_binding
                && matches!(receipt_scope(&name, &paths), Ok(Some(_)))
            {
                return match purge_journal::execute(&paths.state_dir, binding, &purge_stop, flushed)
                {
                    Ok(()) => 0,
                    Err(error) => {
                        eprintln!("transactional purge refused or incomplete: {error}");
                        1
                    }
                };
            }
            #[cfg(unix)]
            let lifecycle = match purge_guard::PurgeLifecycleLock::acquire(
                &paths.state_dir,
                &name,
                &purge_stop,
            ) {
                Ok(lock) => lock,
                Err(error) => {
                    eprintln!("cannot lock instance {name} for purge: {error}");
                    return 1;
                }
            };
            if !verify_ownership(
                &name,
                &OwnershipExpected {
                    generation: Some(&generation),
                    attempt_id: attempt.as_deref(),
                    owner_run_id: owner.as_deref(),
                    disk_id: disk_id.as_deref(),
                },
                &paths,
            ) {
                eprintln!(
                    "{}; purge refused",
                    ownership_refusal_reason(
                        &name,
                        &OwnershipExpected {
                            generation: Some(&generation),
                            attempt_id: attempt.as_deref(),
                            owner_run_id: owner.as_deref(),
                            disk_id: disk_id.as_deref()
                        },
                        &paths
                    )
                );
                return 1;
            }
            #[cfg(unix)]
            {
                if !stop_receipt_matches(
                    &name,
                    &generation,
                    attempt.as_deref(),
                    owner.as_deref(),
                    &paths,
                ) {
                    eprintln!("stop receipt changed under lifecycle lock; purge refused");
                    return 1;
                }
                if let Err(error) =
                    lifecycle.require_current(&paths.state_dir, &purge_target, &purge_stop)
                {
                    eprintln!("purge refused under lifecycle lock: {error}");
                    return 1;
                }
            }
            #[cfg(target_os = "linux")]
            if owner.is_none()
                && let Err(error) = require_standalone_firecracker_purge_receipt(
                    &name,
                    &generation,
                    attempt.as_deref(),
                    disk_id.as_deref(),
                    &paths,
                )
            {
                eprintln!("purge refused under lifecycle lock: {error}");
                return 1;
            }
            // The instance's provider footprint (if any) goes before the
            // generic directory purge: the receipt checks above proved the
            // instance stopped, the manifest is bound to the receipt's
            // attempt id before anything is removed, a still-chrooted
            // process refuses here, and removing the jail and workspace
            // first keeps the order retry-safe — a failed directory purge
            // leaves a state where a second purge succeeds.
            #[cfg(unix)]
            if let Err(error) =
                remove_provider_artifacts(&paths, &name, &generation, attempt.as_deref())
            {
                eprintln!("purge refused or failed: {error}");
                return 1;
            }
            if let Err(error) = purge_instance_directory(&dir) {
                eprintln!("purge refused or failed: {error}");
                return 1;
            }
            release_reservation(&name, Some(&generation), &paths);
            0
        }
        Command::CopyIn { name, src, dst } => copy(&name, &src, &dst, &paths),
        Command::ExportDiff { name, out } => export(&name, &out, &paths),
        Command::Spawn => spawn(&paths),
        Command::Image { command } => match command {
            ImageCommand::Add { path, digest } => image_add(&path, digest.as_deref(), &paths),
            ImageCommand::Resolve { digest } => image_resolve(&digest, &paths),
        },
    }
}

/// A caller without an owner must present a genuinely ownerless stopped
/// attempt and its exact disk. Optional CLI flags are not wildcards here.
#[cfg(target_os = "linux")]
fn require_standalone_firecracker_purge_receipt(
    name: &str,
    generation: &str,
    attempt: Option<&str>,
    disk: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    match std::fs::symlink_metadata(paths.state_dir.join(name).join("provider.json")) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => return Err("provider manifest is not a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot inspect provider manifest: {e}")),
    }
    let attempt = attempt
        .filter(|id| is_valid_attempt_id(id))
        .ok_or("Firecracker purge requires an exact attempt")?;
    let disk = disk
        .filter(|id| is_valid_attempt_id(id))
        .ok_or("Firecracker purge requires an exact disk id")?;
    let scope = receipt_scope(name, paths)?.ok_or("missing current scoped stop receipt")?;
    let receipt = read_resume_receipt_ref(name, &scope, paths)?
        .ok_or("missing current scoped stop receipt")?;
    if receipt.owner_run_id.is_some()
        || receipt.generation.as_deref() != Some(generation)
        || receipt.attempt_id.as_deref() != Some(attempt)
        || receipt.disk_id.as_deref() != Some(disk)
        || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
    {
        return Err("recorded stop owner, generation, attempt or disk differs from caller".into());
    }
    Ok(())
}

/// Remove only the Firecracker footprint bound to this exact stop
/// receipt. A retained manifest with older attempts is not sufficient
/// evidence to delete those jails. An already-absent authorized jail or
/// workspace can be retried; uncertain custody is never treated as absence.
#[cfg(unix)]
fn remove_provider_artifacts(
    paths: &ResolvedPaths,
    name: &str,
    generation: &str,
    receipt_attempt_id: Option<&str>,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let executable = firecracker::exec_file_name(&firecracker_configured_bin(paths))?;
        remove_provider_artifacts_with_check(
            &paths.state_dir,
            name,
            FirecrackerPurgeScope {
                generation,
                attempt: receipt_attempt_id,
                executable: &executable,
            },
            firecracker::refuse_jail_in_use,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (generation, receipt_attempt_id);
        match std::fs::symlink_metadata(paths.state_dir.join(name).join("provider.json")) {
            Ok(_) => Err("Firecracker provider purge requires a native Linux host".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("cannot inspect provider metadata: {error}")),
        }
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Clone, Copy)]
struct FirecrackerPurgeScope<'a> {
    generation: &'a str,
    attempt: Option<&'a str>,
    executable: &'a str,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn remove_provider_artifacts_with_check(
    state: &std::path::Path,
    name: &str,
    scope: FirecrackerPurgeScope<'_>,
    require_jails_quiet: impl FnOnce(&std::path::Path, &[PathBuf]) -> Result<(), String>,
) -> Result<(), String> {
    let manifest = state.join(name).join("provider.json");
    let Some(bytes) = evidence_bytes(&manifest)? else {
        return Ok(());
    };
    let artifacts = firecracker_artifacts::ProviderArtifacts::parse(&bytes, state, name)?;
    let attempt = scope
        .attempt
        .filter(|value| is_valid_attempt_id(value))
        .ok_or("provider purge requires an exact stop receipt attempt")?;
    if artifacts.jails.len() != 1 {
        return Err("provider purge cannot prove ownership of additional jail entries".into());
    }
    if !manifest_matches_attempt(&artifacts.jails, scope.executable, attempt) {
        return Err(
            "provider manifest does not match the stop receipt and configured executable".into(),
        );
    }
    let generation = scope.generation;
    if !is_valid_generation(generation)
        || artifacts.workspace != format!("workspace-{name}-{generation}.ext4")
    {
        return Err("provider workspace does not match the stop receipt generation".into());
    }
    let workspace = state.join(&artifacts.workspace);
    let workspace_exists = match std::fs::symlink_metadata(&workspace) {
        Ok(metadata) if metadata.is_file() => true,
        Ok(_) => {
            return Err(format!(
                "workspace {} is not a regular file",
                workspace.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(format!(
                "cannot inspect workspace {}: {error}",
                workspace.display()
            ));
        }
    };
    let jails = artifacts.jail_dirs(state);
    require_jails_quiet(state, &jails)?;
    for jail in &jails {
        if let Err(error) = std::fs::remove_dir_all(jail)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("cannot remove jail {}: {error}", jail.display()));
        }
    }
    if workspace_exists {
        std::fs::remove_file(&workspace)
            .map_err(|error| format!("cannot remove workspace {}: {error}", workspace.display()))?;
    }
    Ok(())
}

/// Remove only artifacts the native provider and its project registry create. Inspect
/// the complete directory before the first mutation; unknown entries,
/// directories, and symlinks are preserved and make purge fail closed.
fn purge_instance_directory(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if !dir.exists() {
        return Ok(());
    }
    let dir_type = std::fs::symlink_metadata(dir)?.file_type();
    if !dir_type.is_dir() || dir_type.is_symlink() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "instance path is not a real directory",
        ));
    }
    // instance.conf is the vmcrate project registry in the same instance slot;
    // provider.json is the provider's self-describing footprint.
    let allowed = [
        "instance.conf",
        "instance.json",
        "disk.json",
        "overlay.img",
        "provider.json",
    ];
    let mut entries = Vec::new();
    let mut disk_proof = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !allowed.iter().any(|candidate| name == *candidate) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unrecognized instance artifact: {}", name.to_string_lossy()),
            ));
        }
        let kind = entry.file_type()?;
        if !kind.is_file() || kind.is_symlink() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "instance artifact is not a regular file: {}",
                    name.to_string_lossy()
                ),
            ));
        }
        if name == "disk.json" {
            disk_proof = Some(entry.path());
        } else {
            entries.push(entry.path());
        }
    }
    for entry in entries {
        std::fs::remove_file(entry)?;
    }
    // Preserve the disk identity for retry if removal of any payload fails.
    if let Some(disk_proof) = disk_proof {
        std::fs::remove_file(disk_proof)?;
    }
    std::fs::remove_dir(dir)
}

#[cfg(unix)]
fn is_recorded_socket(
    path: Option<&std::path::Path>,
    entry: &std::fs::DirEntry,
) -> std::io::Result<bool> {
    use std::os::unix::fs::FileTypeExt as _;
    Ok(path == Some(entry.path().as_path()) && entry.file_type()?.is_socket())
}

fn validate_instance_directory(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if !dir.exists() {
        return Ok(());
    }
    let dir_type = std::fs::symlink_metadata(dir)?.file_type();
    if !dir_type.is_dir() || dir_type.is_symlink() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "instance path is not a real directory",
        ));
    }
    let allowed = [
        "instance.conf",
        "instance.json",
        "disk.json",
        "overlay.img",
        "provider.json",
    ];
    #[cfg(unix)]
    let recorded_socket = std::fs::read(dir.join("instance.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value["socket_path"].as_str().map(PathBuf::from));
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !allowed.iter().any(|candidate| name == *candidate) {
            #[cfg(unix)]
            if is_recorded_socket(recorded_socket.as_deref(), &entry)? {
                continue;
            }
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unrecognized instance artifact: {}", name.to_string_lossy()),
            ));
        }
        let kind = entry.file_type()?;
        if !kind.is_file() || kind.is_symlink() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "instance artifact is not a regular file: {}",
                    name.to_string_lossy()
                ),
            ));
        }
    }
    Ok(())
}

/// The state manifest that maps image digests to local bundles:
/// `$STATE_DIR/images/manifest.json`.
fn manifest_path(paths: &ResolvedPaths) -> PathBuf {
    paths.state_dir.join("images").join("manifest.json")
}

#[derive(Debug, Serialize, Deserialize)]
struct ImageManifest {
    schema_version: u8,
    images: Vec<ImageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ImageRecord {
    digest: String,
    path: PathBuf,
    added_unix: u64,
}

fn read_manifest(paths: &ResolvedPaths) -> Result<ImageManifest, String> {
    let path = manifest_path(paths);
    let source = match std::fs::read_to_string(&path) {
        Ok(source) => source,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ImageManifest {
                schema_version: 1,
                images: Vec::new(),
            });
        }
        Err(e) => return Err(format!("cannot read manifest {}: {e}", path.display())),
    };
    let manifest: ImageManifest = serde_json::from_str(&source)
        .map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    if manifest.schema_version != 1 {
        return Err(format!(
            "manifest {} has unsupported schema_version {}",
            path.display(),
            manifest.schema_version
        ));
    }
    Ok(manifest)
}

fn write_manifest(paths: &ResolvedPaths, manifest: &ImageManifest) -> Result<(), String> {
    let path = manifest_path(paths);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let bytes =
        serde_json::to_vec_pretty(manifest).map_err(|e| format!("cannot encode manifest: {e}"))?;
    // Publish through a same-directory rename: a concurrent read-only
    // resolve never sees a torn manifest, and a crashed add cannot leave
    // half of a manifest behind.
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot publish {}: {e}", path.display()))
}

/// The content-addressed store object for a digest: the only location a
/// manifest record may canonically point at.
fn object_dir(paths: &ResolvedPaths, digest: &str) -> PathBuf {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    paths.state_dir.join("images").join("objects").join(hex)
}

/// Publish a store object's files at mode 0644 explicitly, whatever the
/// importing umask was: the object store lives under the caller-private
/// 0700 state root, so the group/other bits expose nothing on the host,
/// and the Firecracker provider stages the object with a hard link — the
/// link shares the inode, so the published mode is what the jailed VMM
/// sees (staging never chmods a shared inode). Applied to a fresh
/// publish AND to a dedup hit: a re-added bundle re-applies the mode to
/// an object an older build may have published at its import mode.
#[cfg(unix)]
fn publish_object_modes(object: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for name in ["vmlinux", "rootfs.ext4"] {
        let path = object.join(name);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("cannot set mode 0644 on {}: {e}", path.display()))?;
    }
    Ok(())
}

/// A private staging directory for one import in flight.
fn staging_dir(paths: &ResolvedPaths) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    paths
        .state_dir
        .join("images")
        .join(format!("staging-{}-{nanos}", std::process::id()))
}

/// The bounded cross-process manifest lock: a create-exclusive lock file
/// waited for with a deadline. Stale locks are never stolen — an
/// administrator removes the file. The read-only resolve path takes no
/// lock and creates no files.
struct ManifestGuard(PathBuf);

impl Drop for ManifestGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn lock_manifest(paths: &ResolvedPaths) -> Result<ManifestGuard, String> {
    let path = paths.state_dir.join("images").join("manifest.lock");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(ManifestGuard(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "manifest lock {} is held by another process; if no image add is \
                         running, remove the stale lock file",
                        path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("cannot lock manifest {}: {e}", path.display())),
        }
    }
}

/// `vmicro image add` — publish a bundle into the content-addressed store
/// under its canonical digest. The bytes are hashed while they are copied
/// into a private staging directory, so the digest describes exactly the
/// bytes that get published; the caller's path is never opened again after
/// verification. A caller expectation that disagrees is a refuse, never an
/// override.
fn image_add(path: &std::path::Path, expected: Option<&str>, paths: &ResolvedPaths) -> u8 {
    if !path.is_dir() {
        eprintln!("image path {} is not a directory", path.display());
        return 2;
    }
    for required in ["vmlinux", "rootfs.ext4"] {
        if !path.join(required).is_file() {
            eprintln!(
                "image directory {} is missing required file: {required}",
                path.display()
            );
            return 2;
        }
    }
    let staging = staging_dir(paths);
    if let Err(e) = std::fs::create_dir_all(&staging) {
        eprintln!("cannot create staging dir {}: {e}", staging.display());
        return 2;
    }
    let published = publish_bundle(path, expected, &staging, paths);
    match published {
        Ok(digest) => {
            // One output for every success path — the digest.
            println!("{digest}");
            0
        }
        Err(message) => {
            let _ = std::fs::remove_dir_all(&staging);
            eprintln!("{message}");
            2
        }
    }
}

/// Hash + copy the bundle into `staging`, then publish the staging copy as
/// the store object under the manifest lock and record it. Returns the
/// digest. Every record written here points at the store object: relative
/// or otherwise ad-hoc paths never become the canonical identity.
fn publish_bundle(
    source: &std::path::Path,
    expected: Option<&str>,
    staging: &std::path::Path,
    paths: &ResolvedPaths,
) -> Result<String, String> {
    let digest = hash_bundle(source, Some(staging))?;
    if let Some(expected) = expected.filter(|expected| *expected != digest) {
        return Err(format!(
            "digest mismatch for {}: expected {expected}, computed {digest}",
            source.display()
        ));
    }
    let object = object_dir(paths, &digest);
    let _guard = lock_manifest(paths)?;
    // Re-read under the lock: a concurrent add may have published anything.
    let mut manifest = read_manifest(paths)?;
    if object.is_dir() {
        // A content-addressed path can still be corrupted after publication.
        // Verify it before treating this import as a successful repeat.
        match hash_bundle(&object, None) {
            Ok(current) if current == digest => {}
            Ok(current) => {
                return Err(format!(
                    "published object {} no longer holds its published bytes \
                     (now {current}); re-import refused",
                    object.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "published object {} no longer holds its published bytes \
                     ({error}); re-import refused",
                    object.display()
                ));
            }
        }
        // The dedup hit re-applies the published modes: an object
        // published by an older build may still carry its import mode
        // (0600), and the jailed VMM reaches the object only through
        // those bits. Idempotent — it is the store's own object under
        // the 0700 state root.
        #[cfg(unix)]
        publish_object_modes(&object)?;
        let _ = std::fs::remove_dir_all(staging);
    } else {
        if let Some(parent) = object.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        std::fs::rename(staging, &object)
            .map_err(|e| format!("cannot publish {}: {e}", object.display()))?;
        #[cfg(unix)]
        publish_object_modes(&object)?;
    }
    if let Some(record) = manifest.images.iter_mut().find(|r| r.digest == digest) {
        if record.path == object {
            return Ok(digest); // idempotent re-add
        }
        // A legacy record points at an arbitrary user path: canonicalize it
        // to the store object — the bytes are digest-identical by
        // construction, so this replaces ambiguity, not content.
        record.path = object.clone();
        write_manifest(paths, &manifest)?;
        return Ok(digest);
    }
    manifest.images.push(ImageRecord {
        digest: digest.clone(),
        path: object.clone(),
        added_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    });
    write_manifest(paths, &manifest)?;
    Ok(digest)
}

/// `vmicro image resolve` — print the recorded store object for a digest
/// after proving it still holds the published bytes. A legacy record
/// (pointing at an arbitrary user path), a damaged object, or a missing
/// file is a refusal, never a silently stale answer. Read-only: no locks,
/// no copies, no files created.
fn image_resolve(digest: &str, paths: &ResolvedPaths) -> u8 {
    if !valid_digest(digest) {
        eprintln!("image digest must use sha256:<64 hex>");
        return 2;
    }
    let manifest = match read_manifest(paths) {
        Ok(manifest) => manifest,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let Some(record) = manifest.images.iter().find(|r| r.digest == digest) else {
        eprintln!("no recorded image for {digest}");
        return 1;
    };
    let object = object_dir(paths, digest);
    if record.path != object {
        eprintln!(
            "recorded image for {digest} uses the legacy path {}; re-register it explicitly \
             with `vmicro image add --path <bundle>`",
            record.path.display()
        );
        return 1;
    }
    for required in ["vmlinux", "rootfs.ext4"] {
        if !record.path.join(required).is_file() {
            eprintln!(
                "recorded image {} for {digest} is missing required file: {required}",
                record.path.display()
            );
            return 1;
        }
    }
    // Byte verification at use: re-hash the pinned object right now and
    // compare it with the digest being resolved.
    match hash_bundle(&object, None) {
        Ok(current) if current == digest => {}
        Ok(current) => {
            eprintln!(
                "recorded image {} for {digest} no longer holds its published bytes \
                 (now {current}); refusing to resolve",
                record.path.display()
            );
            return 1;
        }
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    }
    println!("{}", record.path.display());
    0
}

fn valid_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The read chunk size for image hashing and copying: peak memory is
/// bounded by this buffer no matter how large the rootfs is.
const IMAGE_CHUNK_BYTES: usize = 64 * 1024;

fn write_staged_image_chunk(
    output: Option<&mut std::fs::File>,
    chunk: &[u8],
    source: &std::path::Path,
) -> Result<(), String> {
    if let Some(output) = output {
        output
            .write_all(chunk)
            .map_err(|e| format!("cannot write the staged copy of {}: {e}", source.display()))?;
    }
    Ok(())
}

/// The canonical bundle digest (docs/contract.md): version-tagged,
/// length-framed SHA-256 over `vmlinux` then `rootfs.ext4`, in that fixed
/// order. Deterministic for the same bundle bytes. The bytes are streamed
/// in bounded chunks; when `copy_to` is given, the same bytes are written
/// there while they are hashed, so the published copy is exactly the
/// hashed input. The declared length comes from the file metadata and is
/// hashed ahead of the bytes; a stream that does not match the declared
/// count (the file changed mid-read) aborts.
fn hash_bundle(dir: &std::path::Path, copy_to: Option<&std::path::Path>) -> Result<String, String> {
    let mut hash = Sha256State::new();
    hash.update(b"vmicro-image-v1");
    for name in ["vmlinux", "rootfs.ext4"] {
        let source = dir.join(name);
        let declared = std::fs::metadata(&source)
            .map_err(|e| format!("cannot stat {}: {e}", source.display()))?
            .len();
        hash.update(&declared.to_le_bytes());
        let mut input = std::fs::File::open(&source)
            .map_err(|e| format!("cannot read {}: {e}", source.display()))?;
        let mut output = match copy_to {
            Some(dest) => {
                let target = dest.join(name);
                Some(
                    std::fs::File::create(&target)
                        .map_err(|e| format!("cannot create {}: {e}", target.display()))?,
                )
            }
            None => None,
        };
        let mut buffer = vec![0u8; IMAGE_CHUNK_BYTES];
        let mut streamed = 0u64;
        loop {
            let read = input
                .read(&mut buffer)
                .map_err(|e| format!("cannot read {}: {e}", source.display()))?;
            if read == 0 {
                break;
            }
            hash.update(&buffer[..read]);
            write_staged_image_chunk(output.as_mut(), &buffer[..read], &source)?;
            streamed += read as u64;
        }
        if streamed != declared {
            return Err(format!(
                "{} changed while it was being read: declared {declared} bytes, read {streamed}",
                source.display()
            ));
        }
        if let Some(output) = output {
            output.sync_all().map_err(|e| {
                format!("cannot flush the staged copy of {}: {e}", source.display())
            })?;
        }
    }
    Ok(format!("sha256:{}", hash.finish_hex()))
}

#[derive(Debug, Deserialize, Serialize)]
struct SpawnInput {
    #[serde(default = "default_spawn_intent")]
    intent: String,
    name: String,
    image: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_digest: Option<String>,
    kernel: Option<PathBuf>,
    rootfs: Option<PathBuf>,
    initrd: Option<PathBuf>,
    overlay: Option<PathBuf>,
    cpu: u32,
    memory_mb: u32,
    vsock_socket: String,
    vsock_port_id: Option<u16>,
    #[serde(default)]
    owner_run_id: Option<String>,
    /// The caller's generation binding for this spawn. Absent means the
    /// runtime generates one; present-but-invalid refuses the spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disk_id: Option<String>,
    #[serde(default)]
    forwards: Vec<ForwardSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resume_from_attempt: Option<String>,
}

fn default_spawn_intent() -> String {
    "create".into()
}

fn resolve_spawn_spec(mut spec: SpawnInput) -> Result<(PathBuf, PathBuf, SpawnInput), String> {
    validate_name(&spec.name)?;
    if !matches!(spec.intent.as_str(), "create" | "resume") {
        return Err("intent must be create or resume".into());
    }
    if let Some(disk_id) = &spec.disk_id
        && (disk_id.len() != 32
            || !disk_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    {
        return Err("disk_id must be 32 lowercase hexadecimal characters".into());
    }
    if spec.intent == "resume" && spec.overlay.is_none() {
        return Err("resume requires the previous disk".into());
    }
    if let Some(owner) = &spec.owner_run_id {
        validate_name(owner).map_err(|_| "invalid owner_run_id".to_string())?;
    }
    validate_forwards(&spec.forwards)?;
    if let Some(digest) = &spec.image_digest
        && !valid_digest(digest)
    {
        return Err(
            "invalid image_digest: expected sha256: followed by 64 lowercase hex characters".into(),
        );
    }
    if let Some(generation) = &spec.generation
        && !is_valid_generation(generation)
    {
        return Err("invalid generation: expected up to 64 hex digits".into());
    }
    if let Some(attempt) = &spec.attempt_id
        && !is_valid_attempt_id(attempt)
    {
        return Err("invalid attempt_id: expected 32 hexadecimal characters".into());
    }
    forwarded_cmdline(&spec.forwards)?;
    if spec.cpu == 0 {
        return Err("cpu must be positive".into());
    }
    if spec.memory_mb == 0 {
        return Err("memory_mb must be positive".into());
    }
    if spec.vsock_socket.is_empty() {
        return Err("vsock_socket is required".into());
    }
    let (kernel, rootfs) = match (spec.image.take(), spec.kernel.take(), spec.rootfs.take()) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err("specify image OR kernel and rootfs, not both".into());
        }
        (Some(image), None, None) => {
            let kernel = image.join("vmlinux");
            let rootfs = image.join("rootfs.ext4");
            for path in [&kernel, &rootfs] {
                if !path.is_file() {
                    return Err(format!(
                        "image missing required file: {}",
                        path.file_name().unwrap().to_string_lossy()
                    ));
                }
            }
            if let Some(expected) = &spec.image_digest {
                let actual = hash_bundle(&image, None)?;
                if &actual != expected {
                    return Err("image bytes no longer match the pinned digest".into());
                }
            }
            (kernel, rootfs)
        }
        (None, Some(kernel), Some(rootfs)) => {
            if spec.image_digest.is_some() {
                return Err("digest pinning requires the image bundle form".into());
            }
            (kernel, rootfs)
        }
        _ => return Err("specify image OR both kernel and rootfs".into()),
    };
    Ok((kernel, rootfs, spec))
}

/// Publish a pinned boot bundle from the exact bytes copied to the store.
#[cfg(unix)]
fn pin_spawn_bundle(
    kernel: PathBuf,
    rootfs: PathBuf,
    spec: &SpawnInput,
    paths: &ResolvedPaths,
) -> Result<(PathBuf, PathBuf), String> {
    let Some(digest) = spec.image_digest.as_deref() else {
        return Ok((kernel, rootfs));
    };
    // resolve_spawn_spec has already validated the bundle form and
    // consumes spec.image. The kernel path belongs to that bundle.
    let source = kernel.parent().ok_or("pinned spawn requires a bundle")?;
    if spec.initrd.is_some() {
        return Err("pinned spawn cannot use an initrd outside the bundle digest".into());
    }
    let staging = staging_dir(paths);
    std::fs::create_dir_all(&staging).map_err(|error| error.to_string())?;
    let published = publish_bundle(source, Some(digest), &staging, paths);
    if published.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    let object = object_dir(paths, &published?);
    Ok((object.join("vmlinux"), object.join("rootfs.ext4")))
}

fn validate_forwards(forwards: &[ForwardSpec]) -> Result<(), String> {
    if forwards.len() > 8 {
        return Err("forwards exceeds limit 8".into());
    }
    let mut ports = std::collections::BTreeSet::new();
    for f in forwards {
        if !(1025..=u16::MAX).contains(&f.port) {
            return Err(format!(
                "forward port {} must be 1025-65535 (control port 1024 reserved)",
                f.port
            ));
        }
        if !ports.insert(f.port) {
            return Err(format!("duplicate forward port {}", f.port));
        }
        if !f.guest_socket.starts_with('/') || f.guest_socket.as_bytes().contains(&0) {
            return Err(format!(
                "forward {} guest_socket must be an absolute unix path",
                f.port
            ));
        }
    }
    Ok(())
}

fn forwarded_cmdline(forwards: &[ForwardSpec]) -> Result<String, String> {
    const MAX: usize = 2048;
    // Use the same command line as Firecracker. Non-Unix hosts retain
    // the x86_64 template for length validation, not for native spawn.
    let arch = if cfg!(unix) {
        std::env::consts::ARCH
    } else {
        "x86_64"
    };
    let mut line = String::from(guest_boot::guest_boot_args(arch)?);
    for f in forwards {
        line.push_str(&format!(" --forward {}:{}", f.port, f.guest_socket));
    }
    if line.len() > MAX {
        return Err(format!(
            "vmagent kernel command line exceeds limit {MAX} bytes"
        ));
    }
    Ok(line)
}

/// One file's `sha256:…` digest, streamed like bundles, so the Firecracker
/// staging can verify a copied asset against its pinned bytes.
#[cfg(target_os = "linux")]
fn hash_file(path: &std::path::Path) -> Result<String, String> {
    let mut hash = Sha256State::new();
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(format!("sha256:{}", hash.finish_hex()))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn(paths: &ResolvedPaths) -> u8 {
    #[cfg(target_os = "linux")]
    if std::env::var_os("VMICRO_FC_BIN").is_some() || paths.config.fc_bin.is_some() {
        return spawn_firecracker(paths);
    }
    let _ = paths;
    eprintln!("no platform runtime for this host yet");
    2
}

/// Admit the provider's JSON before resolving image files or pinning a bundle.
#[cfg(any(target_os = "linux", test))]
fn decode_firecracker_spawn_spec(input: &[u8]) -> Result<SpawnInput, String> {
    let spec: SpawnInput =
        serde_json::from_slice(input).map_err(|error| format!("invalid spec: {error}"))?;
    if !spec.forwards.is_empty() {
        return Err("port forwards are not supported on the Firecracker provider".into());
    }
    Ok(spec)
}

#[cfg(target_os = "linux")]
fn firecracker_owns_resume_disk(spec: &SpawnInput, paths: &ResolvedPaths) -> bool {
    verify_resume_ownership(
        &spec.name,
        &OwnershipExpected {
            generation: spec.generation.as_deref(),
            attempt_id: None,
            owner_run_id: spec.owner_run_id.as_deref(),
            disk_id: spec.disk_id.as_deref(),
        },
        spec.attempt_id.as_deref(),
        paths,
    )
}

/// A discarded manifest is not evidence of an empty history. Only the
/// current scoped receipt can authorize the one previous jail that we retain.
#[cfg(target_os = "linux")]
fn verified_firecracker_resume_footprint(
    spec: &SpawnInput,
    paths: &ResolvedPaths,
) -> Result<Option<firecracker_artifacts::ProviderArtifacts>, String> {
    if spec.intent != "resume" {
        return Ok(None);
    }
    let generation = spec
        .generation
        .as_deref()
        .filter(|g| is_valid_generation(g))
        .ok_or("resume requires an exact generation")?;
    let disk = spec
        .disk_id
        .as_deref()
        .filter(|disk| is_valid_attempt_id(disk))
        .ok_or("resume requires an exact disk id")?;
    let next = spec
        .attempt_id
        .as_deref()
        .filter(|id| is_valid_attempt_id(id))
        .ok_or("resume requires a new attempt id")?;
    let scope = receipt_scope(&spec.name, paths)?.ok_or("missing scoped prior receipt")?;
    let receipt = read_resume_receipt_ref(&spec.name, &scope, paths)?
        .ok_or("missing scoped prior receipt")?;
    let prior = receipt
        .attempt_id
        .as_deref()
        .filter(|id| is_valid_attempt_id(id))
        .ok_or("missing receipt attempt id")?;
    if prior.eq_ignore_ascii_case(next)
        || spec
            .resume_from_attempt
            .as_deref()
            .is_some_and(|expected| expected != prior)
        || receipt.generation.as_deref() != Some(generation)
        || receipt.owner_run_id != spec.owner_run_id
        || receipt.disk_id.as_deref() != Some(disk)
        || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
    {
        return Err("prior stop receipt does not match this resume".into());
    }
    let exec = firecracker::exec_file_name(&firecracker_configured_bin(paths))?;
    let footprint = firecracker::read_resume_manifest(&paths.state_dir, &spec.name)?;
    if !manifest_matches_attempt(&footprint.jails, &exec, prior)
        || footprint.workspace != format!("workspace-{}-{generation}.ext4", spec.name)
        || jail_short_id(next) == jail_short_id(prior)
    {
        return Err(
            "resume requires exactly one prior jail and workspace bound to its receipt".into(),
        );
    }
    Ok(Some(footprint))
}

#[cfg(target_os = "linux")]
fn spawn_firecracker(paths: &ResolvedPaths) -> u8 {
    let mut input = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut input) {
        eprintln!("spawn: stdin: {e}");
        return 2;
    }
    let spec = match decode_firecracker_spawn_spec(&input) {
        Ok(spec) => spec,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    if spec.intent == "create" && spec.resume_from_attempt.is_some() {
        eprintln!("spawn: create cannot name a prior attempt");
        return 2;
    }
    let (kernel, rootfs, spec) = match resolve_spawn_spec(spec) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spawn: {e}");
            return 2;
        }
    };
    if spec.intent == "resume" && !firecracker_owns_resume_disk(&spec, paths) {
        eprintln!("spawn: resume ownership proof missing or mismatched");
        return 2;
    }
    if spec.intent == "resume"
        && let Some(owner) = spec.owner_run_id.as_deref()
        && !scoped_guest_stop_matches(
            &spec.name,
            (
                spec.generation.as_deref(),
                spec.resume_from_attempt.as_deref(),
                Some(owner),
                spec.disk_id.as_deref(),
            ),
            paths,
        )
    {
        eprintln!("spawn: exact prior guest shutdown proof required");
        return 2;
    }
    let prior_footprint = if spec.owner_run_id.is_none() {
        match verified_firecracker_resume_footprint(&spec, paths) {
            Ok(footprint) => footprint,
            Err(error) => {
                eprintln!("spawn: {error}");
                return 2;
            }
        }
    } else {
        None
    };
    if let Err(error) = linux_process::require_pidfd_support() {
        eprintln!("spawn: Firecracker requires observable process-wide pidfd exit: {error}");
        return 2;
    }
    let (kernel, rootfs) = match pin_spawn_bundle(kernel, rootfs, &spec, paths) {
        Ok(bundle) => bundle,
        Err(error) => {
            eprintln!("spawn: cannot pin boot bundle: {error}");
            return 2;
        }
    };
    let fc = firecracker_configured_bin(paths);
    let jailer = firecracker_configured_jailer(paths);
    let generation = match spawn_generation(spec.generation.as_deref()) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("spawn: {e}");
            return 2;
        }
    };
    let attempt_id = spec.attempt_id.clone().unwrap_or_else(|| {
        mint_attempt_id(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        )
    });
    let disk_id = spec.disk_id.clone().unwrap_or_else(|| attempt_id.clone());
    let digest = spec.image_digest.clone().unwrap_or_else(|| {
        hash_bundle(kernel.parent().unwrap_or(&kernel), None)
            .unwrap_or_else(|_| "unverified-local-image".into())
    });
    // D6: the vsock CID is allocated per attempt under the lifecycle lock
    // and persisted in the record; the dialer later reads it back from the
    // record instead of deriving it from the name. The allocation lock is a
    // crash-safe flock held only for the scan-and-pick window; the
    // lifecycle lock spans the whole provider start and record write.
    let _lifecycle = match lock_instance_lifecycle(&paths.state_dir, &spec.name) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("spawn: cannot lock instance {}: {error}", spec.name);
            return 2;
        }
    };
    if let Err(error) =
        firecracker_purge_v2::require_no_pending(&paths.state_dir, &_lifecycle, &spec.name)
    {
        eprintln!("spawn: Firecracker Purge transaction is unresolved: {error}");
        return 2;
    }
    // Managed and standalone commands share the same lifecycle lock and
    // provider namespace. Neither may dispatch over an unresolved managed start.
    if !managed_start_fence_absent(&spec.name, paths) {
        eprintln!(
            "spawn: managed start unresolved under lifecycle lock; provider dispatch refused"
        );
        return 2;
    }
    if spec.intent == "resume"
        && let Some(owner) = spec.owner_run_id.as_deref()
        && !scoped_guest_stop_matches(
            &spec.name,
            (
                spec.generation.as_deref(),
                spec.resume_from_attempt.as_deref(),
                Some(owner),
                spec.disk_id.as_deref(),
            ),
            paths,
        )
    {
        eprintln!("spawn: prior guest shutdown proof changed under lifecycle lock");
        return 2;
    }
    if spec.intent == "resume"
        && (!firecracker_owns_resume_disk(&spec, paths)
            || (spec.owner_run_id.is_none()
                && !matches!(verified_firecracker_resume_footprint(&spec, paths), Ok(observed) if observed == prior_footprint)))
    {
        eprintln!("spawn: prior jail proof changed under lifecycle lock");
        return 2;
    }
    if spec.intent == "create"
        && let Some(owner) = spec.owner_run_id.as_deref()
        && let Err(error) = firecracker_retirement::admit_create(
            firecracker_retirement::NewRun {
                name: &spec.name,
                owner,
                generation: &generation,
                attempt: &attempt_id,
                disk: &disk_id,
            },
            paths,
        )
    {
        eprintln!("spawn: {error}");
        return 2;
    }
    let cid = match lock_cid_allocation(&paths.state_dir) {
        Ok(_guard) => match firecracker::scan_used_vsock_cids(&paths.state_dir) {
            Ok(used) => firecracker::allocate_cid(used),
            Err(error) => {
                eprintln!("spawn: {error}");
                return 2;
            }
        },
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let managed = spec.owner_run_id.is_some();
    let mut history = spec.owner_run_id.as_ref().map(|owner| {
        firecracker_history::OwnedStart::new(
            paths,
            firecracker_artifacts::footprint::MachineBinding {
                name: spec.name.clone(),
                owner_run_id: owner.clone(),
                generation: generation.clone(),
                disk_id: disk_id.clone(),
            },
            &attempt_id,
            spec.resume_from_attempt.as_deref(),
        )
    });
    if let Some(owned) = &history
        && let Err(error) = owned.admit_resume()
    {
        eprintln!("spawn: {error}");
        return 2;
    }
    let fence = if managed {
        match begin_firecracker_spawn(&spec, &generation, &attempt_id, &disk_id, paths) {
            Ok(fence) => Some(fence),
            Err(error) => {
                eprintln!("spawn: existing or unresolved managed start fence: {error}");
                return 2;
            }
        }
    } else {
        None
    };
    let mut account = |stage: firecracker::OwnedSpawnStage<'_>| {
        history
            .as_mut()
            .ok_or("missing Firecracker footprint writer")?
            .observe(stage)
    };
    let result = firecracker::spawn(
        &firecracker::SpawnSpec {
            name: spec.name.clone(),
            generation: generation.clone(),
            kernel: kernel.clone(),
            rootfs: rootfs.clone(),
            overlay: spec.overlay.clone(),
            cpu: spec.cpu,
            memory_mb: spec.memory_mb,
            intent: spec.intent.clone(),
            disk_id: disk_id.clone(),
            digest,
            jail_id: jail_short_id(&attempt_id),
            shutdown_attempt: spec.owner_run_id.as_ref().map(|_| attempt_id.clone()),
            prior_footprint,
            port: spec.vsock_port_id.unwrap_or(1024),
            cid,
        },
        &paths.state_dir,
        &fc,
        &jailer,
        &PathBuf::from("mkfs.ext4"),
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
        &hash_file,
        managed.then_some(&mut account as &mut firecracker::OwnedSpawnAccounting<'_>),
    );
    match result {
        Ok(spawned) => {
            let dir = paths.state_dir.join(&spec.name);
            // Every failure of the supervisor AFTER the provider spawn
            // returned runs the same failure guard: the started VMM is
            // stopped, the jail is swept fail-closed, and the recorded
            // artifacts are removed per the verdict — never an unmanaged
            // VM with no record.
            let recorded = (|| -> Result<(), String> {
                if let Err(e) = std::fs::create_dir_all(&dir) {
                    return Err(format!("state directory: {e}"));
                }
                let instance = Instance {
                    pid: spawned.pid,
                    socket_path: spawned.vsock_socket.clone(),
                    image: kernel.parent().unwrap_or(&kernel).display().to_string(),
                    created_unix: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    generation: Some(generation),
                    attempt_id: Some(attempt_id),
                    disk_id: Some(disk_id),
                    spawn_claim_id: None,
                    service_id: None,
                    hyperv_vmid: None,
                    owner_run_id: spec.owner_run_id.clone(),
                    proc_start: Some(spawned.proc_start),
                    transport: Some(Transport::Vsock),
                    vsock_cid: Some(cid),
                    forwards: spec.forwards.clone(),
                };
                let bytes = serde_json::to_vec(&instance)
                    .map_err(|e| format!("write instance registry: {e}"))?;
                if managed {
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(dir.join("instance.json"))
                        .map_err(|e| e.to_string())?;
                    file.write_all(&bytes)
                        .and_then(|()| file.sync_all())
                        .and_then(|()| std::fs::File::open(&dir)?.sync_all())
                        .map_err(|e| e.to_string())?;
                } else {
                    std::fs::write(dir.join("instance.json"), &bytes)
                        .map_err(|e| format!("write instance registry: {e}"))?;
                }
                // The recorded identity must re-derive immediately after the
                // record exists: the same start token must still answer for the
                // recorded pid, or this spawn fails and the started VMM is
                // cleaned up instead of leaking an unmanaged provider.
                let verified = instance.proc_start.is_some()
                    && process_start_token(spawned.pid) == instance.proc_start
                    && non_running_process_state(spawned.pid).is_none();
                if !verified {
                    return Err("recorded provider identity failed verification".into());
                }
                Ok(())
            })();
            match recorded {
                Ok(()) => match fence
                    .as_deref()
                    .map(clear_firecracker_spawn_fence)
                    .transpose()
                {
                    Ok(_) => 0,
                    Err(error) => {
                        eprintln!(
                            "spawn: managed launch record committed but fence clearance uncertain: {error}"
                        );
                        2
                    }
                },
                Err(what) if managed => {
                    eprintln!(
                        "spawn: managed provider possibly running (pid {} birth {}); state and fence retained: {what}",
                        spawned.pid, spawned.proc_start
                    );
                    2
                }
                Err(what) => {
                    // No instance record survives a failed spawn — not
                    // even a partial one; the jail removal takes the
                    // vsock socket with it.
                    let _ = std::fs::remove_file(dir.join("instance.json"));
                    eprintln!(
                        "spawn: {}",
                        firecracker::supervisor_spawn_failure(&spawned, &spec.intent, what)
                    );
                    2
                }
            }
        }
        Err(e) => {
            if let Some(fence) = fence.as_deref()
                && !e.starts_with(firecracker::MANAGED_SPAWN_HOLD)
                && let Err(error) = clear_firecracker_spawn_fence(fence)
            {
                eprintln!("spawn: pre-dispatch fence retained: {error}");
            }
            eprintln!("spawn: {e}");
            2
        }
    }
}

#[cfg(target_os = "linux")]
fn begin_firecracker_spawn(
    spec: &SpawnInput,
    generation: &str,
    attempt: &str,
    disk_id: &str,
    paths: &ResolvedPaths,
) -> Result<PathBuf, String> {
    let namespace = paths.state_dir.join("managed-starts");
    let scope = namespace.join(&spec.name);
    let fence = scope.join("pending.json");
    let bytes = serde_json::to_vec(&serde_json::json!({
        "schema": 1, "stage": "dispatch_fenced", "name": spec.name,
        "generation": generation, "attempt_id": attempt, "disk_id": disk_id,
        "owner_run_id": spec.owner_run_id, "intent": spec.intent
    }))
    .map_err(|error| error.to_string())?;
    ReceiptStore::open(&paths.state_dir, &namespace, &scope)
        .map_err(|error| error.to_string())?
        .publish_new(ReceiptArtifact::Stop, &fence, &bytes)
        .map_err(|error| error.to_string())?;
    Ok(fence)
}

#[cfg(target_os = "linux")]
fn clear_firecracker_spawn_fence(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_file(path)?;
    std::fs::File::open(
        path.parent()
            .ok_or_else(|| std::io::Error::other("missing fence scope"))?,
    )?
    .sync_all()
}

#[cfg(windows)]
fn spawn(paths: &ResolvedPaths) -> u8 {
    let mut input = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut input) {
        eprintln!("spawn: stdin: {e}");
        return 2;
    }
    let spec: SpawnInput = match serde_json::from_slice(&input) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("spawn: invalid spec: {e}");
            return 2;
        }
    };
    if let Err(e) = validate_name(&spec.name).and_then(|_| {
        if let Some(attempt) = &spec.attempt_id { if !is_valid_attempt_id(attempt) { return Err("invalid attempt_id: expected 32 hexadecimal characters".into()); } }
        if let Some(digest) = &spec.image_digest {
            if !valid_digest(digest) {
                return Err("invalid image_digest: expected sha256: followed by 64 lowercase hex characters".into());
            }
            return Err("digest pinning requires the image bundle form supported by this provider".into());
        }
        if let Some(generation) = &spec.generation
            && !is_valid_generation(generation)
        {
            return Err("invalid generation: expected up to 64 hex digits".into());
        }
        if spec.cpu == 0 {
            return Err("cpu must be positive".into());
        }
        if spec.memory_mb == 0 {
            return Err("memory_mb must be positive".into());
        }
        Ok(())
    }) {
        eprintln!("spawn: {e}");
        return 2;
    }
    if spec.intent == "resume"
        && (spec.disk_id.is_none()
            || !verify_resume_ownership(
                &spec.name,
                &OwnershipExpected {
                    generation: spec.generation.as_deref(),
                    attempt_id: None,
                    owner_run_id: spec.owner_run_id.as_deref(),
                    disk_id: spec.disk_id.as_deref(),
                },
                spec.attempt_id.as_deref(),
                paths,
            ))
    {
        eprintln!("spawn: resume ownership proof missing or mismatched");
        return 2;
    }
    let image = match (
        spec.image.clone(),
        spec.kernel.as_ref(),
        spec.rootfs.as_ref(),
    ) {
        (Some(image), None, None) => image,
        _ => {
            eprintln!(
                "spawn: Windows Hyper-V requires image (vhdx + boot ESP); kernel/rootfs input is unsupported"
            );
            return 2;
        }
    };
    let dir = paths.state_dir.join(&spec.name);
    let overlay = spec
        .overlay
        .clone()
        .unwrap_or_else(|| dir.join("rootfs-overlay.vhdx"));
    let hyper_spec = hyperv::SpawnSpec {
        name: spec.name.clone(),
        image: image.clone(),
        overlay,
        cpu: spec.cpu,
        memory_mb: spec.memory_mb,
    };
    let powershell = hyperv_powershell(paths);
    let vm_id = match hyperv::spawn_hyper_v(&hyper_spec, &paths.state_dir, &powershell) {
        Ok(vm_id) => vm_id,
        Err(e) => {
            eprintln!("spawn: {e}");
            return 2;
        }
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("spawn: state directory: {e}");
        return 2;
    }
    let instance = Instance {
        pid: std::process::id(),
        socket_path: hyperv::rpc_pipe(&spec.name),
        image: image.to_string_lossy().into_owned(),
        created_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        generation: Some(match spawn_generation(spec.generation.as_deref()) {
            Ok(generation) => generation,
            Err(e) => {
                eprintln!("spawn: {e}");
                return 2;
            }
        }),
        attempt_id: spec.attempt_id.clone(),
        disk_id: spec.disk_id.clone(),
        spawn_claim_id: None,
        service_id: Some(hyperv::format_guid(&hyperv::service_id(&spec.name))),
        hyperv_vmid: Some(vm_id.format()),
        owner_run_id: spec.owner_run_id.clone(),
        proc_start: process_start_token(std::process::id()),
        transport: Some(Transport::NamedPipe),
        vsock_cid: None,
        forwards: spec.forwards.clone(),
    };
    let write_result = serde_json::to_vec(&instance)
        .map(|bytes| std::fs::write(dir.join("instance.json"), bytes))
        .and_then(|io_result| io_result.map_err(serde_json::Error::io));
    match write_result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("spawn: write instance registry: {e}");
            2
        }
    }
}

fn capabilities_document(paths: &ResolvedPaths) -> serde_json::Value {
    #[cfg(target_os = "linux")]
    if std::env::var_os("VMICRO_FC_BIN").is_some() || paths.config.fc_bin.is_some() {
        return format_capabilities(true, firecracker_provider_capabilities(paths));
    }
    let helpers = helper_capabilities::observe(paths);
    #[cfg(target_os = "macos")]
    let provider_ready = helpers.ownership_handshake();
    #[cfg(not(target_os = "macos"))]
    let provider_ready = false;
    format_capabilities(provider_ready, helpers.advertised_fields())
}

fn format_capabilities(provider_ready: bool, helpers: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1, "delegated_spawn": provider_ready,
        "project_flush": provider_ready, "project_guest_shutdown": cfg!(target_os = "linux"),
        "helpers": helpers
    })
}

/// The pure capability table over provider launch facts (the
/// `helper_capability_fields` style): `process_identity` needs process-wide pidfd and proc
/// files the spawn path reads, `disk_id` needs the launch tools AND kvm,
/// and the provider always carries the intent evidence.
#[cfg(any(target_os = "linux", test))]
fn firecracker_helper_capability_fields(
    identity_readable: bool,
    launch_tools_resolved: bool,
    kvm_readable: bool,
) -> serde_json::Value {
    serde_json::json!({
        "process_identity": identity_readable,
        "disk_id": launch_tools_resolved && kvm_readable,
        "intent": true
    })
}

/// Gather the Firecracker provider's own launch facts (the same
/// resolutions as the spawn path) for the capabilities answer.
#[cfg(target_os = "linux")]
fn firecracker_provider_capabilities(paths: &ResolvedPaths) -> serde_json::Value {
    use std::os::unix::fs::FileTypeExt;
    let identity_readable = std::fs::read_dir("/proc/self/fd").is_ok()
        && linux_process::require_pidfd_support().is_ok();
    let launch_tools_resolved = firecracker::resolve_launch_tools(
        &firecracker_configured_bin(paths),
        &firecracker_configured_jailer(paths),
        &PathBuf::from("mkfs.ext4"),
        firecracker::resolve_executable,
    )
    .is_ok();
    // The same probe the spawn path's kvm preflight uses: /dev/kvm must be
    // a character device (never a regular file) and open for read and
    // write. A regular-file stand-in must not advertise disk_id.
    let kvm_readable = firecracker::kvm_accessible_from_probe(
        std::fs::metadata("/dev/kvm").is_ok_and(|metadata| metadata.file_type().is_char_device()),
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok(),
    );
    firecracker_helper_capability_fields(identity_readable, launch_tools_resolved, kvm_readable)
}

/// The configured Firecracker binary: `VMICRO_FC_BIN`, then `fc_bin` in
/// the config, then PATH (`firecracker`).
#[cfg(target_os = "linux")]
fn firecracker_configured_bin(paths: &ResolvedPaths) -> PathBuf {
    std::env::var_os("VMICRO_FC_BIN")
        .map(PathBuf::from)
        .or_else(|| paths.config.fc_bin.clone())
        .unwrap_or_else(|| PathBuf::from("firecracker"))
}

/// The configured jailer: `VMICRO_FC_JAILER`, then `fc_jailer` in the
/// config, then PATH (`jailer`).
#[cfg(target_os = "linux")]
fn firecracker_configured_jailer(paths: &ResolvedPaths) -> PathBuf {
    std::env::var_os("VMICRO_FC_JAILER")
        .map(PathBuf::from)
        .or_else(|| paths.config.fc_jailer.clone())
        .unwrap_or_else(|| PathBuf::from("jailer"))
}

fn runtime_path(paths: &ResolvedPaths) -> Result<(PathBuf, &'static str), String> {
    if let Some(path) = std::env::var_os("VMICRO_VZ_HELPER") {
        let path = PathBuf::from(path);
        if !path.is_file() || !is_executable(&path) {
            return Err(format!(
                "VMICRO_VZ_HELPER is not an executable file: {}",
                path.display()
            ));
        }
        return Ok((path, "env"));
    }
    if let Some(path) = &paths.config.platform_runtime {
        if !path.is_file() || !is_executable(path) {
            return Err(format!(
                "platform_runtime is not an executable file: {}",
                path.display()
            ));
        }
        return Ok((path.clone(), "config"));
    }
    Err(format!(
        "no platform runtime: set VMICRO_VZ_HELPER or platform_runtime in {}",
        paths.config_path.display()
    ))
}

#[cfg(unix)]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}
#[cfg(not(unix))]
fn is_executable(path: &std::path::Path) -> bool {
    // Executability is a unix permission facet; on this host a regular
    // file is the whole check.
    path.is_file()
}
#[cfg(target_os = "linux")]
fn transfer_client(
    name: &str,
    paths: &ResolvedPaths,
) -> Result<SerialRpcClient<HostDialer>, String> {
    let (_, instance) = read_instance(name, paths)?;
    let dialer = match guest_transport(name, &instance, paths)? {
        Transport::Vsock => {
            if instance.vsock_cid.is_none() {
                return Err(format!(
                    "instance {name} records no vsock CID; guest operations are refused"
                ));
            }
            HostDialer::Firecracker(firecracker::VsockDialer::new(instance.socket_path, 1024))
        }
        Transport::Unix => HostDialer::Unix(
            UnixSocketDialer::new(instance.socket_path).map_err(|e| e.to_string())?,
        ),
        Transport::NamedPipe => {
            return Err("named-pipe transport is not available on this host".into());
        }
    };
    Ok(SerialRpcClient::new(dialer))
}
/// The guest client for non-Linux hosts: the platform transport decides —
/// unix socket on macOS, the Hyper-V named pipe on windows (review §6).
/// Linux keeps its Firecracker-aware client above.
#[cfg(not(target_os = "linux"))]
fn transfer_client(
    name: &str,
    paths: &ResolvedPaths,
) -> Result<SerialRpcClient<DialerKind>, String> {
    let (_, instance) = read_instance(name, paths)?;
    let dialer = DialerKind::for_path(&instance.socket_path)?;
    Ok(SerialRpcClient::new(dialer))
}

#[cfg(target_os = "linux")]
enum HostDialer {
    Unix(UnixSocketDialer),
    Firecracker(firecracker::VsockDialer),
}
#[cfg(target_os = "linux")]
enum HostStream {
    Unix(std::os::unix::net::UnixStream),
    Firecracker(firecracker::VsockStream),
}
#[cfg(target_os = "linux")]
impl Read for HostStream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(b),
            Self::Firecracker(s) => s.read(b),
        }
    }
}
#[cfg(target_os = "linux")]
impl Write for HostStream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(b),
            Self::Firecracker(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Firecracker(s) => s.flush(),
        }
    }
}
#[cfg(target_os = "linux")]
impl micro_rpc::ByteStream for HostStream {
    fn set_deadline(&mut self, d: std::time::Instant) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => micro_rpc::ByteStream::set_deadline(s, d),
            Self::Firecracker(s) => micro_rpc::ByteStream::set_deadline(s, d),
        }
    }
}
#[cfg(target_os = "linux")]
impl micro_rpc::ByteStreamDialer for HostDialer {
    type Stream = HostStream;
    fn dial(&self, d: std::time::Instant) -> std::io::Result<Self::Stream> {
        match self {
            Self::Unix(s) => micro_rpc::ByteStreamDialer::dial(s, d).map(HostStream::Unix),
            Self::Firecracker(s) => {
                micro_rpc::ByteStreamDialer::dial(s, d).map(HostStream::Firecracker)
            }
        }
    }
}
fn copy(name: &str, src: &std::path::Path, dst: &std::path::Path, paths: &ResolvedPaths) -> u8 {
    if dst != std::path::Path::new("/workspace") {
        eprintln!("COPY_IN destination must be /workspace");
        return 2;
    }
    #[cfg(target_os = "linux")]
    let result = transfer_client(name, paths).and_then(|client| {
        let entries = transfer::collect(src)?;
        client
            .copy_in(&entries, Duration::from_secs(300))
            .map_err(|e| e.to_string())
    });
    #[cfg(not(target_os = "linux"))]
    let result = transfer_client(name, paths).and_then(|client| transfer::copy_in(&client, src));
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("copy-in: {e}");
            126
        }
    }
}
fn export(name: &str, out: &std::path::Path, paths: &ResolvedPaths) -> u8 {
    let result = transfer_client(name, paths).and_then(|client| transfer::export(&client, out));
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("export-diff: {e}");
            126
        }
    }
}
#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingSpawnReservation {
    schema: u8,
    claim_id: String,
    binding: PendingSpawnBinding,
    created_unix: u64,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingSpawnBinding {
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    disk_id: Option<String>,
}

/// A pending claim describes only an admitted start that has not handed off
/// its name yet. It is not evidence of a running or absent instance.
#[cfg(unix)]
fn observe_pending_spawn(
    name: &str,
    paths: &ResolvedPaths,
    marker: Option<&Instance>,
) -> Option<PendingSpawnBinding> {
    use std::os::unix::fs::OpenOptionsExt;
    const MAX_RESERVATION_BYTES: usize = 4096;
    let path = reservation_path(name, paths);
    if !std::fs::symlink_metadata(path.parent()?).ok()?.is_dir() {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take((MAX_RESERVATION_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_RESERVATION_BYTES {
        return None;
    }
    let claim: PendingSpawnReservation = serde_json::from_slice(&bytes).ok()?;
    let binding = &claim.binding;
    if claim.schema != 2
        || claim.created_unix == 0
        || !is_valid_attempt_id(&claim.claim_id)
        || binding.name != name
        || validate_name(&binding.owner_run_id).is_err()
        || !is_valid_generation(&binding.generation)
        || !is_valid_attempt_id(&binding.attempt_id)
        || binding
            .disk_id
            .as_deref()
            .is_some_and(|disk| !is_valid_attempt_id(disk))
    {
        return None;
    }
    // ENOENT or an exact regular marker are the only supported handoff
    // observations. A read failure or a non-regular marker is not one.
    let marker_metadata =
        std::fs::symlink_metadata(paths.state_dir.join(name).join("instance.json"));
    match (marker, marker_metadata) {
        (None, Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
        (Some(marker), Ok(metadata))
            if metadata.is_file()
                && marker.spawn_claim_id.as_deref() == Some(claim.claim_id.as_str())
                && marker.owner_run_id.as_deref() == Some(binding.owner_run_id.as_str())
                && marker.generation.as_deref() == Some(binding.generation.as_str())
                && marker.attempt_id.as_deref() == Some(binding.attempt_id.as_str())
                && marker.disk_id == binding.disk_id => {}
        _ => return None,
    }
    Some(claim.binding)
}

fn describe_guest_readiness(
    outcome: micro_rpc::NegotiationOutcome,
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> serde_json::Value {
    #[cfg(not(target_os = "linux"))]
    let _ = (name, instance, paths);
    let readiness = micro_rpc::GuestReadiness::from_negotiation(&outcome);
    match outcome {
        micro_rpc::NegotiationOutcome::V1Peer => {
            serde_json::json!({"peer":"v1","exec2":false,"flush":false})
        }
        micro_rpc::NegotiationOutcome::V2 { features } => {
            let capabilities = serde_json::json!({
                "peer":"v2","features":format!("0x{features:02x}"),
                "exec2":readiness.exec2_ready,"flush":readiness.flush_ready
            });
            #[cfg(target_os = "linux")]
            let capabilities = {
                let mut capabilities = capabilities;
                capabilities["shutdown"] = serde_json::Value::Bool(
                    instance.owner_run_id.is_some()
                        && features & micro_rpc::OP_FEATURE_SHUTDOWN != 0
                        && checked_firecracker_disk(name, instance, paths).is_ok(),
                );
                capabilities
            };
            capabilities
        }
    }
}

fn status(name: &str, paths: &ResolvedPaths) -> u8 {
    if let Err(error) = validate_name(name) {
        eprintln!("{error}");
        return 2;
    }
    #[cfg(target_os = "linux")]
    if !managed_start_fence_absent(name, paths) {
        println!(
            "{}",
            serde_json::json!({
                "schema_version": 2, "name": name, "state": "process_unknown",
                "pid": null, "image": null, "agent": {"peer":"unknown","exec2":false,"flush":false}
            })
        );
        return 0;
    }
    let mut agent = serde_json::json!({"peer":"unknown","exec2":false,"flush":false});
    let record = read_instance(name, paths);
    #[cfg(unix)]
    {
        let pending = match &record {
            Ok((_, marker)) => observe_pending_spawn(name, paths, Some(marker)),
            Err(error) if error.starts_with("unknown instance:") => {
                observe_pending_spawn(name, paths, None)
            }
            Err(_) => None,
        };
        if let Some(binding) = pending {
            // Keep the top-level runtime identity unasserted so v2 clients
            // that do not know this additive field still see Unknown.
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": 2, "name": name, "state": "process_unknown",
                    "pid": null, "image": null, "agent": agent,
                    "pending_spawn": {
                        "schema_version": 1,
                        "name": binding.name,
                        "owner_run_id": binding.owner_run_id,
                        "generation": binding.generation,
                        "attempt_id": binding.attempt_id,
                        "disk_id": binding.disk_id,
                    }
                })
            );
            return 0;
        }
    }
    let (pid, image, state, generation, owner, attempt, disk) = match record {
        Ok((_, i)) => {
            let mut state = if let Err(error) = validate_committed_vz_record(name, &i, paths) {
                eprintln!("{error}");
                "record_error"
            } else if let Some(state) = non_running_process_state(i.pid) {
                // A Firecracker record from before the process-identity
                // binding cannot re-derive its identity: a gone pid alone is
                // process_unknown, never a confirmed stop.
                #[cfg(target_os = "linux")]
                let state = stopped_state_for_record(state, i.proc_start);
                state
            } else if i.proc_start.is_some() && process_start_token(i.pid) != i.proc_start {
                "process_unknown"
            } else {
                #[cfg(target_os = "linux")]
                let negotiation = if i.owner_run_id.is_some() {
                    Some(
                        SerialRpcClient::new(VerifiedFirecrackerDialer(&i, paths))
                            .negotiate(Duration::from_secs(1)),
                    )
                } else {
                    match client_for_instance(name, &i, paths) {
                        Ok(client) => Some(client.negotiate(Duration::from_secs(1))),
                        Err(error) => {
                            // Status stays an observation: the transport refusal
                            // is reported, and no known transport answers.
                            eprintln!("{error}");
                            None
                        }
                    }
                };
                #[cfg(all(unix, not(target_os = "linux")))]
                let negotiation = UnixSocketDialer::new(i.socket_path.clone())
                    .ok()
                    .map(SerialRpcClient::new)
                    .map(|client| client.negotiate(Duration::from_secs(1)));
                #[cfg(windows)]
                let negotiation = DialerKind::named_pipe(i.socket_path.clone())
                    .ok()
                    .map(SerialRpcClient::new)
                    .map(|client| client.negotiate(Duration::from_secs(1)));
                match negotiation {
                    Some(Ok(outcome)) => {
                        agent = describe_guest_readiness(outcome, name, &i, paths);
                        "running"
                    }
                    Some(Err(micro_rpc::NegotiationError::MalformedReply(_))) => {
                        agent = serde_json::json!({"peer":"malformed","exec2":false,"flush":false});
                        "running"
                    }
                    _ => "agent_unreachable",
                }
            };
            // A provider observation never promotes an expected attempt from
            // caller arguments or a different file. Check the same marker and
            // process again after negotiation, without taking a write lock.
            let binding_observed = matches!(state, "running" | "agent_unreachable")
                && i.proc_start.is_some()
                && i.proc_start == process_start_token(i.pid)
                && read_instance(name, paths).is_ok_and(|(_, current)| current == i)
                && validate_committed_vz_record(name, &i, paths).is_ok();
            if matches!(state, "running" | "agent_unreachable")
                && i.spawn_claim_id.is_some()
                && !binding_observed
            {
                state = "process_unknown";
                agent = serde_json::json!({"peer":"unknown","exec2":false,"flush":false});
            }
            #[cfg(target_os = "linux")]
            let disk_bound = binding_observed
                && (i.spawn_claim_id.is_some()
                    || (i.owner_run_id.is_some()
                        && checked_firecracker_disk(name, &i, paths).is_ok()));
            #[cfg(not(target_os = "linux"))]
            let disk_bound = binding_observed && i.spawn_claim_id.is_some();
            (
                Some(i.pid),
                Some(i.image),
                state,
                i.generation,
                i.owner_run_id,
                i.attempt_id
                    .filter(|attempt| binding_observed && is_valid_attempt_id(attempt)),
                i.disk_id.filter(|_| disk_bound),
            )
        }
        Err(e) if e.starts_with("invalid instance name") => {
            eprintln!("{e}");
            return 129;
        }
        Err(e) if e.starts_with("unknown instance:") => {
            let state = if reservation_provably_absent(name, paths)
                && matches!(read_instance(name, paths), Err(error) if error.starts_with("unknown instance:"))
            {
                "absent"
            } else {
                "process_unknown"
            };
            (None, None, state, None, None, None, None)
        }
        Err(e) => {
            eprintln!("{e}");
            (None, None, "record_error", None, None, None, None)
        }
    };
    let mut payload =
        serde_json::json!({"schema_version":2,"name":name,"state":state,"pid":pid,"image":image});
    payload["agent"] = agent;
    if let Some(generation) = generation {
        payload["generation"] = serde_json::Value::String(generation);
    }
    if let Some(owner) = owner {
        payload["owner_run_id"] = serde_json::Value::String(owner);
    }
    if let Some(attempt) = attempt {
        payload["attempt_id"] = serde_json::Value::String(attempt);
    }
    if let Some(disk) = disk {
        payload["disk_id"] = serde_json::Value::String(disk);
    }
    #[cfg(target_os = "macos")]
    if state == "absent"
        && matches!(receipt_scope(name, paths), Ok(Some(_)))
        && let Ok(binding) = purge_journal::recreation_evidence(&paths.state_dir, name, None)
    {
        payload["retired"] = serde_json::json!({"schema_version":1,"name":binding.name,"owner_run_id":binding.owner_run_id,
            "generation":binding.generation,"attempt_id":binding.attempt_id,"disk_id":binding.disk_id});
    }
    #[cfg(target_os = "linux")]
    if state == "absent"
        && let Ok(proof) = firecracker_retirement::Proof::verified(name, paths)
    {
        let binding = proof.receipt;
        payload["retired"] = serde_json::json!({"schema_version":1,"name":binding.name,"owner_run_id":binding.owner_run_id,
            "generation":binding.generation,"attempt_id":binding.attempt_id,"disk_id":binding.disk_id});
    }
    println!("{payload}");
    match state {
        "absent" => 129,
        "record_error" => 2,
        _ => 0,
    }
}

fn stats(name: &str, owner: Option<&str>, attempt: Option<&str>, paths: &ResolvedPaths) -> u8 {
    if let Err(error) = validate_name(name) {
        eprintln!("{error}");
        return 2;
    }
    let (status, sample) = match read_instance(name, paths) {
        Ok((_, instance)) => guest_stats_for_instance(name, &instance, owner, attempt, paths),
        Err(error) if error.starts_with("unknown instance:") => ("absent", serde_json::Value::Null),
        Err(_) => ("record_error", serde_json::Value::Null),
    };
    println!(
        "{}",
        serde_json::json!({"schema_version":1,"name":name,"source":"guest","status":status,"sample":sample})
    );
    0
}

fn guest_stats_for_instance(
    name: &str,
    instance: &Instance,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> (&'static str, serde_json::Value) {
    let Ok(_guard) = begin_bound_guest_operation(name, instance, owner, attempt, paths) else {
        return ("record_error", serde_json::Value::Null);
    };
    if non_running_process_state(instance.pid).is_some() {
        return ("unreachable", serde_json::Value::Null);
    }
    #[cfg(target_os = "linux")]
    let client = match client_for_instance(name, instance, paths) {
        Ok(client) => Some(client),
        Err(error) => {
            eprintln!("stats: {error}");
            None
        }
    };
    #[cfg(all(unix, not(target_os = "linux")))]
    let client = UnixSocketDialer::new(instance.socket_path.clone())
        .ok()
        .map(SerialRpcClient::new);
    #[cfg(windows)]
    let client = DialerKind::named_pipe(instance.socket_path.clone())
        .ok()
        .map(SerialRpcClient::new);
    let result = client.map(|rpc| rpc.guest_stats(Duration::from_secs(1)));
    if owner.is_some() && validate_bound_guest(name, instance, owner, attempt, paths).is_err() {
        ("record_error", serde_json::Value::Null)
    } else {
        match result {
            Some(Ok(Some(sample))) => (
                "ok",
                serde_json::json!({
                    "cpu_total_ticks": sample.cpu_ticks.map(|ticks| ticks.0),
                    "cpu_busy_ticks": sample.cpu_ticks.map(|ticks| ticks.1),
                    "uptime_ms": sample.uptime_ms,
                    "mem_total_bytes": sample.mem_total_bytes,
                    "mem_available_bytes": sample.mem_available_bytes,
                }),
            ),
            Some(Ok(None)) => ("unsupported", serde_json::Value::Null),
            _ => ("unreachable", serde_json::Value::Null),
        }
    }
}

/// Return None only for a PID that exists (including a permission denial).
#[cfg(unix)]
fn non_running_process_state(pid: u32) -> Option<&'static str> {
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return None;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM) => None,
        Some(libc::ESRCH) => Some("stopped"),
        _ => Some("process_unknown"),
    }
}

#[cfg(not(unix))]
fn non_running_process_state(_pid: u32) -> Option<&'static str> {
    // No process liveness probe on this host yet: the state stays honest
    // instead of guessing "stopped" from an unreadable signal.
    Some("process_unknown")
}

/// A gone pid is a confirmed stop only when the record's identity can be
/// re-derived: a record without a start token (the pre-D1 Firecracker
/// format recorded the jailer launcher) is process_unknown, never stopped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn stopped_state_for_record(observed: &'static str, proc_start: Option<u64>) -> &'static str {
    match (observed, proc_start) {
        ("stopped", None) => "process_unknown",
        (other, _) => other,
    }
}
#[cfg(target_os = "linux")]
fn client_for_instance(
    name: &str,
    i: &Instance,
    paths: &ResolvedPaths,
) -> Result<SerialRpcClient<HostDialer>, String> {
    let dialer = match guest_transport(name, i, paths)? {
        Transport::Vsock => {
            if i.vsock_cid.is_none() {
                return Err(format!(
                    "instance {name} records no vsock CID; guest operations are refused"
                ));
            }
            HostDialer::Firecracker(firecracker::VsockDialer::new(i.socket_path.clone(), 1024))
        }
        Transport::Unix => HostDialer::Unix(
            UnixSocketDialer::new(i.socket_path.clone()).map_err(|e| e.to_string())?,
        ),
        Transport::NamedPipe => {
            return Err("named-pipe transport is not available on this host".into());
        }
    };
    Ok(SerialRpcClient::new(dialer))
}
/// Shared flush admission, identical for every provider: the per-name
/// lifecycle lock, record identity, live process identity, and the caller's
/// generation/attempt/owner binding. Returns the validated record so each
/// provider dials its own transport.
#[cfg(unix)]
fn admit_flush(
    name: &str,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<Instance, String> {
    let _lifecycle = lock_instance_lifecycle(&paths.state_dir, name)
        .map_err(|error| format!("cannot lock the instance for flush: {error}"))?;
    let (_, record) = read_instance(name, paths)?;
    validate_committed_vz_record(name, &record, paths)?;
    if !verify_process_identity(name, record.pid as i32, &record)
        .map_err(|error| error.to_string())?
    {
        return Err("guest process is no longer running".into());
    }
    if generation.is_some_and(|g| record.generation.as_deref() != Some(g))
        || attempt.is_some_and(|a| record.attempt_id.as_deref() != Some(a))
        || owner.is_some_and(|o| record.owner_run_id.as_deref() != Some(o))
        || generation.is_none() && attempt.is_none()
        || record.spawn_claim_id.is_some()
            && record.owner_run_id.is_some()
            && (generation.is_none() || attempt.is_none() || owner.is_none())
    {
        return Err("runtime ownership does not match".into());
    }
    #[cfg(target_os = "linux")]
    {
        managed_firecracker_stop_policy(
            record.owner_run_id.as_deref(),
            generation,
            attempt,
            owner,
        )?;
        firecracker_stop_admission(name, &record, paths)?;
    }
    Ok(record)
}

fn flush_bound_guest(
    name: &str,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let record = admit_flush(name, generation, attempt, owner, paths)?;
        let client = SerialRpcClient::new(
            UnixSocketDialer::new(record.socket_path).map_err(|error| error.to_string())?,
        );
        client
            .flush_root(Duration::from_secs(4))
            .map_err(|error| error.to_string())
    }
    #[cfg(target_os = "linux")]
    {
        let record = admit_flush(name, generation, attempt, owner, paths)?;
        // A root-only acknowledgement from an older agent is not evidence
        // that Firecracker's separate writable workspace was flushed.
        let client = client_for_instance(name, &record, paths)?;
        client
            .flush_root_and_workspace(Duration::from_secs(4))
            .map_err(|error| format!("cannot confirm guest root and workspace flush: {error}"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (name, generation, attempt, owner, paths);
        Err("guest flush is not supported on this host".into())
    }
}

struct GuestBinding<'a> {
    owner: Option<&'a str>,
    attempt: Option<&'a str>,
}

struct RequestedStop<'a> {
    generation: Option<&'a str>,
    guest: GuestBinding<'a>,
}

#[derive(Clone, Copy)]
struct StopOptions {
    flush: bool,
    retain_reservation: bool,
}

/// Stop an instance and require independent provider terminal evidence.
fn stop(
    name: &str,
    RequestedStop {
        generation,
        guest:
            GuestBinding {
                attempt: attempt_id,
                owner: owner_run_id,
            },
    }: RequestedStop<'_>,
    options: StopOptions,
    paths: &ResolvedPaths,
) -> u8 {
    let StopOptions {
        flush,
        retain_reservation,
    } = options;
    #[cfg(target_os = "linux")]
    if validate_name(name).is_ok() && !managed_start_fence_absent(name, paths) {
        eprintln!("managed start is unresolved; stop refused, preserving ownership");
        return 1;
    }
    let (dir, instance) = match read_instance(name, paths) {
        Ok(v) => v,
        Err(e) if e.starts_with("unknown instance") => {
            if let Some(attempt) = attempt_id {
                return stop_absent_attempt(
                    name,
                    StopBinding {
                        owner: owner_run_id,
                        generation,
                        disk_id: None,
                        attempt_id: attempt,
                    },
                    flush,
                    !retain_reservation,
                    paths,
                );
            }
            if let Some(generation) = generation {
                return stop_absent_reservation(name, generation, !retain_reservation, paths);
            }
            if !reservation_provably_absent(name, paths) {
                eprintln!(
                    "instance {name}: pending or unknown spawn reservation; no stop confirmed"
                );
                return 1;
            }
            return 0;
        }
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    // A stop bound to a generation is only allowed to tear down exactly
    // that generation: a stale or foreign binding refuses before any
    // signal or cleanup, and the record stays for reconciliation.
    if let Some(expected) = generation
        && instance.generation.as_deref() != Some(expected)
    {
        eprintln!("generation mismatch for instance {name}; stop refused");
        return 1;
    }
    if attempt_id.is_some_and(|v| instance.attempt_id.as_deref() != Some(v)) {
        eprintln!("attempt mismatch for instance {name}; stop refused");
        return 1;
    }
    if owner_run_id.is_some_and(|v| instance.owner_run_id.as_deref() != Some(v)) {
        eprintln!("owner mismatch for instance {name}; stop refused");
        return 1;
    }
    #[cfg(target_os = "macos")]
    let managed_graceful =
        match managed_vz_stop_policy(&instance, generation, attempt_id, owner_run_id) {
            Ok(value) => value,
            Err(reason) => {
                eprintln!("instance {name}: {reason}; preserving marker and reservation");
                return 1;
            }
        };
    #[cfg(windows)]
    if instance.spawn_claim_id.is_some()
        && instance.owner_run_id.is_some()
        && (generation.is_none() || attempt_id.is_none() || owner_run_id.is_none())
    {
        eprintln!("owned VZ stop requires generation, attempt and owner");
        return 1;
    }
    #[cfg(target_os = "linux")]
    let managed_graceful = match managed_firecracker_stop_policy(
        instance.owner_run_id.as_deref(),
        generation,
        attempt_id,
        owner_run_id,
    ) {
        Ok(value) => value,
        Err(reason) => {
            eprintln!("instance {name}: {reason}; preserving marker and reservation");
            return 1;
        }
    };
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
    let managed_graceful = false;
    #[cfg(unix)]
    {
        stop_unix(
            name,
            &dir,
            &instance,
            UnixStopMode {
                generation,
                managed_graceful,
                options,
            },
            paths,
        )
    }
    #[cfg(windows)]
    {
        stop_windows(name, &dir, &instance, flush, retain_reservation, paths)
    }
}

fn reservation_path(name: &str, paths: &ResolvedPaths) -> PathBuf {
    paths
        .state_dir
        .join("reservations")
        .join(format!("{name}.json"))
}
#[cfg(target_os = "linux")]
fn managed_start_fence_absent(name: &str, paths: &ResolvedPaths) -> bool {
    matches!(
        std::fs::symlink_metadata(paths.state_dir.join("managed-starts").join(name).join("pending.json")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn reservation_provably_absent(name: &str, paths: &ResolvedPaths) -> bool {
    #[cfg(target_os = "linux")]
    if !managed_start_fence_absent(name, paths) {
        return false;
    }
    matches!(
        std::fs::symlink_metadata(reservation_path(name, paths)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn stop_absent_reservation(
    name: &str,
    generation: &str,
    release: bool,
    paths: &ResolvedPaths,
) -> u8 {
    #[cfg(unix)]
    let _lock = match lock_instance_lifecycle(&paths.state_dir, name) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("cannot lock {name} for stop acknowledgement: {error}");
            return 1;
        }
    };
    if !matches!(read_instance(name, paths), Err(error) if error.starts_with("unknown instance:")) {
        eprintln!("instance {name}: runtime changed before stop acknowledgement");
        return 1;
    }
    if !matches!(receipt_scope(name, paths), Ok(None)) {
        eprintln!("attempt-bound stop evidence requires --attempt; preserving reservation");
        return 1;
    }
    let Ok(receipt) = evidence_path(&paths.state_dir, "receipts", name, None) else {
        return 1;
    };
    let Ok(Some(bytes)) = evidence_bytes(&receipt) else {
        eprintln!("no matching stop receipt for absent instance {name}; preserving reservation");
        return 1;
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("stop receipt unreadable; preserving reservation");
            return 1;
        }
    };
    if value["name"].as_str() != Some(name)
        || value["generation"].as_str() != Some(generation)
        || value["attempt_id"]
            .as_str()
            .is_some_and(|attempt| !attempt.is_empty())
    {
        eprintln!("stop receipt generation mismatch; preserving reservation");
        return 1;
    }
    if value.get("schema").is_none() {
        eprintln!("legacy stop receipt acknowledged by generation only for {name}");
    }
    let path = reservation_path(name, paths);
    let bytes = match evidence_bytes(&path) {
        Ok(None) => return 0,
        Ok(Some(bytes)) => bytes,
        Err(error) => {
            eprintln!("reservation for {name} is unknown; refusing to stop: {error}");
            return 1;
        }
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("reservation for {name} is unreadable; refusing to stop");
            return 1;
        }
    };
    if value.get("schema").is_some() || value["generation"].as_str() != Some(generation) {
        eprintln!("reservation generation mismatch for {name}; preserving reservation");
        return 1;
    }
    if !release {
        return 0;
    }
    match std::fs::remove_file(path) {
        Ok(()) => 0,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            eprintln!("cannot release reservation for {name}: {e}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn has_guest_shutdown_proof(receipt: &StopReceipt) -> bool {
    receipt.firecracker_stop_mode
        == Some(FirecrackerStopMode::GuestShutdownAcceptedAndTerminalObserved)
}

#[cfg(target_os = "linux")]
fn scoped_guest_stop_matches(
    name: &str,
    (generation, attempt, owner, disk_id): (Option<&str>, Option<&str>, Option<&str>, Option<&str>),
    paths: &ResolvedPaths,
) -> bool {
    let (Some(generation), Some(attempt), Some(owner), Some(disk_id)) =
        (generation, attempt, owner, disk_id)
    else {
        return false;
    };
    if !reservation_provably_absent(name, paths)
        || !matches!(read_instance(name, paths), Err(error) if error.starts_with("unknown instance:"))
    {
        return false;
    }
    receipt_scope(name, paths)
        .ok()
        .flatten()
        .is_some_and(|scope| {
            read_resume_receipt_ref(name, &scope, paths).is_ok_and(|receipt| {
                receipt.is_some_and(|receipt| {
                    receipt.name == name
                        && receipt.generation.as_deref() == Some(generation)
                        && receipt.attempt_id.as_deref() == Some(attempt)
                        && receipt.owner_run_id.as_deref() == Some(owner)
                        && receipt.disk_id.as_deref() == Some(disk_id)
                        && has_guest_shutdown_proof(&receipt)
                })
            })
        })
}

fn stop_absent_attempt(
    name: &str,
    expected: StopBinding<'_>,
    flush: bool,
    release: bool,
    paths: &ResolvedPaths,
) -> u8 {
    // Decode the observed receipt without borrowing identifiers from it to
    // construct the caller's expected binding.
    let receipt = read_exact_receipt(name, expected.attempt_id, paths);
    let observed = match &receipt {
        Err(_) => ReceiptState::Invalid,
        Ok(None) => ReceiptState::Missing,
        Ok(Some(receipt)) if !matches!(receipt.flush.as_str(), "confirmed" | "skipped") => {
            ReceiptState::Invalid
        }
        #[cfg(target_os = "linux")]
        Ok(Some(receipt))
            if expected.owner.is_some() && flush && !has_guest_shutdown_proof(receipt) =>
        {
            ReceiptState::Invalid
        }
        Ok(Some(receipt)) => ReceiptState::Present(StopReceiptProof {
            binding: StopBinding {
                owner: receipt.owner_run_id.as_deref(),
                generation: receipt.generation.as_deref(),
                disk_id: receipt.disk_id.as_deref(),
                attempt_id: receipt.attempt_id.as_deref().unwrap_or_default(),
            },
            provider_confirmed_stop: true,
            flush: if receipt.flush == "confirmed" {
                StopFlush::Confirmed
            } else {
                StopFlush::Skipped
            },
        }),
    };
    match acknowledge_absent_stop(expected, observed, flush) {
        StopAction::AlreadyStopped => {
            if release && !matches!(evidence_bytes(&reservation_path(name, paths)), Ok(None)) {
                eprintln!(
                    "stop receipt acknowledged for {name}; reservation retained for reconciliation"
                );
                return 1;
            }
            0
        }
        StopAction::Refuse(reason) => {
            eprintln!("bound stop refused ({reason}); preserving reservation");
            1
        }
        _ => unreachable!("historical acknowledgement never authorizes cleanup"),
    }
}

fn evidence_path(
    root: &std::path::Path,
    namespace: &str,
    name: &str,
    attempt: Option<&str>,
) -> Result<PathBuf, String> {
    validate_name(name)?;
    let base = root.join(namespace);
    if let Some(attempt) = attempt {
        if !is_valid_attempt_id(attempt) {
            return Err("invalid attempt_id in lifecycle evidence".into());
        }
        Ok(base.join(name).join(format!("{attempt}.json")))
    } else {
        Ok(base.join(format!("{name}.json")))
    }
}

/// Missing is distinct from an unreadable/non-regular evidence file.
fn evidence_bytes(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::ErrorKind::NotFound;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => std::fs::read(path)
            .map(Some)
            .map_err(|error| format!("cannot read lifecycle evidence: {error}")),
        Ok(_) => Err("lifecycle evidence is not a regular file".into()),
        Err(error) if error.kind() == NotFound => Ok(None),
        Err(error) => Err(format!("cannot inspect lifecycle evidence: {error}")),
    }
}

fn receipt_scope(name: &str, paths: &ResolvedPaths) -> Result<Option<PathBuf>, String> {
    validate_name(name)?;
    let dir = paths.state_dir.join("receipts").join(name);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => Ok(Some(dir)),
        Ok(_) => Err("stop receipt scope is not a directory".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot inspect stop receipt scope: {error}")),
    }
}

fn decode_receipt(bytes: &[u8]) -> Result<StopReceipt, String> {
    let receipt: StopReceipt =
        serde_json::from_slice(bytes).map_err(|_| "stop receipt unreadable".to_owned())?;
    if receipt.schema != 1
        || receipt.stopped_unix == 0
        || !matches!(
            receipt.flush.as_str(),
            "confirmed" | "skipped" | "failed" | "none"
        )
    {
        return Err("stop receipt metadata is invalid".into());
    }
    if receipt.firecracker_stop_mode.is_some()
        && (receipt.flush != "confirmed"
            || !receipt
                .owner_run_id
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
            || !receipt
                .generation
                .as_deref()
                .is_some_and(is_valid_generation)
            || !receipt
                .attempt_id
                .as_deref()
                .is_some_and(is_valid_attempt_id)
            || !receipt.disk_id.as_deref().is_some_and(is_valid_attempt_id))
    {
        return Err("typed Firecracker stop receipt has incomplete binding or flush".into());
    }
    Ok(receipt)
}

fn read_exact_receipt(
    name: &str,
    attempt: &str,
    paths: &ResolvedPaths,
) -> Result<Option<StopReceipt>, String> {
    let exact = evidence_path(&paths.state_dir, "receipts", name, Some(attempt))?;
    if receipt_scope(name, paths)?.is_some()
        && let Some(bytes) = evidence_bytes(&exact)?
    {
        let receipt = decode_receipt(&bytes)?;
        if receipt.name != name || receipt.attempt_id.as_deref() != Some(attempt) {
            return Err("stop receipt attempt identity mismatch".into());
        }
        return Ok(Some(receipt));
    }
    // Read old flat receipts only as evidence of the exact ID they recorded.
    // They are never moved, overwritten, or used to fill in a missing attempt.
    let legacy = evidence_path(&paths.state_dir, "receipts", name, None)?;
    let Some(bytes) = evidence_bytes(&legacy)? else {
        return Ok(None);
    };
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "legacy stop receipt unreadable".to_owned())?;
    if value["name"].as_str() != Some(name) || value["attempt_id"].as_str() != Some(attempt) {
        return Ok(None);
    }
    decode_receipt(&bytes).map(Some)
}

/// The completed attempt pointer is historical evidence for disk resume only.
/// Exact stop/purge readers never consult it. No date-based guessing or scan.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResumeReceiptRef {
    attempt_id: String,
}

fn read_resume_receipt_ref(
    name: &str,
    dir: &std::path::Path,
    paths: &ResolvedPaths,
) -> Result<Option<StopReceipt>, String> {
    let Some(bytes) = evidence_bytes(&dir.join("resume.json"))? else {
        return Ok(None);
    };
    let index: ResumeReceiptRef = serde_json::from_slice(&bytes)
        .map_err(|_| "resume receipt reference unreadable".to_owned())?;
    let path = evidence_path(&paths.state_dir, "receipts", name, Some(&index.attempt_id))?;
    let bytes = evidence_bytes(&path)?.ok_or("resume receipt reference is dangling")?;
    let receipt = decode_receipt(&bytes)?;
    if receipt.name != name || receipt.attempt_id.as_deref() != Some(&index.attempt_id) {
        return Err("resume receipt reference identity mismatch".into());
    }
    Ok(Some(receipt))
}

fn read_resume_receipt(name: &str, paths: &ResolvedPaths) -> Result<Option<StopReceipt>, String> {
    if let Some(dir) = receipt_scope(name, paths)? {
        // A partial modern publication must not silently fall back to history.
        return read_resume_receipt_ref(name, &dir, paths);
    }
    let legacy = evidence_path(&paths.state_dir, "receipts", name, None)?;
    evidence_bytes(&legacy)?
        .map(|bytes| decode_receipt(&bytes))
        .transpose()
}

fn stop_receipt_matches(
    name: &str,
    generation: &str,
    attempt: Option<&str>,
    owner: Option<&str>,
    paths: &ResolvedPaths,
) -> bool {
    if let Some(attempt) = attempt {
        // Its own receipt is necessary but not sufficient once a newer stop
        // exists. The resume reference can veto an older purge, never grant it.
        match receipt_scope(name, paths) {
            Ok(Some(dir)) => {
                if !read_resume_receipt_ref(name, &dir, paths).is_ok_and(|receipt| {
                    receipt.is_some_and(|r| r.attempt_id.as_deref() == Some(attempt))
                }) {
                    return false;
                }
            }
            Ok(None) => {}
            Err(_) => return false,
        }
        return read_exact_receipt(name, attempt, paths)
            .ok()
            .flatten()
            .is_some_and(|receipt| {
                receipt.generation.as_deref() == Some(generation)
                    && owner.is_none_or(|value| receipt.owner_run_id.as_deref() == Some(value))
                    && matches!(receipt.flush.as_str(), "confirmed" | "skipped")
            });
    }
    let Ok(None) = receipt_scope(name, paths) else {
        return false;
    };
    let Ok(path) = evidence_path(&paths.state_dir, "receipts", name, None) else {
        return false;
    };
    let Ok(Some(bytes)) = evidence_bytes(&path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    value["name"].as_str() == Some(name)
        && value["generation"].as_str() == Some(generation)
        && owner.is_none_or(|value_| value["owner_run_id"].as_str() == Some(value_))
}

struct OwnershipExpected<'a> {
    generation: Option<&'a str>,
    attempt_id: Option<&'a str>,
    owner_run_id: Option<&'a str>,
    disk_id: Option<&'a str>,
}
fn verify_ownership(name: &str, e: &OwnershipExpected<'_>, p: &ResolvedPaths) -> bool {
    let dir = p.state_dir.join(name);
    if dir.exists() && e.disk_id.is_some() {
        let Ok(v) = std::fs::read_to_string(dir.join("disk.json")) else {
            return false;
        };
        let Ok(j) = serde_json::from_str::<serde_json::Value>(&v) else {
            return false;
        };
        if j["disk_id"].as_str() != e.disk_id {
            return false;
        }
    }
    match read_instance(name, p) {
        Ok((_, i)) => {
            let proof = RunProof {
                name,
                owner_run_id: e.owner_run_id,
                generation: e.generation,
                attempt_id: e.attempt_id,
                disk_id: e.disk_id,
            };
            let disk = if dir.exists() {
                std::fs::read_to_string(dir.join("disk.json"))
                    .ok()
                    .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
                    .and_then(|v| v["disk_id"].as_str().map(str::to_owned))
            } else {
                None
            };
            return validate_run_proof(&proof, Some(&i), None, disk.as_deref())
                == ProofVerdict::Valid
                && classify_lifecycle(
                    LifecycleAction::Stop,
                    true,
                    false,
                    disk.is_some(),
                    ProofVerdict::Valid,
                ) == lifecycle::LifecycleDecision::Proceed(LifecycleAction::Stop);
        }
        Err(error) if !error.starts_with("unknown instance:") => return false,
        Err(_) => {}
    }
    let receipt = if let Some(attempt) = e.attempt_id {
        // After the marker is gone, a generation-only reservation might
        // belong to the next attempt. A modern older receipt cannot clear it.
        match receipt_scope(name, p) {
            Ok(Some(_)) if !matches!(evidence_bytes(&reservation_path(name, p)), Ok(None)) => {
                return false;
            }
            Err(_) => return false,
            _ => {}
        }
        read_exact_receipt(name, attempt, p)
    } else {
        match receipt_scope(name, p) {
            Ok(None) => Ok(None),
            _ => return false,
        }
    };
    match receipt {
        Ok(Some(receipt)) => {
            let expected = RunProof {
                name,
                owner_run_id: e.owner_run_id,
                generation: e.generation,
                attempt_id: e.attempt_id,
                disk_id: e.disk_id,
            };
            return matches!(receipt.flush.as_str(), "confirmed" | "skipped")
                && validate_run_proof(&expected, None, Some(&receipt), e.disk_id)
                    == ProofVerdict::Valid;
        }
        Err(_) => return false,
        Ok(None) if e.attempt_id.is_some() => return false,
        Ok(None) => {}
    }
    // Legacy receipts are acknowledgement proof only for their generation;
    // they cannot prove an attempt or a disk identity they never recorded.
    let Ok(value) = std::fs::read(p.state_dir.join("receipts").join(format!("{name}.json"))) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&value) else {
        return false;
    };
    e.attempt_id.is_none()
        && e.disk_id
            .is_none_or(|expected| v["disk_id"].as_str() == Some(expected))
        && e.generation
            .is_none_or(|expected| v["generation"].as_str() == Some(expected))
        && e.owner_run_id
            .is_none_or(|expected| v["owner_run_id"].as_str() == Some(expected))
        && v["name"].as_str() == Some(name)
}

fn verify_resume_ownership(
    name: &str,
    expected: &OwnershipExpected<'_>,
    next_attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> bool {
    let (Some(disk_id), Some(next_attempt)) = (expected.disk_id, next_attempt) else {
        return false;
    };
    if !is_valid_attempt_id(next_attempt)
        || (expected.owner_run_id.is_some() && expected.generation.is_none())
        || !reservation_provably_absent(name, paths)
        || !matches!(read_instance(name, paths), Err(error) if error.starts_with("unknown instance:"))
        || !matches!(read_exact_receipt(name, next_attempt, paths), Ok(None))
    {
        return false;
    }
    let Ok(Some(receipt)) = read_resume_receipt(name, paths) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    if expected.owner_run_id.is_some() && !has_guest_shutdown_proof(&receipt) {
        return false;
    }
    let Some(previous_attempt) = receipt.attempt_id.as_deref() else {
        return false;
    };
    if !is_valid_attempt_id(previous_attempt)
        || previous_attempt.eq_ignore_ascii_case(next_attempt)
        || receipt.owner_run_id.as_deref() != expected.owner_run_id
        || !receipt
            .generation
            .as_deref()
            .is_some_and(is_valid_generation)
        || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
    {
        return false;
    }
    let Ok(Some(bytes)) = evidence_bytes(&paths.state_dir.join(name).join("disk.json")) else {
        return false;
    };
    let Ok(disk) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let proof = RunProof {
        name,
        owner_run_id: expected.owner_run_id,
        generation: expected.generation,
        attempt_id: Some(previous_attempt),
        disk_id: Some(disk_id),
    };
    disk["disk_id"].as_str() == Some(disk_id)
        && validate_run_proof(&proof, None, Some(&receipt), Some(disk_id)) == ProofVerdict::Valid
}

fn ownership_refusal_reason(
    name: &str,
    e: &OwnershipExpected<'_>,
    p: &ResolvedPaths,
) -> &'static str {
    let path = p.state_dir.join(name).join("instance.json");
    if let Ok(bytes) = std::fs::read(path)
        && let Ok(record) = serde_json::from_slice::<Instance>(&bytes)
    {
        if e.generation
            .is_some_and(|v| record.generation.as_deref() != Some(v))
        {
            return "generation mismatch";
        }
        if e.owner_run_id
            .is_some_and(|v| record.owner_run_id.as_deref() != Some(v))
        {
            return "owner mismatch";
        }
        if e.attempt_id
            .is_some_and(|v| record.attempt_id.as_deref() != Some(v))
        {
            return "attempt mismatch";
        }
        if e.disk_id
            .is_some_and(|v| record.disk_id.as_deref() != Some(v))
        {
            return "record disk identity mismatch";
        }
        if let Some(expected) = e.disk_id {
            let disk = p.state_dir.join(name).join("disk.json");
            let Ok(bytes) = std::fs::read(disk) else {
                return "disk proof missing";
            };
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                return "disk proof unknown";
            };
            if value["disk_id"].as_str() != Some(expected) {
                return "disk identity mismatch";
            }
        }
    }
    if e.attempt_id.is_some() {
        return "attempt mismatch";
    }
    if e.owner_run_id.is_some() {
        return "owner mismatch";
    }
    if e.disk_id.is_some() {
        return "disk identity mismatch";
    }
    if e.generation.is_some() {
        return "generation mismatch";
    }
    "ownership proof missing or unknown"
}
fn release_reservation(name: &str, generation: Option<&str>, paths: &ResolvedPaths) {
    let path = reservation_path(name, paths);
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    let held = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .filter(|claim| claim.get("schema").is_none())
        .and_then(|v| v["generation"].as_str().map(str::to_owned));
    if generation.is_some() && held.as_deref() == generation {
        let _ = std::fs::remove_file(path);
    } else {
        eprintln!("reservation retained for reconciliation");
    }
}

/// Optional VZ-specific evidence, distinct from an ordinary confirmed-flush
/// receipt. It never authorizes purging or reuse just by being present.
#[derive(Serialize)]
struct VzRetirementProofWrite<'a> {
    schema: u8,
    spawn_claim_id: &'a str,
    terminal_sha256: &'a str,
    helper_pid: u32,
    helper_proc_start: u64,
}

#[derive(Serialize)]
struct StopReceiptWrite<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_id: Option<&'a str>,
    attempt_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_run_id: Option<&'a str>,
    stopped_unix: u64,
    flush: &'a str,
    schema: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    vz_retirement_proof: Option<VzRetirementProofWrite<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    firecracker_stop_mode: Option<FirecrackerStopMode>,
}

/// A versioned helper marker records the disk it attached. A present pending
/// claim is not a committed runtime, and a substituted or unknown disk is
/// never filled in from the caller or used to authorize stop.
fn validate_committed_vz_record(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    let Some(claim_id) = instance.spawn_claim_id.as_deref() else {
        return Ok(());
    };
    if !is_valid_attempt_id(claim_id)
        || !instance
            .generation
            .as_deref()
            .is_some_and(is_valid_generation)
        || instance.proc_start.is_none_or(|birth| birth == 0)
        || instance
            .attempt_id
            .as_deref()
            .is_some_and(|attempt| !is_valid_attempt_id(attempt))
    {
        return Err(format!("instance {name}: VZ spawn binding is invalid"));
    }
    if evidence_bytes(&reservation_path(name, paths))?.is_some() {
        return Err(format!(
            "instance {name}: spawn reservation handoff is incomplete"
        ));
    }
    let disk_path = paths.state_dir.join(name).join("disk.json");
    let disk = evidence_bytes(&disk_path)?
        .map(|bytes| {
            let record: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| format!("instance {name}: VZ disk record is unreadable"))?;
            record["disk_id"]
                .as_str()
                .filter(|value| is_valid_attempt_id(value))
                .map(str::to_owned)
                .ok_or_else(|| format!("instance {name}: VZ disk identity is invalid"))
        })
        .transpose()?;
    if disk != instance.disk_id {
        return Err(format!(
            "instance {name}: observed VZ disk differs from the marker"
        ));
    }
    Ok(())
}

fn provider_disk_id(name: &str, paths: &ResolvedPaths) -> Option<String> {
    std::fs::read(paths.state_dir.join(name).join("disk.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|disk| {
            disk.get("disk_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
}

/// Bind guest-stop evidence to the exact disk recorded for this process.
#[cfg(target_os = "linux")]
fn checked_firecracker_disk(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    let expected = instance
        .disk_id
        .as_deref()
        .filter(|id| is_valid_attempt_id(id))
        .ok_or("Firecracker stop disk binding missing")?;
    let bytes = evidence_bytes(&paths.state_dir.join(name).join("disk.json"))?
        .ok_or("Firecracker stop disk evidence missing")?;
    let disk: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "Firecracker stop disk evidence unreadable")?;
    if disk["disk_id"].as_str() != Some(expected) {
        return Err("Firecracker stop disk differs from the bound record".into());
    }
    Ok(())
}

struct StopReceiptContext<'a> {
    // The descriptor the caller holds the name's lifecycle flock on (None
    // only on platforms without the unix flock): the retirement query
    // below refuses without it, so no unlocked journal read can happen.
    held: Option<&'a std::fs::File>,
    firecracker_stop_mode: Option<FirecrackerStopMode>,
}

fn write_stop_receipt(
    name: &str,
    instance: &Instance,
    flush: bool,
    paths: &ResolvedPaths,
    StopReceiptContext {
        held,
        firecracker_stop_mode,
    }: StopReceiptContext<'_>,
) -> Result<(), String> {
    let attempt = instance.attempt_id.as_deref();
    let path = evidence_path(&paths.state_dir, "receipts", name, attempt)?;
    let parent = path.parent().ok_or("stop receipt directory missing")?;
    let scoped = receipt_scope(name, paths)?;
    if attempt.is_none() && scoped.is_some() {
        return Err("generation-only receipt cannot replace attempt-bound evidence".into());
    }
    let store = ReceiptStore::open(&paths.state_dir, &paths.state_dir.join("receipts"), parent)
        .map_err(|error| error.to_string())?;

    validate_committed_vz_record(name, instance, paths)?;
    let disk_id = if instance.spawn_claim_id.is_some() {
        instance.disk_id.clone()
    } else {
        provider_disk_id(name, paths)
    };
    #[cfg(target_os = "linux")]
    if firecracker_stop_mode == Some(FirecrackerStopMode::GuestShutdownAcceptedAndTerminalObserved)
    {
        checked_firecracker_disk(name, instance, paths)?;
    }
    let existing = if let Some(attempt) = attempt {
        read_exact_receipt(name, attempt, paths)?
    } else {
        evidence_bytes(&path)?
            .map(|bytes| decode_receipt(&bytes))
            .transpose()?
    };
    if let Some(existing) = existing.as_ref()
        && (existing.name != name
            || existing.attempt_id.as_deref().filter(|v| !v.is_empty()) != attempt
            || existing.generation != instance.generation
            || existing.owner_run_id != instance.owner_run_id
            || existing.disk_id != disk_id)
    {
        return Err("existing stop receipt has a different binding; preserving it".into());
    }
    #[cfg(target_os = "linux")]
    if flush
        && instance.owner_run_id.is_some()
        && (existing
            .as_ref()
            .is_some_and(|value| !has_guest_shutdown_proof(value))
            || (existing.is_none() && firecracker_stop_mode.is_none()))
    {
        return Err("managed Firecracker stop lacks a fresh requested-stop proof".into());
    }
    let previous = scoped
        .as_deref()
        .map(|directory| read_resume_receipt_ref(name, directory, paths))
        .transpose()?
        .flatten();
    if let Some(previous) = previous.as_ref()
        && (previous.generation != instance.generation
            || previous.owner_run_id != instance.owner_run_id
            || previous.disk_id != disk_id)
        && !(attempt.is_some() && resume_chain_provably_retired(name, previous, paths, held))
    {
        return Err("resume receipt belongs to another machine binding; preserving it".into());
    }
    let stronger = existing
        .as_ref()
        .is_some_and(|value| value.flush == "confirmed");
    // Older flat receipts are kept. If they prove this exact attempt, carry
    // forward confirmed flush while creating the scoped receipt.
    if evidence_bytes(&path)?.is_none()
        || (flush && !stronger)
        || existing
            .as_ref()
            .is_some_and(|value| !matches!(value.flush.as_str(), "confirmed" | "skipped"))
    {
        let receipt = StopReceiptWrite {
            name,
            generation: instance.generation.as_deref(),
            disk_id: disk_id.as_deref(),
            attempt_id: attempt.unwrap_or(""),
            owner_run_id: instance.owner_run_id.as_deref(),
            stopped_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            flush: if flush || stronger {
                "confirmed"
            } else {
                "skipped"
            },
            schema: 1,
            // Legacy or boolean-only flush remains valid for ordinary stop;
            // never backfill proof via this replace-capable writer. A future
            // producer must publish the first exact scoped receipt with a
            // no-overwrite operation under the same verified lifecycle lock.
            vz_retirement_proof: None,
            firecracker_stop_mode,
        };
        let bytes = serde_json::to_vec(&receipt)
            .map_err(|error| format!("cannot encode stop receipt: {error}"))?;
        if firecracker_stop_mode.is_some() {
            decode_receipt(&bytes)?;
            store.publish_new(ReceiptArtifact::Stop, &path, &bytes)
        } else {
            store.publish(ReceiptArtifact::Stop, &path, &bytes)
        }
        .map_err(|error| error.to_string())?;
    } else {
        store
            .sync_existing(ReceiptArtifact::Stop, &path)
            .map_err(|error| error.to_string())?;
    }
    if let Some(attempt) = attempt {
        // Only reference an exact receipt after its payload and its
        // directory entries have been synchronized. The pointer never
        // proves an attempt for stop/purge on its own.
        let reference_path = parent.join("resume.json");
        if previous
            .as_ref()
            .is_some_and(|value| value.attempt_id.as_deref() == Some(attempt))
        {
            store
                .sync_existing(ReceiptArtifact::ResumeReference, &reference_path)
                .map_err(|error| error.to_string())?;
        } else {
            let index = serde_json::to_vec(&ResumeReceiptRef {
                attempt_id: attempt.to_owned(),
            })
            .map_err(|error| format!("cannot encode resume receipt reference: {error}"))?;
            store
                .publish(ReceiptArtifact::ResumeReference, &reference_path, &index)
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// A retained pointer to another machine's binding is history, and the stop
/// above proceeds, only when the purge journal itself records that pointer's
/// chain as this name's completed retirement: the journal's own read-only
/// query must return exactly the pointer's receipt as the retired record —
/// owner, generation, attempt and disk id. The query runs only with the
/// caller's own held lifecycle descriptor and refuses without it (or with
/// a descriptor that does not carry the lock). Every other outcome — no
/// retirement record, another retired attempt, a malformed journal, an
/// unreadable pointer, a missing descriptor, a platform without the
/// journal — keeps the refusal byte-identical. Instances without an
/// attempt id never reach the query.
#[cfg(target_os = "macos")]
fn resume_chain_provably_retired(
    name: &str,
    previous: &StopReceipt,
    paths: &ResolvedPaths,
    held: Option<&std::fs::File>,
) -> bool {
    let Some(held) = held else {
        return false;
    };
    let Ok(binding) =
        purge_journal::retirement_record_under_held_lifecycle_lock(&paths.state_dir, name, held)
    else {
        return false;
    };
    Some(binding.owner_run_id.as_str()) == previous.owner_run_id.as_deref()
        && Some(binding.generation.as_str()) == previous.generation.as_deref()
        && Some(binding.attempt_id.as_str()) == previous.attempt_id.as_deref()
        && Some(binding.disk_id.as_str()) == previous.disk_id.as_deref()
}

#[cfg(target_os = "linux")]
fn resume_chain_provably_retired(
    name: &str,
    previous: &StopReceipt,
    paths: &ResolvedPaths,
    held: Option<&std::fs::File>,
) -> bool {
    held.is_some()
        && firecracker_retirement::Proof::verified(name, paths).is_ok_and(|proof| {
            let r = proof.receipt;
            r.owner_run_id == previous.owner_run_id
                && r.generation == previous.generation
                && r.attempt_id == previous.attempt_id
                && r.disk_id == previous.disk_id
        })
}

/// No purge journal on this platform: the pointer's chain cannot be proved
/// retired, so the refusal above always stands.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn resume_chain_provably_retired(
    _name: &str,
    _previous: &StopReceipt,
    _paths: &ResolvedPaths,
    _held: Option<&std::fs::File>,
) -> bool {
    false
}

/// The VZ helper's terminal checkpoint. Schema 1 remains readable, but
/// legacy records without explicit provider state cannot mint a new receipt.
#[cfg(not(target_os = "linux"))]
#[derive(serde::Deserialize)]
struct VzTerminalEvent {
    schema: u8,
    name: String,
    generation: Option<String>,
    attempt_id: Option<String>,
    monotonic_ns: u64,
    stop_reason: VzTerminalReason,
    spawn_claim_id: Option<String>,
    flush_outcome: String,
    provider_state: Option<VzTerminalProviderState>,
}

#[cfg(not(target_os = "linux"))]
#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum VzTerminalReason {
    Requested,
    Stopped,
    HelperExit,
    Unknown,
}

#[cfg(not(target_os = "linux"))]
#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum VzTerminalProviderState {
    Stopped,
    Unknown,
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
enum VzTerminalProof {
    Missing,
    HistoricalOnly,
    UnexpectedStop,
    ObservedRequestedStop,
}

/// Decode and identity-check terminal evidence. A historical helper event
/// might corroborate that the helper exited; it is never promoted into a
/// new successful checked-stop receipt. Exact historical *runner receipts*
/// are still read/acknowledged by stop_absent_attempt.
#[cfg(not(target_os = "linux"))]
fn read_vz_terminal_proof(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<VzTerminalProof, String> {
    let path = evidence_path(
        &paths.state_dir,
        "terminals",
        name,
        instance.attempt_id.as_deref(),
    )?;
    let (event, legacy_path): (VzTerminalEvent, bool) = match evidence_bytes(&path)? {
        Some(bytes) => (
            serde_json::from_slice(&bytes)
                .map_err(|error| format!("invalid helper terminal proof: {error}"))?,
            false,
        ),
        None if instance.attempt_id.is_some() => {
            let legacy = evidence_path(&paths.state_dir, "terminals", name, None)?;
            let Some(bytes) = evidence_bytes(&legacy)? else {
                return Ok(VzTerminalProof::Missing);
            };
            let legacy: VzTerminalEvent = serde_json::from_slice(&bytes)
                .map_err(|error| format!("invalid legacy helper terminal proof: {error}"))?;
            if legacy.attempt_id != instance.attempt_id {
                return Ok(VzTerminalProof::Missing);
            }
            (legacy, true)
        }
        None => return Ok(VzTerminalProof::Missing),
    };
    if event.schema != 1
        || event.name != name
        || event.monotonic_ns == 0
        || event.attempt_id != instance.attempt_id
        || event.generation != instance.generation
        || event.spawn_claim_id != instance.spawn_claim_id
        || !["unknown", "confirmed", "skipped"].contains(&event.flush_outcome.as_str())
    {
        return Err("helper terminal proof identity or fields mismatch".into());
    }
    if event.stop_reason != VzTerminalReason::Requested {
        return Ok(VzTerminalProof::UnexpectedStop);
    }
    if legacy_path || event.provider_state != Some(VzTerminalProviderState::Stopped) {
        return Ok(VzTerminalProof::HistoricalOnly);
    }
    Ok(VzTerminalProof::ObservedRequestedStop)
}

/// The Hyper-V PowerShell executable: the `hyperv_powershell` config key
/// (`config.toml`), defaulting to `powershell`. Spawn and stop resolve it
/// from this one key; there is deliberately no environment override, so a
/// stray variable can never fork the two paths' behavior.
#[cfg(any(windows, test))]
fn hyperv_powershell(paths: &ResolvedPaths) -> PathBuf {
    paths
        .config
        .hyperv_powershell
        .clone()
        .unwrap_or_else(|| PathBuf::from("powershell"))
}

#[cfg(windows)]
fn stop_windows(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    flush: bool,
    retain_reservation: bool,
    paths: &ResolvedPaths,
) -> u8 {
    // No POSIX process group exists to signal: Hyper-V instances stop
    // through their provider by their recorded VM GUID, anything else
    // refuses before any effect.
    let vm_id = match instance
        .hyperv_vmid
        .as_deref()
        .map(hyperv::VmId::parse)
        .transpose()
    {
        Ok(Some(vm_id)) => vm_id,
        Ok(None) => {
            eprintln!(
                "stopping instance {name} is not supported on this host yet: the record has \
                 no Hyper-V binding; nothing was changed"
            );
            return 2;
        }
        Err(error) => {
            eprintln!(
                "instance {name}: the recorded Hyper-V binding is not a valid VM id ({error}); \
                 stopping is refused and nothing was changed"
            );
            return 2;
        }
    };
    let powershell = hyperv_powershell(paths);
    // D7: the stop addresses the VM by Id and observes the terminal Off
    // state through the existing decoder with a deadline. A stop or
    // observation failure refuses: no receipt is written and no file is
    // removed.
    if let Err(e) = hyperv::stop_hyper_v(&vm_id, &paths.state_dir, &powershell) {
        eprintln!("failed to stop instance {name}: {e}");
        return 1;
    }
    // No unix flock exists on this path; the retirement query is not even
    // compiled here, and None keeps its precondition honest.
    if let Err(error) = write_stop_receipt(
        name,
        instance,
        flush,
        paths,
        StopReceiptContext {
            held: None,
            firecracker_stop_mode: None,
        },
    ) {
        eprintln!("instance {name}: stop checkpoint not committed: {error}; no runner cleanup");
        return 1;
    }
    let _ = std::fs::remove_file(&instance.socket_path);
    if let Err(error) = std::fs::remove_file(dir.join("instance.json")) {
        eprintln!("instance {name}: failed to remove marker: {error}");
        return 1;
    }
    if !retain_reservation {
        release_reservation(name, instance.generation.as_deref(), paths);
    }
    0
}

/// D6: exclusive, crash-safe guard for the CID allocation window: an
/// flock on a persistent lock file, released by the kernel when the holder
/// dies, so a stale lock can never wedge future spawns.
#[cfg(target_os = "linux")]
fn lock_cid_allocation(state_dir: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let lock_dir = state_dir.join("locks");
    std::fs::create_dir_all(&lock_dir).map_err(|e| format!("cannot create locks dir: {e}"))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_dir.join("vsock-cid.lock"))
        .map_err(|e| format!("cannot open the CID allocation lock: {e}"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: flock on an open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        if std::time::Instant::now() >= deadline {
            return Err("the CID allocation lock is held by another spawn".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn lock_instance_lifecycle(
    state_dir: &std::path::Path,
    name: &str,
) -> std::io::Result<std::fs::File> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let lock_dir = state_dir.join("locks");
    std::fs::create_dir_all(&lock_dir)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_dir.join(format!("{name}.lifecycle")))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(unix)]
struct UnixStopMode<'a> {
    generation: Option<&'a str>,
    managed_graceful: bool,
    options: StopOptions,
}

#[cfg(unix)]
fn stop_unix(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    UnixStopMode {
        generation,
        managed_graceful,
        options,
    }: UnixStopMode<'_>,
    paths: &ResolvedPaths,
) -> u8 {
    let StopOptions {
        flush,
        retain_reservation,
    } = options;
    let pid = instance.pid as i32;
    let signal = |target, sig| unsafe { libc::kill(target, sig) };
    let expected = generation.or(instance.generation.as_deref());
    let matches_instance = |current: &Instance| {
        current.generation.as_deref() == expected
            && current.pid == instance.pid
            && current.socket_path == instance.socket_path
            && current.proc_start == instance.proc_start
            && current.attempt_id == instance.attempt_id
            && current.owner_run_id == instance.owner_run_id
            && current.disk_id == instance.disk_id
            && current.spawn_claim_id == instance.spawn_claim_id
            && current.transport == instance.transport
            && current.vsock_cid == instance.vsock_cid
    };
    #[cfg(target_os = "linux")]
    let process_group;
    let firecracker_mode = {
        let _lock = match lock_instance_lifecycle(&paths.state_dir, name) {
            Ok(lock) => lock,
            Err(error) => {
                eprintln!("cannot lock instance {name}: {error}");
                return 1;
            }
        };
        match read_instance(name, paths) {
            Ok((_, current)) if matches_instance(&current) => {
                if let Err(error) = validate_committed_vz_record(name, &current, paths) {
                    eprintln!("{error}; stop refused");
                    return 1;
                }
                let live = match verify_process_identity(name, pid, &current) {
                    Ok(live) => live,
                    Err(msg) => {
                        eprintln!("{msg} (before shutdown signal)");
                        return 1;
                    }
                };
                #[cfg(target_os = "linux")]
                if let Err(reason) = firecracker_stop_admission(name, &current, paths) {
                    eprintln!(
                        "stop refused for instance {name}: {reason}; preserving record and reservation"
                    );
                    return 1;
                }
                #[cfg(target_os = "linux")]
                {
                    process_group = match linux_process::RecordedProcess::bind(
                        current.pid,
                        current.proc_start,
                    ) {
                        Ok(group) => group,
                        Err(error) => {
                            eprintln!(
                                "stop refused: cannot bind Firecracker process identity: {error}"
                            );
                            return 1;
                        }
                    };
                }
                if !live {
                    return finish_confirmed_dead(
                        name,
                        dir,
                        &current,
                        paths,
                        StopFinalization {
                            options,
                            firecracker_stop_mode: None,
                            #[cfg(target_os = "linux")]
                            process_group: &process_group,
                            held: &_lock,
                        },
                    );
                }
                #[cfg(target_os = "linux")]
                if let Err(reason) = plan_provider_stop(&current, expected) {
                    eprintln!("stop refused for instance {name}: {reason}");
                    return 1;
                }
            }
            Err(error) if error.starts_with("unknown instance:") && process_confirmed_dead(pid) => {
                if let Some(attempt) = instance.attempt_id.as_deref() {
                    return stop_absent_attempt(
                        name,
                        StopBinding {
                            owner: instance.owner_run_id.as_deref(),
                            generation: instance.generation.as_deref(),
                            disk_id: None,
                            attempt_id: attempt,
                        },
                        flush,
                        !retain_reservation,
                        paths,
                    );
                }
                return 0;
            }
            _ => {
                eprintln!("instance identity is no longer confirmed for {name}; stop refused");
                return 1;
            }
        }
        #[cfg(target_os = "linux")]
        if managed_graceful {
            match dispatch_firecracker_stop(name, instance, paths, flush) {
                Ok(Some(mode)) => Some(mode),
                Ok(None) => {
                    eprintln!(
                        "instance {name}: owned Linux Stop requires guest shutdown; no host signal sent"
                    );
                    return 1;
                }
                Err(error) => {
                    eprintln!(
                        "instance {name}: guest stop unresolved: {error}; no host signal, preserving state"
                    );
                    return 1;
                }
            }
        } else {
            // Admission may read disk metadata. Re-derive the process
            // identity again immediately before requesting the signal.
            match verify_process_identity(name, pid, instance) {
                Ok(true) => {
                    let _ = request_unix_stop(pid, false, signal);
                }
                Ok(false) => {}
                Err(error) => {
                    eprintln!("{error} (before shutdown signal)");
                    return 1;
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            // The helper may take the same lock during exit; drop it before waiting.
            if let Err(error) = request_unix_stop(pid, managed_graceful, signal) {
                eprintln!(
                    "instance {name}: managed provider shutdown request failed: {error}; preserving marker and reservation"
                );
                return 1;
            }
            None
        }
    };
    let dead = if managed_graceful {
        #[cfg(target_os = "linux")]
        let confirms_exit = || process_group.exited().unwrap_or(false);
        #[cfg(not(target_os = "linux"))]
        let confirms_exit = || process_confirmed_dead(pid);
        if !wait_for_managed_provider_death(
            std::time::Instant::now() + MANAGED_PROVIDER_STOP_WAIT,
            confirms_exit,
            std::time::Instant::now,
            std::thread::sleep,
        ) {
            eprintln!(
                "instance {name}: managed provider stop timed out; no forced signal sent, preserving marker and reservation"
            );
            return 1;
        }
        true
    } else {
        match await_legacy_teardown(name, pid, instance, signal) {
            Ok(dead) => dead,
            Err(()) => return 1,
        }
    };
    if !dead {
        // An unconfirmed teardown preserves the record: the next stop (or a
        // human) reconciles instead of this call pretending the instance is
        // gone.
        eprintln!(
            "failed to stop instance {name}: teardown unconfirmed; instance metadata preserved"
        );
        return 1;
    }
    let _lock = match lock_instance_lifecycle(&paths.state_dir, name) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("cannot lock instance {name}: {error}");
            return 1;
        }
    };
    match read_instance(name, paths) {
        Ok((_, current)) if matches_instance(&current) => {
            match verify_process_identity(name, pid, &current) {
                Ok(true) => {
                    // Death was confirmed before this re-check: a live match
                    // now means the outcome is uncertain (a reused pid or a
                    // race) — refuse and keep every file.
                    eprintln!(
                        "instance {name}: provider process is live again after teardown; \
                         outcome unknown, nothing was cleaned up"
                    );
                    1
                }
                Ok(false) => finish_confirmed_dead(
                    name,
                    dir,
                    &current,
                    paths,
                    StopFinalization {
                        options,
                        firecracker_stop_mode: firecracker_mode,
                        #[cfg(target_os = "linux")]
                        process_group: &process_group,
                        held: &_lock,
                    },
                ),
                Err(msg) => {
                    eprintln!("{msg} (final teardown identity check)");
                    1
                }
            }
        }
        Err(error) if error.starts_with("unknown instance:") => {
            // The helper may have completed cleanup. The process identity was
            // checked before signaling and death is now confirmed.
            finish_confirmed_dead(
                name,
                dir,
                instance,
                paths,
                StopFinalization {
                    options,
                    firecracker_stop_mode: firecracker_mode,
                    #[cfg(target_os = "linux")]
                    process_group: &process_group,
                    held: &_lock,
                },
            )
        }
        _ => {
            eprintln!("instance identity changed for {name}; cleanup refused");
            1
        }
    }
}
#[cfg(unix)]
fn poll_legacy_provider_death(pid: i32) -> bool {
    for _ in 0..20 {
        if process_confirmed_dead(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[cfg(unix)]
fn await_legacy_teardown(
    name: &str,
    pid: i32,
    instance: &Instance,
    signal: impl FnOnce(i32, i32) -> i32,
) -> Result<bool, ()> {
    let mut dead = poll_legacy_provider_death(pid);
    if !dead {
        let alive = match verify_process_identity(name, pid, instance) {
            Ok(false) => {
                dead = true;
                false
            }
            #[cfg(target_os = "macos")]
            Err(error @ StopIdentityError::Unavailable { .. }) => {
                // Birth-token retrieval can become unavailable while a
                // terminating VZ helper still answers kill(pid, 0). Do not
                // escalate or equate unavailable identity with death.
                // Wait only for independent kernel death evidence, then
                // keep the original in-memory marker for terminal binding.
                if !await_vz_post_signal_death(
                    || process_confirmed_dead(pid),
                    || std::thread::sleep(Duration::from_millis(100)),
                ) {
                    eprintln!("{error} (after shutdown signal; death unconfirmed)");
                    return Err(());
                }
                dead = true;
                false
            }
            Err(msg) => {
                eprintln!("{msg} (after shutdown signal)");
                return Err(());
            }
            Ok(true) => true,
        };
        if let Some(kill_result) = signal_after_recheck(alive, || signal(pid, libc::SIGKILL))
            && kill_result == 0
        {
            // Signal delivery is not death: wait it out within a bounded
            // window before declaring the teardown confirmed.
            dead = poll_legacy_provider_death(pid);
        } else if alive {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => dead = true,
                Some(libc::EPERM) => {
                    eprintln!("failed to stop instance {name}: permission denied sending SIGKILL");
                    return Err(());
                }
                _ => {
                    eprintln!("failed to stop instance {name}: could not send SIGKILL");
                    return Err(());
                }
            }
        }
    }
    Ok(dead)
}

#[cfg(target_os = "linux")]
fn dispatch_firecracker_stop(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
    request_guest_shutdown: bool,
) -> Result<Option<FirecrackerStopMode>, String> {
    let attempt = instance.attempt_id.as_deref().ok_or("no attempt binding")?;
    if !is_valid_attempt_id(attempt) {
        return Err("invalid bound attempt".into());
    }
    let namespace = paths.state_dir.join("shutdown-requests");
    let marker = evidence_path(&paths.state_dir, "shutdown-requests", name, Some(attempt))?;
    match std::fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect pending guest shutdown: {error}")),
        Ok(_) => return Err("a prior guest shutdown request remains fenced".into()),
    }
    if !request_guest_shutdown {
        return Ok(None);
    }

    checked_firecracker_disk(name, instance, paths)?;
    let mut attempt_bytes = [0u8; 16];
    for (i, byte) in attempt_bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&attempt[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid bound attempt")?;
    }
    let mut nonce = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|error| format!("cannot allocate shutdown request nonce: {error}"))?;
    let request =
        micro_rpc::ShutdownRequest::new(attempt_bytes, nonce).map_err(|error| error.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let mut stream = dial_verified_firecracker(instance, paths, deadline)?;

    let prepared = micro_rpc::shutdown_prepare_on_stream(&mut stream, deadline, request)
        .map_err(|error| format!("{error:?}"))?;
    // Durably record PREPARED before COMMIT. An ambiguous COMMIT cannot be
    // redispatched or replaced by a host signal on retry.
    let parent = marker.parent().ok_or("shutdown request scope missing")?;
    let store = ReceiptStore::open(&paths.state_dir, &namespace, parent)
        .map_err(|error| error.to_string())?;
    let record = serde_json::to_vec(&serde_json::json!({
        "schema": 1, "attempt_id": attempt, "nonce": nonce,
        "generation": instance.generation, "owner_run_id": instance.owner_run_id,
        "disk_id": instance.disk_id, "stage": "prepared_commit_fenced"
    }))
    .map_err(|error| error.to_string())?;
    store
        .publish_new(ReceiptArtifact::Stop, &marker, &record)
        .map_err(|error| error.to_string())?;
    prepared.commit().map_err(|error| format!("{error:?}"))?;
    Ok(Some(
        FirecrackerStopMode::GuestShutdownAcceptedAndTerminalObserved,
    ))
}

#[cfg(target_os = "linux")]
fn dial_verified_firecracker(
    instance: &Instance,
    paths: &ResolvedPaths,
    deadline: std::time::Instant,
) -> Result<firecracker::VsockStream, String> {
    use micro_rpc::ByteStreamDialer;
    let attempt = instance.attempt_id.as_deref().ok_or("no attempt binding")?;
    if instance.transport != Some(Transport::Vsock) || instance.vsock_cid.is_none() {
        return Err("guest shutdown requires the exact Firecracker vsock endpoint".into());
    }
    let exec = firecracker::exec_file_name(&firecracker_configured_bin(paths))?;
    let layout = firecracker_artifacts::firecracker_layout(
        &paths.state_dir,
        &exec,
        &jail_short_id(attempt),
    )?;
    if instance.socket_path != layout.vsock_socket {
        return Err("recorded Firecracker vsock path is outside the exact attempt layout".into());
    }
    let dialer = firecracker::VsockDialer::new(instance.socket_path.clone(), 1024);
    let stream = dialer.dial(deadline).map_err(|error| error.to_string())?;
    let peer = stream
        .peer_credentials()
        .map_err(|error| error.to_string())?;
    if peer.pid != instance.pid
        || peer.uid != paths.config.fc_uid.unwrap_or(1000)
        || peer.gid != paths.config.fc_gid.unwrap_or(1000)
        || instance.proc_start.is_none()
        || process_start_token(peer.pid) != instance.proc_start
    {
        return Err(
            "shutdown control stream does not match the recorded Firecracker process".into(),
        );
    }

    Ok(stream)
}

#[cfg(target_os = "linux")]
struct VerifiedFirecrackerDialer<'a>(&'a Instance, &'a ResolvedPaths);

#[cfg(target_os = "linux")]
impl micro_rpc::ByteStreamDialer for VerifiedFirecrackerDialer<'_> {
    type Stream = firecracker::VsockStream;

    fn dial(&self, deadline: std::time::Instant) -> std::io::Result<Self::Stream> {
        dial_verified_firecracker(self.0, self.1, deadline).map_err(std::io::Error::other)
    }
}

/// The dispatcher already compared each supplied field to the instance.
#[cfg(any(target_os = "linux", test))]
fn managed_firecracker_stop_policy(
    recorded_owner: Option<&str>,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
) -> Result<bool, &'static str> {
    if recorded_owner.is_none() && owner.is_none() {
        return Ok(false);
    }
    if !generation.is_some_and(is_valid_generation)
        || !attempt.is_some_and(is_valid_attempt_id)
        || !owner.is_some_and(|value| !value.trim().is_empty())
        || owner != recorded_owner
    {
        return Err("managed Firecracker stop requires exact generation, attempt and owner");
    }
    Ok(true)
}

#[cfg(test)]
#[test]
fn firecracker_stop_receipt_mode_is_observed_not_inferred() {
    let mut receipt = serde_json::json!({
        "schema": 1, "name": "demo",
        "owner_run_id": "p-owner",
        "generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "attempt_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "disk_id": "cccccccccccccccccccccccccccccccc",
        "stopped_unix": 1, "flush": "confirmed"
    });
    let read = |value: &serde_json::Value| decode_receipt(value.to_string().as_bytes());
    assert_eq!(read(&receipt).unwrap().firecracker_stop_mode, None);
    receipt["firecracker_stop_mode"] = serde_json::json!("requested_sigterm_and_terminal_observed");
    assert_eq!(
        read(&receipt).unwrap().firecracker_stop_mode,
        Some(FirecrackerStopMode::RequestedSigtermAndTerminalObserved)
    );
    receipt["firecracker_stop_mode"] =
        serde_json::json!("guest_shutdown_accepted_and_terminal_observed");
    assert_eq!(
        read(&receipt).unwrap().firecracker_stop_mode,
        Some(FirecrackerStopMode::GuestShutdownAcceptedAndTerminalObserved)
    );
    receipt["flush"] = serde_json::json!("skipped");
    assert!(read(&receipt).is_err());
    receipt["flush"] = serde_json::json!("confirmed");
    receipt["disk_id"] = serde_json::Value::Null;
    assert!(read(&receipt).is_err());
}

#[cfg(test)]
#[test]
fn project_firecracker_stop_cannot_select_legacy_escalation() {
    let generation = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let attempt = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let owner = Some("p-owner");
    let policy = managed_firecracker_stop_policy;
    assert_eq!(policy(owner, generation, attempt, owner), Ok(true));
    assert_eq!(policy(None, generation, attempt, None), Ok(false));
    assert!(policy(owner, None, attempt, owner).is_err());
    assert!(policy(owner, generation, None, owner).is_err());
    assert!(policy(owner, generation, attempt, None).is_err());
    assert!(policy(owner, generation, attempt, Some("different")).is_err());
    assert!(policy(None, generation, attempt, owner).is_err());
}

#[cfg(target_os = "macos")]
fn managed_vz_stop_policy(
    instance: &Instance,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
) -> Result<bool, &'static str> {
    // Standalone historical records can have a provider-assigned generation.
    // Only an explicit binding or the additional managed markers distinguish
    // them here; partial ownership is never a legacy authority.
    if instance.owner_run_id.is_none()
        && instance.attempt_id.is_none()
        && attempt.is_none()
        && owner.is_none()
    {
        if generation.is_some_and(|value| {
            !is_valid_generation(value) || Some(value) != instance.generation.as_deref()
        }) || instance.spawn_claim_id.as_deref().is_some_and(|claim| {
            !is_valid_attempt_id(claim)
                || !instance
                    .generation
                    .as_deref()
                    .is_some_and(is_valid_generation)
        }) {
            return Err(
                "standalone VZ stop has an orphaned or malformed spawn claim or generation",
            );
        }
        // A provider-generated generation, or a matching generation-only
        // caller guard, is not a project owner/attempt. Durable handoff,
        // disk and proc-start checks still run under the lifecycle lock.
        return Ok(false);
    }
    if !instance
        .spawn_claim_id
        .as_deref()
        .is_some_and(is_valid_attempt_id)
        || !generation.is_some_and(is_valid_generation)
        || !attempt.is_some_and(is_valid_attempt_id)
        || !owner.is_some_and(|value| !value.trim().is_empty())
        || generation != instance.generation.as_deref()
        || attempt != instance.attempt_id.as_deref()
        || owner != instance.owner_run_id.as_deref()
    {
        return Err(
            "managed VZ stop requires a committed claim and exact generation, attempt and owner",
        );
    }
    Ok(true)
}

// The paired Swift RequestedVZStopProof gives the provider callback five
// seconds. Allow bounded additional time for the helper and parent to
// publish the terminal proof and record independent process death.
#[cfg(unix)]
const MANAGED_PROVIDER_STOP_WAIT: Duration = Duration::from_secs(7);

#[cfg(unix)]
fn request_unix_stop(
    pid: i32,
    managed_graceful: bool,
    mut send: impl FnMut(i32, i32) -> i32,
) -> std::io::Result<bool> {
    if managed_graceful {
        // Exactly the verified helper; do not signal its process group.
        if send(pid, libc::SIGTERM) != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
            return Ok(false);
        }
        return Ok(true);
    } else {
        let _ = send(-pid, libc::SIGTERM);
        let _ = send(pid, libc::SIGTERM);
    }
    Ok(false)
}

#[cfg(unix)]
fn wait_for_managed_provider_death(
    deadline: std::time::Instant,
    mut confirms_death: impl FnMut() -> bool,
    mut now: impl FnMut() -> std::time::Instant,
    mut sleep: impl FnMut(Duration),
) -> bool {
    loop {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return false;
        }
        if confirms_death() {
            return now() < deadline;
        }
        sleep(Duration::from_millis(100).min(remaining));
    }
}

#[cfg(target_os = "macos")]
fn await_vz_post_signal_death(
    mut confirms_death: impl FnMut() -> bool,
    mut wait: impl FnMut(),
) -> bool {
    const MAX_WAITS: usize = 20;
    if confirms_death() {
        return true;
    }
    for _ in 0..MAX_WAITS {
        wait();
        if confirms_death() {
            return true;
        }
    }
    false
}

#[cfg(unix)]
#[derive(Debug)]
enum StopIdentityError<'a> {
    NoBirthToken { name: &'a str },
    Unavailable { name: &'a str },
    Changed,
}

#[cfg(unix)]
impl std::fmt::Display for StopIdentityError<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoBirthToken { name } => write!(
                out,
                "record predates process-identity binding; reconcile it manually (instance {name})"
            ),
            Self::Unavailable { name } => {
                write!(out, "cannot read process identity for {name}; stop refused")
            }
            Self::Changed => write!(out, "process identity does not match the record"),
        }
    }
}

#[cfg(unix)]
fn verify_process_identity<'a>(
    name: &'a str,
    pid: i32,
    instance: &Instance,
) -> Result<bool, StopIdentityError<'a>> {
    if process_confirmed_dead(pid) {
        return Ok(false);
    }
    let Some(expected) = instance.proc_start else {
        return Err(StopIdentityError::NoBirthToken { name });
    };
    match process_start_token(pid as u32) {
        None => Err(StopIdentityError::Unavailable { name }),
        Some(actual) if actual != expected => Err(StopIdentityError::Changed),
        Some(_) => Ok(true),
    }
}
/// Admit a native exact attempt under the instance lifecycle lock, before
/// a standalone host signal, guest flush/shutdown RPC, or terminal cleanup.
#[cfg(target_os = "linux")]
fn firecracker_stop_admission(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    let attempt = instance
        .attempt_id
        .as_deref()
        .ok_or("record has no attempt binding")?;
    if !is_valid_attempt_id(attempt) {
        return Err("record has an invalid attempt binding".into());
    }
    if !instance
        .generation
        .as_deref()
        .is_some_and(is_valid_generation)
    {
        return Err("record lacks a valid Firecracker generation binding".into());
    }
    if instance.proc_start.is_none_or(|birth| birth == 0) {
        return Err("record lacks a valid process start token".into());
    }
    if instance.transport != Some(Transport::Vsock)
        || !instance
            .vsock_cid
            .is_some_and(|cid| cid >= firecracker::FIRST_GUEST_CID)
    {
        return Err("stop requires the exact Firecracker vsock endpoint".into());
    }
    let exec = firecracker::exec_file_name(&firecracker_configured_bin(paths))?;
    let layout = firecracker_artifacts::firecracker_layout(
        &paths.state_dir,
        &exec,
        &jail_short_id(attempt),
    )?;
    if instance.socket_path != layout.vsock_socket {
        return Err("recorded Firecracker vsock path is outside the exact attempt layout".into());
    }
    checked_firecracker_disk(name, instance, paths)?;
    if instance.owner_run_id.is_some() {
        firecracker_history::verify_stop(name, instance, paths)?;
    }
    Ok(())
}

/// The Firecracker provider stop decision goes through the provider
/// planning path (`firecracker::stop_provider`, wrapping
/// `lifecycle::plan_stop`): a live, verified VMM becomes exactly one
/// RequestShutdown decision, and any other verdict refuses before a
/// signal is sent.
#[cfg(target_os = "linux")]
fn plan_provider_stop(instance: &Instance, generation: Option<&str>) -> Result<(), String> {
    let attempt = instance
        .attempt_id
        .as_deref()
        .ok_or("record has no attempt binding")?;
    let binding = StopBinding {
        owner: instance.owner_run_id.as_deref(),
        generation,
        disk_id: instance.disk_id.as_deref(),
        attempt_id: attempt,
    };
    match firecracker::stop_provider(binding, StopRuntime::Live, ReceiptState::Missing) {
        firecracker::ProviderResult::Confirmed(StopAction::RequestShutdown) => Ok(()),
        firecracker::ProviderResult::Confirmed(_) => Err("unexpected stop plan".into()),
        firecracker::ProviderResult::Refused(reason)
        | firecracker::ProviderResult::Unknown(reason) => Err(reason.to_string()),
    }
}
/// Positive Firecracker terminal evidence: the recorded provider process
/// (pid + recorded start token) is provably gone AND the per-attempt API
/// socket provably no longer answers. A record without a start token
/// cannot re-derive its identity and is never reported as a confirmed
/// stop.
#[cfg(target_os = "linux")]
fn firecracker_terminal_evidence(
    instance: &Instance,
    paths: &ResolvedPaths,
    process: &linux_process::RecordedProcess,
) -> Result<(), &'static str> {
    if !process.identifies(instance.pid, instance.proc_start) {
        return Err("Firecracker process handle is not bound to this stop record");
    }
    if !process.exited().map_err(|_| "vmm_process_exit_unknown")? {
        return Err("vmm_process_still_alive");
    }

    let attempt = instance
        .attempt_id
        .as_deref()
        .filter(|attempt| is_valid_attempt_id(attempt))
        .ok_or("record has no valid attempt binding")?;
    let exec = firecracker::exec_file_name(&firecracker_configured_bin(paths))
        .map_err(|_| "configured firecracker binary has no jail directory name")?;
    let layout =
        firecracker_artifacts::firecracker_layout(&paths.state_dir, &exec, &jail_short_id(attempt))
            .map_err(|_| "attempt binding is invalid")?;
    if instance.socket_path != layout.vsock_socket {
        return Err("recorded Firecracker vsock path is outside the exact attempt layout");
    }
    firecracker::terminal_stop_evidence(
        true,
        firecracker::probe_api_socket_in_state(&paths.state_dir, &layout.api_socket),
    )
}

#[cfg(all(unix, not(target_os = "linux")))]
fn require_vz_stop_proofs(
    helper_dead: bool,
    terminal: impl FnOnce() -> Result<VzTerminalProof, String>,
) -> Result<(), String> {
    if !helper_dead {
        return Err("exact helper death not independently confirmed".into());
    }
    match terminal()? {
        VzTerminalProof::ObservedRequestedStop => Ok(()),
        VzTerminalProof::Missing => Err("no terminal evidence from the VZ helper".into()),
        VzTerminalProof::HistoricalOnly => {
            Err("historical VZ terminal evidence has no positive requested provider stop".into())
        }
        VzTerminalProof::UnexpectedStop => {
            Err("VZ terminal evidence does not describe a requested stop".into())
        }
    }
}

#[cfg(unix)]
struct StopFinalization<'a> {
    options: StopOptions,
    firecracker_stop_mode: Option<FirecrackerStopMode>,
    #[cfg(target_os = "linux")]
    process_group: &'a linux_process::RecordedProcess,
    held: &'a std::fs::File,
}

#[cfg(unix)]
fn finish_confirmed_dead(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    paths: &ResolvedPaths,
    StopFinalization {
        options: StopOptions {
            flush,
            retain_reservation,
        },
        firecracker_stop_mode,
        #[cfg(target_os = "linux")]
        process_group,
        held,
    }: StopFinalization<'_>,
) -> u8 {
    // Positive terminal evidence is provider-specific and must be positive:
    // a Firecracker record requires the recorded VMM (pid + start token)
    // provably gone AND the per-attempt API socket provably silent; a VZ
    // record requires the helper checkpoint corroborating the same spawn.
    #[cfg(target_os = "linux")]
    if let Err(reason) = firecracker_stop_admission(name, instance, paths).and_then(|()| {
        firecracker_terminal_evidence(instance, paths, process_group).map_err(str::to_owned)
    }) {
        eprintln!(
            "instance {name}: terminal evidence unavailable ({reason}); outcome unknown, \
             preserving record and reservation"
        );
        return 1;
    }
    #[cfg(not(target_os = "linux"))]
    {
        // The helper checkpoint corroborates the same published spawn.
        // A distinct runner receipt below, not a manufactured copy of the
        // expected binding, is the only source of confirmed guest flush.
        if let Err(error) = validate_committed_vz_record(name, instance, paths) {
            eprintln!("{error}; preserving marker and reservation");
            return 1;
        }
        let dead =
            i32::try_from(instance.pid).is_ok_and(|pid| pid > 1 && process_confirmed_dead(pid));
        if let Err(reason) =
            require_vz_stop_proofs(dead, || read_vz_terminal_proof(name, instance, paths))
        {
            eprintln!(
                "instance {name}: {reason}; finish refused, preserving marker and reservation"
            );
            return 1;
        }
    }
    #[cfg(target_os = "linux")]
    let history_already_terminal = match firecracker_history::verify_stop(name, instance, paths) {
        Ok(terminal) => terminal,
        Err(error) => {
            eprintln!("instance {name}: Firecracker history refused Stop: {error}");
            return 1;
        }
    };
    #[cfg(not(target_os = "linux"))]
    let history_already_terminal = false;
    // Once a footprint references a receipt digest, that receipt is
    // immutable. Retrying marker cleanup must not rewrite it.
    if !history_already_terminal
        && let Err(error) = write_stop_receipt(
            name,
            instance,
            flush,
            paths,
            StopReceiptContext {
                held: Some(held),
                firecracker_stop_mode,
            },
        )
    {
        eprintln!("instance {name}: stop checkpoint not committed: {error}; no runner cleanup");
        return 1;
    }
    let receipt = if let Some(attempt) = instance.attempt_id.as_deref() {
        read_exact_receipt(name, attempt, paths)
    } else {
        evidence_path(&paths.state_dir, "receipts", name, None)
            .and_then(|path| evidence_bytes(&path))
            .and_then(|bytes| bytes.map(|bytes| decode_receipt(&bytes)).transpose())
    };
    let Ok(Some(receipt)) = receipt else {
        eprintln!("stop receipt missing after write; preserving marker and reservation");
        return 1;
    };
    let expected_disk_id = if instance.spawn_claim_id.is_some() {
        instance.disk_id.clone()
    } else {
        provider_disk_id(name, paths)
    };
    let expected = StopBinding {
        owner: instance.owner_run_id.as_deref(),
        generation: instance.generation.as_deref(),
        disk_id: expected_disk_id.as_deref(),
        attempt_id: instance.attempt_id.as_deref().unwrap_or_default(),
    };
    let receipt_binding = StopBinding {
        owner: receipt.owner_run_id.as_deref(),
        generation: receipt.generation.as_deref(),
        disk_id: receipt.disk_id.as_deref(),
        attempt_id: receipt.attempt_id.as_deref().unwrap_or_default(),
    };
    if plan_stop(
        expected,
        StopRuntime::Dead,
        ReceiptState::Present(StopReceiptProof {
            binding: receipt_binding,
            provider_confirmed_stop: true,
            flush: if receipt.flush == "confirmed" {
                StopFlush::Confirmed
            } else {
                StopFlush::Skipped
            },
        }),
        flush,
    ) != StopAction::FinishMarkerCleanup
    {
        eprintln!("stop receipt binding or flush is invalid; preserving marker and reservation");
        return 1;
    }
    #[cfg(target_os = "linux")]
    if let Err(error) = firecracker_history::commit_stop(name, instance, paths) {
        eprintln!("instance {name}: terminal footprint not committed: {error}; preserving marker");
        return 1;
    }
    if let Err(error) = std::fs::remove_file(&instance.socket_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cannot remove socket: {error}");
        return 1;
    }
    if let Err(error) = std::fs::remove_file(dir.join("instance.json"))
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cannot remove instance record: {error}");
        return 1;
    }
    if !retain_reservation {
        release_reservation(name, instance.generation.as_deref(), paths);
    }
    0
}
// A terminal is not a data stream for non-interactive EXEC. Preserve
// pipes/files for compatibility, without allocating beyond a single frame.
fn exec_input(timeout_ms: u64) -> std::io::Result<(Vec<u8>, Option<Duration>)> {
    let budget = Duration::from_millis(timeout_ms);
    let stdin = std::io::stdin();
    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now()
            .checked_add(budget)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "exec timeout is out of range",
                )
            })?;
        let input = if stdin.is_terminal() {
            Vec::new()
        } else {
            read_exec_input(DeadlineStdin { deadline }, micro_rpc::MAX_FRAME_BYTES)?
        };
        Ok((input, Some(input_time_remaining(deadline)?)))
    }
    #[cfg(not(unix))]
    {
        let input = if stdin.is_terminal() {
            Vec::new()
        } else {
            read_exec_input(stdin.lock(), micro_rpc::MAX_FRAME_BYTES)?
        };
        Ok((input, Some(budget)))
    }
}

#[cfg(unix)]
fn input_time_remaining(deadline: std::time::Instant) -> std::io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "exec timed out waiting for stdin",
        ));
    }
    Ok(remaining)
}

#[cfg(unix)]
struct DeadlineStdin {
    deadline: std::time::Instant,
}

#[cfg(unix)]
impl Read for DeadlineStdin {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = input_time_remaining(self.deadline)?;
        let rounded_ms = remaining.as_nanos().div_ceil(1_000_000);
        let poll_ms = i32::try_from(rounded_ms).unwrap_or(i32::MAX);
        let mut pollfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // This process is the sole consumer of its input; do not modify
        // stdin fd flags or mix raw reads with a std buffered stdin reader.
        // SAFETY: pollfd and buf both live and are writable for their lengths.
        let ready = unsafe { libc::poll(&mut pollfd, 1, poll_ms) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ready == 0 {
            input_time_remaining(self.deadline)?;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        if pollfd.revents & libc::POLLNVAL != 0 {
            // std::io::stdin treats a closed stdin descriptor as EOF.
            return Ok(0);
        }
        input_time_remaining(self.deadline)?;
        // POLLHUP may accompany pending bytes; read returns EOF only after draining.
        let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::EBADF) {
                Ok(0)
            } else if error.kind() == std::io::ErrorKind::WouldBlock {
                Err(std::io::ErrorKind::Interrupted.into())
            } else {
                Err(error)
            };
        }
        Ok(n as usize)
    }
}

fn stdin_exit(error: std::io::Error) -> u8 {
    eprintln!("stdin: {error}");
    if error.kind() == std::io::ErrorKind::TimedOut {
        128
    } else {
        126
    }
}

fn exec_timeout_error(message: &str) -> bool {
    message.contains("timed out") || message.contains("deadline exceeded")
}

fn exec_client<D: micro_rpc::ByteStreamDialer>(
    client: SerialRpcClient<D>,
    argv: &[std::ffi::OsString],
    input: &[u8],
    timeout: Option<Duration>,
    require_exec2: bool,
) -> Result<micro_rpc::ExecOutcome, String> {
    let started = std::time::Instant::now();
    let budget = timeout.unwrap_or(Duration::from_secs(5));
    let probe_budget = timeout
        .map(|remaining| remaining.min(Duration::from_secs(5)))
        .unwrap_or(budget);
    let negotiation = client
        .negotiate(probe_budget)
        .map_err(|error| format!("connect to agent negotiation failed: {error:?}"))?;
    let remaining = budget.saturating_sub(started.elapsed());
    if matches!(negotiation, micro_rpc::NegotiationOutcome::V2 { features } if features & micro_rpc::OP_FEATURE_EXEC2 != 0)
    {
        let deadline = SystemTime::now()
            .checked_add(remaining)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        // EXEC2 carries a Unix epoch deadline. Host/guest clock skew can
        // shorten or extend the guest's effective runtime by that skew.
        client
            .exec2_with_budget(argv, Some(input), deadline, remaining)
            .map_err(|error| error.to_string())
    } else if require_exec2 || matches!(negotiation, micro_rpc::NegotiationOutcome::V2 { .. }) {
        Err("agent does not advertise EXEC2; refusing v2 exec".into())
    } else {
        let limits = ExecLimits {
            timeout: remaining,
            max_stdin_bytes: micro_rpc::MAX_FRAME_BYTES,
            max_stdout_bytes: micro_rpc::MAX_FRAME_BYTES,
            max_stderr_bytes: micro_rpc::MAX_FRAME_BYTES,
        };
        client
            .exec(argv, Some(input), limits)
            .map_err(|error| error.to_string())
    }
}

fn read_exec_input(mut reader: impl Read, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut input = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let remaining = cap - input.len();
        // Read at most one byte beyond the cap, without storing that byte.
        let count = buffer.len().min(remaining.saturating_add(1));
        let n = match reader.read(&mut buffer[..count]) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Ok(input);
        }
        if n > remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("guest stdin exceeds the {cap}-byte protocol ceiling"),
            ));
        }
        let next = input.len() + n;
        if next > input.capacity() {
            let planned = next.max(input.capacity().saturating_mul(2)).min(cap);
            input.reserve_exact(planned - input.len());
        }
        input.extend_from_slice(&buffer[..n]);
    }
}

#[cfg(target_os = "linux")]
fn exec(
    name: &str,
    GuestBinding { owner, attempt }: GuestBinding<'_>,
    timeout_ms: u64,
    argv: Vec<std::ffi::OsString>,
    paths: &ResolvedPaths,
) -> u8 {
    let (_, instance) = match read_instance(name, paths) {
        Ok(v) => v,
        Err(e) if e.starts_with("unknown instance") => {
            eprintln!("{e}");
            return 129;
        }
        Err(e) => {
            eprintln!("{e}");
            return 126;
        }
    };
    if let Err(reason) = validate_bound_guest(name, &instance, owner, attempt, paths) {
        eprintln!("exec: {reason} for instance {name}; exec refused");
        return 126;
    }
    let (input, timeout) = match exec_input(timeout_ms) {
        Ok(result) => result,
        Err(error) => return stdin_exit(error),
    };
    let _guard = match begin_bound_guest_operation(name, &instance, owner, attempt, paths) {
        Ok(guard) => guard,
        Err(reason) => {
            eprintln!("exec: {reason} for instance {name}; exec refused");
            return 126;
        }
    };
    let client = match client_for_instance(name, &instance, paths) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("exec: {error} for instance {name}; exec refused");
            return 126;
        }
    };
    exec_with_client(client, timeout, argv, &input, owner.is_some())
}
#[cfg(not(target_os = "linux"))]
fn exec(
    name: &str,
    GuestBinding { owner, attempt }: GuestBinding<'_>,
    timeout_ms: u64,
    argv: Vec<std::ffi::OsString>,
    paths: &ResolvedPaths,
) -> u8 {
    let (_, instance) = match read_instance(name, paths) {
        Ok(v) => v,
        Err(e) if e.starts_with("unknown instance") => {
            eprintln!("{e}");
            return 129;
        }
        Err(e) => {
            eprintln!("{e}");
            return 126;
        }
    };
    if let Err(reason) = validate_bound_guest(name, &instance, owner, attempt, paths) {
        eprintln!("exec: {reason} for instance {name}; exec refused");
        return 126;
    }
    // The platform transport decides: unix socket on macOS, the Hyper-V
    // named pipe on windows (review §6: shared exec stays parametric).
    let dialer = match DialerKind::for_path_owned(instance.socket_path.clone()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return 127;
        }
    };
    let client = SerialRpcClient::new(dialer);
    let (input, timeout) = match exec_input(timeout_ms) {
        Ok(result) => result,
        Err(error) => return stdin_exit(error),
    };
    let _guard = match begin_bound_guest_operation(name, &instance, owner, attempt, paths) {
        Ok(guard) => guard,
        Err(reason) => {
            eprintln!("exec: {reason} for instance {name}; exec refused");
            return 126;
        }
    };
    match exec_client(client, &argv, &input, timeout, owner.is_some()) {
        Ok(out) => {
            let _ = std::io::stdout().write_all(&out.stdout);
            let _ = std::io::stderr().write_all(&out.stderr);
            out.exit_code.min(125)
        }
        Err(e) => {
            let message = e.to_string();
            eprintln!("exec: {message}");
            if exec_timeout_error(&message) {
                128
            } else if message.contains("cannot stat")
                || message.contains("connect to")
                || message.contains("cannot exec argv[0]")
            {
                127
            } else if message.contains("relay reported an error") {
                if message.to_ascii_lowercase().contains("not found")
                    || message.to_ascii_lowercase().contains("no such file")
                {
                    127
                } else {
                    126
                }
            } else {
                126
            }
        }
    }
}

fn exec_binding_mismatch(
    instance: &Instance,
    owner: Option<&str>,
    attempt: Option<&str>,
) -> Option<&'static str> {
    if owner.is_some() != attempt.is_some() {
        return Some("owner and attempt must be supplied together");
    }
    if attempt.is_some_and(|value| !is_valid_attempt_id(value)) {
        return Some("invalid attempt_id");
    }
    if owner.is_some_and(|value| instance.owner_run_id.as_deref() != Some(value)) {
        return Some("owner mismatch");
    }
    if attempt.is_some_and(|value| instance.attempt_id.as_deref() != Some(value)) {
        return Some("attempt mismatch");
    }
    None
}

fn validate_bound_guest(
    name: &str,
    instance: &Instance,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    if let Some(reason) = exec_binding_mismatch(instance, owner, attempt) {
        return Err(reason.into());
    }
    if owner.is_none() {
        return Ok(());
    }
    if instance.proc_start.is_none()
        || process_start_token(instance.pid) != instance.proc_start
        || non_running_process_state(instance.pid).is_some()
        || !read_instance(name, paths).is_ok_and(|(_, current)| current == *instance)
    {
        return Err("runtime process or marker identity is unconfirmed".into());
    }
    validate_committed_vz_record(name, instance, paths)
}

struct BoundGuestGuard {
    #[cfg(target_os = "macos")]
    _lifecycle: Option<purge_history::ExistingExclusiveLifecycleGuard>,
}

fn begin_bound_guest_operation(
    name: &str,
    instance: &Instance,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<BoundGuestGuard, String> {
    #[cfg(target_os = "macos")]
    let lifecycle = if owner.is_some() && instance.spawn_claim_id.is_some() {
        let guard = purge_history::ExistingExclusiveLifecycleGuard::acquire(&paths.state_dir, name)
            .map_err(|error| format!("cannot hold existing lifecycle lock: {error}"))?;
        purge_history::require_no_pending_purge(&paths.state_dir, name, false)
            .map_err(|error| format!("guest operation blocked by lifecycle state: {error}"))?;
        Some(guard)
    } else {
        None
    };
    validate_bound_guest(name, instance, owner, attempt, paths)?;
    Ok(BoundGuestGuard {
        #[cfg(target_os = "macos")]
        _lifecycle: lifecycle,
    })
}
#[cfg(target_os = "linux")]
fn exec_with_client<D: micro_rpc::ByteStreamDialer>(
    client: SerialRpcClient<D>,
    timeout: Option<Duration>,
    argv: Vec<std::ffi::OsString>,
    input: &[u8],
    require_exec2: bool,
) -> u8 {
    match exec_client(client, &argv, input, timeout, require_exec2) {
        Ok(out) => {
            let _ = std::io::stdout().write_all(&out.stdout);
            let _ = std::io::stderr().write_all(&out.stderr);
            out.exit_code.min(125)
        }
        Err(e) => {
            eprintln!("exec: {e}");
            if exec_timeout_error(&e.to_string()) {
                128
            } else {
                126
            }
        }
    }
}

// Small std-only SHA-256 implementation so --version hashes the executable
// without adding a runtime dependency.
/// Incremental SHA-256: images are hashed while they stream through
/// bounded chunks, so peak memory never scales with the bundle size.
struct Sha256State {
    h: [u32; 8],
    len_bytes: u64,
    tail: [u8; 64],
    tail_len: usize,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667u32,
                0xbb67ae85,
                0x3c6ef372,
                0xa54ff53a,
                0x510e527f,
                0x9b05688c,
                0x1f83d9ab,
                0x5be0cd19,
            ],
            len_bytes: 0,
            tail: [0; 64],
            tail_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len_bytes = self.len_bytes.wrapping_add(data.len() as u64);
        if self.tail_len > 0 {
            let take = (64 - self.tail_len).min(data.len());
            self.tail[self.tail_len..self.tail_len + take].copy_from_slice(&data[..take]);
            self.tail_len += take;
            data = &data[take..];
            if self.tail_len == 64 {
                let block = self.tail;
                sha256_compress(&mut self.h, &block);
                self.tail_len = 0;
            }
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            sha256_compress(&mut self.h, block);
        }
        if !rest.is_empty() {
            self.tail[..rest.len()].copy_from_slice(rest);
            self.tail_len = rest.len();
        }
    }

    fn finish_hex(mut self) -> String {
        let bit_len = self.len_bytes.wrapping_mul(8);
        let rem = (self.tail_len + 1) % 64;
        let zeros = (56 + 64 - rem) % 64;
        let mut block = [0u8; 128];
        block[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
        let mut i = self.tail_len;
        block[i] = 0x80;
        i += 1;
        i += zeros; // the padding bytes are already zero
        block[i..i + 8].copy_from_slice(&bit_len.to_be_bytes());
        i += 8;
        debug_assert_eq!(i % 64, 0);
        for chunk in block[..i].as_chunks::<64>().0 {
            sha256_compress(&mut self.h, chunk);
        }
        self.h.iter().map(|word| format!("{word:08x}")).collect()
    }
}

fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (state, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *state = state.wrapping_add(value);
    }
}

/// One-shot SHA-256 over an in-memory slice.
fn sha256_hex(input: &[u8]) -> String {
    let mut state = Sha256State::new();
    state.update(input);
    state.finish_hex()
}

/// A spawn attempt id: 32 lowercase hex digits of the minting timestamp.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mint_attempt_id(nanos: u128) -> String {
    format!("{nanos:032x}")
}

/// The jail id for an attempt: the first 16 lowercase hex characters of
/// SHA-256 over the attempt id's bytes (a spawn always feeds the 32 ASCII
/// hex digits of a minted or operator-chosen attempt id). The jail
/// directory and the jailer's `--id` therefore depend on ALL 32 hex digits
/// of the attempt id: ids that share a prefix — an operator's fixed
/// `b17eb00b5eedc0ffee…` series, or the 16 zero digits every auto-minted
/// id starts with — still map to different jails.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn jail_short_id(attempt_id: &str) -> String {
    sha256_hex(attempt_id.as_bytes())[..16].to_string()
}

/// The single provider jail must derive from the exact attempt in the
/// stop receipt. A digest match for one entry does not authorize others.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn manifest_matches_attempt(entries: &[String], exec_file_name: &str, attempt_id: &str) -> bool {
    let expected = format!("{exec_file_name}/{}", jail_short_id(attempt_id));
    matches!(entries, [entry] if *entry == expected)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[cfg(unix)]
    #[test]
    fn managed_stop_sends_one_term_and_times_out_without_escalation() {
        let mut signals = Vec::new();
        crate::request_unix_stop(234, true, |pid, signal| {
            signals.push((pid, signal));
            0
        })
        .unwrap();

        let start = std::time::Instant::now();
        let now = std::cell::Cell::new(start);
        let deadline = start + crate::MANAGED_PROVIDER_STOP_WAIT;
        assert!(!crate::wait_for_managed_provider_death(
            deadline,
            || false,
            || now.get(),
            |pause| now.set(now.get() + pause)
        ));
        assert_eq!(now.get(), deadline);
        assert_eq!(signals, [(234, libc::SIGTERM)]);
    }

    #[cfg(unix)]
    #[test]
    fn managed_stop_wait_allows_swift_deadline_and_checks_exact_death() {
        let start = std::time::Instant::now();
        let now = std::cell::Cell::new(start);
        let provider_finishes = start + std::time::Duration::from_millis(5200);
        assert!(crate::wait_for_managed_provider_death(
            start + crate::MANAGED_PROVIDER_STOP_WAIT,
            || now.get() >= provider_finishes,
            || now.get(),
            |pause| now.set(now.get() + pause)
        ));
        assert!(now.get() >= provider_finishes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn managed_stop_partial_bindings_never_fall_back_to_legacy() {
        let generation = "acbedf";
        let attempt = "0123456789abcdef0123456789abcdef";
        let owner = "project-run";
        let mut value = serde_json::json!({
            "pid": 234, "socket_path": "/synthetic/relay.sock", "image": "/synthetic/overlay.img",
            "created_unix": 1, "proc_start": 2, "generation": generation
        });
        let instance = |v| serde_json::from_value::<Instance>(v).unwrap();
        let truly_unowned = instance(value.clone());
        assert_eq!(
            crate::managed_vz_stop_policy(&truly_unowned, None, None, None),
            Ok(false)
        );
        assert_eq!(
            crate::managed_vz_stop_policy(&truly_unowned, Some(generation), None, None),
            Ok(false)
        );
        assert!(
            crate::managed_vz_stop_policy(&truly_unowned, Some("bad-generation"), None, None)
                .is_err()
        );
        for (g, att, own) in [(None, Some(attempt), None), (None, None, Some(owner))] {
            assert!(crate::managed_vz_stop_policy(&truly_unowned, g, att, own).is_err());
        }
        let mut claimed_unowned = value.clone();
        claimed_unowned["spawn_claim_id"] = serde_json::json!(attempt);
        assert_eq!(
            crate::managed_vz_stop_policy(
                &instance(claimed_unowned.clone()),
                Some(generation),
                None,
                None
            ),
            Ok(false)
        );
        claimed_unowned["generation"] = serde_json::Value::Null;
        assert!(
            crate::managed_vz_stop_policy(&instance(claimed_unowned), None, None, None).is_err()
        );
        for field in ["attempt_id", "owner_run_id"] {
            let mut partial = value.clone();
            partial[field] = serde_json::json!(attempt);
            assert!(crate::managed_vz_stop_policy(&instance(partial), None, None, None).is_err());
        }
        value["spawn_claim_id"] = serde_json::json!("e".repeat(32));
        value["owner_run_id"] = serde_json::json!(owner);
        value["attempt_id"] = serde_json::json!(attempt);
        let owned = instance(value.clone());
        assert_eq!(
            crate::managed_vz_stop_policy(&owned, Some(generation), Some(attempt), Some(owner)),
            Ok(true)
        );
        assert!(
            crate::managed_vz_stop_policy(&owned, Some(generation), None, Some(owner)).is_err()
        );
        value["spawn_claim_id"] = serde_json::json!("truncated");
        assert!(
            crate::managed_vz_stop_policy(
                &instance(value),
                Some(generation),
                Some(attempt),
                Some(owner)
            )
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn managed_stop_exact_death_without_terminal_proof_is_not_success() {
        assert!(crate::require_vz_stop_proofs(false, || panic!("death not proven")).is_err());
        assert_eq!(
            crate::require_vz_stop_proofs(true, || Ok(crate::VzTerminalProof::Missing)),
            Err("no terminal evidence from the VZ helper".into())
        );
        assert!(
            crate::require_vz_stop_proofs(true, || Ok(crate::VzTerminalProof::UnexpectedStop))
                .is_err()
        );
        assert!(
            crate::require_vz_stop_proofs(true, || Ok(
                crate::VzTerminalProof::ObservedRequestedStop
            ))
            .is_ok()
        );
    }

    #[cfg(unix)]
    use super::signal_after_recheck;
    // The stop-writer tests hold the same lifecycle lock the stop command
    // holds; finish_confirmed_dead is unix-only, and the D3 regression
    // tests gate on the same condition.
    #[cfg(all(test, unix, not(target_os = "linux")))]
    use super::finish_confirmed_dead;
    #[cfg(unix)]
    use super::lock_instance_lifecycle;
    use super::{
        Config, ForwardSpec, Instance, ResolvedPaths, Sha256State, SpawnInput,
        firecracker_helper_capability_fields, forwarded_cmdline, hyperv_powershell, jail_short_id,
        resolve_spawn_spec, sha256_hex, stopped_state_for_record, validate_forwards, version_line,
        write_stop_receipt,
    };
    #[cfg(unix)]
    use super::{manifest_matches_attempt, mint_attempt_id};

    /// A gone pid is a confirmed stop only for records whose identity can
    /// be re-derived: pre-D1 Firecracker records (jailer launcher pid, no
    /// start token) are process_unknown, never stopped.
    #[test]
    fn gone_pid_without_start_token_is_process_unknown() {
        assert_eq!(stopped_state_for_record("stopped", None), "process_unknown");
        assert_eq!(stopped_state_for_record("stopped", Some(777)), "stopped");
        assert_eq!(
            stopped_state_for_record("process_unknown", None),
            "process_unknown"
        );
        assert_eq!(
            stopped_state_for_record("process_unknown", Some(1)),
            "process_unknown"
        );
    }

    /// D2: dialer selection reads only the sealed transport field. Legacy
    /// records fail closed except when the socket path is exactly the VZ
    /// helper default.
    #[test]
    fn guest_transport_reads_the_recorded_field_and_defaults_only_for_the_helper_socket() {
        use super::{Transport, guest_transport};
        use std::path::PathBuf;
        let root = std::env::temp_dir().join(format!("vmicro-transport-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let paths = ResolvedPaths {
            config_path: root.join("config.toml"),
            config: Config::default(),
            state_dir: root.clone(),
        };
        let record = |transport: Option<Transport>, socket: PathBuf| Instance {
            pid: 4242,
            socket_path: socket,
            image: "image".into(),
            created_unix: 1,
            generation: None,
            attempt_id: None,
            disk_id: None,
            spawn_claim_id: None,
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: None,
            proc_start: None,
            transport,
            vsock_cid: None,
            forwards: Vec::new(),
        };
        assert_eq!(
            guest_transport(
                "demo",
                &record(Some(Transport::Vsock), root.join("vsock.sock")),
                &paths
            ),
            Ok(Transport::Vsock)
        );
        assert_eq!(
            guest_transport(
                "demo",
                &record(Some(Transport::NamedPipe), root.join("pipe")),
                &paths
            ),
            Ok(Transport::NamedPipe)
        );
        assert_eq!(
            guest_transport(
                "demo",
                &record(None, root.join("demo").join("relay.sock")),
                &paths
            ),
            Ok(Transport::Unix),
            "exactly the VZ helper default socket path may default to unix"
        );
        let refused = guest_transport(
            "demo",
            &record(None, root.join("demo").join("rpc.sock")),
            &paths,
        )
        .unwrap_err();
        assert!(
            refused.contains("predates the transport binding"),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// D4: the non-Unix refusal names the missing protected state root and
    /// the state root it would have guarded.
    #[test]
    fn state_root_refusal_names_the_missing_protected_state_root() {
        let message = super::state_root_unavailable(std::path::Path::new("/tmp/vmicro"));
        assert!(message.contains("protected state root"), "{message}");
        assert!(message.contains("/tmp/vmicro"), "{message}");
        assert!(
            message.contains("VM-affecting commands are refused"),
            "{message}"
        );
    }

    /// Flush checks the same live-process and caller binding on both
    /// providers. Linux also requires the record's native attempt layout.
    #[cfg(all(test, unix))]
    #[test]
    fn flush_admission_validates_identity_and_binding() {
        use super::{Transport, admit_flush, process_start_token};
        use std::process::{Command, Stdio};
        let state = std::env::temp_dir().join(format!("vmicro-d5-admit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("demo")).unwrap();
        let paths = ResolvedPaths {
            config_path: state.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn a long-lived fixture process");
        let pid = child.id();
        let token = process_start_token(pid).expect("live child exposes its start token");
        #[cfg(target_os = "linux")]
        let (socket_path, disk_id, transport, vsock_cid) = {
            let attempt = "0123456789abcdef0123456789abcdef";
            let disk_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            let exec =
                super::firecracker::exec_file_name(&super::firecracker_configured_bin(&paths))
                    .unwrap();
            let layout = super::firecracker_artifacts::firecracker_layout(
                &state,
                &exec,
                &jail_short_id(attempt),
            )
            .unwrap();
            super::firecracker_history::publish_test_footprint(
                &paths,
                &super::firecracker_artifacts::footprint::MachineBinding {
                    name: "demo".into(),
                    owner_run_id: "run-1".into(),
                    generation: "aaaa1111bbbb".into(),
                    disk_id: disk_id.into(),
                },
                attempt,
                (pid, token),
                None,
            );
            (
                layout.vsock_socket,
                Some(disk_id.to_owned()),
                Transport::Vsock,
                Some(3),
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (socket_path, disk_id, transport, vsock_cid) = (
            state.join("demo").join("relay.sock"),
            None,
            Transport::Unix,
            None,
        );
        let record = |claim: Option<&str>| Instance {
            pid,
            socket_path: socket_path.clone(),
            image: "image".into(),
            created_unix: 1,
            generation: Some("aaaa1111bbbb".into()),
            attempt_id: Some("0123456789abcdef0123456789abcdef".into()),
            disk_id: disk_id.clone(),
            spawn_claim_id: claim.map(str::to_owned),
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: Some("run-1".into()),
            proc_start: Some(token),
            transport: Some(transport),
            vsock_cid,
            forwards: Vec::new(),
        };
        std::fs::write(
            state.join("demo").join("instance.json"),
            serde_json::to_vec(&record(None)).unwrap(),
        )
        .unwrap();
        admit_flush(
            "demo",
            Some("aaaa1111bbbb"),
            Some("0123456789abcdef0123456789abcdef"),
            Some("run-1"),
            &paths,
        )
        .expect("the exact binding is admitted");
        let mismatched = admit_flush("demo", Some("cccc2222dddd"), None, None, &paths).unwrap_err();
        assert!(
            mismatched.contains("ownership does not match"),
            "{mismatched}"
        );
        #[cfg(target_os = "linux")]
        {
            // An exactly bound standalone record still supports a Flush
            // without an owner. The same request on an owned marker does not.
            let ownerless =
                admit_flush("demo", Some("aaaa1111bbbb"), None, None, &paths).unwrap_err();
            assert!(
                ownerless.contains("requires exact generation, attempt and owner"),
                "{ownerless}"
            );
            let mut standalone = record(None);
            standalone.owner_run_id = None;
            std::fs::write(
                state.join("demo/instance.json"),
                serde_json::to_vec(&standalone).unwrap(),
            )
            .unwrap();
            admit_flush("demo", Some("aaaa1111bbbb"), None, None, &paths)
                .expect("an exact Linux standalone record needs no owner");
        }
        // A claim-bound record requires generation, attempt, and owner.
        std::fs::write(
            state.join("demo").join("instance.json"),
            serde_json::to_vec(&record(Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))).unwrap(),
        )
        .unwrap();
        let unbound = admit_flush("demo", Some("aaaa1111bbbb"), None, None, &paths).unwrap_err();
        assert!(unbound.contains("ownership does not match"), "{unbound}");
        // A gone process refuses before any guest dial.
        child.kill().expect("kill the fixture process");
        let _ = child.wait();
        let dead = admit_flush(
            "demo",
            Some("aaaa1111bbbb"),
            Some("0123456789abcdef0123456789abcdef"),
            Some("run-1"),
            &paths,
        )
        .unwrap_err();
        assert!(dead.contains("no longer running"), "{dead}");
        let _ = std::fs::remove_dir_all(state);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn vz_post_signal_death_wait_requires_positive_kernel_evidence() {
        let checks = std::cell::Cell::new(0);
        let mut waits = 0;
        assert!(crate::await_vz_post_signal_death(
            || {
                checks.set(checks.get() + 1);
                checks.get() == 3
            },
            || waits += 1,
        ));
        assert_eq!((checks.get(), waits), (3, 2));

        let mut waits = 0;
        assert!(!crate::await_vz_post_signal_death(|| false, || waits += 1));
        assert_eq!(waits, 20);
    }

    /// D3 regression: a VZ finish without positive terminal evidence must
    /// refuse and keep every file — `Ok(false)` from the terminal-event
    /// validation is never converted into a pass.
    #[cfg(all(test, unix, not(target_os = "linux")))]
    #[test]
    fn vz_finish_without_terminal_evidence_refuses_and_preserves_files() {
        let state = std::env::temp_dir().join(format!("vmicro-d3-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("demo")).unwrap();
        let paths = ResolvedPaths {
            config_path: state.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        let socket = state.join("demo").join("relay.sock");
        std::fs::write(&socket, b"socket placeholder").unwrap();
        let instance = Instance {
            pid: i32::MAX as u32,
            socket_path: socket.clone(),
            image: "image".into(),
            created_unix: 1,
            generation: None,
            attempt_id: Some("0123456789abcdef0123456789abcdef".into()),
            disk_id: None,
            spawn_claim_id: None,
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: None,
            proc_start: Some(1),
            transport: None,
            vsock_cid: None,
            forwards: Vec::new(),
        };
        std::fs::write(state.join("demo").join("instance.json"), b"{}").unwrap();
        let held = lock_instance_lifecycle(&state, "demo").unwrap();
        let code = finish_confirmed_dead(
            "demo",
            &state.join("demo"),
            &instance,
            &paths,
            crate::StopFinalization {
                options: crate::StopOptions {
                    flush: false,
                    retain_reservation: true,
                },
                firecracker_stop_mode: None,
                held: &held,
            },
        );
        assert_eq!(code, 1, "absent terminal evidence must refuse the finish");
        assert!(
            state.join("demo").join("instance.json").exists(),
            "the record must be preserved"
        );
        assert!(socket.exists(), "the socket must be preserved");
        let _ = std::fs::remove_dir_all(state);
    }

    /// New receipt requires an exact requested VZ provider stop, independent
    /// of legacy terminal events, helpers that failed and signal delivery.
    #[cfg(all(test, unix, not(target_os = "linux")))]
    #[test]
    fn vz_finish_requires_requested_positive_provider_state_and_exact_death() {
        let state = std::env::temp_dir().join(format!("vmicro-d3-present-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("demo")).unwrap();
        let paths = ResolvedPaths {
            config_path: state.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        let socket = state.join("demo").join("relay.sock");
        std::fs::write(&socket, b"socket placeholder").unwrap();
        let attempt = "0123456789abcdef0123456789abcdef";
        let mut instance = Instance {
            pid: i32::MAX as u32,
            socket_path: socket.clone(),
            image: "image".into(),
            created_unix: 1,
            generation: None,
            attempt_id: Some(attempt.into()),
            disk_id: None,
            spawn_claim_id: None,
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: None,
            proc_start: Some(1),
            transport: None,
            vsock_cid: None,
            forwards: Vec::new(),
        };
        std::fs::write(state.join("demo").join("instance.json"), b"{}").unwrap();
        std::fs::create_dir_all(state.join("terminals").join("demo")).unwrap();
        let scoped = state
            .join("terminals")
            .join("demo")
            .join(format!("{attempt}.json"));
        let legacy = state.join("terminals").join("demo.json");
        let mut valid = serde_json::json!({
            "schema": 1, "name": "demo", "generation": null,
            "attempt_id": attempt, "monotonic_ns": 1,
            "stop_reason": "requested", "spawn_claim_id": null,
            "flush_outcome": "unknown", "provider_state": "stopped"
        });
        let held = lock_instance_lifecycle(&state, "demo").unwrap();
        let refused = |instance: &Instance, expected: &str| {
            assert_eq!(
                finish_confirmed_dead(
                    "demo",
                    &state.join("demo"),
                    instance,
                    &paths,
                    crate::StopFinalization {
                        options: crate::StopOptions {
                            flush: false,
                            retain_reservation: true
                        },
                        firecracker_stop_mode: None,
                        held: &held
                    }
                ),
                1,
                "{expected} must not create a receipt"
            );
            assert!(state.join("demo/instance.json").exists());
            assert!(socket.exists());
            assert!(!state.join("receipts").exists());
        };
        std::fs::write(&legacy, valid.to_string()).unwrap();
        refused(&instance, "flat legacy evidence for an attempt-bound run");
        std::fs::remove_file(&legacy).unwrap();

        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("provider_state");
        std::fs::write(&scoped, missing.to_string()).unwrap();
        refused(&instance, "legacy requested/no provider state");
        for (field, value) in [
            ("provider_state", serde_json::json!(null)),
            ("provider_state", serde_json::json!("unknown")),
            ("provider_state", serde_json::json!("running")),
            ("stop_reason", serde_json::json!("stopped")),
            ("stop_reason", serde_json::json!("helper_exit")),
            ("stop_reason", serde_json::json!("misspelled_exit")),
            ("name", serde_json::json!("other")),
            ("generation", serde_json::json!("1234abcd")),
            (
                "attempt_id",
                serde_json::json!("ffffffffffffffffffffffffffffffff"),
            ),
            (
                "spawn_claim_id",
                serde_json::json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            std::fs::write(&scoped, bad.to_string()).unwrap();
            refused(&instance, field);
        }

        // A provider terminal from this helper cannot itself prove death.
        valid["flush_outcome"] = serde_json::json!("confirmed");
        std::fs::write(&scoped, valid.to_string()).unwrap();
        instance.pid = std::process::id();
        refused(&instance, "the recorded process is still alive");
        instance.pid = i32::MAX as u32;
        let code = finish_confirmed_dead(
            "demo",
            &state.join("demo"),
            &instance,
            &paths,
            crate::StopFinalization {
                options: crate::StopOptions {
                    flush: false,
                    retain_reservation: true,
                },
                firecracker_stop_mode: None,
                held: &held,
            },
        );
        assert_eq!(
            code, 0,
            "a matching terminal event must let the finish proceed"
        );
        assert!(
            !state.join("demo").join("instance.json").exists(),
            "a positively evidenced finish removes the record"
        );
        assert!(
            !socket.exists(),
            "a positively evidenced finish removes the socket"
        );
        let receipt = super::read_exact_receipt("demo", attempt, &paths)
            .unwrap()
            .unwrap();
        assert_eq!(
            receipt.flush, "skipped",
            "only the runner can prove a flush"
        );
        let _ = std::fs::remove_dir_all(state);
    }

    #[test]
    fn firecracker_spawn_input_refuses_unsupported_forwards() {
        let mut input = serde_json::json!({
            "name": "fixture", "cpu": 1, "memory_mb": 128,
            "image": "/unused/fixture-image", "vsock_socket": "/unused/fixture.sock"
        });
        let decode = |value: &serde_json::Value| {
            super::decode_firecracker_spawn_spec(&serde_json::to_vec(value).unwrap())
        };
        assert!(decode(&input).unwrap().forwards.is_empty());
        input["forwards"] = serde_json::json!([]);
        assert!(decode(&input).unwrap().forwards.is_empty());
        input["forwards"] = serde_json::json!([{"port": 4096, "guest_socket": "/fixture.sock"}]);
        assert_eq!(
            decode(&input).unwrap_err(),
            "port forwards are not supported on the Firecracker provider"
        );
        assert!(
            super::decode_firecracker_spawn_spec(b"{")
                .unwrap_err()
                .starts_with("invalid spec:")
        );
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn stop_receipt_records_successful_flush_flag() {
        let state = std::env::temp_dir().join(format!("vmicro-receipt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir(&state).unwrap();
        let paths = ResolvedPaths {
            config_path: state.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        let instance = Instance {
            pid: 1,
            socket_path: state.join("socket"),
            image: "image".into(),
            created_unix: 1,
            generation: Some("aaaa1111bbbb".into()),
            attempt_id: Some("0123456789abcdef0123456789abcdef".into()),
            disk_id: None,
            spawn_claim_id: None,
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: Some("run-1".into()),
            proc_start: Some(1),
            transport: None,
            vsock_cid: None,
            forwards: Vec::new(),
        };
        // The writer runs under the name's lifecycle lock, the same
        // precondition the stop command enforces before the retirement
        // query may run.
        #[cfg(unix)]
        let held = Some(lock_instance_lifecycle(&state, "demo").unwrap());
        #[cfg(not(unix))]
        let held = None;
        #[cfg(target_os = "linux")]
        let mode = {
            assert!(
                write_stop_receipt(
                    "demo",
                    &instance,
                    true,
                    &paths,
                    crate::StopReceiptContext {
                        held: held.as_ref(),
                        firecracker_stop_mode: None
                    }
                )
                .is_err()
            );
            assert!(
                !state
                    .join("receipts/demo/0123456789abcdef0123456789abcdef.json")
                    .exists()
            );
            std::fs::create_dir(state.join("demo")).unwrap();
            std::fs::write(
                state.join("demo/disk.json"),
                br#"{"disk_id":"cccccccccccccccccccccccccccccccc"}"#,
            )
            .unwrap();
            Some(crate::FirecrackerStopMode::RequestedSigtermAndTerminalObserved)
        };
        #[cfg(not(target_os = "linux"))]
        let mode = None;
        write_stop_receipt(
            "demo",
            &instance,
            true,
            &paths,
            crate::StopReceiptContext {
                held: held.as_ref(),
                firecracker_stop_mode: mode,
            },
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(state.join("receipts/demo/0123456789abcdef0123456789abcdef.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["name"], "demo");
        assert_eq!(value["generation"], "aaaa1111bbbb");
        assert_eq!(value["owner_run_id"], "run-1");
        assert_eq!(value["flush"], "confirmed");
        #[cfg(target_os = "linux")]
        assert_eq!(
            value["firecracker_stop_mode"],
            "requested_sigterm_and_terminal_observed"
        );
        assert_eq!(value["schema"], 1);
        assert_eq!(value["attempt_id"], "0123456789abcdef0123456789abcdef");
        let _ = std::fs::remove_dir_all(state);
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_recheck_skips_signal_when_relay_dies_between_checks() {
        let mut signaled = false;
        let result = signal_after_recheck(false, || {
            signaled = true;
        });
        assert!(result.is_none());
        assert!(
            !signaled,
            "a relay that died after the liveness check must not receive SIGKILL"
        );
    }

    /// The streaming hasher must produce byte-identical digests to the
    /// one-shot wrapper across chunk boundaries — image imports stream, the
    /// delegation allowlist pins the digest.
    #[test]
    fn streaming_sha256_matches_the_one_shot_digest() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut streamed = Sha256State::new();
        for chunk in data.chunks(1000) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.finish_hex(), sha256_hex(&data));
        for size in [0usize, 1, 63, 64, 65, 127, 128, 129] {
            let piece = vec![7u8; size];
            let mut state = Sha256State::new();
            state.update(&piece);
            assert_eq!(state.finish_hex(), sha256_hex(&piece), "size {size}");
        }
    }

    #[test]
    fn version_has_package_version_and_sha256() {
        let version = version_line();
        let fields: Vec<_> = version.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "vmicro");
        assert_eq!(fields[1], env!("CARGO_PKG_VERSION"));
        assert!(fields[2].strip_prefix("sha256-").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }));
    }

    /// F5: the Firecracker provider answers for its own helpers — the
    /// pure table never consults a VZ helper and always carries intent.
    #[test]
    fn firecracker_provider_capabilities_table_answers_from_launch_facts() {
        let full = firecracker_helper_capability_fields(true, true, true);
        assert_eq!(
            full,
            serde_json::json!({
                "process_identity": true, "disk_id": true, "intent": true
            })
        );
        // disk_id needs BOTH the launch tools and readable kvm.
        assert_eq!(
            firecracker_helper_capability_fields(true, true, false)["disk_id"],
            false
        );
        assert_eq!(
            firecracker_helper_capability_fields(true, false, true)["disk_id"],
            false
        );
        // identity alone fails closed without the proc files.
        assert_eq!(
            firecracker_helper_capability_fields(false, true, true)["process_identity"],
            false
        );
        // intent is provider-native evidence, never a helper negotiation.
        assert_eq!(
            firecracker_helper_capability_fields(false, false, false)["intent"],
            true
        );
    }

    #[test]
    fn helper_capabilities_forward_only_true_fields_after_ownership_handshake() {
        let observe = |payload: serde_json::Value| {
            crate::helper_capabilities::Observation::decode(&serde_json::to_vec(&payload).unwrap())
                .unwrap()
        };
        let payload = observe(serde_json::json!({
            "schema_version": 1, "owner_generation": true,
            "process_identity": true, "disk_id": false, "intent": true
        }));
        assert_eq!(
            payload.advertised_fields(),
            serde_json::json!({
                "process_identity": true, "disk_id": false, "intent": true
            })
        );
        let legacy = observe(serde_json::json!({ "schema_version": 1, "owner_generation": true }));
        assert_eq!(
            legacy.advertised_fields(),
            serde_json::json!({
                "process_identity": false, "disk_id": false, "intent": false
            })
        );
        let wrong_handshake = observe(serde_json::json!({
            "schema_version": 2, "owner_generation": false,
            "process_identity": true, "disk_id": true, "intent": true
        }));
        assert_eq!(
            wrong_handshake.advertised_fields(),
            serde_json::json!({
                "process_identity": false, "disk_id": false, "intent": false
            })
        );
    }

    /// The Hyper-V PowerShell executable is resolved from the
    /// `hyperv_powershell` config key alone, for spawn and stop alike.
    #[test]
    fn hyperv_powershell_resolution_reads_the_config_key() {
        use std::path::PathBuf;
        let paths = |config: Config| ResolvedPaths {
            config_path: PathBuf::from("config.toml"),
            config,
            state_dir: PathBuf::from("/tmp/vmicro"),
        };
        let configured = Config {
            hyperv_powershell: Some(PathBuf::from("/usr/local/bin/pwsh")),
            ..Config::default()
        };
        assert_eq!(
            hyperv_powershell(&paths(configured)),
            PathBuf::from("/usr/local/bin/pwsh")
        );
        assert_eq!(
            hyperv_powershell(&paths(Config::default())),
            PathBuf::from("powershell")
        );
    }

    /// The former Hyper-V PowerShell environment override must stay
    /// removed: no code path reads it, on spawn or stop. The needle is
    /// assembled by `concat!` so this source file itself never contains
    /// the literal sequence it forbids.
    #[test]
    fn hyperv_powershell_has_no_environment_override() {
        let needle = concat!("VMCRATE_", "HYPERV_POWERSHELL");
        assert!(!include_str!("main.rs").contains(needle));
    }

    #[test]
    fn spawn_image_resolution_and_validation() {
        let root = std::env::temp_dir().join(format!("vmicro-spec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let input = |image: &std::path::Path| SpawnInput {
            intent: "create".into(),
            disk_id: None,
            image_digest: None,
            generation: None,
            attempt_id: None,
            name: "demo".into(),
            image: Some(image.to_path_buf()),
            kernel: None,
            rootfs: None,
            initrd: None,
            overlay: None,
            cpu: 2,
            memory_mb: 512,
            vsock_socket: "/tmp/demo.sock".into(),
            vsock_port_id: None,
            owner_run_id: None,
            forwards: vec![],
            resume_from_attempt: None,
        };
        std::fs::write(root.join("vmlinux"), b"kernel").unwrap();
        std::fs::write(root.join("rootfs.ext4"), b"rootfs").unwrap();
        let (kernel, rootfs, _) = resolve_spawn_spec(input(&root)).unwrap();
        assert_eq!(kernel, root.join("vmlinux"));
        assert_eq!(rootfs, root.join("rootfs.ext4"));
        std::fs::remove_file(root.join("rootfs.ext4")).unwrap();
        assert!(
            resolve_spawn_spec(input(&root))
                .unwrap_err()
                .contains("rootfs.ext4")
        );
        let mut bad = input(&root);
        bad.kernel = Some("kernel".into());
        assert!(resolve_spawn_spec(bad).unwrap_err().contains("image OR"));
        let mut bad = input(&root);
        bad.vsock_socket.clear();
        assert!(
            resolve_spawn_spec(bad)
                .unwrap_err()
                .contains("vsock_socket")
        );
        let mut bad = input(&root);
        bad.cpu = 0;
        assert!(resolve_spawn_spec(bad).unwrap_err().contains("cpu"));
        let mut bad = input(&root);
        bad.memory_mb = 0;
        assert!(resolve_spawn_spec(bad).unwrap_err().contains("memory_mb"));
        let mut bad = input(&root);
        bad.attempt_id = Some("bad".into());
        assert!(resolve_spawn_spec(bad).unwrap_err().contains("attempt_id"));
        let mut bad = input(&root);
        bad.intent = "replace".into();
        assert!(
            resolve_spawn_spec(bad)
                .unwrap_err()
                .contains("intent must be create or resume")
        );
        let mut bad = input(&root);
        bad.intent = "resume".into();
        assert!(
            resolve_spawn_spec(bad)
                .unwrap_err()
                .contains("resume requires the previous disk")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn forward_spec_validation_and_cmdline() {
        let good = vec![ForwardSpec {
            port: 2375,
            guest_socket: "/run/docker.sock".into(),
        }];
        validate_forwards(&good).unwrap();
        assert!(
            forwarded_cmdline(&good)
                .unwrap()
                .contains("--forward 2375:/run/docker.sock")
        );
        for bad in [
            vec![ForwardSpec {
                port: 1024,
                guest_socket: "/a".into(),
            }],
            vec![ForwardSpec {
                port: 2375,
                guest_socket: "relative".into(),
            }],
            vec![
                ForwardSpec {
                    port: 2375,
                    guest_socket: "/a".into(),
                },
                ForwardSpec {
                    port: 2375,
                    guest_socket: "/b".into(),
                },
            ],
            (0..9)
                .map(|i| ForwardSpec {
                    port: 2000 + i,
                    guest_socket: format!("/{i}"),
                })
                .collect(),
        ] {
            assert!(validate_forwards(&bad).is_err());
        }
    }

    /// F1: the jail id depends on ALL 32 hex digits of the attempt id —
    /// the first 16 lowercase hex characters of SHA-256 over the attempt
    /// id's bytes. The expected values were pinned with an independent
    /// tool (`printf '%s' <id> | shasum -a 256`), never the code under
    /// test: two ids that share the lab's fixed 24-digit operator prefix,
    /// and two timestamp-shaped ids, must hash to DIFFERENT jail ids.
    #[test]
    fn jail_short_id_is_the_first_16_hex_of_sha256_over_the_whole_attempt_id() {
        assert_eq!(
            jail_short_id("b17eb00b5eedc0ffee00000000000001"),
            "f9fc6e81338a0497"
        );
        assert_eq!(
            jail_short_id("b17eb00b5eedc0ffee00000000000002"),
            "c5474350eb4731c0",
            "the same fixed prefix must not map to one jail id"
        );
        assert_eq!(
            jail_short_id("0000000198a7b3c4d5e6f7a8b9c0d1e2"),
            "c2b4e97ce1d962a6"
        );
        assert_eq!(
            jail_short_id("0000000199a7b3c4d5e6f7a8b9c0d1e2"),
            "0aefd8ee43494741"
        );
    }

    /// J6: the purge-time manifest binding — the single jail entry must be
    /// `<exec file name>/<jail_short_id(stop receipt attempt id)>`; a
    /// different attempt, an empty list, and a case-changed attempt id
    /// (the bytes are hashed exactly as recorded, never folded) all
    /// refuse. The digests in the recorded entries are the SAME
    /// independently pinned values the `jail_short_id` test uses
    /// (`printf '%s' <id> | shasum -a 256`), never derived from the code
    /// under test.
    #[test]
    #[cfg(unix)]
    fn manifest_matches_attempt_binds_only_one_jail_to_the_receipt() {
        let pinned_attempt = "b17eb00b5eedc0ffee00000000000001";
        let pinned_jail = "firecracker/f9fc6e81338a0497";
        // A receipt binds one jail, not additional earlier entries.
        assert!(manifest_matches_attempt(
            &[pinned_jail.to_string()],
            "firecracker",
            pinned_attempt
        ));
        assert!(!manifest_matches_attempt(
            &[
                "firecracker/0123456789abcdef".to_string(),
                pinned_jail.to_string()
            ],
            "firecracker",
            pinned_attempt
        ));
        // A different attempt (same exec, other jail) refuses.
        assert!(!manifest_matches_attempt(
            &["firecracker/c5474350eb4731c0".to_string()],
            "firecracker",
            pinned_attempt
        ));
        // A different exec file name refuses.
        assert!(!manifest_matches_attempt(
            &[pinned_jail.to_string()],
            "other-firecracker",
            pinned_attempt
        ));
        // An empty list has no last entry and refuses.
        assert!(!manifest_matches_attempt(
            &[],
            "firecracker",
            pinned_attempt
        ));
        // An uppercase attempt id is hashed exactly as recorded: the
        // entry carrying the UPPERCASE id's own digest (pinned with
        // `printf '%s' B17EB00B5EEDC0FFEE0000000000000A | shasum -a 256`)
        // matches that id and nothing else; the lowercased id — whose
        // digest differs — never matches the uppercase receipt.
        let uppercase = "B17EB00B5EEDC0FFEE0000000000000A";
        let uppercase_jail = "firecracker/9ab919e6724ca776";
        assert!(manifest_matches_attempt(
            &[uppercase_jail.to_string()],
            "firecracker",
            uppercase
        ));
        assert!(!manifest_matches_attempt(
            &[uppercase_jail.to_string()],
            "firecracker",
            "b17eb00b5eedc0ffee0000000000000a",
        ));
        assert_eq!(
            jail_short_id("b17eb00b5eedc0ffee0000000000000a"),
            "1e9bce8305abf9ee",
            "the lowercase bytes hash differently (pinned independently)"
        );
    }

    /// G4: a supervisor failure after the provider spawn returned runs
    /// the same failure guard; the message names what failed and how the
    /// started VMM was disposed of — stopped with its jail removed, or
    /// the jail kept with the pid (or "an unreadable process", or J4's
    /// non-root visibility reason) that could not be provably stopped —
    /// and never keeps an instance record.
    #[test]
    #[cfg(unix)]
    fn supervisor_failure_message_names_what_failed_and_the_vmm_disposition() {
        use crate::firecracker::{
            GuardDecision, INVISIBLE_PROCESSES_REASON, KeepReason, supervisor_failure_message,
        };
        let what = "state directory: No space left on device";
        assert_eq!(
            supervisor_failure_message(what, GuardDecision::Remove),
            "state directory: No space left on device; the started VMM was stopped and \
             its jail was removed; no instance record was kept"
        );
        assert_eq!(
            supervisor_failure_message(
                what,
                GuardDecision::Keep {
                    pid: Some(4242),
                    reason: KeepReason::Unreadable
                }
            ),
            "state directory: No space left on device; the started VMM (pid 4242) was \
             not provably stopped and the jail was kept; no instance record was kept"
        );
        assert_eq!(
            supervisor_failure_message(
                what,
                GuardDecision::Keep {
                    pid: None,
                    reason: KeepReason::Unreadable
                }
            ),
            "state directory: No space left on device; an unreadable process was not \
             provably stopped and the jail was kept; no instance record was kept"
        );
        assert_eq!(
            supervisor_failure_message(
                what,
                GuardDecision::Keep {
                    pid: None,
                    reason: KeepReason::Invisible
                }
            ),
            format!(
                "state directory: No space left on device; the jail was kept: \
                 {INVISIBLE_PROCESSES_REASON}; no instance record was kept"
            )
        );
    }

    /// F1: the real path mint_attempt_id → jail_short_id →
    /// firecracker_layout. Every auto-minted id starts with 16 zero hex
    /// digits (nanos < 2^64), so the old `attempt[..16]` rule named one
    /// jail for every spawn; the whole-id digest must send two different
    /// minting timestamps to two different attempt directories.
    #[test]
    #[cfg(unix)]
    fn minted_attempt_ids_walk_to_different_jail_directories() {
        let first = mint_attempt_id(1_766_000_000_111_111_111);
        let second = mint_attempt_id(1_766_000_000_999_999_999);
        assert_ne!(first, second);
        assert_eq!(&first[..16], "0000000000000000");
        assert_eq!(&second[..16], "0000000000000000");
        let base = std::path::Path::new("/var/lib/vmicro");
        let first_layout = crate::firecracker_artifacts::firecracker_layout(
            base,
            "firecracker",
            &jail_short_id(&first),
        )
        .unwrap();
        let second_layout = crate::firecracker_artifacts::firecracker_layout(
            base,
            "firecracker",
            &jail_short_id(&second),
        )
        .unwrap();
        assert_ne!(first_layout.attempt_dir, second_layout.attempt_dir);
        // Both jail ids are exactly 16 lowercase hex digits, and neither is
        // the all-zero jail the old rule would have produced.
        for layout in [&first_layout, &second_layout] {
            assert_eq!(layout.short_id.len(), 16);
            assert!(
                layout
                    .short_id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            );
            assert_ne!(layout.short_id, "0000000000000000");
        }
    }

    /// F5: `image add` publishes store objects at mode 0644 explicitly,
    /// even when the imported bundle files are 0600: the object store
    /// lives under the caller-private 0700 state root, and the
    /// Firecracker provider stages the object with a hard link — the
    /// link shares the inode, so the published mode is what the jailed
    /// VMM sees.
    #[cfg(unix)]
    #[test]
    fn image_add_publishes_0644_objects_regardless_of_the_import_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vmicro-fc-imgadd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let bundle = root.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        for name in ["vmlinux", "rootfs.ext4"] {
            std::fs::write(bundle.join(name), format!("bytes-of-{name}")).unwrap();
            std::fs::set_permissions(bundle.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let paths = ResolvedPaths {
            config_path: root.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        let exit = super::image_add(&bundle, None, &paths);
        assert_eq!(exit, 0);
        // The manifest records the digest; recover it from the manifest
        // and check the published object's modes.
        let manifest = super::read_manifest(&paths).unwrap();
        assert_eq!(manifest.images.len(), 1);
        let object = manifest.images[0].path.clone();
        for name in ["vmlinux", "rootfs.ext4"] {
            let mode = std::fs::metadata(object.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o644,
                "published {name} must be readable by the VMM identity"
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// G7: a re-added bundle whose object already exists (a dedup hit)
    /// re-applies the published modes — an object an older build
    /// published at its import mode 0600 becomes 0644, so the VMM
    /// identity can read it.
    #[cfg(unix)]
    #[test]
    fn image_add_reapplies_0644_to_an_existing_object_on_a_dedup_hit() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vmicro-fc-imgdedup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let bundle = root.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        for name in ["vmlinux", "rootfs.ext4"] {
            std::fs::write(bundle.join(name), format!("bytes-of-{name}")).unwrap();
            std::fs::set_permissions(bundle.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let paths = ResolvedPaths {
            config_path: root.join("config.toml"),
            config: Config::default(),
            state_dir: state.clone(),
        };
        assert_eq!(super::image_add(&bundle, None, &paths), 0);
        let manifest = super::read_manifest(&paths).unwrap();
        assert_eq!(manifest.images.len(), 1);
        let object = manifest.images[0].path.clone();
        // An object published by an older build: the store bytes are
        // right, the mode is not.
        for name in ["vmlinux", "rootfs.ext4"] {
            std::fs::set_permissions(object.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        // The same bundle again: the dedup hit must re-apply 0644.
        assert_eq!(super::image_add(&bundle, None, &paths), 0);
        for name in ["vmlinux", "rootfs.ext4"] {
            let mode = std::fs::metadata(object.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644, "{name} re-applied on the dedup hit");
        }
        let _ = std::fs::remove_dir_all(root);
    }
    /// F6: the provider footprint is removed BEFORE the generic directory
    /// purge, in a retry-safe order: a forced purge_instance_directory
    /// failure leaves a state where a second purge succeeds and nothing
    /// is removed twice; a VZ-style directory without provider.json
    /// purges exactly as before.
    #[cfg(unix)]
    #[test]
    fn purge_removes_provider_artifacts_first_and_stays_retry_safe() {
        // A short literal root: the unix socket below must fit into a
        // sockaddr_un, and macOS default temp directories exceed it.
        let root = std::path::PathBuf::from(format!("/tmp/vmicro-purge-fc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let generation = "ab12cd34ef56";
        let scope = super::FirecrackerPurgeScope {
            generation,
            attempt: Some("b17eb00b5eedc0ffee00000000000001"),
            executable: "firecracker",
        };
        let instance_dir = state.join("demo");
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(instance_dir.join("instance.json"), br#"{"pid":1}"#).unwrap();
        std::fs::write(instance_dir.join("disk.json"), br#"{"disk_id":"d"}"#).unwrap();
        std::fs::write(
            instance_dir.join("provider.json"),
            br#"{"provider":"firecracker","jails":["firecracker/f9fc6e81338a0497"],"workspace":"workspace-demo-ab12cd34ef56.ext4"}"#,
        )
        .unwrap();
        let workspace = state.join("workspace-demo-ab12cd34ef56.ext4");
        std::fs::write(&workspace, b"disk").unwrap();
        let jail = state.join("firecracker").join("f9fc6e81338a0497");
        std::fs::create_dir_all(jail.join("root/run")).unwrap();
        std::fs::write(jail.join("root/vmlinux"), b"k").unwrap();
        // A unix socket stands in for the sockets the jail held.
        let listener = std::os::unix::net::UnixListener::bind(jail.join("root/run/api.sock")).map(
            |listener| {
                let _ = listener;
            },
        );
        assert!(listener.is_ok());

        // First pass: the provider artifacts go first; the generic purge
        // refuses on the planted foreign file. The fixture supplies the
        // authorized attempt without depending on the runner's /proc.
        assert!(
            super::remove_provider_artifacts_with_check(&state, "demo", scope, |_, _| {
                Err("purge jails are not provably quiet".into())
            })
            .is_err()
        );
        assert!(
            jail.is_dir() && workspace.is_file(),
            "unknown jails keep all artifacts"
        );
        super::remove_provider_artifacts_with_check(&state, "demo", scope, |_, _| Ok(())).unwrap();
        assert!(!jail.exists(), "the jail directory is removed first");
        assert!(!workspace.exists(), "then the workspace file");
        assert!(
            instance_dir.join("provider.json").exists(),
            "the manifest goes with the directory purge"
        );
        std::fs::write(instance_dir.join("stale.lock"), b"foreign").unwrap();
        assert!(
            super::purge_instance_directory(&instance_dir).is_err(),
            "the forced failure"
        );

        // Second pass: the same sequence succeeds and removes nothing twice.
        super::remove_provider_artifacts_with_check(&state, "demo", scope, |_, _| Ok(())).unwrap();
        assert!(!jail.exists());
        assert!(!workspace.exists());
        assert!(
            instance_dir.join("provider.json").exists(),
            "still intact for the directory purge"
        );
        std::fs::remove_file(instance_dir.join("stale.lock")).unwrap();
        super::purge_instance_directory(&instance_dir).unwrap();
        assert!(!instance_dir.exists());

        // A VZ-style instance (no provider.json) purges as before.
        let vz_dir = state.join("vzdemo");
        std::fs::create_dir_all(&vz_dir).unwrap();
        std::fs::write(vz_dir.join("instance.json"), br#"{"pid":2}"#).unwrap();
        std::fs::write(vz_dir.join("disk.json"), br#"{"disk_id":"v"}"#).unwrap();
        super::remove_provider_artifacts_with_check(&state, "vzdemo", scope, |_, _| Ok(()))
            .unwrap();
        super::purge_instance_directory(&vz_dir).unwrap();
        assert!(!vz_dir.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Corruption or uncertainty must be refused before the jail check,
    /// while a positive bound fixture can delete only its own artifacts.
    #[cfg(unix)]
    #[test]
    fn purge_refuses_a_manifest_that_does_not_match_the_stop_receipt() {
        let root =
            std::path::PathBuf::from(format!("/tmp/vmicro-purge-bind-{}", std::process::id()));
        let state = root.join("state");
        let instance = state.join("demo");
        let attempt = "b17eb00b5eedc0ffee00000000000001";
        let scope = super::FirecrackerPurgeScope {
            generation: "ab12cd34ef56",
            attempt: Some(attempt),
            executable: "firecracker",
        };
        let manifest = instance.join("provider.json");
        let workspace = state.join("workspace-demo-ab12cd34ef56.ext4");
        let own_jail = state.join("firecracker/f9fc6e81338a0497");
        let foreign_jail = state.join("firecracker/0123456789abcdef");
        for dir in [&instance, &own_jail, &foreign_jail] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(&workspace, b"disk").unwrap();
        let write_manifest = |entries, disk: &str| {
            std::fs::write(
                &manifest,
                format!(r#"{{"provider":"firecracker","jails":{entries},"workspace":"{disk}"}}"#),
            )
            .unwrap();
        };
        let refuse = |receipt_attempt, message: &str| {
            let error = super::remove_provider_artifacts_with_check(
                &state,
                "demo",
                super::FirecrackerPurgeScope {
                    attempt: receipt_attempt,
                    ..scope
                },
                |_, _| panic!("unowned artifact must be refused before the jail check"),
            )
            .unwrap_err();
            assert!(error.contains(message), "{error}");
            assert!(own_jail.is_dir() && foreign_jail.is_dir() && manifest.is_file());
        };
        let right_disk = "workspace-demo-ab12cd34ef56.ext4";
        write_manifest(r#"["firecracker/0123456789abcdef"]"#, right_disk);
        refuse(Some(attempt), "manifest does not match the stop receipt");
        write_manifest(r#"["other-firecracker/f9fc6e81338a0497"]"#, right_disk);
        refuse(Some(attempt), "configured executable");
        write_manifest(
            r#"["firecracker/0123456789abcdef","firecracker/f9fc6e81338a0497"]"#,
            right_disk,
        );
        refuse(Some(attempt), "ownership of additional jail entries");
        write_manifest(
            r#"["firecracker/f9fc6e81338a0497"]"#,
            "workspace-demo-cafe0011.ext4",
        );
        refuse(
            Some(attempt),
            "workspace does not match the stop receipt generation",
        );
        write_manifest(r#"["firecracker/f9fc6e81338a0497"]"#, right_disk);
        refuse(None, "requires an exact stop receipt attempt");
        assert!(workspace.is_file(), "refusal did not touch the disk");
        let original_workspace = state.join("original-workspace");
        std::fs::rename(&workspace, &original_workspace).unwrap();
        std::os::unix::fs::symlink(&original_workspace, &workspace).unwrap();
        refuse(Some(attempt), "is not a regular file");
        assert_eq!(std::fs::read(&original_workspace).unwrap(), b"disk");
        std::fs::remove_file(&workspace).unwrap();
        std::fs::rename(&original_workspace, &workspace).unwrap();

        super::remove_provider_artifacts_with_check(&state, "demo", scope, |root, jails| {
            assert_eq!(root, state);
            assert_eq!(jails, std::slice::from_ref(&own_jail));
            Ok(())
        })
        .unwrap();
        assert!(!own_jail.exists() && !workspace.exists());
        assert!(foreign_jail.is_dir(), "a different jail is never adopted");
        std::fs::remove_dir_all(root).unwrap();
    }
}
