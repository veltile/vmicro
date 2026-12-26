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
//! | 131 | Typed result mode unavailable on this peer |
//!
//! The adopted contract is documented in `README.md#command-contract`.

use clap::{Parser, Subcommand};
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

// Native provider modules are target-gated in production. The Firecracker
// module is compiled on every unix host so the shared guest command line
// builder (`firecracker::guest_boot_args`) cannot drift between providers;
// its Linux-only identity and spawn internals stay `#[cfg(target_os =
// "linux")]`. The portable Hyper-V model and the Unix Firecracker fixtures
// stay with their hosts.
mod exec_result_frame;
#[cfg(unix)]
mod firecracker;
#[cfg(target_os = "linux")]
mod firecracker_guest;
#[cfg(target_os = "linux")]
mod firecracker_launch_journal;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod firecracker_retirement;
#[cfg(target_os = "linux")]
mod firecracker_routes;
#[cfg(target_os = "linux")]
mod firecracker_stop;
#[cfg(target_os = "linux")]
mod firecracker_supervisor;
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
mod helper_probe_capture;
#[cfg(unix)]
mod host_profile;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod hyperv;
mod lifecycle;
#[cfg(unix)]
mod purge_guard;
#[cfg(unix)]
mod purge_history;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod purge_journal;
mod receipt_storage;
#[cfg(any(target_os = "linux", test))]
mod route_custody;
#[cfg_attr(target_os = "linux", allow(dead_code))]
mod transfer;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod vz_control_scope;
#[cfg(target_os = "macos")]
mod vz_launch;
#[cfg(target_os = "macos")]
mod vz_peer_identity;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod vz_stop_control;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod vz_stop_evidence;
#[cfg(target_os = "macos")]
mod vz_stop_transaction;
#[cfg(target_os = "macos")]
use vz_launch::spawn;

#[derive(Debug, Default, Deserialize)]
struct Config {
    #[cfg_attr(any(not(unix), target_os = "linux"), allow(dead_code))]
    // VZ helper adapter, not used by Linux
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
    #[cfg_attr(any(not(unix), target_os = "linux"), allow(dead_code))]
    // VZ helper resolver diagnostic
    config_path: PathBuf,
    config: Config,
    state_dir: PathBuf,
}

/// The config file location: `VMICRO_CONFIG`, then
/// `$XDG_CONFIG_HOME/vmicro/config.toml`, then `~/.config/vmicro/config.toml`.
fn config_path_from_env() -> PathBuf {
    std::env::var_os("VMICRO_CONFIG").map_or_else(
        || {
            std::env::var_os("XDG_CONFIG_HOME").map_or_else(
                || {
                    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                        .join(".config/vmicro/config.toml")
                },
                |path| PathBuf::from(path).join("vmicro/config.toml"),
            )
        },
        PathBuf::from,
    )
}

// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
fn resolve_paths(write_log: bool) -> Result<ResolvedPaths, String> {
    let config_path = config_path_from_env();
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
    // SAFETY: geteuid takes no arguments and has no error return. It reads
    // the effective identity of this process, not an external command.
    #[cfg(target_os = "linux")]
    let current_uid = Some(unsafe { libc::geteuid() });
    #[cfg(not(target_os = "linux"))]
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

/// vmicro — local microVM runner (macOS Virtualization.framework /
/// Windows Hyper-V / Linux Firecracker), consumed by vmcrate as a pinned
/// external binary.
#[derive(Parser)]
#[command(name = "vmicro", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Advertise supported admission contracts without starting a VM
    Capabilities,
    /// Validate native Firecracker host/tool prerequisites and the JSON
    /// Spawn input without creating state or authorizing a VM launch.
    #[cfg(target_os = "linux")]
    NativePreflight,
    /// Boot a microVM from a JSON spec on stdin
    Spawn,
    /// Run one command inside the guest
    Exec {
        #[arg(long)]
        name: String,
        /// Bind this exec to the runtime owner. Omit with --attempt for legacy standalone exec.
        #[arg(long)]
        owner: Option<String>,
        /// Bind this exec to the runtime attempt (32 hexadecimal characters). Omit with --owner for legacy standalone exec.
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long, default_value_t = 300_000)]
        timeout_ms: u64,
        /// Write a binary guest result and return only a management status.
        #[arg(long, requires_all = ["owner", "attempt"])]
        result_frame: bool,
        #[arg(last = true, required = true)]
        argv: Vec<std::ffi::OsString>,
    },
    /// Copy files from the host into the guest
    CopyIn {
        #[arg(long)]
        name: String,
        #[arg(long)]
        src: PathBuf,
        #[arg(long, default_value = "/workspace")]
        dst: PathBuf,
    },
    /// Export the guest filesystem diff as an archive
    ExportDiff {
        #[arg(long)]
        name: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stop a running microVM
    Stop {
        #[arg(long)]
        name: String,
        /// Refuse unless the instance record carries exactly this
        /// generation: a stop bound to an older generation never tears down
        /// a newer one, and the metadata stays preserved.
        #[arg(long)]
        generation: Option<String>,
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        /// On macOS, require the bound guest to flush its root disk before stopping.
        #[arg(long)]
        flush_guest: bool,
    },
    /// Stop and remove an instance directory after generation confirmation.
    Purge {
        #[arg(long)]
        name: String,
        #[arg(long, required = true)]
        generation: String,
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        disk_id: Option<String>,
        #[arg(long)]
        flush_guest: bool,
    },
    /// Read optional metrics from the microVM guest agent
    Stats {
        #[arg(long)]
        name: String,
        #[arg(long, requires = "attempt")]
        owner: Option<String>,
        #[arg(long, requires = "owner")]
        attempt: Option<String>,
    },
    /// Read the bounded live journal of intentional guest-agent events.
    GuestLogs {
        #[arg(long)]
        name: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        attempt: String,
    },
    /// Report the status of a microVM
    Status {
        #[arg(long)]
        name: String,
        /// Inspect without creating or appending runtime logs.
        #[arg(long)]
        read_only: bool,
    },
    /// Manage the digest-to-bundle image manifest
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Record a local image bundle in the state manifest under its
    /// canonical digest
    Add {
        /// Local bundle directory containing `vmlinux` and `rootfs.ext4`.
        #[arg(long)]
        path: PathBuf,
        /// The digest the caller expects; it must equal the computed
        /// canonical bundle digest (see README.md#images) or the command
        /// fails.
        #[arg(long)]
        digest: Option<String>,
    },
    /// Print the recorded bundle path for a digest (one line)
    Resolve {
        /// The digest to resolve (`sha256:<64 hex>`).
        #[arg(long)]
        digest: String,
    },
}

fn version_line() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot resolve the current executable path: {e}"))?;
    let bytes = std::fs::read(&exe)
        .map_err(|e| format!("cannot read the current executable for version checksum: {e}"))?;
    let digest = sha256_hex(&bytes);
    Ok(format!(
        "vmicro {} sha256-{digest}",
        env!("CARGO_PKG_VERSION")
    ))
}

fn is_version_request() -> bool {
    let mut args = std::env::args_os().skip(1).peekable();
    let is_version = |arg: std::ffi::OsString| arg == "--version" || arg == "-V";
    if args.peek().is_some_and(|arg| arg == "stop") {
        // Keep the documented per-verb version by itself, but never report
        // successful version output for a malformed lifecycle request.
        args.next();
        args.next().is_some_and(is_version) && args.next().is_none()
    } else {
        args.take_while(|arg| arg != "--").any(is_version)
    }
}

// CLI console contract: this function writes the pinned stdout/stderr
// protocol lines.
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
fn main() -> ExitCode {
    #[cfg(windows)]
    if let Some(args) = std::env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .strip_prefix(&["__hyperv-bridge".into()])
    {
        if args.len() == 2 {
            let vm_id = match hyperv::VmId::parse(&args[0].to_string_lossy()) {
                Ok(id) => id,
                Err(error) => {
                    eprintln!("vmicro bridge: {error}");
                    return ExitCode::from(2);
                }
            };
            let Ok(port @ 1..) = args[1].to_string_lossy().parse::<u16>() else {
                eprintln!("vmicro bridge: expected a nonzero VSOCK port");
                return ExitCode::from(2);
            };
            // Internal entry points must not bypass the protected-state
            // prerequisite enforced on the public VM-affecting commands.
            if let Err(error) =
                resolve_paths(false).and_then(|paths| validate_state_root(&paths.state_dir, false))
            {
                eprintln!("vmicro bridge: {error}");
                return ExitCode::from(2);
            }
            if let Err(error) = hyperv::require_launch_qualification() {
                eprintln!("vmicro bridge: {error}");
                return ExitCode::from(2);
            }
            if let Err(error) = hyperv::bridge_main(vm_id, port) {
                eprintln!("vmicro bridge: {error}");
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
    }
    if is_version_request() {
        match version_line() {
            Ok(line) => println!("{line}"),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == firecracker_supervisor::INTERNAL)
    {
        return ExitCode::from(firecracker_supervisor::worker_entry());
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
    /// `AF_UNIX` control socket (macOS VZ helper default).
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
    // The BSD info struct is a fixed, small FFI buffer; its size fits c_int.
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    const BSDINFO_BUFLEN: libc::c_int = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // pid_t is a signed int on this host and process ids are bounded far
    // below i32::MAX; the identity of the value is preserved by the cast.
    #[allow(clippy::cast_possible_wrap)]
    let pid_cast = pid as libc::c_int;
    // SAFETY: `info` lives and is writable for exactly the buffer length
    // passed; proc_pidinfo writes at most `size_of::<proc_bsdinfo>()` bytes.
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid_cast,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast::<libc::c_void>(),
            BSDINFO_BUFLEN,
        )
    };
    // proc_pidinfo reports errors with a negative count; the wrapped usize
    // comparison below keeps that path identical to before.
    #[allow(clippy::cast_sign_loss)]
    {
        if (bytes as usize) < size_of::<libc::proc_bsdinfo>() {
            return None;
        }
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
#[cfg(any(windows, all(test, unix)))]
fn fresh_generation() -> String {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; 6];
        if let Ok(mut urandom) = std::fs::File::open("/dev/urandom")
            && Read::read_exact(&mut urandom, &mut bytes).is_ok()
        {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                use std::fmt::Write as _;
                // fmt::Write for `String` is infallible.
                let _ = write!(hex, "{byte:02x}");
            }
            return hex;
        }
    }
    // Nanoseconds since the epoch fit u64 until the year 2262; the clock
    // cannot reach the truncation bound on any real system.
    #[allow(clippy::cast_possible_truncation)]
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    format!(
        "{:012x}",
        nanos.rotate_left(17) ^ (u64::from(std::process::id()) << 32)
    )
}
/// The caller's generation when valid, a fresh one otherwise. An invalid
/// explicit generation is a refused spawn, never a silent replacement.
#[cfg(windows)]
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
        || [
            "locks",
            "receipts",
            "images",
            "reservations",
            "terminals",
            "vz-stop",
        ]
        .contains(&name)
    {
        return Err("invalid instance name".into());
    }
    Ok(())
}
/// `pid` values above `i32::MAX` are refused at admission
/// ([`read_instance`]), so the narrowing cast preserves the value.
#[cfg(unix)]
#[allow(clippy::cast_possible_wrap)]
const fn pid_to_pidt(pid: u32) -> libc::pid_t {
    pid as libc::pid_t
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
/// Linux runtime operands must bind the exact managed attempt before any
/// host/tool or state effect. Name-only Status is a read-only observation.
#[cfg(target_os = "linux")]
fn linux_operands_bound(command: &Command) -> bool {
    use firecracker_launch_journal::{canonical_owner, canonical_run_id};
    let exact = |owner: Option<&str>, attempt: Option<&str>| {
        owner.is_some_and(canonical_owner) && attempt.is_some_and(canonical_run_id)
    };
    let name = |name: &str| validate_name(name).is_ok();
    match command {
        Command::CopyIn { .. } | Command::ExportDiff { .. } => false,
        Command::Stop {
            name: key,
            generation,
            attempt,
            owner,
            flush_guest,
        } => {
            name(key)
                && exact(owner.as_deref(), attempt.as_deref())
                && generation.as_deref().is_some_and(canonical_run_id)
                && *flush_guest
        }
        Command::Purge {
            name: key,
            generation,
            attempt,
            owner,
            disk_id,
            flush_guest,
        } => {
            name(key)
                && exact(owner.as_deref(), attempt.as_deref())
                && canonical_run_id(generation)
                && disk_id.as_deref().is_some_and(canonical_run_id)
                && *flush_guest
        }
        Command::Exec {
            name: key,
            owner,
            attempt,
            ..
        }
        | Command::Stats {
            name: key,
            owner,
            attempt,
        } => name(key) && exact(owner.as_deref(), attempt.as_deref()),
        Command::GuestLogs {
            name: key,
            owner,
            generation,
            attempt,
        } => name(key) && exact(Some(owner), Some(attempt)) && canonical_run_id(generation),
        Command::Status { name: key, .. } => name(key),
        Command::Spawn
        | Command::Image { .. }
        | Command::Capabilities
        | Command::NativePreflight => true,
    }
}

#[cfg(target_os = "linux")]
fn validate_linux_operands(command: &Command) -> Result<(), &'static str> {
    if matches!(command, Command::CopyIn { .. } | Command::ExportDiff { .. }) {
        return Err("managed Linux transfer is unsupported");
    }
    if linux_operands_bound(command) {
        Ok(())
    } else {
        Err("invalid or missing exact managed Linux operands")
    }
}

/// Managed Firecracker growth is currently reviewed only on Linux ARM64.
/// This gate never consults environment, configuration or provider tools;
/// existing exact owned observations and retirement are separate operations.
#[cfg(target_os = "linux")]
fn require_reviewed_linux_growth_architecture() -> Result<(), String> {
    if cfg!(target_arch = "aarch64") {
        Ok(())
    } else {
        Err(format!(
            "firecracker_unsupported_target: managed Linux growth is reviewed only for aarch64 (binary target {})",
            std::env::consts::ARCH
        ))
    }
}

/// Public and supervisor launches use the same real host prerequisites.
/// This is not an environment override or a validation-only bypass.
#[cfg(target_os = "linux")]
fn admit_linux_host(paths: &ResolvedPaths) -> Result<(), String> {
    prepare_firecracker_host(paths).map(|_| ())
}

#[cfg(target_os = "linux")]
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn run(command: Command) -> u8 {
    if let Err(error) = validate_linux_operands(&command) {
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    // Capabilities must not probe tools on an unreviewed architecture.
    // Reject new growth and diagnostic Spawn preflight before configuration,
    // input, state or provider access. Retained exact operations remain routed.
    if matches!(
        &command,
        Command::Spawn | Command::NativePreflight | Command::Capabilities
    ) && let Err(error) = require_reviewed_linux_growth_architecture()
    {
        if matches!(&command, Command::Capabilities) {
            println!("{}", linux_capabilities(Err(error)));
            return 0;
        }
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    if matches!(
        &command,
        Command::Spawn
            | Command::NativePreflight
            | Command::Capabilities
            | Command::Image {
                command: ImageCommand::Add { .. }
            }
    ) && let Err(error) = host_profile::require_unconfigured()
    {
        if matches!(&command, Command::Capabilities) {
            println!("{}", linux_capabilities(Err(error.to_string())));
            return 0;
        }
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    // Only explicit independent image import uses the existing registry
    // setup. Every managed runtime capability and operation is read-only
    // with respect to generic state setup and logging.
    let image_import = matches!(
        &command,
        Command::Image {
            command: ImageCommand::Add { .. }
        }
    );
    let paths = match resolve_paths(image_import) {
        Ok(paths) => paths,
        Err(error) if matches!(&command, Command::Capabilities) => {
            println!("{}", linux_capabilities(Err(error)));
            return 0;
        }
        Err(error) => {
            eprintln!("firecracker_runtime_refused: {error}");
            return 2;
        }
    };
    // New provider growth requires real host admission. Retained exact
    // Stop/Purge/observations use their own held evidence instead; losing a
    // formatter or launch tool must not strand an already owned instance.
    if matches!(&command, Command::Spawn)
        && let Err(error) = admit_linux_host(&paths)
    {
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    // Exact Linux dispatch branches in run_resolved never call an
    // ownerless provider fallback, even when host prerequisites succeed.
    run_resolved(command, &paths)
}

// CLI console contract: this function writes the pinned stderr protocol lines.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::print_stderr)]
fn run(command: Command) -> u8 {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    if matches!(&command, Command::GuestLogs { .. }) {
        eprintln!("authenticated guest logs unavailable on this host");
        return 131;
    }
    #[cfg(unix)]
    if matches!(
        &command,
        Command::Spawn
            | Command::Image {
                command: ImageCommand::Add { .. }
            }
    ) && let Err(error) = host_profile::require_unconfigured()
    {
        eprintln!("runtime_refused: {error}");
        return 2;
    }
    // Resolve never creates or appends anything: it is the read-only
    // manifest lookup delegated admissions rely on.
    let write_log = !matches!(
        &command,
        Command::Capabilities
            | Command::Stats { .. }
            | Command::GuestLogs { .. }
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
    run_resolved(command, &paths)
}

// CLI console contract: this function writes the pinned stdout/stderr protocol lines.
// Structural debt (r11-s3 inventory): complex CLI dispatch logic; extraction deferred to a dedicated brief.
#[allow(clippy::cognitive_complexity)]
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
fn run_resolved(command: Command, paths: &ResolvedPaths) -> u8 {
    #[cfg(target_os = "linux")]
    if let Command::Purge {
        name,
        generation,
        attempt,
        owner,
        disk_id,
        flush_guest,
    } = &command
    {
        let (Some(attempt), Some(owner), Some(disk)) =
            (attempt.as_deref(), owner.as_deref(), disk_id.as_deref())
        else {
            eprintln!("purge: HOLD: Linux requires exact generation, attempt, owner and disk");
            return 1;
        };
        let target = firecracker_launch_journal::RetirementInput {
            name,
            generation,
            attempt,
            owner,
            disk,
        };
        return match firecracker_retirement::purge_generation(&target, *flush_guest, paths) {
            Ok(raw) => std::str::from_utf8(&raw).map_or(1, |text| {
                println!("{text}");
                0
            }),
            Err(error) => {
                eprintln!("purge: {error}");
                1
            }
        };
    }

    #[cfg(target_os = "linux")]
    if matches!(
        &command,
        Command::CopyIn { .. } | Command::ExportDiff { .. }
    ) {
        eprintln!("HOLD: managed Linux transfer requires exact owned attempt operands");
        return 2;
    }
    match command {
        #[cfg(target_os = "linux")]
        Command::Capabilities => {
            println!("{}", reviewed_linux_capabilities(paths));
            0
        }
        #[cfg(not(target_os = "linux"))]
        Command::Capabilities => {
            let helpers = capabilities_helpers(paths);
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": 1, "delegated_spawn": supports_delegated_spawn(paths),
                    "project_flush": supports_project_flush(paths),
                    "helpers": helpers
                })
            );
            0
        }
        Command::Exec {
            name,
            owner,
            attempt,
            timeout_ms,
            result_frame,
            argv,
        } => exec(
            &name,
            owner.as_deref(),
            attempt.as_deref(),
            timeout_ms,
            &argv,
            paths,
            result_frame,
        ),
        Command::GuestLogs {
            name,
            owner,
            generation,
            attempt,
        } => {
            #[cfg(target_os = "macos")]
            {
                read_bound_guest_logs(&name, &owner, &generation, &attempt, paths)
            }
            #[cfg(target_os = "linux")]
            {
                firecracker_guest::logs(&name, &owner, &generation, &attempt, paths)
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                let _ = (name, owner, generation, attempt, paths);
                131
            }
        }
        Command::Status { name, .. } => {
            #[cfg(target_os = "linux")]
            {
                firecracker_guest::status(&name, paths)
            }
            #[cfg(not(target_os = "linux"))]
            {
                status(&name, paths)
            }
        }
        Command::Stats {
            name,
            owner,
            attempt,
        } => {
            #[cfg(target_os = "linux")]
            {
                firecracker_guest::stats(&name, owner.as_deref(), attempt.as_deref(), paths)
            }
            #[cfg(not(target_os = "linux"))]
            {
                stats(&name, owner.as_deref(), attempt.as_deref(), paths)
            }
        }
        #[cfg(target_os = "linux")]
        Command::Stop {
            name,
            generation,
            attempt,
            owner,
            flush_guest,
        } => match firecracker_stop::stop(
            &name,
            generation.as_deref(),
            attempt.as_deref(),
            owner.as_deref(),
            flush_guest,
            paths,
        ) {
            Ok(terminal) => {
                if let Err(error) = std::io::stdout()
                    .write_all(&terminal)
                    .and_then(|()| std::io::stdout().write_all(b"\n"))
                {
                    eprintln!("stop: cannot write durable terminal receipt: {error}");
                    return 1;
                }
                0
            }
            Err(error) => {
                eprintln!("stop: {error}");
                1
            }
        },
        #[cfg(not(target_os = "linux"))]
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
                && matches!(read_instance(&name, paths), Err(error) if error.starts_with("unknown instance:"))
            {
                return stop_absent_attempt(
                    &name,
                    attempt,
                    generation.as_deref(),
                    owner.as_deref(),
                    flush_guest,
                    true,
                    paths,
                );
            }
            #[cfg(target_os = "macos")]
            let flushed = flush_guest;
            #[cfg(not(target_os = "macos"))]
            let flushed = if flush_guest {
                if let Err(error) = flush_bound_guest(
                    &name,
                    generation.as_deref(),
                    attempt.as_deref(),
                    owner.as_deref(),
                    paths,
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
                generation.as_deref(),
                attempt.as_deref(),
                owner.as_deref(),
                flushed,
                false,
                paths,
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
            #[cfg(target_os = "macos")]
            if owner.is_some() || attempt.is_some() || disk_id.is_some() {
                let (Some(owner), Some(attempt), Some(disk)) = (&owner, &attempt, &disk_id) else {
                    eprintln!(
                        "managed VZ purge requires complete owner, attempt and disk identity"
                    );
                    return 2;
                };
                let binding = purge_history::PurgeBinding {
                    name: name.clone(),
                    owner_run_id: owner.clone(),
                    generation: generation.clone(),
                    attempt_id: attempt.clone(),
                    disk_id: disk.clone(),
                };
                if let Err(error) = binding.validate(&name, &generation) {
                    eprintln!("purge binding refused: {error}");
                    return 2;
                }
                return match purge_journal::managed_vz_purge(
                    &paths.state_dir,
                    &binding,
                    flush_guest,
                ) {
                    Ok(receipt) => {
                        println!("{receipt}");
                        0
                    }
                    Err(error) => {
                        eprintln!("managed VZ purge refused or incomplete: {error}");
                        1
                    }
                };
            }
            #[cfg(target_os = "macos")]
            if let Err(error) = require_legacy_vz_purge_only(&name, paths) {
                eprintln!("legacy VZ purge refused: {error}");
                return 1;
            }
            #[cfg(unix)]
            if let Err(error) =
                purge_history::require_no_pending_purge(&paths.state_dir, &name, true)
            {
                eprintln!("purge refused before stop or flush: {error}");
                return 1;
            }
            let receipt_present = attempt.as_deref().map_or_else(
                || {
                    receipt_scope(&name, paths).and_then(|dir| {
                        if dir.is_some()
                            || read_instance(&name, paths)
                                .is_ok_and(|(_, record)| record.attempt_id.is_some())
                        {
                            return Err("attempt-bound proof requires --attempt".into());
                        }
                        let path = evidence_path(&paths.state_dir, "receipts", &name, None)?;
                        evidence_bytes(&path).map(|bytes| bytes.is_some())
                    })
                },
                |attempt| read_exact_receipt(&name, attempt, paths).map(|r| r.is_some()),
            );
            match receipt_present {
                Ok(true)
                    if !stop_receipt_matches(
                        &name,
                        &generation,
                        attempt.as_deref(),
                        owner.as_deref(),
                        paths,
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
                paths,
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
                        paths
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
            #[cfg(target_os = "macos")]
            let flushed = flush_guest;
            #[cfg(not(target_os = "macos"))]
            let flushed = if flush_guest {
                if let Err(error) = flush_bound_guest(
                    &name,
                    Some(&generation),
                    attempt.as_deref(),
                    owner.as_deref(),
                    paths,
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
                Some(&generation),
                attempt.as_deref(),
                owner.as_deref(),
                flushed,
                true,
                paths,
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
                paths,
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
                paths,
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
                        paths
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
                    paths,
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
            let retirement = match firecracker_retirement::Proof::prepare(&purge_target, paths) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("purge refused: {e}");
                    return 1;
                }
            };
            // The instance's provider footprint (if any) goes before the
            // generic directory purge: the receipt checks above proved the
            // instance stopped, the manifest is bound to the receipt's
            // attempt id before anything is removed, a still-chrooted
            // process refuses here, and removing the jail and workspace
            // first keeps the order retry-safe — a failed directory purge
            // leaves a state where a second purge succeeds.
            #[cfg(unix)]
            if let Err(error) = remove_provider_artifacts(
                &paths.state_dir,
                &name,
                stop_receipt_attempt_id(&name, attempt.as_deref(), paths).as_deref(),
            ) {
                eprintln!("purge refused or failed: {error}");
                return 1;
            }
            if let Err(error) = purge_instance_directory(&dir) {
                eprintln!("purge refused or failed: {error}");
                return 1;
            }
            #[cfg(target_os = "linux")]
            if let Some(proof) = retirement
                && let Err(e) = proof.publish(paths)
            {
                eprintln!("purged but retirement evidence incomplete: {e}");
                return 1;
            }
            release_reservation(&name, Some(&generation), paths);
            0
        }
        Command::CopyIn { name, src, dst } => copy(&name, &src, &dst, paths),
        Command::ExportDiff { name, out } => export(&name, &out, paths),
        #[cfg(target_os = "linux")]
        Command::NativePreflight => firecracker_native_preflight(paths),
        Command::Spawn => spawn(paths),
        Command::Image { command } => match command {
            ImageCommand::Add { path, digest } => image_add(&path, digest.as_deref(), paths),
            ImageCommand::Resolve { digest } => image_resolve(&digest, paths),
        },
    }
}

/// Remove the Firecracker provider footprint of one instance, BEFORE the
/// generic instance-directory purge: bind the manifest to the stop
/// receipt first (when the receipt carries an attempt id, its LAST jail
/// entry must name that attempt's jail — otherwise refuse with
/// `provider manifest does not match the stop receipt` and remove
/// nothing, so a corrupted-but-parseable provider.json cannot aim the
/// purge at another instance's jail), then refuse with
/// `firecracker_jail_still_in_use: <pid>` while a process is still
/// chrooted into ANY jail the manifest names, then remove every jail
/// directory (an already-removed jail is fine — the retry path), then
/// the workspace file (a regular file, never a symlink; it may already
/// be gone). An instance without a provider.json (every other provider)
/// is a no-op. This order is retry-safe: a failure of the directory
/// purge leaves a state where a second purge succeeds, and provider.json
/// itself goes with the directory purge.
#[cfg(unix)]
fn remove_provider_artifacts(
    state: &std::path::Path,
    name: &str,
    receipt_attempt_id: Option<&str>,
) -> Result<(), String> {
    let manifest = state.join(name).join("provider.json");
    let bytes = match std::fs::read(&manifest) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot read {}: {error}", manifest.display())),
    };
    let artifacts = firecracker::ProviderArtifacts::parse(&bytes, state, name)?;
    if let Some(attempt_id) = receipt_attempt_id {
        // The parser guarantees a non-empty list and the safe
        // `<exec>/<16 lowercase hex>` shape, so the last entry always
        // splits; a split failure would only make the check fail closed.
        let last_exec = artifacts
            .jails
            .last()
            .and_then(|entry| entry.split_once('/'))
            .map_or("", |(exec, _)| exec);
        if !manifest_matches_attempt(&artifacts.jails, last_exec, attempt_id) {
            return Err("provider manifest does not match the stop receipt".into());
        }
    }
    let jails = artifacts.jail_dirs(state);
    firecracker::refuse_jail_in_use(&jails)?;
    // Each jail directory is recursive: staged links, both sockets, and
    // the kvm node. An already-removed jail is not an error (retry).
    for jail in &jails {
        if let Err(error) = std::fs::remove_dir_all(jail)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("cannot remove jail {}: {error}", jail.display()));
        }
    }
    let workspace = state.join(&artifacts.workspace);
    let Ok(workspace_meta) = std::fs::symlink_metadata(&workspace) else {
        return Ok(()); // already gone: the retry path
    };
    if workspace_meta.file_type().is_symlink() || !workspace_meta.is_file() {
        return Err(format!(
            "workspace {} is not a regular file; refusing to remove it",
            workspace.display()
        ));
    }
    std::fs::remove_file(&workspace)
        .map_err(|error| format!("cannot remove workspace {}: {error}", workspace.display()))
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

// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
fn validate_instance_directory(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt;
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
    let recorded_socket = std::fs::read(dir.join("instance.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value["socket_path"].as_str().map(PathBuf::from));
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !allowed.iter().any(|candidate| name == *candidate) {
            if recorded_socket.as_ref() == Some(&entry.path()) && {
                #[cfg(unix)]
                {
                    entry.file_type()?.is_socket()
                }
                #[cfg(not(unix))]
                {
                    false
                }
            } {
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
// CLI console contract: this function writes the pinned stdout/stderr protocol lines.
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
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
        record.path = object;
        write_manifest(paths, &manifest)?;
        return Ok(digest);
    }
    manifest.images.push(ImageRecord {
        digest: digest.clone(),
        path: object,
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
// CLI console contract: this function writes the pinned stdout/stderr protocol lines.
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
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

/// The canonical bundle digest (README.md#images): version-tagged,
/// length-framed SHA-256 over `vmlinux` then `rootfs.ext4`, in that fixed
/// order. Deterministic for the same bundle bytes. The bytes are streamed
/// in bounded chunks; when `copy_to` is given, the same bytes are written
/// there while they are hashed, so the published copy is exactly the
/// hashed input. The declared length comes from the file metadata and is
/// hashed ahead of the bytes; a stream that does not match the declared
/// count (the file changed mid-read) aborts.
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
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
            if let Some(output) = output.as_mut() {
                output.write_all(&buffer[..read]).map_err(|e| {
                    format!("cannot write the staged copy of {}: {e}", source.display())
                })?;
            }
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
}

fn default_spawn_intent() -> String {
    "create".into()
}

// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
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
                    // Invariant: an existing regular file's path always names
                    // a file component; `is_file` cannot hold otherwise.
                    #[allow(clippy::unwrap_used)]
                    let name = path.file_name().unwrap().to_string_lossy();
                    return Err(format!("image missing required file: {name}"));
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
#[cfg(target_os = "macos")]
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
    use std::fmt::Write as _;
    const MAX: usize = 2048;
    // The same per-architecture command line the Firecracker boot-source
    // uses — one builder, no drift (the non-unix fallback only feeds the
    // length validation; this provider has no non-unix spawn path).
    #[cfg(unix)]
    let mut line =
        String::from(firecracker::guest_boot_args(std::env::consts::ARCH).map_err(str::to_string)?);
    #[cfg(not(unix))]
    let mut line = String::from(
        "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent \
         --vsock-listen",
    );
    for f in forwards {
        // fmt::Write for `String` is infallible.
        let _ = write!(line, " --forward {}:{}", f.port, f.guest_socket);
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
    // Heap-allocated like `hash_bundle`'s streaming buffer: an oversized
    // read window never lands on the driver's stack.
    let mut buffer = vec![0u8; 128 * 1024];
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

// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
#[cfg(all(unix, not(target_os = "macos")))]
fn spawn(paths: &ResolvedPaths) -> u8 {
    #[cfg(target_os = "linux")]
    return spawn_firecracker(paths);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        eprintln!("no platform runtime for this host yet");
        2
    }
}

/// Admit the provider's JSON before resolving image files or pinning a bundle.
#[cfg(any(target_os = "linux", test))]
fn decode_firecracker_spawn_spec(input: &[u8]) -> Result<SpawnInput, String> {
    let spec: SpawnInput =
        serde_json::from_slice(input).map_err(|error| format!("invalid spec: {error}"))?;
    if !spec.forwards.is_empty() {
        return Err("port forwards are not supported on the Firecracker provider".into());
    }
    if spec.vsock_port_id.is_some_and(|port| port != 1024) {
        return Err("Firecracker requires the built-in guest control port (1024)".into());
    }
    Ok(spec)
}

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r18-p1b inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
#[cfg(target_os = "linux")]
fn spawn_firecracker(paths: &ResolvedPaths) -> u8 {
    firecracker_supervisor::launch(paths)
}

#[cfg(target_os = "linux")]
fn resolved_firecracker_input(
    input: &[u8],
) -> Result<
    (
        firecracker_launch_journal::Binding,
        PathBuf,
        PathBuf,
        SpawnInput,
    ),
    String,
> {
    let spec = decode_firecracker_spawn_spec(input)?;
    let binding = firecracker_launch_journal::Binding::from_spec(&spec, input)?;
    if spec.intent == "create" && binding.disk != binding.attempt {
        return Err("managed Firecracker Create requires disk_id equal to attempt".into());
    }
    let (kernel, rootfs, spec) = resolve_spawn_spec(spec)?;
    Ok((binding, kernel, rootfs, spec))
}

#[cfg(target_os = "linux")]
fn prepare_firecracker_host(paths: &ResolvedPaths) -> Result<firecracker::HostPreflight, String> {
    require_reviewed_linux_growth_architecture()?;
    firecracker::preflight_host(
        firecracker::HostPaths {
            firecracker: &firecracker_configured_bin(paths),
            jailer: &firecracker_configured_jailer(paths),
            mkfs: std::path::Path::new("mkfs.ext4"),
        },
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
        &hash_file,
    )
}

#[cfg(target_os = "linux")]
fn reviewed_linux_capabilities(paths: &ResolvedPaths) -> serde_json::Value {
    linux_capabilities(prepare_firecracker_host(paths))
}

#[cfg(target_os = "linux")]
fn linux_capabilities(host: Result<firecracker::HostPreflight, String>) -> serde_json::Value {
    let (ready, report) = match host {
        Ok(witness) => (
            true,
            serde_json::json!({"status":"ready","evidence":witness.diagnostic()}),
        ),
        Err(error) => (
            false,
            serde_json::json!({"status":"unavailable","detail":error}),
        ),
    };
    let helpers = if ready {
        serde_json::json!({"process_identity":true,"disk_id":true,"intent":true})
    } else {
        helper_probe_unavailable()
    };
    serde_json::json!({
        "schema_version":1,
        "managed_firecracker_lifecycle_implementation_v2":true,
        "delegated_spawn":ready,
        "project_flush":ready,
        "managed_firecracker_lifecycle_v2":ready,
        "helpers":helpers,
        "firecracker_host":report,
    })
}

#[cfg(target_os = "linux")]
fn prepare_firecracker_launch(
    paths: &ResolvedPaths,
    binding: &firecracker_launch_journal::Binding,
) -> Result<firecracker::LaunchPreflight, String> {
    require_reviewed_linux_growth_architecture()?;
    firecracker::preflight_launch(
        firecracker::PreflightPaths {
            state: &paths.state_dir,
            firecracker: &firecracker_configured_bin(paths),
            jailer: &firecracker_configured_jailer(paths),
            mkfs: std::path::Path::new("mkfs.ext4"),
        },
        &jail_short_id(&binding.attempt),
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
        &hash_file,
    )
}

#[cfg(target_os = "linux")]
fn native_preflight_record(
    paths: &ResolvedPaths,
    input: &[u8],
) -> Result<serde_json::Value, String> {
    require_reviewed_linux_growth_architecture()?;
    let (binding, _kernel, _rootfs, spec) = resolved_firecracker_input(input)?;
    let prepared = prepare_firecracker_launch(paths, &binding)?;
    prepared.revalidate(&hash_file)?;
    let boot = firecracker_launch_journal::boot_id().map_err(|e| e.to_string())?;
    let mut report = prepared.diagnostic();
    report["schema"] = "veltile.dev/firecracker-native-preflight/v1".into();
    report["qualification"] = "preflight_only".into();
    report["managed_firecracker_lifecycle_v2"] = false.into();
    report["boot_id"] = boot.into();
    report["binding"] = serde_json::to_value(&binding).map_err(|e| e.to_string())?;
    report["intent"] = spec.intent.into();
    Ok(report)
}

#[cfg(target_os = "linux")]
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn firecracker_native_preflight(paths: &ResolvedPaths) -> u8 {
    if let Err(error) = require_reviewed_linux_growth_architecture() {
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    match firecracker_supervisor::read_spec()
        .map_err(|e| e.to_string())
        .and_then(|input| native_preflight_record(paths, &input))
    {
        Ok(report) => {
            println!("{report}");
            0
        }
        Err(error) => {
            eprintln!("native-preflight: {error}");
            2
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines, clippy::print_stderr)]
fn spawn_firecracker_owned(paths: &ResolvedPaths, input: &[u8]) -> u8 {
    if let Err(error) = host_profile::require_unconfigured() {
        eprintln!("spawn: {error}");
        return 2;
    }

    if let Err(error) = require_reviewed_linux_growth_architecture() {
        eprintln!("spawn: {error}");
        return 2;
    }
    let (binding, kernel, rootfs, spec) = match resolved_firecracker_input(input) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let generation = binding.generation.clone();
    let attempt_id = binding.attempt.clone();
    // Read-only host/tool admission precedes even the lifecycle lock.
    // A routinely unsupported host must not claim a generation or CID.
    let prepared = match prepare_firecracker_launch(paths, &binding) {
        Ok(prepared) => prepared,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let disk_id = binding.disk.clone();
    let digest = binding.image_digest.clone();
    let resume = spec.intent == "resume";
    let lifecycle = match firecracker_launch_journal::LifecycleGuard::acquire(
        &paths.state_dir,
        &spec.name,
        resume,
    ) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("spawn: cannot lock instance {}: {error}", spec.name);
            return 2;
        }
    };
    if let Err(error) = firecracker_launch_journal::route_fence::require_route_free(&lifecycle) {
        eprintln!("spawn: {error}");
        return 2;
    }
    let scope = match firecracker_launch_journal::LaunchScope::from_held_guard(
        &paths.state_dir,
        &spec.name,
        &lifecycle,
    ) {
        Ok(scope) => scope,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let preflight = if resume {
        scope.validate_resume(&binding)
    } else {
        scope.validate_create(&binding)
    };
    if let Err(error) = preflight {
        eprintln!("spawn: {error}");
        return 2;
    }
    if let Err(error) = host_profile::require_unconfigured() {
        eprintln!("spawn: {error}");
        return 2;
    }
    // Refuse unexplained runtime objects before any cache pin/import effect.
    // Recheck the same inventory under the CID guard at actual reservation.
    let inventory = scope.lock_cid_allocation(true).and_then(|guard| {
        let _ = scope.inventory_cids()?;
        guard.verify()
    });
    if let Err(error) = inventory {
        eprintln!("spawn: {error}");
        return 2;
    }
    let Some(source) = kernel.parent() else {
        eprintln!("spawn: pinned Linux image has no bundle root");
        return 2;
    };
    if rootfs.parent() != Some(source) || spec.initrd.is_some() {
        eprintln!("spawn: Linux pinned bundle requires exact kernel/rootfs assets");
        return 2;
    }
    let (kernel, rootfs) = match scope.pin_linux_bundle(source, &digest, &attempt_id) {
        Ok(bundle) => bundle,
        Err(error) => {
            eprintln!("spawn: cannot pin boot bundle: {error}");
            return 2;
        }
    };
    // Recheck host/tool custody and actual pinned bundle readability while
    // holding the lifecycle lock, still before any attempt/CID publication.
    if let Err(error) = prepared
        .revalidate(&hash_file)
        .and_then(|()| prepared.check_bundle(&kernel, &rootfs))
    {
        eprintln!("spawn: {error}");
        return 2;
    }
    if let Err(error) = host_profile::require_unconfigured() {
        eprintln!("spawn: {error}");
        return 2;
    }
    if let Err(error) = firecracker_launch_journal::route_fence::require_route_free(&lifecycle) {
        eprintln!("spawn: {error}");
        return 2;
    }
    // The immutable intent protects the CID after the allocation lock
    // drops, even if the provider started and left no instance marker.
    let (intent, cid) = match reserve_firecracker_launch(&scope, binding, resume) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let boot_args = match intent.shutdown_boot_args(std::env::consts::ARCH) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
    let result = firecracker::spawn(
        &firecracker::SpawnSpec {
            name: spec.name.clone(),
            generation: generation.clone(),
            kernel: kernel.clone(),
            rootfs,
            overlay: spec.overlay.clone(),
            cpu: spec.cpu,
            memory_mb: spec.memory_mb,
            intent: spec.intent.clone(),
            disk_id: disk_id.clone(),
            digest,
            jail_id: jail_short_id(&attempt_id),
            port: spec.vsock_port_id.unwrap_or(1024),
            cid,
        },
        &prepared,
        &hash_file,
        &attempt_id,
        &boot_args,
        &intent,
    );
    match result {
        Ok(mut spawned) => {
            let recorded = (|| -> Result<(), String> {
                let identity = spawned.provider_witness()?;
                let instance = Instance {
                    pid: identity.pid,
                    socket_path: spawned.vsock_socket.clone(),
                    image: kernel.parent().unwrap_or(&kernel).display().to_string(),
                    created_unix: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    generation: Some(generation.clone()),
                    attempt_id: Some(attempt_id.clone()),
                    disk_id: Some(disk_id.clone()),
                    spawn_claim_id: None,
                    service_id: None,
                    hyperv_vmid: None,
                    owner_run_id: spec.owner_run_id.clone(),
                    proc_start: Some(identity.birth),
                    transport: Some(Transport::Vsock),
                    vsock_cid: Some(cid),
                    forwards: spec.forwards.clone(),
                };
                let bytes = serde_json::to_vec(&instance)
                    .map_err(|e| format!("write instance registry: {e}"))?;
                intent
                    .record_instance(&bytes, &spawned)
                    .map_err(|error| format!("launch commitment: {error}"))?;
                Ok(())
            })();
            match recorded {
                Ok(()) => {
                    let owner = spec.owner_run_id.as_deref().unwrap_or_default();
                    let key = firecracker_launch_journal::StopKey {
                        generation: &generation,
                        attempt: &attempt_id,
                        owner,
                    };
                    let prepared =
                        firecracker_supervisor::ready_from_scope(&scope, key, &spec.name, input);
                    let (ready, reaper) = match prepared
                        .and_then(|ready| spawned.take_reaper().map(|r| (ready, r)))
                    {
                        Ok(value) => value,
                        Err(error) => {
                            eprintln!("spawn: {error}");
                            return 2;
                        }
                    };
                    drop(intent);
                    drop(scope);
                    drop(lifecycle);
                    firecracker_supervisor::announce_and_reap(paths, &ready, reaper)
                }
                Err(what) => {
                    eprintln!("spawn: {}", firecracker::retain_spawn_failure(&what));
                    2
                }
            }
        }
        Err(e) => {
            eprintln!("spawn: {e}");
            2
        }
    }
}

#[cfg(target_os = "linux")]
fn reserve_firecracker_launch<'a>(
    scope: &'a firecracker_launch_journal::LaunchScope<'a>,
    binding: firecracker_launch_journal::Binding,
    resume: bool,
) -> Result<(firecracker_launch_journal::PublishedIntent<'a>, u32), String> {
    let cid_guard = scope
        .lock_cid_allocation(true)
        .map_err(|error| error.to_string())?;
    let intents = scope.inventory_cids().map_err(|error| error.to_string())?;
    let cid = firecracker::allocate_cid(intents);
    cid_guard.verify().map_err(|error| error.to_string())?;
    let published = if resume {
        scope.publish_resume(binding, cid)
    } else {
        scope.publish(binding, cid)
    }
    .map_err(|error| error.to_string())?;
    cid_guard.verify().map_err(|error| error.to_string())?;
    Ok((published, cid))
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
    let ownership = match hyperv::OwnerMarker::for_attempt(
        &spec.name,
        spec.generation.as_deref(),
        spec.attempt_id.as_deref(),
        spec.owner_run_id.as_deref(),
        spec.disk_id.as_deref(),
    ) {
        Ok(ownership) => ownership,
        Err(error) => {
            eprintln!("spawn: {error}");
            return 2;
        }
    };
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
    let control_port = spec.vsock_port_id.unwrap_or(1024);
    if control_port == 0 {
        eprintln!("spawn: Hyper-V requires a nonzero VSOCK control port");
        return 2;
    }
    let hyper_spec = hyperv::SpawnSpec {
        name: spec.name.clone(),
        image: image.clone(),
        overlay,
        cpu: spec.cpu,
        memory_mb: spec.memory_mb,
        control_port,
    };
    let powershell = hyperv_powershell(paths);
    let vm_id = match hyperv::spawn_hyper_v(&hyper_spec, &ownership, &powershell) {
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
        socket_path: hyperv::rpc_pipe(vm_id),
        image: image.to_string_lossy().into_owned(),
        created_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        generation: spec.generation.clone(),
        attempt_id: spec.attempt_id.clone(),
        disk_id: spec.disk_id.clone(),
        spawn_claim_id: None,
        service_id: Some(hyperv::format_guid(&hyperv::service_id(control_port))),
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

#[cfg(not(target_os = "linux"))]
fn supports_delegated_spawn(paths: &ResolvedPaths) -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_capability_handshake(paths)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = paths;
        false
    }
}

#[cfg(any(test, all(unix, not(target_os = "linux"))))]
fn helper_capability_fields(payload: &serde_json::Value) -> serde_json::Value {
    let handshake_ok = payload
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        == Some(1)
        && payload
            .get("owner_generation")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    let advertised =
        |name| handshake_ok && payload.get(name).and_then(serde_json::Value::as_bool) == Some(true);
    serde_json::json!({
        "process_identity": advertised("process_identity"),
        "disk_id": advertised("disk_id"),
        "intent": advertised("intent")
    })
}

/// One helper capability probe attempt's deadline: the hard per-exec wait
/// a slow (or wedged) helper is given before the attempt counts as
/// "could not assess in time".
#[cfg(any(test, all(unix, not(target_os = "linux"))))]
const HELPER_PROBE_DEADLINE: Duration = Duration::from_secs(2);
/// The warm-up/retry budget for the capability probe: one initial attempt
/// plus two retries with a short backoff, so a fresh-install first exec
/// that misses the deadline (the recorded r22-macos finding) gets a
/// bounded second chance. Worst case is 3 x 2 s deadlines plus 2 x 200 ms
/// backoffs = 6.4 s of added wall time before the fail-closed refusal.
#[cfg(any(test, all(unix, not(target_os = "linux"))))]
const HELPER_PROBE_ATTEMPTS: u32 = 3;
#[cfg(any(test, all(unix, not(target_os = "linux"))))]
const HELPER_PROBE_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// One probe attempt's verdict. `DefinitiveNegative` means the helper was
/// assessed (or could not be spawned/read at all) and the answer is a hard
/// no: a signature/capability check failure is final and never retried.
/// Only `PastDeadline` ("could not assess in time") is retryable.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
enum HelperProbeAttempt {
    Advertised(serde_json::Value),
    DefinitiveNegative,
    PastDeadline,
}

/// The bounded probe's outcome: the capability table (the all-false form on
/// any refusal) plus the attempt count and whether the refusal came from
/// exhausted deadlines, so the diagnostic can name the attempts.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
struct HelperProbeOutcome {
    capabilities: serde_json::Value,
    attempts: u32,
    exhausted_deadlines: bool,
}

/// The typed fail-closed refusal: no capability is advertised.
fn helper_probe_unavailable() -> serde_json::Value {
    serde_json::json!({
        "process_identity": false, "disk_id": false, "intent": false
    })
}

/// Run one helper `capabilities` exec under the given deadline and classify
/// its verdict. A success exit with parseable JSON classifies through the
/// ownership handshake; a nonzero exit, unreadable output, malformed or
/// legacy JSON, an unspawnable helper, or a wait error is a definitive
/// negative; only running past the deadline is retryable.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn probe_helper_attempt(helper: &std::path::Path, deadline: Duration) -> HelperProbeAttempt {
    use helper_probe_capture::CaptureFailure;
    match helper_probe_capture::capture(helper, deadline) {
        Ok(output) => serde_json::from_slice(&output)
            .map_or(HelperProbeAttempt::DefinitiveNegative, |payload| {
                HelperProbeAttempt::Advertised(helper_capability_fields(&payload))
            }),
        Err(CaptureFailure::Unavailable) => HelperProbeAttempt::DefinitiveNegative,
        Err(CaptureFailure::Deadline) => HelperProbeAttempt::PastDeadline,
    }
}

/// The bounded warm-up/retry probe: only a deadline miss ("could not assess
/// in time", the fresh-install first-exec case) is retried within the
/// attempt budget; a definitive negative (the helper ran and the
/// signature/capability check failed) is never retried into success and
/// refuses immediately. The reported attempt count is the attempt that
/// produced the verdict.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn probe_helper_capabilities_bounded(
    helper: &std::path::Path,
    attempts: u32,
    deadline: Duration,
    retry_backoff: Duration,
) -> HelperProbeOutcome {
    let attempts = attempts.max(1);
    for attempt in 1..attempts {
        match probe_helper_attempt(helper, deadline) {
            HelperProbeAttempt::Advertised(capabilities) => {
                return HelperProbeOutcome {
                    capabilities,
                    attempts: attempt,
                    exhausted_deadlines: false,
                };
            }
            HelperProbeAttempt::DefinitiveNegative => {
                return HelperProbeOutcome {
                    capabilities: helper_probe_unavailable(),
                    attempts: attempt,
                    exhausted_deadlines: false,
                };
            }
            HelperProbeAttempt::PastDeadline => std::thread::sleep(retry_backoff),
        }
    }
    // The final attempt: a deadline miss here exhausts the budget, and its
    // refusal carries the exhausted-deadlines diagnostic count.
    match probe_helper_attempt(helper, deadline) {
        HelperProbeAttempt::Advertised(capabilities) => HelperProbeOutcome {
            capabilities,
            attempts,
            exhausted_deadlines: false,
        },
        HelperProbeAttempt::DefinitiveNegative => HelperProbeOutcome {
            capabilities: helper_probe_unavailable(),
            attempts,
            exhausted_deadlines: false,
        },
        HelperProbeAttempt::PastDeadline => HelperProbeOutcome {
            capabilities: helper_probe_unavailable(),
            attempts,
            exhausted_deadlines: true,
        },
    }
}

/// The stderr diagnostic for the exhausted warm-up/retry budget: it names
/// the attempt count so a refusal trace shows the probe was retried, not
/// silently short-circuited.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn helper_probe_refusal_diagnostic(attempts: u32) -> String {
    format!(
        "helper capability probe timed out after {attempts} attempt(s) of {} ms; refusing fail-closed",
        HELPER_PROBE_DEADLINE.as_millis()
    )
}

/// Probe the configured platform helper for its v1 ownership handshake and
/// forward only positively advertised helper capabilities. A deadline miss
/// (first-exec warm-up on a fresh install) is retried within the bounded
/// budget; failure, malformed JSON, and legacy helper output fail closed
/// immediately to false fields. The exhausted-budget refusal names the
/// attempt count on stderr; stdout stays the pinned all-false form.
#[allow(clippy::print_stderr)]
#[cfg(all(unix, not(target_os = "linux")))]
fn probe_helper_capabilities(paths: &ResolvedPaths) -> serde_json::Value {
    let Ok((helper, _)) = runtime_path(paths) else {
        return helper_probe_unavailable();
    };
    let outcome = probe_helper_capabilities_bounded(
        &helper,
        HELPER_PROBE_ATTEMPTS,
        HELPER_PROBE_DEADLINE,
        HELPER_PROBE_RETRY_BACKOFF,
    );
    if outcome.exhausted_deadlines {
        eprintln!("{}", helper_probe_refusal_diagnostic(outcome.attempts));
    }
    outcome.capabilities
}

/// The `helpers` answer for `vmicro capabilities`: on Linux the selected
/// Firecracker provider answers from its own launch facts, never from a
/// VZ helper probe; every other host keeps the platform-helper probe and
/// fails closed.
#[cfg(not(target_os = "linux"))]
fn capabilities_helpers(paths: &ResolvedPaths) -> serde_json::Value {
    // A configured macOS helper is not proof for a Windows provider.
    // Do not execute it or claim any of its capabilities on Windows.
    if cfg!(windows) {
        return helper_probe_unavailable();
    }
    #[cfg(unix)]
    return probe_helper_capabilities(paths);
    #[cfg(not(unix))]
    {
        let _ = paths;
        helper_probe_unavailable()
    }
}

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

#[cfg(target_os = "macos")]
fn supports_project_flush(paths: &ResolvedPaths) -> bool {
    macos_capability_handshake(paths)
}

#[cfg(target_os = "macos")]
fn macos_capability_handshake(paths: &ResolvedPaths) -> bool {
    let Ok((helper, _)) = runtime_path(paths) else {
        return false;
    };
    let Ok(output) = helper_probe_capture::capture(&helper, HELPER_PROBE_DEADLINE) else {
        return false;
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&output) else {
        return false;
    };
    payload["schema_version"].as_u64() == Some(1)
        && payload["owner_generation"].as_bool() == Some(true)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn supports_project_flush(_paths: &ResolvedPaths) -> bool {
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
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

#[cfg(all(unix, not(target_os = "linux")))]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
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
    #[cfg(target_os = "macos")]
    if instance.spawn_claim_id.is_some() && instance.owner_run_id.is_some() {
        return Err("raw transfer is unavailable for managed VZ instances".into());
    }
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
// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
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
// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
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
#[cfg(not(target_os = "linux"))]
struct PendingSpawnReservation {
    schema: u8,
    claim_id: String,
    binding: PendingSpawnBinding,
    created_unix: u64,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(not(target_os = "linux"))]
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
#[cfg(not(target_os = "linux"))]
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

// CLI console contract: this function writes the pinned stdout/stderr protocol lines.
// Structural debt (r11-s3 inventory): complex CLI dispatch logic; extraction deferred to a dedicated brief.
#[allow(clippy::cognitive_complexity)]
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
#[cfg(not(target_os = "linux"))]
fn status(name: &str, paths: &ResolvedPaths) -> u8 {
    if let Err(error) = validate_name(name) {
        eprintln!("{error}");
        return 2;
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
                let negotiation = match client_for_instance(name, &i, paths) {
                    Ok(client) => Some(client.negotiate(Duration::from_secs(1))),
                    Err(error) => {
                        // Status stays an observation: the transport refusal
                        // is reported, and no known transport answers.
                        eprintln!("{error}");
                        None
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
                        let readiness = micro_rpc::GuestReadiness::from_negotiation(&outcome);
                        agent = match outcome {
                            micro_rpc::NegotiationOutcome::V1Peer => {
                                serde_json::json!({"peer":"v1","exec2":false,"flush":false})
                            }
                            micro_rpc::NegotiationOutcome::V2 { features } => {
                                serde_json::json!({"peer":"v2","features":format!("0x{features:02x}"),"exec2":readiness.exec2_ready,"flush":readiness.flush_ready})
                            }
                        };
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
            (
                Some(i.pid),
                Some(i.image),
                state,
                i.generation,
                i.owner_run_id,
                i.attempt_id
                    .filter(|attempt| binding_observed && is_valid_attempt_id(attempt)),
                i.disk_id
                    .filter(|_| binding_observed && i.spawn_claim_id.is_some()),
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

// CLI console contract: this function writes the pinned stdout/stderr protocol lines.
#[allow(clippy::print_stdout)]
#[allow(clippy::print_stderr)]
#[cfg(not(target_os = "linux"))]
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

#[cfg(target_os = "macos")]
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn read_bound_guest_logs(
    name: &str,
    owner: &str,
    generation: &str,
    attempt: &str,
    paths: &ResolvedPaths,
) -> u8 {
    match bound_log_snapshot(name, owner, generation, attempt, paths) {
        Ok(page) => {
            let events: Vec<_> = page.events.iter().map(|event| serde_json::json!({
                "sequence": event.sequence, "millis": event.millis, "kind": event.kind.label(),
            })).collect();
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": 1, "name":name, "owner_run_id":owner,
                    "generation":generation,"attempt_id":attempt,
                    "source":"live_agent","oldest":page.oldest,"next":page.next,"events":events
                })
            );
            0
        }
        Err(micro_rpc::guest_logs::LogError::Unsupported) => 131,
        Err(_) => {
            eprintln!("bound guest logs unavailable or unconfirmed");
            2
        }
    }
}

#[cfg(target_os = "macos")]
fn bound_log_snapshot(
    name: &str,
    owner: &str,
    generation: &str,
    attempt: &str,
    paths: &ResolvedPaths,
) -> Result<micro_rpc::guest_logs::LogPage, micro_rpc::guest_logs::LogError> {
    use micro_rpc::{ByteStreamDialer as _, guest_logs::LogError};
    let refused = |_| LogError::Transport;
    let (_, instance) = read_instance(name, paths).map_err(refused)?;
    if instance.generation.as_deref() != Some(generation)
        || instance.owner_run_id.as_deref() != Some(owner)
        || instance.attempt_id.as_deref() != Some(attempt)
    {
        return Err(LogError::Transport);
    }
    let _guard = begin_bound_guest_operation(name, &instance, Some(owner), Some(attempt), paths)
        .map_err(refused)?;
    let birth = instance.proc_start.ok_or(LogError::Transport)?;
    let helper = vz_peer_identity::HelperIdentity::from_committed_snapshot(instance.pid, birth)
        .map_err(|_| LogError::Transport)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut stream = UnixSocketDialer::new(instance.socket_path.clone())
        .map_err(|_| LogError::Transport)?
        .dial(deadline)
        .map_err(|_| LogError::Transport)?;
    vz_peer_identity::PeerCheckpoint::observe(&stream, helper).map_err(|_| LogError::Transport)?;
    let page = micro_rpc::guest_logs::read_logs(&mut stream, 0, deadline)?;
    vz_peer_identity::PeerCheckpoint::observe(&stream, helper).map_err(|_| LogError::Transport)?;
    validate_bound_guest(name, &instance, Some(owner), Some(attempt), paths).map_err(refused)?;
    Ok(page)
}
// CLI console contract: this function writes the pinned stderr protocol lines
// (the Linux-gated stats diagnostics).
#[allow(clippy::print_stderr)]
#[cfg(not(target_os = "linux"))]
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
#[cfg(not(target_os = "linux"))]
fn non_running_process_state(pid: u32) -> Option<&'static str> {
    if unsafe { libc::kill(pid_to_pidt(pid), 0) } == 0 {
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
/// format recorded the jailer launcher) is `process_unknown`, never stopped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[cfg(test)]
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
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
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
    if !verify_process_identity(name, pid_to_pidt(record.pid), &record)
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
    Ok(record)
}

#[cfg(not(target_os = "macos"))]
fn flush_bound_guest(
    name: &str,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<(), String> {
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

/// Stop an instance, treating successful SIGKILL delivery as termination.
/// A process owned by an external parent may remain as a zombie until that
/// parent reaps it; vmicro cannot observe or act on that residual state.
// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
fn stop(
    name: &str,
    generation: Option<&str>,
    attempt_id: Option<&str>,
    owner_run_id: Option<&str>,
    flush: bool,
    retain_reservation: bool,
    paths: &ResolvedPaths,
) -> u8 {
    let (dir, instance) = match read_instance(name, paths) {
        Ok(v) => v,
        Err(e) if e.starts_with("unknown instance") => {
            if let Some(attempt) = attempt_id {
                return stop_absent_attempt(
                    name,
                    attempt,
                    generation,
                    owner_run_id,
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
    #[cfg(target_os = "macos")]
    if managed_graceful && let Err(reason) = managed_vz_command_gate(flush) {
        eprintln!("instance {name}: {reason}; preserving marker and reservation");
        return 1;
    }
    #[cfg(not(target_os = "macos"))]
    if instance.spawn_claim_id.is_some()
        && instance.owner_run_id.is_some()
        && (generation.is_none() || attempt_id.is_none() || owner_run_id.is_none())
    {
        eprintln!("owned VZ stop requires generation, attempt and owner");
        return 1;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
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
            },
            flush,
            retain_reservation,
            paths,
        )
    }
    #[cfg(windows)]
    {
        if generation.is_none() || attempt_id.is_none() || owner_run_id.is_none() {
            eprintln!("Hyper-V stop requires generation, attempt and owner");
            return 2;
        }
        stop_windows(name, &dir, &instance, flush, retain_reservation, paths)
    }
}

fn reservation_path(name: &str, paths: &ResolvedPaths) -> PathBuf {
    paths
        .state_dir
        .join("reservations")
        .join(format!("{name}.json"))
}
fn reservation_provably_absent(name: &str, paths: &ResolvedPaths) -> bool {
    matches!(
        std::fs::symlink_metadata(reservation_path(name, paths)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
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
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        eprintln!("stop receipt unreadable; preserving reservation");
        return 1;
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
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        eprintln!("reservation for {name} is unreadable; refusing to stop");
        return 1;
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

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::print_stderr)]
fn stop_absent_attempt(
    name: &str,
    attempt: &str,
    generation: Option<&str>,
    owner: Option<&str>,
    flush: bool,
    release: bool,
    paths: &ResolvedPaths,
) -> u8 {
    // Decode the observed receipt without borrowing identifiers from it to
    // construct the caller's expected binding.
    let receipt = read_exact_receipt(name, attempt, paths);
    let observed = match &receipt {
        Err(_) => ReceiptState::Invalid,
        Ok(None) => ReceiptState::Missing,
        Ok(Some(receipt)) if !matches!(receipt.flush.as_str(), "confirmed" | "skipped") => {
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
    let expected = StopBinding {
        owner,
        generation,
        disk_id: None,
        attempt_id: attempt,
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

#[cfg(target_os = "macos")]
fn require_legacy_vz_purge_only(name: &str, paths: &ResolvedPaths) -> Result<(), String> {
    if receipt_scope(name, paths)?.is_some() {
        return Err("scoped stop history requires exact managed purge identity".into());
    }
    match read_instance(name, paths) {
        Ok((_, record)) if record.owner_run_id.is_some() || record.attempt_id.is_some() => {
            return Err("managed runtime cannot use generation-only purge".into());
        }
        Ok(_) => {}
        Err(error) if error.starts_with("unknown instance:") => {}
        Err(error) => return Err(error),
    }
    let flat = evidence_path(&paths.state_dir, "receipts", name, None)?;
    if let Some(bytes) = evidence_bytes(&flat)? {
        let receipt = decode_receipt(&bytes)?;
        if receipt.owner_run_id.is_some() || receipt.attempt_id.is_some() {
            return Err("managed or attempt-bound receipt cannot use generation-only purge".into());
        }
    }
    Ok(())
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

#[cfg(any(windows, target_os = "macos", test))]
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

/// The attempt id the stop receipt carries, read the same way
/// [`stop_receipt_matches`] reads receipts: with an exact attempt the
/// receipt matched by [`read_exact_receipt`] always carries exactly that
/// id (it refuses otherwise), so that value IS the receipt's attempt id;
/// without one, only the legacy flat receipt's `attempt_id` field counts.
/// `None` — no receipt, or a receipt without an attempt id — leaves the
/// provider manifest unbound at purge (the receipt gate itself has
/// already refused anything unpurgeable).
#[cfg(unix)]
fn stop_receipt_attempt_id(
    name: &str,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> Option<String> {
    if let Some(attempt) = attempt {
        return Some(attempt.to_owned());
    }
    let path = evidence_path(&paths.state_dir, "receipts", name, None).ok()?;
    let bytes = evidence_bytes(&path).ok()??;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value["attempt_id"].as_str().map(str::to_owned)
}

struct OwnershipExpected<'a> {
    generation: Option<&'a str>,
    attempt_id: Option<&'a str>,
    owner_run_id: Option<&'a str>,
    disk_id: Option<&'a str>,
}
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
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

#[cfg(any(target_os = "macos", windows))]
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
// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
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
    stop_intent_sha256: &'a str,
    flush_witness_sha256: &'a str,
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

// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(any(not(target_os = "macos"), test))]
fn write_stop_receipt(
    name: &str,
    instance: &Instance,
    flush: bool,
    paths: &ResolvedPaths,
    held: Option<&std::fs::File>,
) -> Result<(), String> {
    write_stop_receipt_inner(
        name,
        instance,
        flush,
        paths,
        held,
        #[cfg(target_os = "macos")]
        None,
    )
}

// The proof-bearing and ordinary paths share the scoped binding and pointer
// checks. Only the exact fresh retirement path uses an exclusive publish.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_stop_receipt_inner(
    name: &str,
    instance: &Instance,
    flush: bool,
    paths: &ResolvedPaths,
    // The descriptor the caller holds the name's lifecycle flock on (None
    // only on platforms without the unix flock): the retirement query
    // below refuses without it, so no unlocked journal read can happen.
    held: Option<&std::fs::File>,
    #[cfg(target_os = "macos")] retirement: Option<&vz_stop_evidence::RetirementEvidence<'_>>,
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
    #[cfg(target_os = "macos")]
    if retirement.is_some() && (existing.is_some() || attempt.is_none()) {
        return Err("cannot attach VZ retirement proof to an existing or legacy receipt".into());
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
            // The ordinary replace-capable path cannot attach retirement
            // proof. Only the checked new-scoped publication below can.
            vz_retirement_proof: None,
        };
        #[cfg(target_os = "macos")]
        let receipt = if let Some(evidence) = retirement {
            vz_stop_evidence::with_retirement_proof(
                receipt,
                evidence,
                vz_stop_evidence::ReceiptSlot::NewScoped,
            )
            .map_err(|error| error.to_string())?
        } else {
            receipt
        };
        let bytes = serde_json::to_vec(&receipt)
            .map_err(|error| format!("cannot encode stop receipt: {error}"))?;
        #[cfg(target_os = "macos")]
        if retirement.is_some() {
            store
                .publish_new(ReceiptArtifact::Stop, &path, &bytes)
                .map_err(|error| error.to_string())?;
        } else {
            store
                .publish(ReceiptArtifact::Stop, &path, &bytes)
                .map_err(|error| error.to_string())?;
        }
        #[cfg(not(target_os = "macos"))]
        store
            .publish(ReceiptArtifact::Stop, &path, &bytes)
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
/// are still read/acknowledged by `stop_absent_attempt`.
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
    let ownership = match hyperv::OwnerMarker::for_attempt(
        name,
        instance.generation.as_deref(),
        instance.attempt_id.as_deref(),
        instance.owner_run_id.as_deref(),
        instance.disk_id.as_deref(),
    ) {
        Ok(ownership) => ownership,
        Err(error) => {
            eprintln!("instance {name}: {error}; preserving metadata");
            return 2;
        }
    };
    let powershell = hyperv_powershell(paths);
    // Stop has no name/force fallback. A later exact owner-bound Off
    // observation is required before any receipt or local cleanup.
    if let Err(e) = hyperv::stop_hyper_v(vm_id, &ownership, &powershell) {
        eprintln!("failed to stop instance {name}: {e}");
        return 1;
    }
    // No unix flock exists on this path; the retirement query is not even
    // compiled here, and None keeps its precondition honest.
    if let Err(error) = write_stop_receipt(name, instance, flush, paths, None) {
        eprintln!("instance {name}: stop checkpoint not committed: {error}; no runner cleanup");
        return 1;
    }
    if let Err(error) = std::fs::remove_file(dir.join("instance.json")) {
        eprintln!("instance {name}: failed to remove marker: {error}");
        return 1;
    }
    if !retain_reservation {
        release_reservation(name, instance.generation.as_deref(), paths);
    }
    0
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
}

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): complex CLI dispatch logic; extraction deferred to a dedicated brief.
#[allow(clippy::cognitive_complexity)]
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
#[cfg(unix)]
fn stop_unix(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    UnixStopMode {
        generation,
        managed_graceful,
    }: UnixStopMode<'_>,
    flush: bool,
    retain_reservation: bool,
    paths: &ResolvedPaths,
) -> u8 {
    let pid = pid_to_pidt(instance.pid);
    let signal = |target, sig| unsafe { libc::kill(target, sig) };
    #[cfg(target_os = "macos")]
    let mut requested_stop = None;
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
    };
    {
        let lock = match lock_instance_lifecycle(&paths.state_dir, name) {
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
                #[cfg(target_os = "macos")]
                if let Err(error) = vz_stop_transaction::require_no_intent(name, &current, paths) {
                    eprintln!("{error}; stop refused");
                    return 1;
                }
                match verify_process_identity(name, pid, &current) {
                    Ok(true) => {
                        #[cfg(target_os = "macos")]
                        if flush {
                            if managed_graceful {
                                let transaction = match vz_stop_transaction::shutdown_guest_exact(
                                    name, instance, paths, &lock,
                                ) {
                                    Ok(value) => value,
                                    Err(error) => {
                                        eprintln!(
                                            "guest shutdown refused for {name}: {error}; preserving the attempt"
                                        );
                                        return 1;
                                    }
                                };
                                requested_stop = Some(transaction);
                            } else if let Err(error) = flush_standalone_vz(&current, generation) {
                                eprintln!("guest flush refused for {name}: {error}");
                                return 1;
                            }
                        }
                        #[cfg(target_os = "linux")]
                        if let Err(reason) = plan_provider_stop(instance, expected) {
                            eprintln!("stop refused for instance {name}: {reason}");
                            return 1;
                        }
                    }
                    Ok(false) => {
                        #[cfg(target_os = "macos")]
                        if flush {
                            eprintln!(
                                "instance {name}: helper was already gone before requested flush"
                            );
                            return 1;
                        }
                        return finish_confirmed_dead(
                            name,
                            dir,
                            &current,
                            flush,
                            retain_reservation,
                            paths,
                            &lock,
                        );
                    }
                    Err(msg) => {
                        eprintln!("{msg} (before shutdown signal)");
                        return 1;
                    }
                }
            }
            Err(error) if error.starts_with("unknown instance:") && process_confirmed_dead(pid) => {
                // The absent acknowledgement takes this same lock.
                drop(lock);
                if let Some(attempt) = instance.attempt_id.as_deref() {
                    return stop_absent_attempt(
                        name,
                        attempt,
                        instance.generation.as_deref(),
                        instance.owner_run_id.as_deref(),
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
        // The helper can use the same lock during graceful exit, so release
        // it before waiting. The exact identity is checked again to clean up.
        #[cfg(target_os = "macos")]
        let request = if managed_graceful {
            if requested_stop.is_some() {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "managed VZ guest shutdown has no exact ACK",
                ))
            }
        } else {
            request_unix_stop(pid, false, signal)
        };
        #[cfg(not(target_os = "macos"))]
        let request = request_unix_stop(pid, managed_graceful, signal);
        if let Err(error) = request {
            eprintln!(
                "instance {name}: managed VZ shutdown request failed: {error}; preserving marker and reservation"
            );
            return 1;
        }
    }
    let managed_deadline = std::time::Instant::now() + MANAGED_VZ_STOP_WAIT;
    #[cfg(target_os = "macos")]
    let observed_stop = match requested_stop {
        Some(transaction) => match transaction.wait(managed_deadline) {
            Ok(observed) => Some(observed),
            Err(error) => {
                eprintln!("instance {name}: {error}; no cleanup or retirement proof");
                return 1;
            }
        },
        None => None,
    };
    let dead = if managed_graceful {
        if !wait_for_managed_vz_death(
            managed_deadline,
            || process_confirmed_dead(pid),
            std::time::Instant::now,
            std::thread::sleep,
        ) {
            eprintln!(
                "instance {name}: managed VZ graceful stop timed out; no forced signal sent, preserving marker and reservation"
            );
            return 1;
        }
        true
    } else {
        let mut dead = false;
        for _ in 0..20 {
            if process_confirmed_dead(pid) {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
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
                        return 1;
                    }
                    dead = true;
                    false
                }
                Err(msg) => {
                    eprintln!("{msg} (after shutdown signal)");
                    return 1;
                }
                Ok(true) => true,
            };
            if let Some(kill_result) = signal_after_recheck(alive, || signal(pid, libc::SIGKILL))
                && kill_result == 0
            {
                // Signal delivery is not death: wait it out within a bounded
                // window before declaring the teardown confirmed.
                for _ in 0..20 {
                    if process_confirmed_dead(pid) {
                        dead = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            } else if alive {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::ESRCH) => dead = true,
                    Some(libc::EPERM) => {
                        eprintln!(
                            "failed to stop instance {name}: permission denied sending SIGKILL"
                        );
                        return 1;
                    }
                    _ => {
                        eprintln!("failed to stop instance {name}: could not send SIGKILL");
                        return 1;
                    }
                }
            }
        }
        dead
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
    let lock = match lock_instance_lifecycle(&paths.state_dir, name) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("cannot lock instance {name}: {error}");
            return 1;
        }
    };
    #[cfg(target_os = "macos")]
    let retirement = match observed_stop
        .map(|observation| observation.terminal(paths))
        .transpose()
    {
        Ok(value) => value,
        Err(error) => {
            eprintln!("instance {name}: {error}; no retirement proof or cleanup");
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
                Ok(false) => finish_confirmed_dead_inner(
                    name,
                    dir,
                    &current,
                    flush,
                    retain_reservation,
                    paths,
                    &lock,
                    #[cfg(target_os = "macos")]
                    retirement,
                ),
                Err(msg) => {
                    eprintln!("{msg} (final teardown identity check)");
                    1
                }
            }
        }
        Err(error) if error.starts_with("unknown instance:") => {
            #[cfg(target_os = "macos")]
            if retirement.is_some() {
                eprintln!("instance {name}: managed runtime marker disappeared; cleanup refused");
                return 1;
            }
            // The standalone helper may have completed cleanup. The process
            // identity was checked before signaling and death is now confirmed.
            finish_confirmed_dead_inner(
                name,
                dir,
                instance,
                flush,
                retain_reservation,
                paths,
                &lock,
                #[cfg(target_os = "macos")]
                retirement,
            )
        }
        _ => {
            eprintln!("instance identity changed for {name}; cleanup refused");
            1
        }
    }
}
#[cfg(target_os = "macos")]
fn flush_standalone_vz(instance: &Instance, generation: Option<&str>) -> Result<(), String> {
    use micro_rpc::ByteStreamDialer as _;
    if generation.is_none() || generation != instance.generation.as_deref() {
        return Err("standalone VZ flush needs its exact generation".into());
    }
    let birth = instance
        .proc_start
        .ok_or("standalone VZ flush needs its helper birth token")?;
    let helper = vz_peer_identity::HelperIdentity::from_committed_snapshot(instance.pid, birth)
        .map_err(|error| error.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let mut stream = UnixSocketDialer::new(instance.socket_path.clone())
        .map_err(|error| error.to_string())?
        .dial(deadline)
        .map_err(|error| error.to_string())?;
    vz_peer_identity::PeerCheckpoint::flush_exact(&mut stream, helper, deadline)
        .map_err(|error| error.to_string())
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
        || generation.is_none_or(|value| !is_valid_generation(value))
        || attempt.is_none_or(|value| !is_valid_attempt_id(value))
        || owner.is_none_or(|value| value.trim().is_empty())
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

#[cfg(any(target_os = "macos", all(unix, test)))]
const fn managed_vz_command_gate(flush: bool) -> Result<(), &'static str> {
    if !flush {
        return Err("managed VZ stop requires authenticated guest quiescence; use --flush-guest");
    }
    Ok(())
}

#[cfg(all(unix, test))]
#[test]
fn managed_vz_stop_does_not_fall_back_without_quiescence() {
    let (yes, no) = (std::hint::black_box(true), std::hint::black_box(false));
    assert!(managed_vz_command_gate(no).is_err());
    assert!(managed_vz_command_gate(yes).is_ok());
}

// The paired Swift RequestedVZStopProof gives the provider callback five
// seconds. Allow bounded additional time for the helper and parent to
// publish the terminal proof and record independent process death.
#[cfg(unix)]
const MANAGED_VZ_STOP_WAIT: Duration = Duration::from_secs(7);

#[cfg(unix)]
fn request_unix_stop(
    pid: i32,
    managed_graceful: bool,
    mut send: impl FnMut(i32, i32) -> i32,
) -> std::io::Result<()> {
    if managed_graceful {
        // Exactly the verified helper; do not signal its process group.
        if send(pid, libc::SIGTERM) != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
            // Death still requires independent proof and a matching receipt.
        }
    } else {
        let _ = send(-pid, libc::SIGTERM);
        let _ = send(pid, libc::SIGTERM);
    }
    Ok(())
}

#[cfg(unix)]
fn wait_for_managed_vz_death(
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
    // Admission ([`read_instance`]) bounds every pid to 2..=i32::MAX, so
    // the widening cast never loses the sign.
    #[allow(clippy::cast_sign_loss)]
    match process_start_token(pid as u32) {
        None => Err(StopIdentityError::Unavailable { name }),
        Some(actual) if actual != expected => Err(StopIdentityError::Changed),
        Some(_) => Ok(true),
    }
}
/// The Firecracker provider stop decision goes through the provider
/// planning path (`firecracker::stop_provider`, wrapping
/// `lifecycle::plan_stop`): a live, verified VMM becomes exactly one
/// `RequestShutdown` decision, and any other verdict refuses before a
/// signal is sent.
#[cfg(target_os = "linux")]
fn plan_provider_stop(instance: &Instance, generation: Option<&str>) -> Result<(), String> {
    let binding = StopBinding {
        owner: instance.owner_run_id.as_deref(),
        generation,
        disk_id: instance.disk_id.as_deref(),
        attempt_id: instance.attempt_id.as_deref().unwrap_or_default(),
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
) -> Result<(), &'static str> {
    if instance.proc_start.is_none() {
        return Err("record has no process start token; identity cannot be re-derived");
    }
    let attempt = instance
        .attempt_id
        .as_deref()
        .ok_or("record has no attempt binding")?;
    // The jail directory name is the spawn's resolved binary file name; the
    // configured path carries the same name (a PATH hit keeps its base
    // name), so terminal evidence survives an uninstalled binary only when
    // the configuration still names it.
    let exec = firecracker::exec_file_name(&firecracker_configured_bin(paths))
        .map_err(|_| "configured firecracker binary has no jail directory name")?;
    let socket = firecracker::api_socket_path(&paths.state_dir, &exec, &jail_short_id(attempt))
        .map_err(|_| "attempt binding is invalid")?;
    // Admission ([`read_instance`]) bounds every pid to 2..=i32::MAX, so
    // the narrowing cast never wraps the recorded provider pid.
    #[allow(clippy::cast_possible_wrap)]
    let pid_gone = process_confirmed_dead(instance.pid as i32);
    firecracker::terminal_stop_evidence(pid_gone, firecracker::probe_api_socket(&socket))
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

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
#[cfg(unix)]
fn finish_confirmed_dead(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    flush: bool,
    retain_reservation: bool,
    paths: &ResolvedPaths,
    held: &std::fs::File,
) -> u8 {
    finish_confirmed_dead_inner(
        name,
        dir,
        instance,
        flush,
        retain_reservation,
        paths,
        held,
        #[cfg(target_os = "macos")]
        None,
    )
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::print_stderr
)]
#[cfg(unix)]
fn finish_confirmed_dead_inner(
    name: &str,
    dir: &std::path::Path,
    instance: &Instance,
    flush: bool,
    retain_reservation: bool,
    paths: &ResolvedPaths,
    held: &std::fs::File,
    #[cfg(target_os = "macos")] retirement: Option<vz_stop_transaction::CompletedStop<'_>>,
) -> u8 {
    // Positive terminal evidence is provider-specific and must be positive:
    // a Firecracker record requires the recorded VMM (pid + start token)
    // provably gone AND the per-attempt API socket provably silent; a VZ
    // record requires the helper checkpoint corroborating the same spawn.
    #[cfg(target_os = "linux")]
    if let Err(reason) = firecracker_terminal_evidence(instance, paths) {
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
    // The exact checked transaction still holds the authenticated ctl
    // directory. A failed or uncertain removal keeps its durable intent
    // and runtime marker; do not publish a successful Stop receipt.
    #[cfg(target_os = "macos")]
    let retirement = match retirement
        .map(|proof| proof.finish_control_scope(dir))
        .transpose()
    {
        Ok(evidence) => evidence,
        Err(error) => {
            eprintln!(
                "instance {name}: stop-control cleanup unconfirmed: {error}; preserving marker"
            );
            return 1;
        }
    };
    // A failed payload or namespace sync must not advance runner cleanup.
    #[cfg(target_os = "macos")]
    let publication = write_stop_receipt_inner(
        name,
        instance,
        flush,
        paths,
        Some(held),
        retirement.as_ref(),
    );
    #[cfg(not(target_os = "macos"))]
    let publication = write_stop_receipt(name, instance, flush, paths, Some(held));
    if let Err(error) = publication {
        eprintln!("instance {name}: stop checkpoint not committed: {error}; no runner cleanup");
        return 1;
    }
    let receipt = instance.attempt_id.as_deref().map_or_else(
        || {
            evidence_path(&paths.state_dir, "receipts", name, None)
                .and_then(|path| evidence_bytes(&path))
                .and_then(|bytes| bytes.map(|bytes| decode_receipt(&bytes)).transpose())
        },
        |attempt| read_exact_receipt(name, attempt, paths),
    );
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
        let ready = unsafe { libc::poll(std::ptr::from_mut(&mut pollfd), 1, poll_ms) };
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
        // The error branch above handles every negative read result, so n
        // is a non-negative byte count here.
        #[allow(clippy::cast_sign_loss)]
        Ok(n as usize)
    }
}

// CLI console contract: this function writes the pinned stderr protocol lines.
#[allow(clippy::print_stderr)]
fn stdin_exit(error: &std::io::Error) -> u8 {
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

const TYPED_EXEC_UNAVAILABLE: &str =
    "guest does not advertise EXEC_RESULT; no command was dispatched";

#[derive(Clone, Copy)]
enum ExecMode {
    Standalone,
    Bound,
    BoundResult,
}

impl ExecMode {
    const fn from_cli(bound: bool, result_frame: bool) -> Self {
        if result_frame {
            Self::BoundResult
        } else if bound {
            Self::Bound
        } else {
            Self::Standalone
        }
    }
}

fn exec_client<D: micro_rpc::ByteStreamDialer>(
    client: &SerialRpcClient<D>,
    argv: &[std::ffi::OsString],
    input: &[u8],
    timeout: Option<Duration>,
    mode: ExecMode,
) -> Result<micro_rpc::ExecOutcome, String> {
    let started = std::time::Instant::now();
    let budget = timeout.unwrap_or(Duration::from_secs(5));
    let probe_budget = timeout.map_or(budget, |remaining| remaining.min(Duration::from_secs(5)));
    let negotiation = client
        .negotiate(probe_budget)
        .map_err(|error| format!("connect to agent negotiation failed: {error:?}"))?;
    let typed_peer = matches!(
        negotiation,
        micro_rpc::NegotiationOutcome::V2 { features }
            if features & (micro_rpc::OP_FEATURE_EXEC2 | micro_rpc::OP_FEATURE_EXEC_RESULT)
                == (micro_rpc::OP_FEATURE_EXEC2 | micro_rpc::OP_FEATURE_EXEC_RESULT)
    );
    if matches!(mode, ExecMode::BoundResult) && !typed_peer {
        return Err(TYPED_EXEC_UNAVAILABLE.into());
    }
    let remaining = budget.saturating_sub(started.elapsed());
    if matches!(negotiation, micro_rpc::NegotiationOutcome::V2 { features } if features & micro_rpc::OP_FEATURE_EXEC2 != 0)
    {
        let deadline = SystemTime::now()
            .checked_add(remaining)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        // EXEC2 carries a Unix epoch deadline. Host/guest clock skew can
        // shorten or extend the guest's effective runtime by that skew.
        if typed_peer {
            client.exec_result(argv, Some(input), deadline, remaining)
        } else {
            client.exec2_with_budget(argv, Some(input), deadline, remaining)
        }
        .map_err(|error| error.to_string())
    } else if !matches!(mode, ExecMode::Standalone)
        || matches!(negotiation, micro_rpc::NegotiationOutcome::V2 { .. })
    {
        Err("agent does not advertise EXEC2; refusing v2 exec".into())
    } else {
        let limits = ExecLimits {
            timeout: remaining,
            max_stdin_bytes: micro_rpc::MAX_FRAME_BYTES,
            max_stdout_bytes: micro_rpc::MAX_FRAME_BYTES,
            max_stderr_bytes: micro_rpc::MAX_FRAME_BYTES,
        };
        client
            .exec(argv, Some(input), &limits)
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

// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r18-p1b inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::print_stderr)]
#[cfg(target_os = "linux")]
fn exec(
    name: &str,
    owner: Option<&str>,
    attempt: Option<&str>,
    timeout_ms: u64,
    argv: &[std::ffi::OsString],
    paths: &ResolvedPaths,
    result_frame: bool,
) -> u8 {
    let (input, timeout) = match exec_input(timeout_ms) {
        Ok(result) => result,
        Err(error) => return stdin_exit(&error),
    };
    match firecracker_guest::with_client(name, owner, attempt, paths, |client| {
        exec_client(
            client,
            argv,
            &input,
            timeout,
            ExecMode::from_cli(true, result_frame),
        )
    }) {
        Ok(out) => write_exec_result(&out, result_frame),
        Err(error) => {
            eprintln!("exec: {error}");
            if error == TYPED_EXEC_UNAVAILABLE {
                131
            } else if exec_timeout_error(&error) {
                128
            } else {
                126
            }
        }
    }
}
// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
#[cfg(not(target_os = "linux"))]
fn exec(
    name: &str,
    owner: Option<&str>,
    attempt: Option<&str>,
    timeout_ms: u64,
    argv: &[std::ffi::OsString],
    paths: &ResolvedPaths,
    result_frame: bool,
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
        Err(error) => return stdin_exit(&error),
    };
    let _guard = match begin_bound_guest_operation(name, &instance, owner, attempt, paths) {
        Ok(guard) => guard,
        Err(reason) => {
            eprintln!("exec: {reason} for instance {name}; exec refused");
            return 126;
        }
    };
    match exec_client(
        &client,
        argv,
        &input,
        timeout,
        ExecMode::from_cli(owner.is_some(), result_frame),
    ) {
        Ok(out) => write_exec_result(&out, result_frame),
        Err(e) => {
            let message = e;
            eprintln!("exec: {message}");
            if message == TYPED_EXEC_UNAVAILABLE {
                131
            } else if exec_timeout_error(&message) {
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

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
struct BoundGuestGuard {
    #[cfg(target_os = "macos")]
    _lifecycle: Option<purge_history::ExistingExclusiveLifecycleGuard>,
}

#[cfg(not(target_os = "linux"))]
fn begin_bound_guest_operation(
    name: &str,
    instance: &Instance,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> Result<BoundGuestGuard, String> {
    #[cfg(target_os = "macos")]
    if instance.spawn_claim_id.is_some() && instance.owner_run_id.is_some() && owner.is_none() {
        return Err("managed VZ guest operations require owner and attempt".into());
    }
    #[cfg(target_os = "macos")]
    let lifecycle = if owner.is_some() && instance.spawn_claim_id.is_some() {
        let guard = purge_history::ExistingExclusiveLifecycleGuard::acquire(&paths.state_dir, name)
            .map_err(|error| format!("cannot hold existing lifecycle lock: {error}"))?;
        purge_history::require_no_pending_purge(&paths.state_dir, name, false)
            .map_err(|error| format!("guest operation blocked by lifecycle state: {error}"))?;
        vz_stop_transaction::require_no_intent(name, instance, paths)?;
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
fn write_exec_result(outcome: &micro_rpc::ExecOutcome, result_frame: bool) -> u8 {
    let mut stdout = std::io::stdout();
    if result_frame {
        let mut output = stdout.lock();
        let status = exec_result_frame::write(outcome, &mut output).and_then(|()| output.flush());
        return if status.is_ok() { 0 } else { 126 };
    }
    let written = stdout
        .write_all(&outcome.stdout)
        .and_then(|()| std::io::stderr().write_all(&outcome.stderr));
    // Standalone shell compatibility only; project callers use the frame
    // to get the full guest result independently of the management code.
    if written.is_ok() {
        outcome.exit_code.min(125)
    } else {
        126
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
    const fn new() -> Self {
        Self {
            h: [
                0x6a09_e667u32,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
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
        let mut hex = String::with_capacity(self.h.len() * 8);
        for word in self.h {
            use std::fmt::Write as _;
            // fmt::Write for `String` is infallible.
            let _ = write!(hex, "{word:08x}");
        }
        hex
    }
}

// The working variables a..h follow the SHA-256 specification's own
// single-letter naming (FIPS 180-4 section 6.2.2).
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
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
#[cfg(all(unix, test))]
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

/// Whether the provider manifest's LAST jail entry names the jail the
/// stop receipt's attempt id derives: `<exec file name>/<jail_short_id(attempt id)>`,
/// with the id hashed exactly as recorded (bytes, no case folding). Pure
/// and table-tested; purge refuses to remove anything when this does not
/// hold, so a corrupted-but-parseable provider.json cannot aim the purge
/// (the SIGKILL sweep and the recursive removals) at another instance's
/// jail — that would require a 64-bit digest collision with the victim's
/// attempt id.
#[cfg(unix)]
fn manifest_matches_attempt(entries: &[String], exec_file_name: &str, attempt_id: &str) -> bool {
    let expected = format!("{exec_file_name}/{}", jail_short_id(attempt_id));
    entries.last().is_some_and(|last| *last == expected)
}

#[cfg(test)]
mod tests {
    // Test-only module: fail-fast unwrap/panic keeps a broken fixture
    // loud. Scoped test allowance sanctioned by the r11-s3 brief.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    /// A minimal Linux host may have no id binary. Refuse child execs in
    /// this disposable test thread so the owner check cannot shell out,
    /// even on a developer machine where /usr/bin/id exists.
    #[cfg(target_os = "linux")]
    #[test]
    fn private_state_root_checks_native_identity_without_exec() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vmicro-uid-{}-{unique}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let checked_root = root.clone();
        let checked = std::thread::spawn(move || {
            deny_exec_in_test_thread();
            assert!(super::validate_state_root(&checked_root, false).is_ok());
            std::fs::set_permissions(&checked_root, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert!(
                super::validate_state_root(&checked_root, false)
                    .unwrap_err()
                    .contains("private mode 0700")
            );
        })
        .join();
        std::fs::remove_dir(&root).unwrap();
        checked.unwrap();
    }

    #[cfg(target_os = "linux")]
    fn deny_exec_in_test_thread() {
        // seccomp_data.nr is the first u32 in the kernel seccomp data ABI.
        let load_nr = u16::try_from(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS).unwrap();
        let jump_eq = u16::try_from(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K).unwrap();
        let return_code = u16::try_from(libc::BPF_RET | libc::BPF_K).unwrap();
        let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut filter = [
            instruction(load_nr, 0, 0, 0),
            instruction(jump_eq, 1, 0, u32::try_from(libc::SYS_execve).unwrap()),
            instruction(jump_eq, 0, 1, u32::try_from(libc::SYS_execveat).unwrap()),
            instruction(
                return_code,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).unwrap(),
            ),
            instruction(return_code, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: u16::try_from(filter.len()).unwrap(),
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: fixed integer prctl operands, then a live valid BPF program
        // copied by the kernel. The irreversible filter affects only this
        // disposable test thread and its children, never the test process.
        assert_eq!(
            unsafe {
                libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
                    &raw const program,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            },
            0
        );
        assert_eq!(
            std::process::Command::new("/proc/self/exe")
                .arg("--help")
                .status()
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM),
        );
    }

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
        let deadline = start + crate::MANAGED_VZ_STOP_WAIT;
        assert!(!crate::wait_for_managed_vz_death(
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
        assert!(crate::wait_for_managed_vz_death(
            start + crate::MANAGED_VZ_STOP_WAIT,
            || now.get() >= provider_finishes,
            || now.get(),
            |pause| now.set(now.get() + pause)
        ));
        assert!(now.get() >= provider_finishes);
    }

    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
        let record = instance(value.clone());
        assert_eq!(
            crate::managed_vz_stop_policy(&record, Some(generation), Some(attempt), Some(owner)),
            Ok(true)
        );
        assert!(
            crate::managed_vz_stop_policy(&record, Some(generation), None, Some(owner)).is_err()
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
        Config, ForwardSpec, HELPER_PROBE_ATTEMPTS, HELPER_PROBE_DEADLINE,
        HELPER_PROBE_RETRY_BACKOFF, Instance, ResolvedPaths, Sha256State, SpawnInput,
        forwarded_cmdline, helper_capability_fields, hyperv_powershell, jail_short_id,
        resolve_spawn_spec, sha256_hex, stopped_state_for_record, validate_forwards, version_line,
        write_stop_receipt,
    };
    #[cfg(unix)]
    use super::{
        helper_probe_refusal_diagnostic, helper_probe_unavailable, manifest_matches_attempt,
        mint_attempt_id, probe_helper_capabilities_bounded,
    };

    /// A gone pid is a confirmed stop only for records whose identity can
    /// be re-derived: pre-D1 Firecracker records (jailer launcher pid, no
    /// start token) are `process_unknown`, never stopped.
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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

    /// D5: flush admission is identical for both providers — lock, record
    /// identity, live process identity, and the caller binding. The dialer
    /// selection beyond this gate is transport-specific.
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
        let record = |claim: Option<&str>| Instance {
            pid,
            socket_path: state.join("demo").join("relay.sock"),
            image: "image".into(),
            created_unix: 1,
            generation: Some("aaaa1111bbbb".into()),
            attempt_id: Some("0123456789abcdef0123456789abcdef".into()),
            disk_id: None,
            spawn_claim_id: claim.map(str::to_owned),
            service_id: None,
            hyperv_vmid: None,
            owner_run_id: Some("run-1".into()),
            proc_start: Some(token),
            transport: Some(Transport::Unix),
            vsock_cid: None,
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
            false,
            true,
            &paths,
            &held,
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
                    false,
                    true,
                    &paths,
                    &held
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
            false,
            true,
            &paths,
            &held,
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
        assert_eq!(decode(&input).unwrap().forwards, Vec::new());
        input["forwards"] = serde_json::json!([]);
        assert_eq!(decode(&input).unwrap().forwards, Vec::new());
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
        write_stop_receipt("demo", &instance, true, &paths, held.as_ref()).unwrap();
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(state.join("receipts/demo/0123456789abcdef0123456789abcdef.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["name"], "demo");
        assert_eq!(value["generation"], "aaaa1111bbbb");
        assert_eq!(value["owner_run_id"], "run-1");
        assert_eq!(value["flush"], "confirmed");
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
        let version = version_line().unwrap();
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

    #[cfg(target_os = "linux")]
    #[test]
    fn firecracker_host_witness_unavailable_refuses_every_runtime_capability() {
        let host = super::linux_capabilities(Err("missing exact tool or kernel witness".into()));
        assert_eq!(host["firecracker_host"]["status"], "unavailable");
        assert_eq!(host["delegated_spawn"], false);
        assert_eq!(host["project_flush"], false);
        assert_eq!(host["managed_firecracker_lifecycle_v2"], false);
        assert_eq!(
            host["managed_firecracker_lifecycle_implementation_v2"],
            true
        );
        assert_eq!(host["helpers"], helper_probe_unavailable());
    }

    #[test]
    fn helper_capabilities_forward_only_true_fields_after_ownership_handshake() {
        let payload = serde_json::json!({
            "schema_version": 1, "owner_generation": true,
            "process_identity": true, "disk_id": false, "intent": true
        });
        assert_eq!(
            helper_capability_fields(&payload),
            serde_json::json!({
                "process_identity": true, "disk_id": false, "intent": true
            })
        );
        let legacy = serde_json::json!({ "schema_version": 1, "owner_generation": true });
        assert_eq!(
            helper_capability_fields(&legacy),
            serde_json::json!({
                "process_identity": false, "disk_id": false, "intent": false
            })
        );
        let wrong_handshake = serde_json::json!({
            "schema_version": 2, "owner_generation": false,
            "process_identity": true, "disk_id": true, "intent": true
        });
        assert_eq!(
            helper_capability_fields(&wrong_handshake),
            serde_json::json!({
                "process_identity": false, "disk_id": false, "intent": false
            })
        );
    }

    /// A throwaway fake `capabilities` helper: the probe execs the file and
    /// reads its stdout, so a POSIX shell script is enough to inject the
    /// timing. Each test gets its own directory keyed by the test name.
    #[cfg(unix)]
    fn fake_probe_helper(test_name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("vmicro-probe-{}-{test_name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("helper.sh");
        std::fs::write(&helper, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        helper
    }

    /// The production warm-up/retry budget stays bounded and small: three
    /// attempts at the 2 s deadline with two 200 ms backoffs, a 6.4 s worst
    /// case — never an unbounded retry loop.
    #[test]
    fn probe_warmup_budget_stays_bounded() {
        assert_eq!(HELPER_PROBE_ATTEMPTS, 3);
        assert_eq!(HELPER_PROBE_DEADLINE, std::time::Duration::from_secs(2));
        assert_eq!(
            HELPER_PROBE_RETRY_BACKOFF,
            std::time::Duration::from_millis(200)
        );
        let worst_case = HELPER_PROBE_DEADLINE * HELPER_PROBE_ATTEMPTS
            + HELPER_PROBE_RETRY_BACKOFF * (HELPER_PROBE_ATTEMPTS - 1);
        assert_eq!(worst_case, std::time::Duration::from_millis(6400));
    }

    /// Branch (a) of the r22-macos finding: the first-exec probe misses the
    /// deadline (the fresh-install warm-up case) and a retry then succeeds —
    /// the capability is accepted, never refused. The fake helper marks its
    /// own cold run beside its script; the retry count stays at least 2 (one
    /// missed deadline) and the budget is never exhausted even when a loaded
    /// host slows the warm exec once more.
    #[cfg(unix)]
    #[test]
    fn probe_timeout_once_then_succeed_is_accepted() {
        let helper = fake_probe_helper(
            "timeout-once",
            "c=\"$(dirname \"$0\")/warmup.count\"\nif [ -f \"$c\" ]; then\n  printf '%s\\n' '{\"schema_version\":1,\"owner_generation\":true,\"process_identity\":true,\"disk_id\":true,\"intent\":true}'\nelse\n  : > \"$c\"\n  exec sleep 30\nfi",
        );
        let outcome = probe_helper_capabilities_bounded(
            &helper,
            3,
            std::time::Duration::from_millis(250),
            std::time::Duration::from_millis(20),
        );
        assert_eq!(
            outcome.capabilities,
            serde_json::json!({
                "process_identity": true, "disk_id": true, "intent": true
            })
        );
        assert!(
            outcome.attempts >= 2,
            "a deadline miss must precede acceptance"
        );
        assert!(!outcome.exhausted_deadlines);
        let _ = std::fs::remove_dir_all(helper.parent().unwrap());
    }

    /// Branch (b): every attempt misses the deadline, so the probe returns
    /// the same typed all-false refusal as before, exhausted after the full
    /// attempt budget, and the refusal diagnostic names the attempt count.
    #[cfg(unix)]
    #[test]
    fn probe_always_timeout_refuses_with_attempt_count() {
        let helper = fake_probe_helper("always-timeout", "exec sleep 30");
        let outcome = probe_helper_capabilities_bounded(
            &helper,
            HELPER_PROBE_ATTEMPTS,
            std::time::Duration::from_millis(80),
            std::time::Duration::from_millis(20),
        );
        assert_eq!(outcome.capabilities, helper_probe_unavailable());
        assert_eq!(outcome.attempts, HELPER_PROBE_ATTEMPTS);
        assert!(outcome.exhausted_deadlines);
        let diagnostic = helper_probe_refusal_diagnostic(outcome.attempts);
        assert!(
            diagnostic.contains("timed out after 3 attempt(s)"),
            "diagnostic must name the attempt count: {diagnostic}"
        );
        let _ = std::fs::remove_dir_all(helper.parent().unwrap());
    }

    /// A definitive negative is final: the helper ran and failed the
    /// signature/capability check, so the refusal happens on attempt 1 and
    /// no retry can turn it into an acceptance. The production deadline is
    /// used because an instantly-exiting helper answers within it; the
    /// assertion pins the no-retry semantics, not fixture timing.
    #[cfg(unix)]
    #[test]
    fn probe_definitive_negative_is_never_retried() {
        let helper = fake_probe_helper("definitive-negative", "exit 3");
        let outcome = probe_helper_capabilities_bounded(
            &helper,
            HELPER_PROBE_ATTEMPTS,
            HELPER_PROBE_DEADLINE,
            HELPER_PROBE_RETRY_BACKOFF,
        );
        assert_eq!(outcome.capabilities, helper_probe_unavailable());
        assert_eq!(outcome.attempts, 1);
        assert!(!outcome.exhausted_deadlines);
        let _ = std::fs::remove_dir_all(helper.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn probe_deadline_includes_eof_after_direct_child_exits() {
        let helper = fake_probe_helper("late-eof", "(sleep 1) & exit 0");
        let started = std::time::Instant::now();
        let outcome = probe_helper_capabilities_bounded(
            &helper,
            1,
            std::time::Duration::from_millis(80),
            std::time::Duration::ZERO,
        );
        assert!(outcome.exhausted_deadlines);
        assert_eq!(outcome.capabilities, helper_probe_unavailable());
        assert!(started.elapsed() < std::time::Duration::from_millis(800));
        std::fs::remove_dir_all(helper.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn probe_output_larger_than_cap_is_not_parsed_or_retried() {
        let helper = fake_probe_helper("oversized", "head -c 65536 /dev/zero");
        let outcome = probe_helper_capabilities_bounded(
            &helper,
            3,
            HELPER_PROBE_DEADLINE,
            std::time::Duration::ZERO,
        );
        assert_eq!(outcome.attempts, 1);
        assert!(!outcome.exhausted_deadlines);
        assert_eq!(outcome.capabilities, helper_probe_unavailable());
        std::fs::remove_dir_all(helper.parent().unwrap()).unwrap();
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

    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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

    /// J6: the purge-time manifest binding — the LAST jail entry must be
    /// `<exec file name>/<jail_short_id(stop receipt attempt id)>`; a
    /// different attempt, an empty list, and a case-changed attempt id
    /// (the bytes are hashed exactly as recorded, never folded) all
    /// refuse. The digests in the recorded entries are the SAME
    /// independently pinned values the `jail_short_id` test uses
    /// (`printf '%s' <id> | shasum -a 256`), never derived from the code
    /// under test.
    #[test]
    #[cfg(unix)]
    fn manifest_matches_attempt_binds_the_last_entry_to_the_receipt() {
        let pinned_attempt = "b17eb00b5eedc0ffee00000000000001";
        let pinned_jail = "firecracker/f9fc6e81338a0497";
        // Match: the last entry names the receipt attempt's jail, alone
        // or after the older entries of a two-jail resume window.
        assert!(manifest_matches_attempt(
            &[pinned_jail.to_string()],
            "firecracker",
            pinned_attempt
        ));
        assert!(manifest_matches_attempt(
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
            supervisor_failure_message(what, &GuardDecision::Remove),
            "state directory: No space left on device; the started VMM was stopped and \
             its jail was removed; no instance record was kept"
        );
        assert_eq!(
            supervisor_failure_message(
                what,
                &GuardDecision::Keep {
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
                &GuardDecision::Keep {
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
                &GuardDecision::Keep {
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

    /// F1: the real path `mint_attempt_id` → `jail_short_id` →
    /// `firecracker_layout`. Every auto-minted id starts with 16 zero hex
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
        let first_layout =
            crate::firecracker::firecracker_layout(base, "firecracker", &jail_short_id(&first))
                .unwrap();
        let second_layout =
            crate::firecracker::firecracker_layout(base, "firecracker", &jail_short_id(&second))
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
            state_dir: state,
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
            state_dir: state,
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
    /// purge, in a retry-safe order: a forced `purge_instance_directory`
    /// failure leaves a state where a second purge succeeds and nothing
    /// is removed twice; a VZ-style directory without provider.json
    /// purges exactly as before.
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[cfg(unix)]
    #[test]
    fn purge_removes_provider_artifacts_first_and_stays_retry_safe() {
        // A short literal root: the unix socket below must fit into a
        // sockaddr_un, and macOS default temp directories exceed it.
        let root = std::path::PathBuf::from(format!("/tmp/vmicro-purge-fc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let instance_dir = state.join("demo");
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(instance_dir.join("instance.json"), br#"{"pid":1}"#).unwrap();
        std::fs::write(instance_dir.join("disk.json"), br#"{"disk_id":"d"}"#).unwrap();
        std::fs::write(
            instance_dir.join("provider.json"),
            br#"{"provider":"firecracker","jails":["firecracker/0123456789abcdef"],"workspace":"workspace-demo-ab12cd34ef56.ext4"}"#,
        )
        .unwrap();
        let workspace = state.join("workspace-demo-ab12cd34ef56.ext4");
        std::fs::write(&workspace, b"disk").unwrap();
        let jail = state.join("firecracker").join("0123456789abcdef");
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
        // refuses on the planted foreign file. (No receipt attempt id:
        // the J6 manifest binding does not apply.)
        super::remove_provider_artifacts(&state, "demo", None).unwrap();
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
        super::remove_provider_artifacts(&state, "demo", None).unwrap();
        assert!(!jail.exists());
        assert!(!workspace.exists());
        assert!(
            instance_dir.join("provider.json").exists(),
            "still intact for the directory purge"
        );
        std::fs::remove_file(instance_dir.join("stale.lock")).unwrap();
        super::purge_instance_directory(&instance_dir).unwrap();
        assert!(!instance_dir.exists());

        // G5: a manifest naming TWO jails (a resume between its pre-jailer
        // write and its verified rewrite) makes the purge look at every
        // listed jail: all of them are removed and the workspace goes.
        // (The refusal while a listed jail still holds a live VMM is the
        // Linux /proc refusal — first live execution is the lab's.)
        let two_dir = state.join("twodemo");
        std::fs::create_dir_all(&two_dir).unwrap();
        std::fs::write(two_dir.join("disk.json"), br#"{"disk_id":"t"}"#).unwrap();
        std::fs::write(
            two_dir.join("provider.json"),
            br#"{"provider":"firecracker","jails":["firecracker/aaaaaaaaaaaaaaaa","firecracker/bbbbbbbbbbbbbbbb"],"workspace":"workspace-twodemo-ab12cd34ef56.ext4"}"#,
        )
        .unwrap();
        let first_jail = state.join("firecracker").join("aaaaaaaaaaaaaaaa");
        let second_jail = state.join("firecracker").join("bbbbbbbbbbbbbbbb");
        std::fs::create_dir_all(first_jail.join("root/run")).unwrap();
        std::fs::create_dir_all(second_jail.join("root/run")).unwrap();
        let two_workspace = state.join("workspace-twodemo-ab12cd34ef56.ext4");
        std::fs::write(&two_workspace, b"disk").unwrap();
        super::remove_provider_artifacts(&state, "twodemo", None).unwrap();
        assert!(!first_jail.exists(), "every listed jail goes");
        assert!(!second_jail.exists(), "every listed jail goes");
        assert!(!two_workspace.exists());

        // A VZ-style instance (no provider.json) purges as before.
        let vz_dir = state.join("vzdemo");
        std::fs::create_dir_all(&vz_dir).unwrap();
        std::fs::write(vz_dir.join("instance.json"), br#"{"pid":2}"#).unwrap();
        std::fs::write(vz_dir.join("disk.json"), br#"{"disk_id":"v"}"#).unwrap();
        super::remove_provider_artifacts(&state, "vzdemo", None).unwrap();
        super::purge_instance_directory(&vz_dir).unwrap();
        assert!(!vz_dir.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    /// J6: at purge, when the stop receipt carries an attempt id, the
    /// manifest's LAST jail entry must name that attempt's jail —
    /// otherwise the purge refuses with a typed error and removes
    /// NOTHING (the jail, the workspace and the manifest all stay), and
    /// a manifest that does match removes exactly its own jail.
    #[cfg(unix)]
    #[test]
    fn purge_refuses_a_manifest_that_does_not_match_the_stop_receipt() {
        let root =
            std::path::PathBuf::from(format!("/tmp/vmicro-purge-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state = root.join("state");
        let instance_dir = state.join("demo");
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(instance_dir.join("disk.json"), br#"{"disk_id":"d"}"#).unwrap();
        // The manifest names a jail the receipt attempt does NOT derive.
        std::fs::write(
            instance_dir.join("provider.json"),
            br#"{"provider":"firecracker","jails":["firecracker/0123456789abcdef"],"workspace":"workspace-demo-ab12cd34ef56.ext4"}"#,
        )
        .unwrap();
        let workspace = state.join("workspace-demo-ab12cd34ef56.ext4");
        std::fs::write(&workspace, b"disk").unwrap();
        let foreign_jail = state.join("firecracker").join("0123456789abcdef");
        std::fs::create_dir_all(foreign_jail.join("root/run")).unwrap();
        // The receipt attempt b17eb00b5eedc0ffee00000000000001 derives
        // firecracker/f9fc6e81338a0497 (digest pinned with shasum -a 256).
        let error = super::remove_provider_artifacts(
            &state,
            "demo",
            Some("b17eb00b5eedc0ffee00000000000001"),
        )
        .unwrap_err();
        assert_eq!(
            error, "provider manifest does not match the stop receipt",
            "the mismatch refuses"
        );
        assert!(foreign_jail.exists(), "nothing was removed");
        assert!(workspace.exists(), "nothing was removed");
        assert!(
            instance_dir.join("provider.json").exists(),
            "nothing was removed"
        );
        // The receipt carrying no attempt id leaves the manifest unbound.
        super::remove_provider_artifacts(&state, "demo", None).unwrap();
        assert!(!foreign_jail.exists());
        assert!(!workspace.exists());
        // A manifest that DOES match the receipt attempt purges normally.
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(
            instance_dir.join("provider.json"),
            br#"{"provider":"firecracker","jails":["firecracker/f9fc6e81338a0497"],"workspace":"workspace-demo-ab12cd34ef56.ext4"}"#,
        )
        .unwrap();
        std::fs::write(&workspace, b"disk").unwrap();
        let own_jail = state.join("firecracker").join("f9fc6e81338a0497");
        std::fs::create_dir_all(own_jail.join("root/run")).unwrap();
        super::remove_provider_artifacts(&state, "demo", Some("b17eb00b5eedc0ffee00000000000001"))
            .unwrap();
        assert!(!own_jail.exists(), "the matching jail is removed");
        assert!(!workspace.exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
