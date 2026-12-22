//! Linux Firecracker provider and its host-side vsock UDS adapter.
//!
//! ## Privilege model (Linux)
//!
//! Every spawn runs the VMM inside a jailer chroot; there is no unjailed
//! path. Before any effect a spawn decides the caller's privilege
//! ([`jail_privilege_decision`]): root passes; anyone else needs ALL of
//! `CAP_SYS_CHROOT`, `CAP_SETUID`, `CAP_SETGID`, and `CAP_KILL`, plus
//! `CAP_CHOWN` when the configured `fc_uid` differs from the caller. The
//! capability path follows from what the jailer and the provider do —
//! `chroot(2)`, the uid/gid drop, and stopping a failed VMM that may run
//! as another uid; only the root path has been exercised live. The jailer
//! creates the jail's `dev/kvm` device node itself (it exits before
//! daemonizing when the node already exists), so the provider never
//! creates it and only verifies it — once the API socket proves the
//! jailer has finished, `<jail_root>/dev/kvm` must be a character device
//! the VMM identity can read and write by mode bits
//! ([`jail_kvm_verdict`]). An unprivileged caller without these
//! capabilities is refused with a typed error before any effect — never a
//! silent fallback — and an unreadable capability mask counts as no
//! capability. `mkfs.ext4` and `/usr/bin/id` must be installed, and the
//! VMM identity (`fc_uid`/`fc_gid`, default 1000) needs read and write
//! access to KVM through the jail's device node.
//!
//! The jailer daemonizes without a `--stdio-path`: no released jailer
//! accepts that argument (jailer v1.19.0, the newest release, exits on
//! it), so the daemonize sends the VMM's own stdio to `/dev/null` and
//! the guest console is NOT captured. Only the jailer's own preflight
//! stderr survives, as `jailer.log` in the attempt directory.

// The private provider also holds planning helpers and fixture models that
// are not referenced by the native binary yet. Keep their existing lint scope.
#![allow(dead_code)]

use crate::firecracker_artifacts::{
    FirecrackerLayout, ProviderArtifacts, firecracker_layout, parse_jail_entry,
    valid_exec_file_name,
};
use crate::guest_boot::guest_boot_args;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Child;

#[cfg(unix)]
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The jail-relative kernel path the VMM is configured with. The jailer
/// chroots to the attempt's `root` directory, so the path is resolved
/// inside the jail, and the staged hard link carries the same name.
pub const JAIL_KERNEL_PATH: &str = "./vmlinux";
/// The jail-relative read-only rootfs path (see [`JAIL_KERNEL_PATH`]).
pub const JAIL_ROOTFS_PATH: &str = "./rootfs.ext4";
/// The jail-relative writable workspace path (see [`JAIL_KERNEL_PATH`]).
pub const JAIL_WORKSPACE_PATH: &str = "./workspace.img";
/// The API socket path the jailer passes to the VMM (`--api-sock` after
/// `--`), inside the chroot; the host-side path is `<jail_root>/run/api.sock`.
pub const JAIL_API_SOCK: &str = "/run/api.sock";
/// The `uds_path` of `PUT /vsock` (the host→guest endpoint), inside the
/// chroot; the host-side path is `<jail_root>/run/vsock.sock`.
pub const JAIL_VSOCK_UDS: &str = "/run/vsock.sock";

#[cfg(unix)]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ApiResponse {
    pub status: u16,
    pub fault_message: Option<String>,
    pub body: serde_json::Value,
}

/// Parse upstream `--version` output or `/version` JSON without touching the host.
pub fn parse_version_output(output: &str) -> Option<String> {
    let trimmed = output.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return value
            .get("firecracker_version")
            .or_else(|| value.get("version"))?
            .as_str()
            .map(str::to_owned);
    }
    trimmed
        .split_whitespace()
        .find(|word| {
            let b = word.as_bytes();
            b.first().is_some_and(u8::is_ascii_digit)
                || (b.first() == Some(&b'v') && b.get(1).is_some_and(u8::is_ascii_digit))
        })
        .map(|word| word.trim_start_matches('v').to_owned())
}

/// The kvm fact behind the `disk_id` capability: the host's `/dev/kvm`
/// must be a CHARACTER DEVICE (never a regular file — the live run proved
/// a regular-file stand-in still answers the open) AND the real open for
/// read and write must succeed — the same probe the spawn path's
/// `kvm_available` uses. Pure and table-tested.
pub fn kvm_accessible_from_probe(
    is_character_device: bool,
    read_write_open_succeeded: bool,
) -> bool {
    is_character_device && read_write_open_succeeded
}

#[cfg(unix)]
enum ApiRequest<'a> {
    Get,
    Put(&'a serde_json::Value),
    Patch(&'a serde_json::Value),
}

#[cfg(unix)]
fn api_call(
    stream: &mut std::os::unix::net::UnixStream,
    path: &str,
    request: ApiRequest<'_>,
) -> Result<ApiResponse, String> {
    use std::io::{Read, Write};
    stream
        .set_read_timeout(Some(API_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(API_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let (method, json) = match request {
        ApiRequest::Get => ("GET", None),
        ApiRequest::Put(json) => ("PUT", Some(json)),
        ApiRequest::Patch(json) => ("PATCH", Some(json)),
    };
    let body = json
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut headers =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n");
    // Firecracker rejects GET requests that carry a body. Do not emit
    // entity headers for the bodyless GET, including Content-Length: 0.
    if let Some(body) = &body {
        headers.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    headers.push_str("\r\n");
    stream
        .write_all(headers.as_bytes())
        .and_then(|_| {
            body.as_deref()
                .map_or(Ok(()), |body| stream.write_all(body))
        })
        .map_err(|e| format!("firecracker-api-write-failed: {e}"))?;
    let mut headers = Vec::new();
    let mut byte = [0];
    while !headers.ends_with(b"\r\n\r\n") {
        stream
            .read_exact(&mut byte)
            .map_err(|e| format!("firecracker-api-read-failed: {e}"))?;
        headers.push(byte[0]);
        if headers.len() > 8192 {
            return Err("firecracker-api-invalid-response: headers too large".into());
        }
    }
    let text = std::str::from_utf8(&headers)
        .map_err(|_| "firecracker-api-invalid-response: header encoding")?;
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or("firecracker-api-invalid-response: status")?;
    let len = text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    if len > 65536 {
        return Err("firecracker-api-invalid-response: body too large".into());
    }
    let mut bytes = vec![0; len];
    stream
        .read_exact(&mut bytes)
        .map_err(|e| format!("firecracker-api-read-failed: {e}"))?;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
    let fault_message = json
        .as_ref()
        .and_then(|v| v.get("fault_message"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    if !(200..300).contains(&status) {
        return Err(format!(
            "firecracker-api-http-{status}: {}",
            fault_message.as_deref().unwrap_or("request rejected")
        ));
    }
    Ok(ApiResponse {
        status,
        fault_message,
        body: json.unwrap_or(serde_json::Value::Null),
    })
}

/// The jail directory name for an executable: the resolved binary's file
/// name (normally installed as `firecracker`). A path without a usable
/// final component is refused — it could never name the jailer's
/// `<chroot-base-dir>/<exec file name>/` directory.
pub fn exec_file_name(executable: &Path) -> Result<String, &'static str> {
    let name = executable.file_name().ok_or("invalid_firecracker_layout")?;
    valid_exec_file_name(name.to_str().ok_or("invalid_firecracker_layout")?).map(str::to_owned)
}

/// A jail directory is never reused: a spawn with an attempt id whose jail
/// directory already exists refuses before any staging effect.
#[cfg(unix)]
pub fn refuse_existing_jail(attempt_dir: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(attempt_dir).is_ok() {
        return Err(format!(
            "firecracker_jail_already_exists: {}",
            attempt_dir.display()
        ));
    }
    Ok(())
}

/// Write `<state>/<name>/provider.json` — the instance's self-describing
/// provider footprint naming EVERY jail that may hold a live VMM for the
/// instance. Always written AFTER the workspace exists and BEFORE the
/// jailer starts, so a parseable manifest always names a real workspace.
/// Every jail entry is validated with the same rule the parser applies,
/// so a manifest this function wrote always parses.
#[cfg(unix)]
pub fn write_provider_manifest(
    path: &Path,
    jails: &[String],
    workspace: &str,
) -> Result<(), String> {
    if jails.is_empty() {
        return Err("invalid provider.json: jails must be a non-empty list".into());
    }
    for jail in jails {
        parse_jail_entry(jail, Path::new("/"))?;
    }
    let payload = serde_json::json!({
        "provider": "firecracker",
        "jails": jails,
        "workspace": workspace,
    });
    let bytes = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Read stopped provider state without accepting a symlink, special file, or
/// oversized file as an empty history. The lifecycle owner controls the state root.
#[cfg(unix)]
pub(crate) fn read_resume_manifest(state: &Path, name: &str) -> Result<ProviderArtifacts, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    for directory in [state.to_path_buf(), state.join(name)] {
        if !std::fs::symlink_metadata(&directory)
            .is_ok_and(|metadata| metadata.file_type().is_dir())
        {
            return Err("resume provider state directory is absent or not a directory".into());
        }
    }
    let path = state.join(name).join("provider.json");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot open resume provider manifest: {error}"))?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err("resume provider manifest is not a regular file".into());
    }
    const MAX_BYTES: usize = 16 * 1024;
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read resume provider manifest: {error}"))?;
    if bytes.len() > MAX_BYTES {
        return Err("resume provider manifest exceeds its size limit".into());
    }
    ProviderArtifacts::parse(&bytes, state, name)
}

/// Keep the authenticated previous attempt first; a resume never signals or
/// removes a historical jail. A reused short id is not a new attempt.
fn resume_manifest_entries(
    previous: &ProviderArtifacts,
    exec: &str,
    jail_id: &str,
) -> Result<Vec<String>, String> {
    let this_jail = format!("{exec}/{jail_id}");
    if previous.jails.len() != 1 || previous.jails.contains(&this_jail) {
        return Err("resume requires one independently bound, distinct prior jail".into());
    }
    let mut entries = previous.jails.clone();
    entries.push(this_jail);
    Ok(entries)
}

/// Publish the retained history with one rename; never truncate the only
/// provider manifest in place. Its parent is a private, lifecycle-locked directory.
#[cfg(target_os = "linux")]
fn append_resume_manifest(
    spec: &SpawnSpec,
    state: &Path,
    exec: &str,
    workspace: &str,
) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let previous = spec
        .prior_footprint
        .as_ref()
        .ok_or("missing prior jail proof")?;
    if &read_resume_manifest(state, &spec.name)? != previous {
        return Err("prior jail manifest changed before publication".into());
    }
    let entries = resume_manifest_entries(previous, exec, &spec.jail_id)?;
    let bytes = serde_json::to_vec(&serde_json::json!({
        "provider": "firecracker", "jails": entries, "workspace": workspace
    }))
    .map_err(|e| e.to_string())?;
    let dir = state.join(&spec.name);
    let staging = dir.join(format!(".provider-{}.tmp", spec.jail_id));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .map_err(|e| format!("cannot stage provider manifest: {e}"))?;
    let publish = || -> Result<(), String> {
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| e.to_string())?;
        if &read_resume_manifest(state, &spec.name)? != previous {
            return Err("prior jail manifest changed while staging".into());
        }
        std::fs::rename(&staging, dir.join("provider.json")).map_err(|e| e.to_string())?;
        std::fs::File::open(dir)
            .and_then(|file| file.sync_all())
            .map_err(|e| e.to_string())
    };
    let result = publish();
    if result.is_err() {
        let _ = std::fs::remove_file(staging);
    }
    result
}

/// Every retained jail needs a complete, read-only preflight before purge.
#[cfg(target_os = "linux")]
pub fn refuse_jail_in_use(state: &Path, jails: &[PathBuf]) -> Result<(), String> {
    require_quiet_jails(state, jails, caller_euid(), classify_proc_roots)
}

#[cfg(any(target_os = "linux", test))]
fn checked_jail_directory(path: &Path) -> Result<Option<DirectoryId>, String> {
    use std::os::unix::fs::MetadataExt;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(DirectoryId {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })),
        Ok(_) => Err(format!(
            "purge path {} is not a real directory",
            path.display()
        )),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(format!(
            "cannot verify purge path {}: {error}",
            path.display()
        )),
    }
}

#[cfg(any(target_os = "linux", test))]
fn purge_jail_directories(state: &Path, jail: &Path) -> Result<Option<[DirectoryId; 4]>, String> {
    let exec = jail
        .parent()
        .filter(|exec| exec.parent() == Some(state))
        .ok_or("purge jail is outside the expected state layout")?;
    let root_id = checked_jail_directory(state)?.ok_or("purge state root is absent")?;
    let Some(exec_id) = checked_jail_directory(exec)? else {
        return Ok(None);
    };
    let Some(jail_id) = checked_jail_directory(jail)? else {
        return Ok(None);
    };
    let jail_root_id = checked_jail_directory(&jail.join("root"))?
        .ok_or("purge jail directory exists but its root is absent")?;
    Ok(Some([root_id, exec_id, jail_id, jail_root_id]))
}

/// Confirm that no observable process is rooted at any of the held jail
/// roots. A partial process table is not evidence of emptiness.
#[cfg(target_os = "linux")]
pub(crate) fn require_held_jails_quiet<'a>(
    roots: impl IntoIterator<Item = &'a std::fs::File>,
    scan: impl FnOnce(&std::collections::HashSet<(u64, u64)>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    if caller_euid() != 0 {
        return Err(std::io::Error::other(INVISIBLE_PROCESSES_REASON));
    }
    let mut targets = std::collections::HashSet::new();
    for root in roots {
        let metadata = root.metadata()?;
        if !metadata.is_dir() || !targets.insert((metadata.dev(), metadata.ino())) {
            return Err(std::io::Error::other(
                "invalid or repeated held Firecracker jail root",
            ));
        }
    }
    scan(&targets)
}

#[cfg(any(target_os = "linux", test))]
fn require_quiet_jails(
    state: &Path,
    jails: &[PathBuf],
    euid: u32,
    scan_proc: impl Fn(DirectoryId) -> std::io::Result<(Vec<u32>, Option<u32>)>,
) -> Result<(), String> {
    for jail in jails {
        // Only a missing jail in the expected real layout is the
        // idempotent retry case. A broken symlink, unreadable directory,
        // or partially missing jail can never imply absence.
        let Some(dirs) = purge_jail_directories(state, jail)? else {
            continue;
        };
        let (residents, unreadable) =
            scan_proc(dirs[3]).map_err(|e| format!("cannot inspect /proc for purge: {e}"))?;
        if let Some(pid) = residents.first() {
            return Err(format!("firecracker_jail_still_in_use: {pid}"));
        }
        if let Some(pid) = unreadable {
            return Err(format!("cannot inspect /proc/{pid}/root for purge"));
        }
        // As in managed Resume, an unprivileged empty /proc scan cannot
        // prove absence: hidepid may omit other processes entirely.
        if euid != 0 {
            return Err(format!(
                "cannot prove jail is empty: {INVISIBLE_PROCESSES_REASON}"
            ));
        }
        // The owner-private lifecycle is locked by the caller. Detect
        // changed directory identity across the scan; this is not
        // atomic custody against other state-root writers.
        if purge_jail_directories(state, jail)? != Some(dirs) {
            return Err("purge jail directories changed during process verification".into());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceIdentity {
    pub disk_id: String,
    pub digest: String,
}

/// Creates and formats a workspace exactly once, then publishes its identity.
pub fn create_workspace_disk(
    path: &Path,
    metadata: &Path,
    identity: &WorkspaceIdentity,
    size: u64,
    format: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    if path.exists() || metadata.exists() {
        return Err("workspace_already_exists".into());
    }
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot create workspace disk: {e}"))?;
    file.set_len(size)
        .map_err(|e| format!("cannot size workspace disk: {e}"))?;
    format(path)?;
    file.sync_all()
        .map_err(|e| format!("cannot persist formatted workspace disk: {e}"))?;
    let bytes = serde_json::to_vec(identity).map_err(|e| e.to_string())?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(metadata)
        .map_err(|e| format!("cannot publish workspace identity: {e}"))?;
    use std::io::Write;
    out.write_all(&bytes)
        .and_then(|_| out.sync_all())
        .map_err(|e| format!("cannot publish workspace identity: {e}"))
}

/// Verifies identity before opening an existing disk, without modifying it.
pub fn open_workspace_disk(
    path: &Path,
    metadata: &Path,
    expected: &WorkspaceIdentity,
) -> Result<std::fs::File, String> {
    let bytes =
        std::fs::read(metadata).map_err(|e| format!("cannot read workspace identity: {e}"))?;
    let actual: WorkspaceIdentity =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid workspace identity: {e}"))?;
    if &actual != expected {
        return Err("workspace_identity_mismatch".into());
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot open workspace disk: {e}"))
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Evidence<T> {
    Known(T),
    Unknown(&'static str),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct HostReport {
    pub kvm_accessible: Evidence<bool>,
    pub vmm_version: Evidence<String>,
    pub jailer_version: Evidence<String>,
    pub image_digest: Evidence<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ProviderHandle {
    pub api_socket: PathBuf,
    pub jail_root: PathBuf,
    pub attempt_id: String,
    pub process_identity: Evidence<(u32, u64)>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProviderResult<T> {
    Confirmed(T),
    Unknown(&'static str),
    Refused(&'static str),
}

pub fn preflight_report(
    kvm_accessible: Option<bool>,
    vmm_version: Option<String>,
    jailer_version: Option<String>,
    image_digest: Option<String>,
    pinned_digest: &str,
) -> Result<HostReport, &'static str> {
    if let (Some(vmm), Some(jailer)) = (&vmm_version, &jailer_version)
        && vmm != jailer
    {
        return Err("firecracker_version_mismatch");
    }
    if image_digest
        .as_deref()
        .is_some_and(|actual| actual != pinned_digest)
    {
        return Err("firecracker_image_digest_mismatch");
    }
    Ok(HostReport {
        kvm_accessible: kvm_accessible
            .map_or(Evidence::Unknown("kvm_probe_unavailable"), Evidence::Known),
        vmm_version: vmm_version.map_or(
            Evidence::Unknown("vmm_version_unavailable"),
            Evidence::Known,
        ),
        jailer_version: jailer_version.map_or(
            Evidence::Unknown("jailer_version_unavailable"),
            Evidence::Known,
        ),
        image_digest: image_digest.map_or(
            Evidence::Unknown("image_digest_unavailable"),
            Evidence::Known,
        ),
    })
}

/// Compares the observed API VMM version with the jailer version and optional
/// release pin. Missing evidence is refused by callers before launch.
pub fn compare_provider_versions(
    vmm: &str,
    jailer: &str,
    expected: Option<&str>,
) -> Result<(), String> {
    if vmm != jailer {
        return Err(format!(
            "firecracker-version-mismatch: VMM {vmm}, jailer {jailer}"
        ));
    }
    if let Some(expected) = expected
        && (vmm != expected || jailer != expected)
    {
        return Err(format!(
            "firecracker-version-pin-mismatch: expected {expected}, VMM {vmm}, jailer {jailer}"
        ));
    }
    Ok(())
}

pub fn stop_provider(
    binding: crate::lifecycle::Binding<'_>,
    runtime: crate::lifecycle::Runtime,
    receipt: crate::lifecycle::ReceiptState<'_>,
) -> ProviderResult<crate::lifecycle::StopAction> {
    use crate::lifecycle::StopAction;
    let action = crate::lifecycle::plan_stop(binding, runtime, receipt, false);
    match action {
        StopAction::RequestShutdown
        | StopAction::AlreadyStopped
        | StopAction::FinishMarkerCleanup => ProviderResult::Confirmed(action),
        StopAction::BeginFlush => ProviderResult::Confirmed(action),
        StopAction::Refuse(_) => ProviderResult::Refused("lifecycle_stop_refused"),
    }
}

/// The VMM process identity recorded for one spawn attempt: the pid of the
/// long-lived Firecracker process itself plus its `/proc/<pid>/stat` start
/// time, the same token `crate::process_start_token` re-derives later. The
/// pid is proven with the API socket's peer credentials
/// ([`identity_verdict`]), never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmIdentity {
    pub pid: u32,
    pub proc_start: u64,
}

/// The credentials Linux reports for an established connection to the
/// per-attempt API socket (`SO_PEERCRED`, see unix(7)): the pid, uid and
/// gid in effect when the peer called `listen(2)` — for that socket, the
/// VMM itself, because the jailer launcher exits on `--daemonize` and only
/// the VMM binds. The filesystem socket entry and the sockfs socket live
/// in two different inode spaces. A filesystem `stat` cannot establish
/// the identity of the socket peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// The pure VMM-identity decision behind the Linux
/// `proc_identity::resolve_vmm_identity`: the peer credentials of a
/// fresh connection to the API socket, the process's `/proc/<pid>/stat`
/// start token, and the directory identity of its `/proc/<pid>/root`
/// against the canonical jail root's must ALL hold, or nothing is
/// recorded. The order of the checks is the order a lying or stale peer
/// fails in: identity first, then the /proc cross-checks. The typed
/// error stays `firecracker-vmm-identity-unknown: <reason>` (the caller
/// prefixes it); every branch fails closed. Pure and table-tested.
pub fn identity_verdict(
    peer: std::io::Result<PeerCred>,
    start_ticks: Option<u64>,
    root: RootLinkClass,
    fc_uid: u32,
    fc_gid: u32,
) -> Result<VmmIdentity, &'static str> {
    let credentials = match peer {
        Ok(credentials) => credentials,
        // A refused connect means nothing answers behind the socket any
        // more (the VMM exited); every other error is the probe itself
        // failing (the connect, or the getsockopt on it).
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Err("the API socket refused the identity probe connection");
        }
        Err(_) => return Err("the peer credentials could not be read"),
    };
    if credentials.uid != fc_uid {
        return Err("the API socket peer runs as another uid than the jail identity");
    }
    if credentials.gid != fc_gid {
        return Err("the API socket peer runs as another gid than the jail identity");
    }
    let Some(proc_start) = start_ticks else {
        return Err("the /proc start token could not be read");
    };
    match root {
        RootLinkClass::InJail => Ok(VmmIdentity {
            pid: credentials.pid,
            proc_start,
        }),
        RootLinkClass::Outside => Err("the VMM root is outside the jail"),
        RootLinkClass::Gone => Err("the VMM exited before its identity was proven"),
        RootLinkClass::Unknown => Err("the VMM root link could not be read"),
    }
}

/// Observation of the per-attempt Firecracker API socket during teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiProbe {
    /// Nothing answers: the socket file is gone or nothing listens behind it.
    Silent,
    /// The API socket still accepts connections — the VMM is still serving.
    Answering,
    /// The probe could not decide (unexpected I/O error) — evidence absent.
    Unknown(&'static str),
}

/// Positive terminal evidence for a confirmed teardown of this provider:
/// the recorded process is provably gone AND the per-attempt API socket
/// provably no longer answers. Anything less is a refusal, never a stop.
pub fn terminal_stop_evidence(pid_gone: bool, api: ApiProbe) -> Result<(), &'static str> {
    if !pid_gone {
        return Err("vmm_process_still_alive");
    }
    match api {
        ApiProbe::Silent => Ok(()),
        ApiProbe::Answering => Err("api_socket_still_answers"),
        ApiProbe::Unknown(_) => Err("api_socket_evidence_unknown"),
    }
}

/// Field 22 of `/proc/<pid>/stat` (process start time in clock ticks),
/// parsed after the comm field so a `)` inside the process name cannot
/// shift the columns. Identical to `crate::process_start_token` on Linux.
pub fn start_ticks_from_stat(stat: &str) -> Option<u64> {
    let end = stat.rfind(')')?;
    stat[end + 2..].split_whitespace().nth(19)?.parse().ok()
}

/// The single-character process state (field 3 of `/proc/<pid>/stat`),
/// parsed after the comm field for the same reason.
pub fn process_state_from_stat(stat: &str) -> Option<char> {
    let end = stat.rfind(')')?;
    stat[end + 2..].chars().next()
}

/// The VMM identity comes from the kernel, never from the socket FILE:
/// the process that called `listen(2)` on the API socket IS the VMM (the
/// `--daemonize` jailer launcher exits and only the VMM binds), and Linux
/// names it to any client that connects (`SO_PEERCRED` on the established
/// connection — see unix(7)). The socket file's inode is worthless here:
/// the filesystem entry and the sockfs socket live in two different inode
/// spaces (the lab measured 643 vs 422 for one bound socket, with
/// `/proc/net/unix` agreeing with the `/proc/<pid>/fd` readlink). The
/// /proc readers below are Linux-only; the socket probe is host-testable.
#[cfg(any(target_os = "linux", test))]
mod proc_identity {
    use super::ApiProbe;
    use std::path::Path;

    /// Observe the socket without treating a missing or replaced parent
    /// directory as evidence that the leaf is gone.
    pub fn probe_api_socket(path: &Path) -> ApiProbe {
        let Some(parent) = path.parent() else {
            return ApiProbe::Unknown("api socket has no parent directory");
        };
        probe_api_socket_in_state(parent, path)
    }

    /// A terminal probe is anchored to the verified state directory and
    /// the same real directory chain down to the attempt's run directory.
    /// This is a pair of metadata snapshots, not atomic custody against a
    /// process with write access to the owner-private state root.
    pub fn probe_api_socket_in_state(state: &Path, path: &Path) -> ApiProbe {
        probe_api_socket_with_connect(state, path, connect_api_socket)
    }

    #[cfg(target_os = "linux")]
    fn connect_api_socket(path: &Path) -> std::io::Result<()> {
        use std::io;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        // SAFETY: sockaddr_un contains only integer and byte array fields.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid API socket path",
            ));
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, &byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = byte as libc::c_char;
        }
        let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        // SAFETY: socket has no borrowed pointers. A nonnegative result
        // is a new owned descriptor; close it on all exit paths.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just obtained from socket() and is not shared.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: address remains live, and length covers the initialized
        // family and NUL-terminated pathname without exceeding its size.
        // A full listen backlog cannot block this descriptor.
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::addr_of!(address).cast(),
                length as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn connect_api_socket(path: &Path) -> std::io::Result<()> {
        std::os::unix::net::UnixStream::connect(path).map(drop)
    }

    fn directory_chain_ids(base: &Path, path: &Path) -> Option<Vec<super::DirectoryId>> {
        use std::os::unix::fs::MetadataExt;

        let parent = path.parent()?;
        if !parent.starts_with(base) {
            return None;
        }
        let mut ids = Vec::new();
        for directory in parent.ancestors() {
            let metadata = std::fs::symlink_metadata(directory).ok()?;
            if !metadata.is_dir() {
                return None;
            }
            ids.push(super::DirectoryId {
                dev: metadata.dev(),
                ino: metadata.ino(),
            });
            if directory == base {
                return Some(ids);
            }
        }
        None
    }

    fn socket_file_id(path: &Path) -> Result<Option<(u64, u64)>, &'static str> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                Ok(Some((metadata.dev(), metadata.ino())))
            }
            Ok(_) => Err("api socket is not a socket"),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(_) => Err("api socket metadata probe failed"),
        }
    }

    pub(super) fn probe_api_socket_with_connect(
        base: &Path,
        path: &Path,
        connect: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> ApiProbe {
        let Some(directory_ids) = directory_chain_ids(base, path) else {
            return ApiProbe::Unknown("api socket parent directory cannot be verified");
        };
        let evidence = probe_socket_leaf(path, connect);
        if evidence != ApiProbe::Silent {
            return evidence;
        }
        if directory_chain_ids(base, path).as_ref() != Some(&directory_ids) {
            return ApiProbe::Unknown("api socket parent directory changed during probe");
        }
        ApiProbe::Silent
    }

    fn probe_socket_leaf(
        path: &Path,
        connect: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> ApiProbe {
        let socket_id = match socket_file_id(path) {
            Ok(id) => id,
            Err(reason) => return ApiProbe::Unknown(reason),
        };
        if socket_id.is_some() {
            match connect(path) {
                Ok(()) => return ApiProbe::Answering,
                Err(error) => match error.raw_os_error() {
                    Some(libc::ECONNREFUSED) => {}
                    Some(libc::ENOENT) => {
                        return ApiProbe::Unknown("api socket disappeared during probe");
                    }
                    Some(libc::EAGAIN | libc::EINPROGRESS) => {
                        return ApiProbe::Unknown(
                            "api socket connection did not complete immediately",
                        );
                    }
                    _ => return ApiProbe::Unknown("api socket probe failed"),
                },
            }
        }
        // Linux can return ECONNREFUSED even for a regular file. Only
        // absence under the same directory or refusal from the same
        // verified socket supports a terminal inference.
        match socket_file_id(path) {
            Ok(id) if id == socket_id => {}
            Ok(_) => return ApiProbe::Unknown("api socket changed during probe"),
            Err(reason) => return ApiProbe::Unknown(reason),
        }
        ApiProbe::Silent
    }

    /// Probe a live or staged attempt through its held jail-root descriptor.
    /// The procfs alias points only to the opened run directory, avoiding
    /// both stale live names and UNIX path limits after the journal renames
    /// the jail. A partial durable disposal may already have removed run/.
    #[cfg(target_os = "linux")]
    pub fn probe_held_api_socket(root: &std::fs::File, run_may_be_gone: bool) -> ApiProbe {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;

        fn open_run(root: &std::fs::File) -> std::io::Result<std::fs::File> {
            // SAFETY: root is retained; run is exactly one literal component.
            let fd = unsafe {
                libc::openat(
                    root.as_raw_fd(),
                    c"run".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: fd is a fresh directory descriptor.
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        }

        fn id(metadata: std::fs::Metadata) -> (u64, u64) {
            (metadata.dev(), metadata.ino())
        }

        let run = match open_run(root) {
            Ok(run) => run,
            Err(error) if run_may_be_gone && error.raw_os_error() == Some(libc::ENOENT) => {
                return ApiProbe::Silent;
            }
            Err(_) => {
                return ApiProbe::Unknown("held Firecracker jail run directory cannot be verified");
            }
        };
        let Ok(identity) = run.metadata().map(id) else {
            return ApiProbe::Unknown("held Firecracker run directory has no identity");
        };
        let alias = std::path::PathBuf::from(format!("/proc/self/fd/{}", run.as_raw_fd()));
        if std::fs::metadata(&alias).map(id).ok() != Some(identity) {
            return ApiProbe::Unknown("Firecracker run descriptor alias cannot be verified");
        }
        let evidence = probe_socket_leaf(&alias.join("api.sock"), connect_api_socket);
        if evidence == ApiProbe::Silent
            && open_run(root).and_then(|run| run.metadata()).map(id).ok() != Some(identity)
        {
            return ApiProbe::Unknown("held Firecracker run directory changed");
        }
        evidence
    }

    /// The peer credentials of an established connection to the API
    /// socket (`SO_PEERCRED`): the pid, uid and gid in effect when the
    /// peer called `listen(2)` — for that socket, the VMM itself. Linux
    /// only; this is the only code that touches the Linux-only
    /// `libc::ucred`, so the musl cross-check is its compile.
    #[cfg(target_os = "linux")]
    pub(super) fn peer_credentials(
        stream: &std::os::unix::net::UnixStream,
    ) -> std::io::Result<super::PeerCred> {
        use std::os::fd::AsRawFd;
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt(SO_PEERCRED) fills exactly the `ucred` the
        // declared length names.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(credentials).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // The kernel never reports a negative pid; a wrapped negative
        // would fail closed at the /proc cross-checks below.
        Ok(super::PeerCred {
            pid: u32::try_from(credentials.pid).unwrap_or(u32::MAX),
            uid: credentials.uid,
            gid: credentials.gid,
        })
    }

    /// Resolve the VMM identity behind `api_socket`: connect (a dedicated
    /// short connection — the API sockets tolerate them), read the peer
    /// credentials, and prove the identity with [`super::identity_verdict`]
    /// (jail identity, `/proc` start token, `/proc/<pid>/root` directory
    /// identity against the canonical jail root's). The probe retries
    /// until `deadline` because a listener seen by the probe may still be
    /// closing; a VERDICT failure returns at once — a mismatching uid or
    /// gid, a missing start token or a root outside the jail never heals.
    /// Every failure is the typed `firecracker-vmm-identity-unknown:
    /// <reason>`: spawn fails closed instead of recording a guess.
    #[cfg(target_os = "linux")]
    pub fn resolve_vmm_identity(
        api_socket: &Path,
        jail_root: &Path,
        fc_uid: u32,
        fc_gid: u32,
        deadline: std::time::Instant,
    ) -> Result<super::VmmIdentity, String> {
        use std::os::unix::net::UnixStream;
        let canonical_jail_root = super::canonical_jail_root(std::fs::canonicalize(jail_root))
            .map_err(|_| {
                "firecracker-vmm-identity-unknown: the jail root could not be canonicalized"
                    .to_string()
            })?;
        // The jail root's directory id is read ONCE from the canonical
        // path: the third identity cross-check compares directory ids
        // and never path strings, because the jailer-launched VMM's
        // `/proc/<pid>/root` readlinks as `/` on this lab's kernel
        // (r3l4 boots 2/2b/2c) while the directory it resolves to IS
        // the jail root (same dev and inode).
        let jail_root_id = super::directory_id(&canonical_jail_root).map_err(|_| {
            "firecracker-vmm-identity-unknown: the jail root could not be stat-ed".to_string()
        })?;
        let mut last = "the credential probe never completed".to_string();
        while std::time::Instant::now() < deadline {
            let peer = match UnixStream::connect(api_socket) {
                Err(error) => Err(error),
                Ok(stream) => peer_credentials(&stream),
            };
            let credentials = match peer {
                Err(error) => {
                    last = error.to_string();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Ok(credentials) => credentials,
            };
            let start_ticks = std::fs::read_to_string(format!("/proc/{}/stat", credentials.pid))
                .ok()
                .and_then(|stat| super::start_ticks_from_stat(&stat));
            // Ids and not the readlink string: the link of a
            // jailer-launched VMM renders `/` here, so a string
            // comparison could never hold (see [`classify_root`]).
            let root = super::classify_root(super::proc_root_id(credentials.pid), jail_root_id);
            return super::identity_verdict(Ok(credentials), start_ticks, root, fc_uid, fc_gid)
                .map_err(|reason| format!("firecracker-vmm-identity-unknown: {reason}"));
        }
        Err(format!("firecracker-vmm-identity-unknown: {last}"))
    }

    /// Best-effort cleanup after a failed spawn: SIGKILL the identified VMM
    /// and poll for its death. Signal delivery is not death; the poll is.
    /// The death check mirrors `crate::process_confirmed_dead` (ESRCH or a
    /// zombie state) locally so this module also compiles inside the
    /// fixture-test crate, which has no binary-crate items.
    #[cfg(target_os = "linux")]
    pub fn terminate_vmm(pid: u32) -> bool {
        fn confirmed_dead(pid: i32) -> bool {
            // SAFETY: kill takes a pid and a signal number.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            }
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| super::process_state_from_stat(&stat))
                .is_some_and(|state| state == 'Z')
        }
        // SAFETY: kill takes a pid and a signal number.
        if unsafe { libc::kill(pid as i32, libc::SIGKILL) } != 0 {
            return false;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if confirmed_dead(pid as i32) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        confirmed_dead(pid as i32)
    }
}
#[cfg(any(target_os = "linux", test))]
pub use proc_identity::{probe_api_socket, probe_api_socket_in_state};
#[cfg(target_os = "linux")]
pub use proc_identity::{probe_held_api_socket, resolve_vmm_identity, terminate_vmm};

#[allow(clippy::too_many_arguments)]
pub fn config_json(
    kernel: &Path,
    rootfs: &Path,
    workspace: &Path,
    cpu: u32,
    memory_mb: u32,
    cid: u32,
    uds_path: &Path,
    boot_args: &str,
) -> serde_json::Value {
    serde_json::json!({
        "boot-source": boot_json(kernel, boot_args),
        "machine-config": machine_json(cpu, memory_mb),
        "drives": [drive_json(rootfs, true), drive_json(workspace, false)],
        "vsock": vsock_json(cid, uds_path),
    })
}

/// Boot the same image with its exact control-plane attempt identity.
fn boot_args_for_attempt(arch: &str, port: u16, attempt: Option<&str>) -> Result<String, String> {
    let base = guest_boot_args(arch)?;
    let Some(attempt) = attempt else {
        return Ok(base.to_owned());
    };
    if attempt.len() != 32 || !attempt.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid shutdown attempt in Firecracker boot arguments".into());
    }
    Ok(format!("{base} {port} --shutdown-attempt {attempt}"))
}

/// Configure and start one VMM through its private HTTP API socket. All
/// asset paths are jail-relative (the VMM is chrooted to the jail root):
/// the staged `./vmlinux`, `./rootfs.ext4`, and `./workspace.img`, and the
/// vsock endpoint `/run/vsock.sock` inside the jail.
#[cfg(unix)]
pub fn configure_and_start(
    api_socket: &Path,
    spec: &SpawnSpec,
    boot_args: &str,
    cid: u32,
) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    for (path, body) in [
        (
            "/boot-source",
            boot_json(Path::new(JAIL_KERNEL_PATH), boot_args),
        ),
        (
            "/drives/rootfs",
            drive_json(Path::new(JAIL_ROOTFS_PATH), true),
        ),
        (
            "/drives/workspace",
            drive_json(Path::new(JAIL_WORKSPACE_PATH), false),
        ),
        ("/vsock", vsock_json(cid, Path::new(JAIL_VSOCK_UDS))),
        ("/machine-config", machine_json(spec.cpu, spec.memory_mb)),
        (
            "/actions",
            serde_json::json!({"action_type":"InstanceStart"}),
        ),
    ] {
        api_call(&mut stream, path, ApiRequest::Put(&body))?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn stop_api(api_socket: &Path) -> Result<ApiResponse, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    api_call(
        &mut stream,
        "/vm",
        ApiRequest::Patch(&serde_json::json!({"state":"Paused"})),
    )
}

#[cfg(unix)]
pub fn api_get(api_socket: &Path, path: &str) -> Result<ApiResponse, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    api_call(&mut stream, path, ApiRequest::Get)
}

/// Forwards accepted Firecracker guest-initiated UDS streams to a local RPC
/// consumer. This is a plain byte relay; it does not speak Firecracker's
/// host-initiated vsock packet protocol.
#[cfg(unix)]
pub fn relay_guest_connections(
    listener: std::os::unix::net::UnixListener,
    upstream: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    use std::io;
    listener.set_nonblocking(true)?;
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match listener.accept() {
            Ok((incoming, _)) => {
                let upstream = upstream.clone();
                std::thread::spawn(move || relay_guest_stream(incoming, upstream));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn relay_guest_stream(mut incoming: std::os::unix::net::UnixStream, upstream: PathBuf) {
    use std::io;
    use std::os::unix::net::UnixStream;

    if let Ok(mut peer) = UnixStream::connect(upstream)
        && let (Ok(mut reverse), Ok(mut inbound)) = (peer.try_clone(), incoming.try_clone())
    {
        let _ = std::thread::spawn(move || io::copy(&mut inbound, &mut reverse));
        let _ = io::copy(&mut peer, &mut incoming);
    }
}

#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub name: String,
    /// Isolates the working files (workspace disk, jail, vsock socket) of
    /// different generations of one instance name.
    pub generation: String,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub overlay: Option<PathBuf>,
    pub cpu: u32,
    pub memory_mb: u32,
    pub intent: String,
    pub disk_id: String,
    pub digest: String,
    /// The jail id for this attempt: 16 lowercase hex digits the supervisor
    /// derived from the WHOLE 32-hex-digit attempt id (`jail_short_id`), so
    /// attempt ids that share a prefix never share a jail directory. It
    /// names the jail directory and the jailer's `--id`.
    pub jail_id: String,
    /// Exact owned boot attempt, used by guest shutdown admission.
    pub shutdown_attempt: Option<String>,
    /// Exact stopped footprint admitted under the supervisor lifecycle lock.
    pub prior_footprint: Option<ProviderArtifacts>,
    pub port: u16,
    /// The vsock CID allocated for this attempt (D6): allocated by the
    /// supervisor under the lifecycle lock, persisted in the record, and
    /// dialed from the record — never derived from the instance name.
    pub cid: u32,
}

/// The jailer invocation: chroot base, exec file, the short attempt id,
/// the identity drop, `--daemonize`, and then (after the `--` separator,
/// which forwards everything that follows to the VMM) the API socket the
/// VMM must bind — `/run/api.sock` inside its chroot, so the host-side
/// path is `<jail_root>/run/api.sock`. No `--stdio-path` is passed: no
/// released jailer accepts it (v1.19.0, the newest release, exits on the
/// argument), so the daemonize sends the VMM's own stdio to `/dev/null`
/// and the guest console is NOT captured.
pub fn jailer_argv(name: &str, fc: &Path, chroot: &Path, uid: u32, gid: u32) -> Vec<String> {
    vec![
        "--chroot-base-dir".into(),
        chroot.display().to_string(),
        "--exec-file".into(),
        fc.display().to_string(),
        "--id".into(),
        name.into(),
        "--uid".into(),
        uid.to_string(),
        "--gid".into(),
        gid.to_string(),
        "--daemonize".into(),
        "--".into(),
        "--api-sock".into(),
        JAIL_API_SOCK.into(),
    ]
}

/// The kernel capability bits this provider's privilege model needs.
/// `CAP_CHOWN` covers `chown(2)` on the staged workspace disk when the VMM
/// identity differs from the caller; `CAP_KILL` covers stopping a failed
/// VMM that may run as another uid; `CAP_SETUID`/`CAP_SETGID` cover the
/// jailer's identity drop; `CAP_SYS_CHROOT` covers the jailer's
/// `chroot(2)`. The jail's `dev/kvm` node needs no capability here: the
/// jailer creates it inside the jail itself.
pub const CAP_CHOWN: u32 = 0;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SYS_CHROOT: u32 = 18;

/// Whether a caller may `chown`: root, or an explicit `CAP_CHOWN` in the
/// effective set. An absent capability mask assumes nothing.
pub fn can_chown(caller_euid: u32, effective_capabilities: Option<u64>) -> bool {
    caller_euid == 0 || capability_bit_set(effective_capabilities, CAP_CHOWN)
}

/// Whether `bit` is set in the effective capability mask (`None` means no
/// mask was readable, so no capability is assumed).
pub fn capability_bit_set(capabilities: Option<u64>, bit: u32) -> bool {
    bit < 64 && capabilities.is_some_and(|caps| caps & (1u64 << bit) != 0)
}

/// The `CapEff:` hex mask from a `/proc/self/status` text. An absent or
/// malformed line yields `None` — no capability is then assumed.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let value = line.strip_prefix("CapEff:")?.trim();
        u64::from_str_radix(value, 16).ok()
    })
}

/// The typed ownership decision for the workspace disk, computed BEFORE
/// any spawn effect: a privileged caller chowns the VM's own disk to the
/// jail identity; an unprivileged caller whose own uid already is the VMM
/// uid needs nothing; anything else refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceOwnership {
    Chown,
    Unchanged,
}

pub fn workspace_ownership_decision(
    caller_can_chown: bool,
    caller_uid: u32,
    fc_uid: u32,
) -> Result<WorkspaceOwnership, &'static str> {
    if caller_can_chown {
        Ok(WorkspaceOwnership::Chown)
    } else if fc_uid == caller_uid {
        Ok(WorkspaceOwnership::Unchanged)
    } else {
        Err("firecracker_jail_ownership_requires_privilege")
    }
}

/// A readable "a, b and c" list for the refusal texts.
fn human_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_string(),
        [firsts @ .., last] => format!("{} and {last}", firsts.join(", ")),
    }
}

/// The capability set a jailed spawn consumes: everything the jailer and
/// the provider do on the way — `chroot(2)`, the uid/gid drop, stopping a
/// failed VMM that may run as another uid — plus `CAP_CHOWN` when the VMM
/// identity differs from the caller. No `CAP_MKNOD`: the jailer creates
/// the jail's `dev/kvm` node itself.
fn required_jail_capabilities(caller_euid: u32, fc_uid: u32) -> Vec<(u32, &'static str)> {
    let mut needed = vec![
        (CAP_SYS_CHROOT, "CAP_SYS_CHROOT"),
        (CAP_SETUID, "CAP_SETUID"),
        (CAP_SETGID, "CAP_SETGID"),
        (CAP_KILL, "CAP_KILL"),
    ];
    if fc_uid != caller_euid {
        needed.push((CAP_CHOWN, "CAP_CHOWN"));
    }
    needed
}

/// The typed privilege decision for a jailed spawn, computed BEFORE any
/// effect (no state directory, no workspace, no jail): root passes;
/// anyone else needs the full capability set an unprivileged jailed spawn
/// consumes. An absent or unreadable capability mask means no capability
/// (fail closed). The refusal names what is missing.
pub fn jail_privilege_decision(
    caller_euid: u32,
    effective_capabilities: Option<u64>,
    fc_uid: u32,
) -> Result<(), String> {
    if caller_euid == 0 {
        return Ok(());
    }
    let needed = required_jail_capabilities(caller_euid, fc_uid);
    let missing: Vec<&str> = needed
        .iter()
        .filter(|(bit, _)| !capability_bit_set(effective_capabilities, *bit))
        .map(|(_, name)| *name)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "firecracker_jail_privilege_required: an unprivileged caller needs {}; missing: {}; \
         run vmicro as root",
        human_list(&needed.iter().map(|(_, name)| *name).collect::<Vec<_>>()),
        human_list(&missing),
    ))
}

/// The file permission a uid/gid pair has under access(2) semantics
/// (owner, group, other, plus the root bypass), derived from a stat result
/// so the staging verification is unit-testable without setuid. Only the
/// single group is compared because the VMM runs with exactly
/// `(fc_uid, fc_gid)` — the jailer drops to that pair, and no
/// supplementary group survives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessCheck {
    Read,
    Write,
    Execute,
}

fn access_as(
    (uid, gid): (u32, u32),
    (file_uid, file_gid): (u32, u32),
    mode: u32,
    check: AccessCheck,
) -> bool {
    if uid == 0 {
        return true;
    }
    let (owner, group, other) = match check {
        AccessCheck::Read => (0o400, 0o040, 0o004),
        AccessCheck::Write => (0o200, 0o020, 0o002),
        AccessCheck::Execute => (0o100, 0o010, 0o001),
    };
    if uid == file_uid {
        return mode & owner != 0;
    }
    if gid == file_gid {
        return mode & group != 0;
    }
    mode & other != 0
}

#[cfg(unix)]
fn set_file_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("cannot set mode {mode:o} on {}: {error}", path.display()))
}

/// Create the attempt directory EXCLUSIVELY (`create_dir`): a jail is
/// never reused, so an existing directory is the typed
/// `firecracker_jail_already_exists` refusal, never a merge into someone
/// else's jail — this closes the check-then-act race of a separate
/// existence check. The directory is recorded in `created` the moment
/// the create succeeds: from that moment it is a guarded artifact, so a
/// failure of any later step — including the rest of the jail skeleton —
/// goes through the failure guard instead of leaving the state root
/// bricked with an attempt directory every retry refuses on.
#[cfg(unix)]
pub fn create_attempt_dir_exclusively(
    layout: &FirecrackerLayout,
    created: &mut CreatedArtifacts,
) -> Result<(), String> {
    let exec_dir = layout
        .attempt_dir
        .parent()
        .ok_or("invalid_firecracker_layout")?
        .to_path_buf();
    std::fs::create_dir_all(&exec_dir).map_err(|error| {
        format!(
            "cannot create jail directory {}: {error}",
            exec_dir.display()
        )
    })?;
    set_file_mode(&exec_dir, 0o755)?;
    std::fs::create_dir(&layout.attempt_dir).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "firecracker_jail_already_exists: {}",
                layout.attempt_dir.display()
            )
        } else {
            format!(
                "cannot create jail directory {}: {error}",
                layout.attempt_dir.display()
            )
        }
    })?;
    created.attempt_dir = Some(layout.attempt_dir.clone());
    Ok(())
}

/// The rest of the jail skeleton with fixed 0755 modes: the attempt
/// directory itself, then `root` and `root/run` — the VMM's uid must
/// traverse every level below the state root, whatever the caller's
/// umask is. The `dev` directory and its kvm node are the JAILER's: it
/// creates both itself and exits before daemonizing when the node already
/// exists, so the provider never pre-creates them. Runs AFTER
/// [`create_attempt_dir_exclusively`], inside the guard: an error here
/// cleans the attempt directory it finds recorded.
#[cfg(unix)]
pub fn prepare_jail_skeleton(layout: &FirecrackerLayout) -> Result<(), String> {
    set_file_mode(&layout.attempt_dir, 0o755)?;
    for dir in [layout.jail_root.clone(), layout.jail_root.join("run")] {
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("cannot create jail directory {}: {error}", dir.display()))?;
        set_file_mode(&dir, 0o755)?;
    }
    Ok(())
}

/// The kvm preflight for a jailed spawn: `/proc/misc` must list kvm and
/// THIS caller must be able to open `/dev/kvm` for read and write —
/// before any effect, so a host without KVM refuses instead of staging a
/// jail that could never boot.
#[cfg(target_os = "linux")]
fn kvm_available() -> Result<(), String> {
    let table = std::fs::read_to_string("/proc/misc")
        .map_err(|error| format!("cannot read /proc/misc: {error}"))?;
    kvm_minor_from_proc_misc(&table).ok_or_else(|| "no kvm device in /proc/misc".to_string())?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|error| format!("cannot open /dev/kvm: {error}"))?;
    Ok(())
}

/// The VMM identity must be able to READ the kernel and the rootfs by
/// mode bits BEFORE any effect: staging hard-links the pinned objects and
/// the link shares the source inode, so no mode change after staging can
/// rescue an unreadable bundle. The refusal names the file's identity so
/// an operator can make the bundle readable by that identity.
#[cfg(unix)]
fn bundle_readable_by(path: &Path, fc_uid: u32, fc_gid: u32, what: &str) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot inspect {what} {}: {error}", path.display()))?;
    if access_as(
        (fc_uid, fc_gid),
        (metadata.uid(), metadata.gid()),
        metadata.permissions().mode(),
        AccessCheck::Read,
    ) {
        Ok(())
    } else {
        Err(format!(
            "firecracker_jail_access_refused: fc_uid {fc_uid} cannot read {} (uid {} gid {} \
             mode {:o}); make the bundle readable by that identity",
            path.display(),
            metadata.uid(),
            metadata.gid(),
            metadata.permissions().mode() & 0o777,
        ))
    }
}

/// Copy `source` to `staged` and accept it only when its digest matches
/// the source's (the pinned object's bytes); a partial or mismatching copy
/// is removed again. The copy is a NEW inode, so it alone is chmod'ed
/// 0644 — the source's mode is never touched. An existing destination is
/// refused, never overwritten (the exclusive attempt directory makes this
/// impossible in `spawn`, but the function itself must not overwrite).
#[cfg(unix)]
pub fn copy_verified(
    source: &Path,
    staged: &Path,
    file_digest: &dyn Fn(&Path) -> Result<String, String>,
) -> Result<(), String> {
    if std::fs::symlink_metadata(staged).is_ok() {
        return Err(format!(
            "cannot stage {} as {}: already staged",
            source.display(),
            staged.display()
        ));
    }
    if let Err(error) = std::fs::copy(source, staged) {
        let _ = std::fs::remove_file(staged);
        return Err(format!("cannot copy {}: {error}", source.display()));
    }
    let verified = (|| {
        let source_digest = file_digest(source)?;
        let staged_digest = file_digest(staged)?;
        if source_digest != staged_digest {
            return Err(format!(
                "firecracker_staged_copy_mismatch: {} does not match its pinned bytes",
                staged.display()
            ));
        }
        Ok(())
    })();
    if verified.is_err() {
        let _ = std::fs::remove_file(staged);
        return verified;
    }
    set_file_mode(staged, 0o644)
}

/// Stage one pinned bundle asset into the jail root: a hard link to the
/// pinned object under `<state>/images/objects` (same filesystem), or,
/// when the link fails, a copy re-hashed against the pinned bytes — a
/// mismatch is never staged. A hard link SHARES the source inode, so the
/// link branch never chmods: the source must already be readable by the
/// VMM identity (the pre-effect bundle access check guarantees it, and
/// `image add` publishes objects at 0644), and only the copy branch sets
/// 0644 on its own new inode.
#[cfg(unix)]
pub fn stage_bundle_asset(
    source: &Path,
    staged: &Path,
    file_digest: &dyn Fn(&Path) -> Result<String, String>,
) -> Result<(), String> {
    if let Err(link_error) = std::fs::hard_link(source, staged) {
        copy_verified(source, staged, file_digest).map_err(|error| {
            format!(
                "cannot stage {} as {}: {error} (hard link failed: {link_error})",
                source.display(),
                staged.display()
            )
        })
    } else {
        Ok(())
    }
}

/// Link the instance's own workspace disk into the jail root under its
/// staged name. The link shares the inode, so the ownership change below
/// applies to the VM's own disk — never to a shared image object. The
/// workspace lives on the same filesystem by construction, so a failed
/// link refuses the spawn instead of silently copying a live disk.
#[cfg(unix)]
pub fn stage_workspace_disk(workspace: &Path, staged: &Path) -> Result<(), String> {
    std::fs::hard_link(workspace, staged).map_err(|error| {
        format!(
            "cannot link workspace {} into the jail as {}: {error}",
            workspace.display(),
            staged.display()
        )
    })
}

/// Apply the ownership decision to the workspace disk itself and set its
/// staged mode 0600.
#[cfg(unix)]
pub fn apply_workspace_ownership(
    workspace: &Path,
    decision: WorkspaceOwnership,
    fc_uid: u32,
    fc_gid: u32,
) -> Result<(), String> {
    if decision == WorkspaceOwnership::Chown {
        std::os::unix::fs::chown(workspace, Some(fc_uid), Some(fc_gid)).map_err(|error| {
            format!(
                "cannot chown workspace {} to ({fc_uid}, {fc_gid}): {error}",
                workspace.display()
            )
        })?;
    }
    set_file_mode(workspace, 0o600)
}

/// The kvm minor number from a `/proc/misc` text (`<minor> kvm` lines).
#[cfg(any(target_os = "linux", test))]
pub fn kvm_minor_from_proc_misc(table: &str) -> Option<u32> {
    table.lines().find_map(|line| {
        let (minor, name) = line.trim().split_once(' ')?;
        if name != "kvm" {
            return None;
        }
        minor.parse().ok()
    })
}

/// What the stat of the jail's kvm node found: the pure inputs of
/// [`jail_kvm_verdict`]. A symlink is carried as itself, never resolved —
/// the verification refuses one outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JailKvmStat {
    pub character_device: bool,
    pub symbolic_link: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// The post-jailer KVM verification, pure so it is testable on every host.
/// The jailer creates the jail's `dev/kvm` node itself and exits BEFORE
/// daemonizing when the node already exists, so the provider never creates
/// it — it only VERIFIES, once the API socket proves the jailer has
/// finished, that the node is a character device (never a regular file,
/// never a symlink) the VMM identity can read and write by mode bits
/// ([`access_as`]). The refusal names what was found.
pub fn jail_kvm_verdict(stat: Option<JailKvmStat>, fc_uid: u32, fc_gid: u32) -> Result<(), String> {
    let Some(stat) = stat else {
        return Err("nothing (no dev/kvm in the jail)".into());
    };
    if stat.symbolic_link {
        return Err(format!(
            "a symbolic link, never accepted (mode {:o})",
            stat.mode & 0o7777
        ));
    }
    if !stat.character_device {
        return Err(format!(
            "not a character device (mode {:o})",
            stat.mode & 0o7777
        ));
    }
    for check in [AccessCheck::Read, AccessCheck::Write] {
        if !access_as((fc_uid, fc_gid), (stat.uid, stat.gid), stat.mode, check) {
            return Err(format!(
                "a character device fc_uid {fc_uid} cannot {} (uid {} gid {} mode {:o})",
                match check {
                    AccessCheck::Read => "read",
                    _ => "write",
                },
                stat.uid,
                stat.gid,
                stat.mode & 0o7777,
            ));
        }
    }
    Ok(())
}

/// The typed refusal for a jail whose kvm node the jailer did not provide
/// as a usable character device.
fn jail_kvm_unavailable(what: String) -> String {
    format!("firecracker_kvm_unavailable: the jailer did not provide dev/kvm in the jail ({what})")
}

/// The Linux glue: stat `<jail_root>/dev/kvm` (symlinks unresolved) and
/// apply [`jail_kvm_verdict`]. Runs AFTER the API socket appeared — the
/// jailer has finished by then — inside the failure guard.
#[cfg(target_os = "linux")]
fn verify_jail_kvm(jail_root: &Path, fc_uid: u32, fc_gid: u32) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let node = jail_root.join("dev/kvm");
    let stat = std::fs::symlink_metadata(&node).ok().map(|metadata| {
        let file_type = metadata.file_type();
        JailKvmStat {
            character_device: file_type.is_char_device(),
            symbolic_link: file_type.is_symlink(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.permissions().mode(),
        }
    });
    jail_kvm_verdict(stat, fc_uid, fc_gid).map_err(jail_kvm_unavailable)
}

/// One access(2)-style check against the real file's stat result.
#[cfg(unix)]
fn verify_access_as(
    path: &Path,
    fc_uid: u32,
    fc_gid: u32,
    check: AccessCheck,
    what: &str,
) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot inspect staged {what} {}: {error}", path.display()))?;
    if !access_as(
        (fc_uid, fc_gid),
        (metadata.uid(), metadata.gid()),
        metadata.permissions().mode(),
        check,
    ) {
        return Err(format!(
            "firecracker_jail_access_refused: fc_uid {fc_uid} lacks {what} access to {}",
            path.display()
        ));
    }
    Ok(())
}

/// Re-verify the staged jail after staging: the VMM identity must be able
/// to traverse the jail directories, read the kernel and rootfs, and read
/// and write the workspace. Anything else refuses the spawn before the
/// jailer starts — the VMM would otherwise die mid-boot with no record.
#[cfg(unix)]
pub fn verify_stage_access(
    layout: &FirecrackerLayout,
    fc_uid: u32,
    fc_gid: u32,
) -> Result<(), String> {
    let exec_dir = layout
        .attempt_dir
        .parent()
        .ok_or("invalid_firecracker_layout")?;
    for dir in [
        exec_dir,
        layout.attempt_dir.as_path(),
        layout.jail_root.as_path(),
        layout.jail_root.join("run").as_path(),
    ] {
        verify_access_as(dir, fc_uid, fc_gid, AccessCheck::Execute, "traversal")?;
    }
    verify_access_as(
        &layout.jail_root.join(JAIL_KERNEL_PATH),
        fc_uid,
        fc_gid,
        AccessCheck::Read,
        "kernel",
    )?;
    verify_access_as(
        &layout.jail_root.join(JAIL_ROOTFS_PATH),
        fc_uid,
        fc_gid,
        AccessCheck::Read,
        "rootfs",
    )?;
    for check in [AccessCheck::Read, AccessCheck::Write] {
        verify_access_as(
            &layout.jail_root.join(JAIL_WORKSPACE_PATH),
            fc_uid,
            fc_gid,
            check,
            "workspace",
        )?;
    }
    Ok(())
}

/// The caller's effective uid (`geteuid(2)`).
#[cfg(target_os = "linux")]
fn caller_euid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// The caller's effective capability mask from `/proc/self/status`; an
/// unreadable mask means no capability is assumed (fail closed).
#[cfg(target_os = "linux")]
fn effective_capabilities() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_cap_eff(&status))
}

pub fn boot_json(kernel: &Path, boot_args: &str) -> serde_json::Value {
    serde_json::json!({"kernel_image_path":kernel,"boot_args":boot_args})
}
pub fn machine_json(cpu: u32, memory: u32) -> serde_json::Value {
    serde_json::json!({"vcpu_count":cpu,"mem_size_mib":memory})
}
pub fn drive_json(path: &Path, read_only: bool) -> serde_json::Value {
    serde_json::json!({"drive_id":if read_only {"rootfs"} else {"workspace"},"path_on_host":path,"is_root_device":read_only,"is_read_only":read_only})
}
pub fn vsock_json(cid: u32, path: &Path) -> serde_json::Value {
    serde_json::json!({"guest_cid":cid,"uds_path":path})
}

/// The CID a LEGACY record (which predates persisted CIDs) would have
/// dialed. Not an allocator: new CIDs come only from `allocate_cid`; this
/// reservation keeps a new allocation from colliding with a still-running
/// legacy VM.
pub fn cid_for(name: &str) -> u32 {
    3 + name.bytes().fold(2166136261u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(16777619)
    }) % 29
}

/// The lowest guest vsock CID; 0 is invalid and 2 is the host.
pub const FIRST_GUEST_CID: u32 = 3;

/// D6: the smallest guest vsock CID not in `used`. The supervisor calls
/// this under the lifecycle lock and persists the value in the instance
/// record; the dialer reads it back from the record.
pub fn allocate_cid(used: impl IntoIterator<Item = u32>) -> u32 {
    let used: std::collections::BTreeSet<u32> = used.into_iter().collect();
    // The guest CID space cannot be exhausted by real state (each record
    // costs far more than one byte), so the fallback is unreachable.
    (FIRST_GUEST_CID..=u32::MAX)
        .find(|cid| !used.contains(cid))
        .unwrap_or(u32::MAX)
}

/// Every vsock CID a recorded instance may hold: explicit `vsock_cid`
/// values from records, plus the legacy name-derived CID for records that
/// predate persisted CIDs, so a fresh allocation never collides with a
/// still-running legacy VM. An unreadable or invalid record refuses the
/// scan — a hidden collision is never acceptable.
#[cfg(any(target_os = "linux", test))]
pub fn scan_used_vsock_cids(state: &Path) -> Result<std::collections::BTreeSet<u32>, String> {
    let mut used = std::collections::BTreeSet::new();
    let entries = std::fs::read_dir(state).map_err(|e| format!("cannot scan state root: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let marker = path.join("instance.json");
        let bytes = match std::fs::read(&marker) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!("cannot read {}: {error}", marker.display()));
            }
        };
        let record: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid instance record {}: {e}", marker.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        match record.get("vsock_cid").and_then(serde_json::Value::as_u64) {
            Some(cid) if cid > 0 && u64::from(u32::MAX) >= cid => {
                used.insert(cid as u32);
            }
            Some(_) => {
                return Err(format!("instance {name} records an invalid vsock CID"));
            }
            None => {
                used.insert(cid_for(&name));
            }
        }
    }
    Ok(used)
}

#[cfg(target_os = "linux")]
pub fn resolve_executable(path: &Path, label: &str) -> Result<PathBuf, String> {
    let candidates = if path.components().count() > 1 {
        vec![path.to_path_buf()]
    } else {
        std::env::var_os("PATH")
            .unwrap_or_default()
            .to_string_lossy()
            .split(':')
            .map(|dir| PathBuf::from(dir).join(path))
            .collect()
    };
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| format!("{label} binary is missing: {}", path.display()))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone)]
pub struct LaunchTools {
    pub firecracker: PathBuf,
    pub jailer: PathBuf,
    pub mkfs: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
pub fn resolve_launch_tools(
    firecracker: &Path,
    jailer: &Path,
    mkfs: &Path,
    mut resolve: impl FnMut(&Path, &str) -> Result<PathBuf, String>,
) -> Result<LaunchTools, String> {
    Ok(LaunchTools {
        firecracker: resolve(firecracker, "firecracker")?,
        jailer: resolve(jailer, "jailer")?,
        mkfs: resolve(mkfs, "mkfs.ext4")?,
    })
}

/// The outcome of one successful Firecracker spawn: the long-lived VMM
/// process identity plus the guest control socket for this attempt, and
/// everything the supervisor's failure guard needs to stop and remove
/// the attempt when a LATER supervisor step — the instance directory,
/// the record write, the identity re-verification — fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnedVmm {
    pub pid: u32,
    pub proc_start: u64,
    pub vsock_socket: PathBuf,
    /// This attempt's jail directory (`<state>/<exec>/<jail id>`).
    pub attempt_dir: PathBuf,
    /// `<attempt_dir>/root`: what the /proc sweep matches against.
    pub jail_root: PathBuf,
    /// What this spawn created (the `create`-only files plus the attempt
    /// directory for a `create`; the attempt directory alone for a
    /// `resume`).
    pub created: CreatedArtifacts,
}

/// What one spawn attempt created so far. The failure guard removes
/// exactly these artifacts — never anything the caller, an operator, or
/// another attempt owned.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CreatedArtifacts {
    /// The per-attempt jail directory (created exclusively by this spawn).
    pub attempt_dir: Option<PathBuf>,
    /// The generation-suffixed workspace disk (`create` only: `resume`
    /// opened a disk that existed before this spawn).
    pub workspace: Option<PathBuf>,
    /// The disk identity sidecar `disk.json` (`create` only).
    pub metadata: Option<PathBuf>,
    /// The self-describing provider footprint `provider.json` (`create`
    /// only: a resume keeps the previous attempt's value).
    pub provider_manifest: Option<PathBuf>,
    /// The `<state>/<name>` directory holding the spawn's own files.
    pub instance_dir: Option<PathBuf>,
}

/// The removal plan for a failed spawn, in removal order: the files of a
/// `create` (workspace, disk identity, provider manifest) first, then the
/// `<state>/<name>` directory (removed only when it is now empty), and
/// the attempt directory always last (it is this spawn's own directory
/// and is removed recursively). A `resume` plans ONLY the attempt
/// directory: its workspace, disk identity, and instance directory
/// existed before the spawn and are never removed on failure.
pub fn failed_spawn_cleanup_plan(intent: &str, created: &CreatedArtifacts) -> Vec<PathBuf> {
    let mut plan = Vec::new();
    if intent == "create" {
        for path in [
            created.workspace.as_ref(),
            created.metadata.as_ref(),
            created.provider_manifest.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            plan.push(path.to_path_buf());
        }
        if let Some(dir) = created.instance_dir.as_ref() {
            plan.push(dir.clone());
        }
    }
    if let Some(attempt_dir) = created.attempt_dir.as_ref() {
        plan.push(attempt_dir.clone());
    }
    plan
}

/// The verdict for one process's `/proc/<pid>/root` against THIS jail,
/// inside the jail, provably elsewhere, provably gone, or unknown
/// ([`RootLinkClass::Unknown`] fails the sweep closed). Produced by
/// [`classify_root`] from directory identities — never from the
/// readlink string, which renders `/` for a jailer-launched VMM on
/// this lab's kernel while the VMM's root directory IS the jail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootLinkClass {
    InJail,
    Outside,
    Gone,
    Unknown,
}

/// The directory identity one `stat(2)` reports: the device and inode
/// numbers that pair a path with ITS filesystem object, independent of
/// how any path or symlink to it renders. A jailer-launched VMM's
/// `/proc/<pid>/root` readlink renders `/` on kernels where the VMM's
/// root view is re-rooted (lab r3l4 boots 2/2b/2c, three reproductions:
/// the link string is `/` while the stat-ed directory IS the jail root,
/// inode 646 == 646), so the identity checks compare these ids and
/// never path strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryId {
    pub dev: u64,
    pub ino: u64,
}

/// The id of the directory `path` resolves to: `std::fs::metadata`
/// follows symlinks — including the `/proc/<pid>/root` magic link — to
/// the directory itself.
#[cfg(unix)]
fn directory_id(path: &Path) -> std::io::Result<DirectoryId> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path)?;
    Ok(DirectoryId {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// The id of the directory a pid's `/proc/<pid>/root` magic link
/// resolves to — the process's actual root directory, whatever the
/// link's readlink string renders as.
#[cfg(target_os = "linux")]
fn proc_root_id(pid: u32) -> std::io::Result<DirectoryId> {
    directory_id(Path::new(&format!("/proc/{pid}/root")))
}

/// The per-pid classification of one `/proc/<pid>/root` stat against
/// the jail root's id, pure so it is testable on every host: equal ids
/// prove the process is chrooted into THIS jail; a different directory
/// proves it is elsewhere; `NotFound` proves the process is gone (it
/// exited between the /proc listing and the stat); and every other read
/// error — a VMM running as another uid the caller may not inspect —
/// proves NOTHING ([`RootLinkClass::Unknown`]), which fails the sweep
/// closed. Ids and never path strings, because the jailer-launched
/// VMM's root link readlinks as `/` on this lab's kernel while its root
/// directory IS the jail (r3l4 boots 2/2b/2c): a string comparison
/// could never hold there, while a plain chroot's full-path rendering
/// proves nothing about a re-rooted VMM.
pub fn classify_root(
    stat_of_proc_root: std::io::Result<DirectoryId>,
    jail: DirectoryId,
) -> RootLinkClass {
    match stat_of_proc_root {
        Ok(id) if id == jail => RootLinkClass::InJail,
        Ok(_) => RootLinkClass::Outside,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RootLinkClass::Gone,
        Err(_) => RootLinkClass::Unknown,
    }
}

/// The /proc sweep's outcome for one jail: the jail is proven empty, a
/// process is provably still inside it (named when possible), or the
/// sweep could not decide (a process that cannot be read, or a jail root
/// that cannot be resolved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepVerdict {
    Empty,
    Occupied {
        pid: Option<u32>,
    },
    Undetermined {
        pid: Option<u32>,
        reason: KeepReason,
    },
}

/// Why a kept jail could not be proven empty when no pid is named: a
/// process (or the whole /proc pass) the caller could not read, or a
/// non-root caller whose /proc listing may hide other users' processes
/// entirely (a `hidepid` mount — invisible, not unreadable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepReason {
    Unreadable,
    Invisible,
}

/// The reason a non-root sweep cannot prove a jail empty (J4), rendered
/// verbatim in the kept-jail texts.
pub const INVISIBLE_PROCESSES_REASON: &str =
    "the caller is not root; other users' processes may be invisible";

/// Whether a failed spawn removes its artifacts (the retry property) or
/// keeps the jail and names what could not be provably stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Remove,
    Keep {
        pid: Option<u32>,
        reason: KeepReason,
    },
}

/// The failure guard's decision, pure so it is testable on every host:
/// before the jailer started nothing can be inside the jail, so the
/// artifacts are removed; after it started they go ONLY when the sweep
/// proves the jail empty. Anything else keeps the jail (fail closed) and
/// names the pid when one is known; a missing sweep verdict after the
/// jailer started proves nothing and keeps the jail.
pub fn guard_verdict(jailer_started: bool, sweep: Option<SweepVerdict>) -> GuardDecision {
    match (jailer_started, sweep) {
        (false, _) => GuardDecision::Remove,
        (true, Some(SweepVerdict::Empty)) => GuardDecision::Remove,
        (true, Some(SweepVerdict::Occupied { pid })) => GuardDecision::Keep {
            pid,
            reason: KeepReason::Unreadable,
        },
        (true, Some(SweepVerdict::Undetermined { pid, reason })) => {
            GuardDecision::Keep { pid, reason }
        }
        (true, None) => GuardDecision::Keep {
            pid: None,
            reason: KeepReason::Unreadable,
        },
    }
}

/// The subject a kept-jail message names: the pid that could not be
/// provably stopped, "an unreadable process" when the sweep could not
/// name one, or the non-root visibility reason ([`KeepReason::Invisible`]).
pub fn kept_jail_reason_text(pid: Option<u32>, reason: KeepReason) -> String {
    match (pid, reason) {
        (Some(pid), _) => format!("{pid} could not be provably stopped"),
        (None, KeepReason::Unreadable) => {
            "an unreadable process could not be provably stopped".into()
        }
        (None, KeepReason::Invisible) => INVISIBLE_PROCESSES_REASON.into(),
    }
}

/// The text a kept-jail error ends with: the pid that could not be
/// provably stopped, "an unreadable process" when the sweep could not
/// name one, or the non-root visibility reason.
pub fn kept_jail_text(jail: &Path, pid: Option<u32>, reason: KeepReason) -> String {
    format!(
        "; the jail {} was kept: {}",
        jail.display(),
        kept_jail_reason_text(pid, reason)
    )
}

/// The vmcrate project registry file, kept in the SAME instance slot as
/// the provider's state (see `purge_instance_directory` in the binary
/// crate): the one co-tenant file a failed spawn's instance directory may
/// keep without a named failure.
#[cfg(unix)]
const INSTANCE_REGISTRY_FILE: &str = "instance.conf";

/// Why a kept instance directory is not a failed cleanup:
/// `KeepSilently` — every remaining entry is the co-tenant's regular
/// `instance.conf` registry file, the directory stays and NO failure is
/// named; `Name` — anything else remains and the removal failure is
/// named, as before.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceDirLeftover {
    KeepSilently,
    Name,
}

/// The verdict for an instance directory `remove_dir` could not remove
/// because it is not empty. `entries` carries the names of every remaining
/// entry the caller could NOT already accept as the co-tenant's registry
/// file — a regular file named exactly [`INSTANCE_REGISTRY_FILE`]
/// ([`unaccepted_instance_dir_leftovers`] does that filtering). An empty
/// list proves only that file remained: the directory is kept and no
/// failure is named, although nothing of this spawn is left. Anything
/// else — any other name, or an `instance.conf` that is not a regular
/// file (a symlink or directory under that name) — is named, as before.
/// Pure and table-tested.
#[cfg(unix)]
pub fn instance_dir_leftover_verdict(entries: &[std::ffi::OsString]) -> InstanceDirLeftover {
    if entries.is_empty() {
        InstanceDirLeftover::KeepSilently
    } else {
        InstanceDirLeftover::Name
    }
}

/// The names of the entries left in an instance directory whose removal
/// failed because it was not empty, EXCLUDING the co-tenant's registry
/// file when it is a regular file named exactly
/// [`INSTANCE_REGISTRY_FILE`] (a symlink or a directory under that name
/// is NOT excluded). What the list holds is what
/// [`instance_dir_leftover_verdict`] must name. A directory that cannot
/// be read names the directory itself — nothing can be proven, fail
/// closed.
#[cfg(unix)]
fn unaccepted_instance_dir_leftovers(dir: &Path) -> Vec<std::ffi::OsString> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return vec![dir.as_os_str().to_owned()],
    };
    let mut leftovers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let co_tenant_registry = name == std::ffi::OsStr::new(INSTANCE_REGISTRY_FILE)
            && entry.file_type().is_ok_and(|file_type| file_type.is_file());
        if !co_tenant_registry {
            leftovers.push(name);
        }
    }
    leftovers
}

/// Remove the planned artifacts of one failed spawn. Files (regular
/// files, sockets, fifos — anything unlinkable) are unlinked; the attempt
/// directory (the recursive entry, always planned last) is removed
/// recursively; the `<state>/<name>` directory only when it is now empty.
/// When that directory cannot be removed because it is not empty, what
/// remains is classified ([`instance_dir_leftover_verdict`]): only the
/// co-tenant's `instance.conf` registry file keeps the directory silently
/// (in the product surface vmcrate keeps its own project registry in the
/// same instance slot, so nothing of this spawn is left and the design's
/// remove-only-when-empty rule holds); anything else is named. Symlinks
/// are removed as links, never followed; a path that is already gone
/// counts as removed. Every other failure is NAMED in the returned list
/// so the guard's error can report it — nothing here is fatal.
#[cfg(unix)]
pub fn remove_created_artifacts(plan: &[PathBuf], attempt_dir: Option<&Path>) -> Vec<String> {
    let mut failures = Vec::new();
    for path in plan {
        let exists = match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                failures.push(format!("{}: {error}", path.display()));
                false
            }
        };
        if !exists {
            continue;
        }
        let is_dir = std::fs::symlink_metadata(path)
            .map(|metadata| metadata.is_dir())
            .unwrap_or(false);
        let result = if !is_dir {
            std::fs::remove_file(path)
        } else if attempt_dir == Some(path.as_path()) {
            std::fs::remove_dir_all(path)
        } else {
            remove_instance_dir_if_empty(path)
        };
        if let Err(error) = result {
            failures.push(format!("{}: {error}", path.display()));
        }
    }
    failures
}

fn remove_instance_dir_if_empty(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir(path) {
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            match instance_dir_leftover_verdict(&unaccepted_instance_dir_leftovers(path)) {
                InstanceDirLeftover::KeepSilently => Ok(()),
                InstanceDirLeftover::Name => Err(error),
            }
        }
        other => other,
    }
}

/// One /proc pass over THIS jail's directory id: the pids PROVEN
/// chrooted into the jail, and the FIRST pid whose root cannot be
/// stat-ed at all ([`classify_root`]'s `Unknown`). An unreadable /proc
/// itself is an error, never an empty jail. Ids and never path strings:
/// with the old readlink-string comparison a jailer-launched VMM (whose
/// root link renders `/` on this lab's kernel, r3l4 boots 2/2b/2c) was
/// never classified InJail, so the sweep proved a live jail "Empty" and
/// the guard removed the attempt directory underneath it.
#[cfg(target_os = "linux")]
fn classify_proc_roots(jail: DirectoryId) -> std::io::Result<(Vec<u32>, Option<u32>)> {
    let mut residents = Vec::new();
    let mut first_unreadable = None;
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        match classify_root(proc_root_id(pid), jail) {
            RootLinkClass::InJail => residents.push(pid),
            RootLinkClass::Unknown if first_unreadable.is_none() => first_unreadable = Some(pid),
            _ => {}
        }
    }
    Ok((residents, first_unreadable))
}

/// The sweep's first step, pure so the fail-closed rule is testable on
/// every host: a jail root that cannot be canonicalized (it just
/// vanished, or the path cannot be resolved at all) makes the WHOLE
/// sweep [`SweepVerdict::Undetermined`] — nothing about the jail can be
/// proven, so nothing may be removed. Callers read the resolved
/// directory's [`DirectoryId`] once next to this call (the
/// canonicalization stays for this fail-closed "cannot resolve" case).
pub fn canonical_jail_root(
    canonicalized: std::io::Result<PathBuf>,
) -> Result<PathBuf, SweepVerdict> {
    canonicalized.map_err(|_| SweepVerdict::Undetermined {
        pid: None,
        reason: KeepReason::Unreadable,
    })
}

/// One sweep pass's verdict, pure: the first unreadable proc root fails
/// the pass closed ([`SweepVerdict::Undetermined`], the pid named); no
/// proven resident and nothing unreadable proves the jail empty; a
/// proven resident returns None so the sweep kills and re-reads.
pub fn sweep_pass_verdict(
    residents: &[u32],
    first_unreadable: Option<u32>,
) -> Option<SweepVerdict> {
    if let Some(pid) = first_unreadable {
        return Some(SweepVerdict::Undetermined {
            pid: Some(pid),
            reason: KeepReason::Unreadable,
        });
    }
    if residents.is_empty() {
        return Some(SweepVerdict::Empty);
    }
    None
}

/// The sweep's final verdict, pure and table-tested (`sweep_jail`'s
/// single producer call): when the caller's euid is NOT 0, an `Empty`
/// pass proves nothing — with a `hidepid` /proc mount other users'
/// processes are invisible rather than unreadable, so the empty listing
/// is downgraded to [`SweepVerdict::Undetermined`] carrying
/// [`KeepReason::Invisible`] and no pid. Root keeps the pass verdict.
/// This is the single verdict producer, so the failure guard, the
/// supervisor guard and the resume retirement all fail closed the same
/// way; availability cost for a non-root caller whose VMM runs as its
/// own uid is accepted (a conservative keep).
pub fn sweep_final_verdict(euid: u32, pass: SweepVerdict) -> SweepVerdict {
    if euid == 0 {
        return pass;
    }
    match pass {
        SweepVerdict::Empty => SweepVerdict::Undetermined {
            pid: None,
            reason: KeepReason::Invisible,
        },
        other => other,
    }
}

/// Stop everything chrooted into THIS jail: SIGKILL what the scans
/// identify, wait at most 2 s, and re-read until the deadline. The
/// verdict fails CLOSED: a process that cannot be read (an unprivileged
/// caller among other users' processes) or signalled makes the sweep
/// [`SweepVerdict::Undetermined`], naming the first such pid; a jail
/// root that cannot be canonicalized or stat-ed, or an unreadable
/// /proc, makes the whole sweep Undetermined; and a NON-ROOT caller
/// never gets an `Empty` pass ([`sweep_final_verdict`] — under hidepid
/// other users' processes are invisible). Consequence: a non-root
/// caller never has a failed spawn's artifacts
/// removed once a jailer may have started; root is unaffected.
#[cfg(target_os = "linux")]
fn sweep_jail(jail_root: &Path) -> SweepVerdict {
    let canonical = match canonical_jail_root(std::fs::canonicalize(jail_root)) {
        Ok(canonical) => canonical,
        Err(verdict) => return verdict,
    };
    // The jail root's directory id is read ONCE per sweep, next to the
    // canonicalization: the passes compare ids and never path strings,
    // because the jailer-launched VMM's `/proc/<pid>/root` readlinks as
    // `/` on this lab's kernel (r3l4 boots 2/2b/2c) while its root
    // directory IS this jail — the string comparison classified every
    // live jail "Empty" and the guard removed the attempt directory
    // underneath the running VMM. A root that cannot be stat-ed proves
    // nothing, so the whole sweep is Undetermined.
    let jail = match directory_id(&canonical) {
        Ok(jail) => jail,
        Err(_) => {
            return SweepVerdict::Undetermined {
                pid: None,
                reason: KeepReason::Unreadable,
            };
        }
    };
    // The euid is read ONCE per sweep: every pass judges with the same
    // caller identity.
    let euid = caller_euid();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let (residents, first_unreadable) = match classify_proc_roots(jail) {
            Ok(pass) => pass,
            Err(_) => {
                return SweepVerdict::Undetermined {
                    pid: None,
                    reason: KeepReason::Unreadable,
                };
            }
        };
        for pid in &residents {
            // SAFETY: kill takes a pid and a signal number.
            unsafe { libc::kill(*pid as i32, libc::SIGKILL) };
        }
        if let Some(pass) = sweep_pass_verdict(&residents, first_unreadable) {
            return sweep_final_verdict(euid, pass);
        }
        if std::time::Instant::now() >= deadline {
            return SweepVerdict::Occupied {
                pid: residents.first().copied(),
            };
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

pub(crate) const MANAGED_SPAWN_HOLD: &str = "managed-spawn-uncertain";

fn finish_spawn_error(
    error: String,
    jailer_started: bool,
    managed: bool,
    legacy_cleanup: impl FnOnce(String) -> String,
) -> String {
    if managed && jailer_started {
        return format!(
            "{MANAGED_SPAWN_HOLD}: preserving attempt directory and provider footprint: {error}"
        );
    }
    legacy_cleanup(error)
}

#[cfg(target_os = "linux")]
fn require_previous_jails_quiet(state: &Path, previous: &ProviderArtifacts) -> Result<(), String> {
    for jail in &previous.jails {
        let directory = state.join(jail);
        let id = directory_id(&directory.join("root")).map_err(|e| e.to_string())?;
        let (residents, unknown) = classify_proc_roots(id).map_err(|e| e.to_string())?;
        let proof = sweep_pass_verdict(&residents, unknown)
            .map(|verdict| sweep_final_verdict(caller_euid(), verdict));
        if !matches!(proof, Some(SweepVerdict::Empty))
            || probe_api_socket_in_state(
                state,
                &directory
                    .join("root")
                    .join(JAIL_API_SOCK.trim_start_matches('/')),
            ) != ApiProbe::Silent
        {
            return Err("managed resume: prior jail is occupied or not provably quiet".into());
        }
    }
    Ok(())
}

/// The failure guard for a spawn that has already created its attempt
/// directory: stop everything the jailer may have left chrooted into this
/// jail, then remove exactly what this spawn created so the SAME command
/// can be retried. The remove-or-keep decision is the pure
/// [`guard_verdict`]: when the jail cannot be proven empty, nothing is
/// removed and the error names the blocking pid (or "an unreadable
/// process"). A non-root caller never gets a removal once the jailer was
/// started ([`sweep_final_verdict`]: other users' processes may be
/// unreadable or invisible under hidepid; root is unaffected) — the jail
/// stays and the error names the pid or the non-root reason. Removal
/// failures are ignored but NAMED in the error text.
#[cfg(target_os = "linux")]
fn failed_spawn_guard(
    intent: &str,
    created: &CreatedArtifacts,
    layout: &FirecrackerLayout,
    jailer_started: bool,
    uid: u32,
    gid: u32,
    mut error: String,
) -> String {
    let mut blocking_pid = None;
    let mut sweep = None;
    if jailer_started {
        // When the API socket already answers, the identified VMM goes
        // first: the peer credentials prove which process it is, and a
        // signed signal beats a blind sweep.
        let api_socket = &layout.api_socket;
        if probe_api_socket(api_socket) == ApiProbe::Answering {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            if let Ok(identity) =
                resolve_vmm_identity(api_socket, &layout.jail_root, uid, gid, deadline)
                && !terminate_vmm(identity.pid)
            {
                blocking_pid = Some(identity.pid);
            }
        }
        // Then ALWAYS sweep /proc: the attempt directory was created
        // exclusively moments ago, so any process chrooted into it is
        // this spawn's. When the sweep cannot name a pid but the socket
        // terminate already named one, that pid is the error's name (the
        // reason is kept — a non-root caller keeps the non-root reason).
        let verdict = sweep_jail(&layout.jail_root);
        sweep = Some(match verdict {
            SweepVerdict::Undetermined { pid: None, reason } => SweepVerdict::Undetermined {
                pid: blocking_pid,
                reason,
            },
            other => other,
        });
    }
    match guard_verdict(jailer_started, sweep) {
        GuardDecision::Remove => {
            let plan = failed_spawn_cleanup_plan(intent, created);
            let failures = remove_created_artifacts(&plan, created.attempt_dir.as_deref());
            if !failures.is_empty() {
                error.push_str(&format!(
                    "; cleanup could not remove {}",
                    failures.join("; ")
                ));
            }
        }
        GuardDecision::Keep { pid, reason } => {
            error.push_str(&kept_jail_text(&layout.attempt_dir, pid, reason));
        }
    }
    error
}

/// The message for a failure of the supervisor AFTER the provider spawn
/// returned: names what failed, then how the started VMM was disposed of
/// — stopped with its jail removed (the guard's Remove verdict), or the
/// jail kept with the pid (or "an unreadable process") that could not be
/// provably stopped, or with the non-root visibility reason
/// ([`KeepReason::Invisible`]). Pure: the wording is table-tested on
/// every host.
pub fn supervisor_failure_message(what: &str, decision: GuardDecision) -> String {
    match decision {
        GuardDecision::Remove => format!(
            "{what}; the started VMM was stopped and its jail was removed; \
             no instance record was kept"
        ),
        GuardDecision::Keep { pid: Some(pid), .. } => format!(
            "{what}; the started VMM (pid {pid}) was not provably stopped and the \
             jail was kept; no instance record was kept"
        ),
        GuardDecision::Keep {
            pid: None,
            reason: KeepReason::Unreadable,
        } => format!(
            "{what}; an unreadable process was not provably stopped and the jail \
             was kept; no instance record was kept"
        ),
        GuardDecision::Keep {
            pid: None,
            reason: KeepReason::Invisible,
        } => format!(
            "{what}; the jail was kept: {INVISIBLE_PROCESSES_REASON}; \
             no instance record was kept"
        ),
    }
}

/// The supervisor's cleanup for a failure AFTER the provider spawn
/// returned: stop the recorded provider pid first, then the same
/// fail-closed /proc sweep, then remove exactly the recorded artifacts
/// per the guard verdict ([`guard_verdict`] with the jailer started —
/// a VMM was running). Returns the informative message
/// ([`supervisor_failure_message`]); removal failures are ignored but
/// NAMED in it. Linux glue only; the decision and its wording are pure
/// and tested.
#[cfg(target_os = "linux")]
pub fn supervisor_spawn_failure(spawned: &SpawnedVmm, intent: &str, what: String) -> String {
    // The recorded provider identity goes first: a signed signal beats a
    // blind sweep.
    terminate_vmm(spawned.pid);
    // When the sweep cannot name a pid, the recorded one is the name.
    let verdict = sweep_jail(&spawned.jail_root);
    let sweep = Some(match verdict {
        SweepVerdict::Undetermined { pid: None, reason } => SweepVerdict::Undetermined {
            pid: Some(spawned.pid),
            reason,
        },
        other => other,
    });
    let decision = guard_verdict(true, sweep);
    let mut message = supervisor_failure_message(&what, decision.clone());
    if let GuardDecision::Remove = decision {
        let plan = failed_spawn_cleanup_plan(intent, &spawned.created);
        let failures = remove_created_artifacts(&plan, spawned.created.attempt_dir.as_deref());
        if !failures.is_empty() {
            message.push_str(&format!(
                "; cleanup could not remove {}",
                failures.join("; ")
            ));
        }
    }
    message
}

/// The preflight verdict for a jailer running with its own stdio: a
/// jailer that exits non-zero before daemonizing never produces a VMM,
/// so the typed error carries the first bytes of its log and the failure
/// is visible at once instead of as a socket timeout. An exit 0 (a
/// daemonizing jailer hands off at once) or a jailer still running keeps
/// the spawn on the normal socket wait; the child is never killed nor
/// waited on here.
pub fn jailer_exit_verdict(
    status: Option<std::process::ExitStatus>,
    log_head: &str,
) -> Result<(), String> {
    match status {
        None => Ok(()),
        Some(status) if status.success() => Ok(()),
        Some(status) => Err(format!(
            "firecracker-preflight: jailer exited with {status}: {}",
            log_head.trim()
        )),
    }
}

/// How many leading bytes of the jailer log a preflight failure reports.
#[cfg(target_os = "linux")]
const JAILER_LOG_HEAD_BYTES: usize = 2048;

/// At most [`JAILER_LOG_HEAD_BYTES`] of the jailer log: the preflight
/// verdict reports the head only, and a jailer that writes megabytes of
/// stderr inside its preflight window is never read in full.
#[cfg(target_os = "linux")]
fn jailer_log_head(log_path: &Path) -> String {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(log_path) else {
        return String::new();
    };
    let mut head = Vec::new();
    if file
        .take(JAILER_LOG_HEAD_BYTES as u64)
        .read_to_end(&mut head)
        .is_err()
    {
        return String::new();
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// Start the jailer with explicit stdio: stdin and stdout are null and
/// stderr goes to `log_path` (created by vmicro, outside the chroot root,
/// so it disappears with the attempt directory). The caller's stdio is
/// never inherited — a daemonizing VMM must not hold vmicro's stdout or
/// stderr open, or a caller that reads vmicro's output to the end could
/// block until the VMM exits. The daemonize then sends the VMM's own
/// stdio to `/dev/null`: the guest console is NOT captured (no released
/// jailer has a `--stdio-path` to redirect it with).
#[cfg(target_os = "linux")]
fn start_jailer(jailer: &Path, args: &[String], log_path: &Path) -> Result<Child, String> {
    use std::process::{Command, Stdio};
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|error| format!("cannot open jailer log {}: {error}", log_path.display()))?;
    Command::new(jailer)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .map_err(|error| format!("cannot start jailer: {error}"))
}

/// Give a freshly started jailer up to [`API_TIMEOUT`] to either
/// daemonize (exit 0 at once) or fail loudly: poll `try_wait()` every
/// 50 ms and turn a non-zero exit into [`jailer_exit_verdict`]'s typed
/// error carrying the head of its log. A jailer that is still running
/// after the window keeps the normal socket wait — it is never killed
/// and never blocked on.
#[cfg(target_os = "linux")]
fn wait_for_jailer_preflight(child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = std::time::Instant::now() + API_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return jailer_exit_verdict(Some(status), &jailer_log_head(log_path));
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => {
                return Err(format!(
                    "firecracker-preflight: cannot poll the jailer: {error}"
                ));
            }
        }
    }
}

/// Provider progress remains coupled to the host's durable lifecycle
/// writer. A failed write after reservation is an uncertain managed start.
#[cfg(target_os = "linux")]
pub(crate) enum OwnedSpawnStage<'a> {
    Reserve {
        executable: &'a str,
    },
    Prepared {
        layout: &'a FirecrackerLayout,
        workspace: &'a Path,
    },
    LaunchUncertain,
    Running {
        layout: &'a FirecrackerLayout,
        workspace: &'a Path,
        vmm: VmmIdentity,
    },
}

#[cfg(target_os = "linux")]
pub(crate) type OwnedSpawnAccounting<'a> =
    dyn for<'stage> FnMut(OwnedSpawnStage<'stage>) -> Result<(), String> + 'a;

/// One jailed spawn attempt. Every refusal runs BEFORE any effect; the
/// effects then happen in a fixed order (state directory, exclusive jail
/// skeleton, workspace, staging, jailer, API probes) and a failure guard
/// keeps the state root retryable: a failed spawn that ran the guard
/// leaves the state root such that the SAME command can be retried (for
/// `create`: no `workspace_already_exists`, no
/// `firecracker_jail_already_exists` — the attempt directory and the
/// create-only files are removed, and a VMM left behind in the jail is
/// stopped by a /proc sweep or the error names the pid that could not be
/// provably stopped and the jail is left in place). The jailer daemonizes
/// WITHOUT a guest console: no released jailer has `--stdio-path` (v1.19.0
/// rejects the argument), so the daemonize sends the VMM's own stdio to
/// `/dev/null` and the guest console is NOT captured — only the jailer's
/// own preflight stderr is kept in `jailer.log`. Once the API socket
/// proves the jailer finished, `<jail_root>/dev/kvm` is verified to be a
/// character device the VMM identity can read and write (the jailer
/// creates the node; it refuses over an existing one). The sweep fails
/// closed: on a host where the caller cannot read every process's root
/// link (a non-root caller among other users' processes; root is
/// unaffected) it cannot prove the jail empty, so a failed spawn keeps
/// its artifacts once the jailer was started and the error names the
/// first unreadable pid.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    spec: &SpawnSpec,
    state: &Path,
    fc: &Path,
    jailer: &Path,
    mkfs: &Path,
    uid: u32,
    gid: u32,
    file_digest: &dyn Fn(&Path) -> Result<String, String>,
    mut account: Option<&mut OwnedSpawnAccounting<'_>>,
) -> Result<SpawnedVmm, String> {
    use std::process::Command;
    // This profile has no NIC, and the jailer is not joined to a custom
    // network namespace. Its provider and disk tools are the only dependencies.
    let LaunchTools {
        firecracker: fc,
        jailer,
        mkfs,
    } = resolve_launch_tools(fc, jailer, mkfs, resolve_executable)?;
    // ---- every refusal below runs BEFORE any effect ----
    for (label, p) in [
        ("firecracker", &fc),
        ("jailer", &jailer),
        ("mkfs.ext4", &mkfs),
    ] {
        if !p.is_file() {
            return Err(format!("{label} binary is missing: {}", p.display()));
        }
    }
    for (what, p) in [("kernel", &spec.kernel), ("rootfs", &spec.rootfs)] {
        if !p.is_file() {
            return Err(format!("required image file is missing: {}", p.display()));
        }
        // The images must also be openable by the caller: staging links or
        // copies them, and an unreadable file would only fail later, after
        // effects.
        if let Err(error) = std::fs::OpenOptions::new().read(true).open(p) {
            return Err(format!("cannot read {what} image {}: {error}", p.display()));
        }
    }
    let exec = exec_file_name(&fc).map_err(str::to_string)?;
    if spec.intent == "resume" && spec.shutdown_attempt.is_none() {
        let previous = spec
            .prior_footprint
            .as_ref()
            .ok_or("missing prior jail proof")?;
        if &read_resume_manifest(state, &spec.name)? != previous {
            return Err("prior jail manifest changed before provider dispatch".into());
        }
        resume_manifest_entries(previous, &exec, &spec.jail_id)?;
        require_previous_jails_quiet(state, previous)?;
    }
    let layout = firecracker_layout(state, &exec, &spec.jail_id)?;
    // A jail directory is never reused, and a non-positive guest vsock
    // port has no listener; both refuse before any effect.
    refuse_existing_jail(&layout.attempt_dir)?;
    if spec.port == 0 {
        return Err("firecracker_vsock_port_invalid: the guest vsock port must be positive".into());
    }
    // The privilege and ownership decisions run before ANY effect (no
    // state, no jail, no workspace): an unprivileged caller without the
    // capabilities the jailer and the provider consume is refused here,
    // and so is one whose uid differs from the VMM uid without the
    // privilege to stage a disk the VMM can open. The capability mask is
    // read once per spawn.
    let euid = caller_euid();
    let capabilities = effective_capabilities();
    jail_privilege_decision(euid, capabilities, uid)?;
    let ownership = workspace_ownership_decision(can_chown(euid, capabilities), euid, uid)
        .map_err(str::to_string)?;
    // KVM must exist and be openable by THIS caller, and the VMM identity
    // must be able to read the bundle by mode bits (staging hard-links
    // the pinned objects, so no later mode change can rescue them).
    kvm_available().map_err(|error| format!("firecracker_kvm_unavailable: {error}"))?;
    bundle_readable_by(&spec.kernel, uid, gid, "kernel")?;
    bundle_readable_by(&spec.rootfs, uid, gid, "rootfs")?;
    let jailer_version = Command::new(&jailer)
        .arg("--version")
        .output()
        .map_err(|e| format!("cannot probe jailer version: {e}"))?;
    if !jailer_version.status.success() {
        return Err("firecracker-preflight: jailer --version failed".into());
    }
    let jailer_version = parse_version_output(&String::from_utf8_lossy(&jailer_version.stdout))
        .ok_or("firecracker-preflight: cannot parse jailer version")?;
    let managed = spec.shutdown_attempt.is_some();
    if managed != account.is_some() {
        return Err("managed Firecracker spawn is missing its durable footprint writer".into());
    }
    // ---- effects, in this order ----
    // (1) the state directory, then the workspace refusal or open.
    std::fs::create_dir_all(state)
        .map_err(|e| format!("cannot create Firecracker state directory: {e}"))?;
    let workspace_file_name = format!("workspace-{}-{}.ext4", spec.name, spec.generation);
    let workspace = state.join(&workspace_file_name);
    let metadata = state.join(&spec.name).join("disk.json");
    let manifest = state.join(&spec.name).join("provider.json");
    let instance_dir = state.join(&spec.name);
    let identity = WorkspaceIdentity {
        disk_id: spec.disk_id.clone(),
        digest: spec.digest.clone(),
    };
    if spec.intent == "create" {
        let instance_marker = instance_dir.join("instance.json");
        if std::fs::symlink_metadata(&metadata).is_ok()
            || std::fs::symlink_metadata(&instance_marker).is_ok()
            || workspace.exists()
        {
            return Err("workspace_already_exists".into());
        }
    } else {
        open_workspace_disk(&workspace, &metadata, &identity)?;
    }
    if let Some(record) = account.as_mut() {
        record(OwnedSpawnStage::Reserve { executable: &exec })
            .map_err(|error| format!("{MANAGED_SPAWN_HOLD}: reserve footprint: {error}"))?;
    }
    // (2) from here the failure guard runs on ANY failure: it stops what
    // the jailer may have left in this jail and removes what this spawn
    // created, so the same command can be retried. Everything the guard
    // may have to remove is recorded up front; the attempt directory
    // itself is recorded the moment its exclusive create succeeds.
    let mut created = CreatedArtifacts {
        instance_dir: Some(instance_dir),
        ..Default::default()
    };
    if spec.intent == "create" {
        created.workspace = Some(workspace.clone());
        created.metadata = Some(metadata.clone());
        if !managed {
            created.provider_manifest = Some(manifest.clone());
        }
    }
    let mut jailer_started = false;
    let outcome = (|| -> Result<SpawnedVmm, String> {
        // The attempt directory is created EXCLUSIVELY (`create_dir`) —
        // the never-reused rule stays atomic against races — and is a
        // guarded artifact from that moment, so a failure of the
        // skeleton below (an ENOSPC, a mode) cannot leave it behind.
        create_attempt_dir_exclusively(&layout, &mut created)?;
        prepare_jail_skeleton(&layout)?;
        // (4) the workspace create/mkfs. Generation-suffixed working
        // files: two generations of one name never share (or destroy)
        // each other's disks.
        if spec.intent == "create" {
            if let Some(parent) = metadata.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create instance metadata directory: {e}"))?;
            }
            create_workspace_disk(
                &workspace,
                &metadata,
                &identity,
                2 * 1024 * 1024 * 1024,
                |path| {
                    let out = Command::new(&mkfs)
                        .args(["-F", path.to_str().ok_or("workspace path is not UTF-8")?])
                        .output()
                        .map_err(|e| format!("cannot run mkfs.ext4: {e}"))?;
                    if !out.status.success() {
                        return Err("workspace-format-failed: mkfs.ext4 failed".into());
                    }
                    Ok(())
                },
            )?;
        }
        if !managed {
            if spec.intent == "create" {
                write_provider_manifest(
                    &manifest,
                    &[format!("{exec}/{}", layout.short_id)],
                    &workspace_file_name,
                )?;
            } else {
                append_resume_manifest(spec, state, &exec, &workspace_file_name)?;
            }
        }
        // (6) staging: directories the VMM uid can traverse (done above),
        // the pinned kernel and rootfs as hard links (or a verified copy),
        // and the VM's own workspace disk linked and owned by the jail
        // identity. The jail's dev/kvm node is NOT staged: the jailer
        // creates it itself and refuses over an existing node.
        stage_bundle_asset(
            &spec.kernel,
            &layout.jail_root.join(JAIL_KERNEL_PATH),
            file_digest,
        )?;
        stage_bundle_asset(
            &spec.rootfs,
            &layout.jail_root.join(JAIL_ROOTFS_PATH),
            file_digest,
        )?;
        stage_workspace_disk(&workspace, &layout.jail_root.join(JAIL_WORKSPACE_PATH))?;
        apply_workspace_ownership(&workspace, ownership, uid, gid)?;
        verify_stage_access(&layout, uid, gid)?;
        if let Some(record) = account.as_mut() {
            record(OwnedSpawnStage::Prepared {
                layout: &layout,
                workspace: &workspace,
            })?;
            record(OwnedSpawnStage::LaunchUncertain)?;
        }
        // (7) the jailer, with its own stdio and a bounded preflight
        // window: a jailer that fails before daemonizing is a typed error
        // at once, carrying the head of its log, instead of a 15-second
        // socket timeout; a daemonizing jailer exits 0 and falls through
        // to the socket wait. The daemonize sends the VMM's own stdio to
        // /dev/null — no released jailer has `--stdio-path` — so the
        // guest console is NOT captured. The child is never killed and
        // never waited on here.
        let args = jailer_argv(&layout.short_id, &fc, state, uid, gid);
        let jailer_log = layout.attempt_dir.join("jailer.log");
        let mut jailer_child = start_jailer(&jailer, &args, &jailer_log)?;
        jailer_started = true;
        wait_for_jailer_preflight(&mut jailer_child, &jailer_log)?;
        // (8) the socket wait, the KVM verification, the API probes, the
        // VMM identity, configure. The socket proves the jailer finished —
        // it created the jail's dev/kvm node before daemonizing, so this
        // is the first moment the node can be verified (through the guard).
        let fc_socket = layout.api_socket.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !fc_socket.exists() {
            if std::time::Instant::now() > deadline {
                return Err("firecracker-socket-timeout: control socket did not appear".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        verify_jail_kvm(&layout.jail_root, uid, gid)?;
        // Keep the API probes separate from guest RPC and do not start the VM
        // until the VMM reports a version matching its jailer.
        api_get(&fc_socket, "/")?;
        let version = api_get(&fc_socket, "/version")?;
        let vmm_version = version
            .body
            .get("firecracker_version")
            .or_else(|| version.body.get("version"))
            .and_then(serde_json::Value::as_str)
            .ok_or("firecracker-preflight: /version omitted version")?;
        let expected_version = std::env::var("VMICRO_FC_VERSION").ok();
        compare_provider_versions(vmm_version, &jailer_version, expected_version.as_deref())?;
        // Identify the long-lived VMM behind the API socket BEFORE the VM is
        // configured: the jailer launcher exits on --daemonize, and the
        // process that called listen(2) on the API socket is the VMM —
        // SO_PEERCRED names it to any client, and the identity is proven
        // against the jail identity, the /proc start token and the jail
        // root before it is recorded in the instance registry.
        let vsock = layout.vsock_socket.clone();
        let identity_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let identity =
            resolve_vmm_identity(&fc_socket, &layout.jail_root, uid, gid, identity_deadline)?;
        let boot_args = boot_args_for_attempt(
            std::env::consts::ARCH,
            spec.port,
            spec.shutdown_attempt.as_deref(),
        )?;
        if managed {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let checkpoint = layout.attempt_dir.join("managed-vmm-identity.json");
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(checkpoint)
                .map_err(|error| error.to_string())?;
            let bytes = serde_json::to_vec(&serde_json::json!({
                "schema": 1, "pid": identity.pid, "proc_start": identity.proc_start,
                "attempt_id": spec.shutdown_attempt, "generation": spec.generation,
                "disk_id": spec.disk_id
            }))
            .map_err(|error| error.to_string())?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .and_then(|()| std::fs::File::open(&layout.attempt_dir)?.sync_all())
                .map_err(|error| error.to_string())?;
        }
        configure_and_start(&fc_socket, spec, &boot_args, spec.cid).inspect_err(|_| {
            if !managed {
                terminate_vmm(identity.pid);
            }
        })?;
        if let Some(record) = account.as_mut() {
            record(OwnedSpawnStage::Running {
                layout: &layout,
                workspace: &workspace,
                vmm: identity,
            })?;
        }
        Ok(SpawnedVmm {
            pid: identity.pid,
            proc_start: identity.proc_start,
            vsock_socket: vsock,
            attempt_dir: layout.attempt_dir.clone(),
            jail_root: layout.jail_root.clone(),
            created: created.clone(),
        })
    })();
    match outcome {
        Ok(spawned) => Ok(spawned),
        Err(error) => Err(finish_spawn_error(
            error,
            jailer_started || account.is_some(),
            managed,
            |error| {
                failed_spawn_guard(
                    &spec.intent,
                    &created,
                    &layout,
                    jailer_started,
                    uid,
                    gid,
                    error,
                )
            },
        )),
    }
}

// firecracker vsock protocol (Firecracker v1.19.0, verified against its
// source, src/vmm/src/devices/virtio/vsock/unix/muxer.rs): a host-initiated
// connection over the vsock UDS is ONE text line — `connect <port>\n` (at
// most 32 bytes, the port parsed as u32; anything else the VMM refuses as
// InvalidPortRequest) — and the VMM answers `OK <local_port>\n` once the
// guest responds. From then on the stream is RAW bytes in both directions:
// no headers, no credit updates, no packet boundaries; a guest RST, a
// missing listener or the kill timer just closes the stream (EOF). Older
// Firecracker releases that expected binary vsock packets are NOT supported
// by this dialer.
pub struct VsockDialer {
    path: PathBuf,
    port: u32,
}
impl VsockDialer {
    pub fn new(path: PathBuf, port: u32) -> Self {
        Self { path, port }
    }

    // ONE handshake attempt over the vsock UDS: connect, write the request
    // line, read and parse the reply line. The failure is classified for
    // the retry loop in `dial`; both socket directions are bounded by the
    // remaining dial deadline.
    fn connect_once(&self, d: std::time::Instant) -> Result<VsockStream, VsockAttemptError> {
        use std::io::{Read, Write};
        let mut s = std::os::unix::net::UnixStream::connect(&self.path)
            .map_err(VsockAttemptError::Connect)?;
        let timeout = d
            .saturating_duration_since(std::time::Instant::now())
            .max(std::time::Duration::from_millis(1));
        s.set_read_timeout(Some(timeout))
            .map_err(VsockAttemptError::Fatal)?;
        s.set_write_timeout(Some(timeout))
            .map_err(VsockAttemptError::Fatal)?;
        s.write_all(format!("connect {}\n", self.port).as_bytes())
            .map_err(VsockAttemptError::Fatal)?;
        // The reply is one line: at most 64 bytes, up to and including the
        // newline, under the dial deadline.
        let mut line = Vec::with_capacity(16);
        let mut byte = [0u8; 1];
        loop {
            if line.len() == 64 {
                return Err(VsockAttemptError::Fatal(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Firecracker vsock negotiation line has no newline within 64 bytes",
                )));
            }
            match s.read(&mut byte) {
                Ok(0) => {
                    return Err(VsockAttemptError::Closed(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!(
                            "Firecracker closed the vsock negotiation before a reply: the \
                             guest agent is not listening on port {}, or Firecracker closed \
                             the connection",
                            self.port
                        ),
                    )));
                }
                Ok(_) => line.push(byte[0]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(VsockAttemptError::Fatal(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "vsock dial deadline",
                    )));
                }
                Err(error) => return Err(VsockAttemptError::Fatal(error)),
            }
            if byte[0] == b'\n' {
                break;
            }
        }
        // Exactly `OK <decimal u32>\n`; any other line is refused (quoted,
        // bounded at the 64 bytes read). The VMM's local port is accepted
        // but not used: from here the stream is raw bytes in both
        // directions.
        let ok_port = line
            .strip_suffix(b"\n")
            .and_then(|l| l.strip_prefix(b"OK "))
            .filter(|p| !p.is_empty() && p.iter().all(|b| b.is_ascii_digit()))
            .and_then(|p| std::str::from_utf8(p).ok())
            .and_then(|p| p.parse::<u32>().ok());
        if ok_port.is_none() {
            let quoted = String::from_utf8_lossy(&line);
            return Err(VsockAttemptError::Fatal(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected Firecracker vsock negotiation reply {quoted:?}"),
            )));
        }
        Ok(VsockStream { socket: s })
    }
}
pub struct VsockStream {
    socket: std::os::unix::net::UnixStream,
}
impl std::io::Read for VsockStream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.socket, b)
    }
}
impl std::io::Write for VsockStream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(&mut self.socket, b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}
#[cfg(target_os = "linux")]
impl VsockStream {
    /// Kernel credentials on the same established stream as guest control.
    pub(crate) fn peer_credentials(&self) -> std::io::Result<PeerCred> {
        proc_identity::peer_credentials(&self.socket)
    }
}

impl micro_rpc::ByteStream for VsockStream {
    // EINVAL (22) is tolerated silently, exactly as in
    // `micro_rpc::unix::ByteStream for UnixStream`: macOS rejects the
    // socket timeouts on a Unix socket whose peer already closed. That
    // state is fail-closed anyway — the pending read/write surfaces EOF
    // immediately instead of blocking.
    fn set_deadline(&mut self, d: std::time::Instant) -> std::io::Result<()> {
        const EINVAL: i32 = 22;
        let t = d
            .saturating_duration_since(std::time::Instant::now())
            .max(std::time::Duration::from_millis(1));
        if let Err(error) = self.socket.set_read_timeout(Some(t))
            && error.raw_os_error() != Some(EINVAL)
        {
            return Err(error);
        }
        if let Err(error) = self.socket.set_write_timeout(Some(t))
            && error.raw_os_error() != Some(EINVAL)
        {
            return Err(error);
        }
        Ok(())
    }
}
// One handshake attempt's failure, classified for the retry loop in `dial`:
// a closed stream (the guest agent not listening yet) and a failed connect
// are retried until the dial deadline; a present-but-wrong reply line, a
// reply read that overran the deadline and a failed write fail at once, so
// the retry never masks a real protocol error.
enum VsockAttemptError {
    Closed(std::io::Error),
    Connect(std::io::Error),
    Fatal(std::io::Error),
}
fn vsock_dial_timeout() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "vsock dial deadline")
}

impl micro_rpc::ByteStreamDialer for VsockDialer {
    type Stream = VsockStream;
    fn dial(&self, d: std::time::Instant) -> std::io::Result<VsockStream> {
        // The pre-dial passed-deadline check stays first.
        if std::time::Instant::now() >= d {
            return Err(vsock_dial_timeout());
        }
        // A command issued right after `spawn` finds the guest agent not
        // listening yet: the VMM closes the negotiation stream, which one
        // attempt reports as ConnectionReset at once (the R3-L6 sixth run).
        // Retry the WHOLE handshake — connect again, write the line again,
        // read the reply again — until the caller's deadline, with a short
        // constant pause between attempts; the final wait is capped at the
        // deadline, so it never overshoots it by more than the pause.
        const ATTEMPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);
        // The last closed-stream error: when the deadline is exhausted, the
        // dial ends with it — byte-identical to the single-attempt error —
        // so an agent that never listens still reports ConnectionReset
        // naming the port, not the deadline. Connect errors are not kept:
        // an exhausted deadline is reported as the deadline.
        let mut last_closed: Option<std::io::Error> = None;
        loop {
            if std::time::Instant::now() >= d {
                return Err(last_closed.unwrap_or_else(vsock_dial_timeout));
            }
            match self.connect_once(d) {
                Ok(stream) => return Ok(stream),
                Err(VsockAttemptError::Fatal(error)) => return Err(error),
                Err(VsockAttemptError::Closed(error)) => last_closed = Some(error),
                Err(VsockAttemptError::Connect(_)) => {}
            }
            std::thread::sleep(
                ATTEMPT_PAUSE.min(d.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_rejects_untrusted_inputs_and_checks_unix_boundary() {
        let jail_id = "0123456789abcdef";
        assert!(firecracker_layout(Path::new("relative"), "firecracker", jail_id).is_err());
        assert!(
            firecracker_layout(Path::new("/tmp/fc"), "other/binary", jail_id)
                .unwrap_err()
                .contains("invalid_firecracker_layout")
        );
        assert!(
            firecracker_layout(Path::new("/tmp/fc"), "..", jail_id)
                .unwrap_err()
                .contains("invalid_firecracker_layout")
        );
        assert!(
            firecracker_layout(Path::new("/tmp/fc"), "firecracker", "bad")
                .unwrap_err()
                .contains("invalid_firecracker_layout")
        );
        // A 32-hex-digit attempt id is NOT a jail id: the layout takes only
        // the derived 16-digit jail id.
        assert!(
            firecracker_layout(Path::new("/tmp/fc"), "firecracker", &jail_id.repeat(2))
                .unwrap_err()
                .contains("invalid_firecracker_layout")
        );
        let layout = firecracker_layout(Path::new("/tmp/fc"), "firecracker", jail_id).unwrap();
        assert_eq!(layout.short_id, "0123456789abcdef");
        assert_eq!(
            layout.attempt_dir,
            Path::new("/tmp/fc/firecracker/0123456789abcdef")
        );
        assert_eq!(
            layout.api_socket,
            Path::new("/tmp/fc/firecracker/0123456789abcdef/root/run/api.sock")
        );
        assert_eq!(
            layout.vsock_socket,
            Path::new("/tmp/fc/firecracker/0123456789abcdef/root/run/vsock.sock")
        );
        let long = PathBuf::from(format!("/{}", "b".repeat(70)));
        let refusal = firecracker_layout(&long, "firecracker", jail_id).unwrap_err();
        let offending = long
            .join("firecracker")
            .join("0123456789abcdef")
            .join("root/run/api.sock");
        assert!(
            refusal.contains("firecracker_unix_path_too_long"),
            "{refusal}"
        );
        assert!(
            refusal.contains(&format!(
                "{} is {} bytes",
                offending.display(),
                offending.as_os_str().as_encoded_bytes().len()
            )),
            "{refusal}"
        );
        assert!(
            refusal.contains("the state directory must be shorter"),
            "{refusal}"
        );
        assert!(
            firecracker_layout(
                Path::new(&format!("/{}", "b".repeat(10))),
                "firecracker",
                jail_id
            )
            .is_ok()
        );
    }

    #[test]
    fn exec_file_name_takes_the_resolved_binary_name() {
        assert_eq!(
            exec_file_name(Path::new("/opt/fc/bin/firecracker-v1.19.0")).unwrap(),
            "firecracker-v1.19.0"
        );
        assert_eq!(
            exec_file_name(Path::new("firecracker")).unwrap(),
            "firecracker"
        );
        assert!(exec_file_name(Path::new("/")).is_err());
        assert!(exec_file_name(Path::new("/a/..")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn spawn_refuses_an_existing_jail_directory_before_any_effect() {
        let root = std::env::temp_dir().join(format!("vmicro-fc-jail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let attempt_dir = root.join("firecracker").join("0123456789abcdef");
        assert!(refuse_existing_jail(&attempt_dir).is_ok());
        std::fs::create_dir_all(&attempt_dir).unwrap();
        let refusal = refuse_existing_jail(&attempt_dir).unwrap_err();
        assert!(
            refusal.contains("firecracker_jail_already_exists"),
            "{refusal}"
        );
        assert!(refusal.contains("0123456789abcdef"), "{refusal}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn workspace_create_and_resume_are_identity_bound_and_resume_is_read_only() {
        let dir = std::env::temp_dir().join(format!("vmicro-fc-workspace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let disk = dir.join("workspace.ext4");
        let metadata = dir.join("disk.json");
        let identity = WorkspaceIdentity {
            disk_id: "disk-a".into(),
            digest: "sha256:pin".into(),
        };
        let mut formats = 0;
        create_workspace_disk(&disk, &metadata, &identity, 4096, |_| {
            formats += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(formats, 1);
        let before = std::fs::metadata(&disk).unwrap().len();
        drop(open_workspace_disk(&disk, &metadata, &identity).unwrap());
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), before);
        let foreign = WorkspaceIdentity {
            digest: "sha256:foreign".into(),
            ..identity.clone()
        };
        assert!(
            open_workspace_disk(&disk, &metadata, &foreign)
                .unwrap_err()
                .contains("identity_mismatch")
        );
        assert_eq!(formats, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn preflight_preserves_unknowns_and_refuses_version_or_digest_mismatch() {
        let report = preflight_report(None, None, None, None, "sha256:pinned").unwrap();
        assert_eq!(
            report.kvm_accessible,
            Evidence::Unknown("kvm_probe_unavailable")
        );
        assert_eq!(
            report.vmm_version,
            Evidence::Unknown("vmm_version_unavailable")
        );
        assert_eq!(
            preflight_report(Some(true), Some("v1".into()), Some("v2".into()), None, "x"),
            Err("firecracker_version_mismatch")
        );
        assert_eq!(
            preflight_report(
                None,
                None,
                None,
                Some("sha256:other".into()),
                "sha256:pinned"
            ),
            Err("firecracker_image_digest_mismatch")
        );
    }

    #[test]
    fn nicless_spawn_resolves_no_host_network_program() {
        let mut requested = Vec::new();
        let tools = resolve_launch_tools(
            Path::new("/fixture/firecracker"),
            Path::new("/fixture/jailer"),
            Path::new("/fixture/mkfs.ext4"),
            |path, label| {
                requested.push(label.to_owned());
                Ok(path.to_path_buf())
            },
        )
        .unwrap();
        assert_eq!(requested, ["firecracker", "jailer", "mkfs.ext4"]);
        assert_eq!(tools.firecracker, Path::new("/fixture/firecracker"));
        assert_eq!(tools.jailer, Path::new("/fixture/jailer"));
        assert_eq!(tools.mkfs, Path::new("/fixture/mkfs.ext4"));
    }

    #[test]
    fn config_has_no_network_interface_or_api_socket() {
        let config = config_json(
            Path::new("/kernel"),
            Path::new("/base"),
            Path::new("/workspace"),
            2,
            512,
            3,
            Path::new(JAIL_VSOCK_UDS),
            guest_boot_args("x86_64").unwrap(),
        );
        assert!(config.get("network-interfaces").is_none());
        assert!(config.to_string().find("firecracker.socket").is_none());
        assert_eq!(config["drives"][0]["is_read_only"], true);
        assert_eq!(config["drives"][1]["drive_id"], "workspace");
        assert!(config.get("vsock").is_some());
    }

    #[test]
    fn argv_and_json_shapes() {
        assert_eq!(
            jailer_argv(
                "0123456789abcdef",
                Path::new("/fc"),
                Path::new("/jail"),
                1000,
                1000,
            ),
            [
                "--chroot-base-dir",
                "/jail",
                "--exec-file",
                "/fc",
                "--id",
                "0123456789abcdef",
                "--uid",
                "1000",
                "--gid",
                "1000",
                "--daemonize",
                // No released jailer has --stdio-path (v1.19.0 rejects
                // it): the daemonize sends the VMM's own stdio to
                // /dev/null, so the guest console is NOT captured.
                "--",
                "--api-sock",
                "/run/api.sock"
            ]
        );
        let b = boot_json(Path::new("./vmlinux"), guest_boot_args("aarch64").unwrap());
        assert_eq!(b["kernel_image_path"], "./vmlinux");
        let args = b["boot_args"].as_str().unwrap();
        assert!(args.contains("init=/vmagent --vsock-listen"), "{args}");
        assert!(args.contains("console=ttyAMA0"), "{args}");
        assert_eq!(
            machine_json(2, 512),
            serde_json::json!({"vcpu_count":2,"mem_size_mib":512})
        );
        assert_eq!(
            drive_json(Path::new("./rootfs.ext4"), true)["is_read_only"],
            true
        );
        assert_eq!(vsock_json(3, Path::new(JAIL_VSOCK_UDS))["guest_cid"], 3);
    }

    /// F4: the shared command line is per architecture and identical for
    /// both builders; an unsupported host architecture refuses.
    #[test]
    fn owned_firecracker_boot_args_bind_shutdown_to_the_exact_attempt() {
        let attempt = "0123456789abcdef0123456789abcdef";
        for arch in ["aarch64", "x86_64"] {
            let args = boot_args_for_attempt(arch, 1024, Some(attempt)).unwrap();
            assert!(args.ends_with(&format!("--vsock-listen 1024 --shutdown-attempt {attempt}")));
            assert_eq!(
                boot_args_for_attempt(arch, 1024, None).unwrap(),
                guest_boot_args(arch).unwrap()
            );
            assert!(boot_args_for_attempt(arch, 1024, Some("bad attempt")).is_err());
        }
    }

    #[test]
    fn managed_failure_after_jailer_dispatch_never_uses_legacy_cleanup() {
        let hold = finish_spawn_error("configure response missing".into(), true, true, |_| {
            panic!("managed post-dispatch failure called legacy kill/sweep");
        });
        assert!(hold.starts_with(MANAGED_SPAWN_HOLD));
        for (jailer_started, managed) in [(false, true), (true, false)] {
            let mut calls = 0;
            let result = finish_spawn_error("test".into(), jailer_started, managed, |error| {
                calls += 1;
                error
            });
            assert_eq!(calls, 1);
            assert_eq!(result, "test");
        }
    }

    /// K2: the VMM identity verdict is a pure table over the peer
    /// credentials, the /proc start token and the jail-root identity:
    /// only a peer with the jail identity whose start token reads AND
    /// whose root directory id equals the jail root's is the VMM. Every
    /// other combination fails closed with a static reason (the typed
    /// error is `firecracker-vmm-identity-unknown: <reason>`).
    #[test]
    fn identity_verdict_table_fails_closed_on_every_unproven_input() {
        let jail_peer = PeerCred {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        };
        // Ok: the jail identity, a readable start token, the root in the
        // canonical jail — that is the VMM.
        assert_eq!(
            identity_verdict(
                Ok(jail_peer),
                Some(77777),
                RootLinkClass::InJail,
                1000,
                1000
            ),
            Ok(VmmIdentity {
                pid: 4242,
                proc_start: 77777
            })
        );
        // Connect refused: nothing answers behind the socket any more.
        assert_eq!(
            identity_verdict(
                Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED)),
                Some(77777),
                RootLinkClass::InJail,
                1000,
                1000
            ),
            Err("the API socket refused the identity probe connection")
        );
        // The probe itself failed (getsockopt on the established
        // connection — here simulated with ENOTSOCK).
        assert_eq!(
            identity_verdict(
                Err(std::io::Error::from_raw_os_error(libc::ENOTSOCK)),
                Some(77777),
                RootLinkClass::InJail,
                1000,
                1000
            ),
            Err("the peer credentials could not be read")
        );
        // uid mismatch: a peer running as another uid is never the VMM.
        assert_eq!(
            identity_verdict(
                Ok(PeerCred {
                    pid: 4242,
                    uid: 0,
                    gid: 1000
                }),
                Some(77777),
                RootLinkClass::InJail,
                1000,
                1000
            ),
            Err("the API socket peer runs as another uid than the jail identity")
        );
        // gid mismatch, checked after the uid.
        assert_eq!(
            identity_verdict(
                Ok(PeerCred {
                    pid: 4242,
                    uid: 1000,
                    gid: 0
                }),
                Some(77777),
                RootLinkClass::InJail,
                1000,
                1000
            ),
            Err("the API socket peer runs as another gid than the jail identity")
        );
        // No start token: /proc/<pid>/stat was unreadable or unparsable.
        assert_eq!(
            identity_verdict(Ok(jail_peer), None, RootLinkClass::InJail, 1000, 1000),
            Err("the /proc start token could not be read")
        );
        // The stat of its root showed another directory: outside the jail.
        assert_eq!(
            identity_verdict(
                Ok(jail_peer),
                Some(77777),
                RootLinkClass::Outside,
                1000,
                1000
            ),
            Err("the VMM root is outside the jail")
        );
        // The stat of its root could not be read: evidence absent, never a guess.
        assert_eq!(
            identity_verdict(
                Ok(jail_peer),
                Some(77777),
                RootLinkClass::Unknown,
                1000,
                1000
            ),
            Err("the VMM root link could not be read")
        );
        // Gone: the VMM exited between the probe and the stat of its root.
        assert_eq!(
            identity_verdict(Ok(jail_peer), Some(77777), RootLinkClass::Gone, 1000, 1000),
            Err("the VMM exited before its identity was proven")
        );
    }

    /// F3: the workspace ownership rule is typed and fails closed, and the
    /// capability inputs behind it parse fail-closed.
    #[test]
    fn workspace_ownership_rule_fails_closed_and_capability_inputs_parse() {
        assert_eq!(
            workspace_ownership_decision(true, 0, 1000),
            Ok(WorkspaceOwnership::Chown)
        );
        assert_eq!(
            workspace_ownership_decision(false, 1000, 1000),
            Ok(WorkspaceOwnership::Unchanged)
        );
        assert_eq!(
            workspace_ownership_decision(can_chown(0, None), 0, 1000),
            Ok(WorkspaceOwnership::Chown),
            "root can chown without any capability mask"
        );
        assert_eq!(
            workspace_ownership_decision(can_chown(1000, None), 1001, 1000),
            Err("firecracker_jail_ownership_requires_privilege")
        );
        assert!(can_chown(0, None));
        assert!(!can_chown(1000, None), "no mask means no capability");
        assert!(can_chown(1000, Some(1)));
        assert!(!can_chown(1000, Some(1 << 18)));
        assert!(capability_bit_set(Some(u64::MAX), CAP_CHOWN));
        assert!(!capability_bit_set(None, CAP_CHOWN));
        assert!(!capability_bit_set(Some(0), 64));
        assert_eq!(
            parse_cap_eff("Name:\tvmicro\nCapEff:\t000001ffffffffff\nCapBnd:\t0\n"),
            Some(0x000001ffffffffff)
        );
        assert_eq!(parse_cap_eff("Name:\tvmicro\nUid:\t1000\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
    }

    /// F2: the privilege decision is typed, fails closed on an absent
    /// mask, and names every missing capability. Root passes with no mask
    /// at all; an unprivileged caller needs the whole set, and CAP_CHOWN
    /// only when the VMM identity differs from the caller.
    #[test]
    fn jail_privilege_decision_fails_closed_and_names_missing_capabilities() {
        let all = (1u64 << CAP_SYS_CHROOT)
            | (1u64 << CAP_SETUID)
            | (1u64 << CAP_SETGID)
            | (1u64 << CAP_KILL);
        let all_with_chown = all | (1u64 << CAP_CHOWN);
        // Root passes without any capability mask.
        assert_eq!(jail_privilege_decision(0, None, 1000), Ok(()));
        // A same-uid unprivileged caller with the full set passes.
        assert_eq!(jail_privilege_decision(1000, Some(all), 1000), Ok(()));
        // A differing fc_uid needs CAP_CHOWN on top.
        assert_eq!(
            jail_privilege_decision(1000, Some(all_with_chown), 1001),
            Ok(())
        );
        // An absent mask means no capability: every required name appears.
        let none = jail_privilege_decision(1000, None, 1000).unwrap_err();
        assert!(
            none.contains(
                "firecracker_jail_privilege_required: an unprivileged caller needs \
                 CAP_SYS_CHROOT, CAP_SETUID, CAP_SETGID and CAP_KILL"
            ),
            "{none}"
        );
        assert!(
            none.contains("missing: CAP_SYS_CHROOT, CAP_SETUID, CAP_SETGID and CAP_KILL"),
            "{none}"
        );
        assert!(none.contains("run vmicro as root"), "{none}");
        // A differing fc_uid without the mask names CAP_CHOWN too.
        let differing = jail_privilege_decision(1000, None, 1001).unwrap_err();
        assert!(
            differing.contains(
                "needs CAP_SYS_CHROOT, CAP_SETUID, CAP_SETGID, \
                                CAP_KILL and CAP_CHOWN"
            ),
            "{differing}"
        );
        assert!(
            differing.contains(
                "missing: CAP_SYS_CHROOT, CAP_SETUID, CAP_SETGID, \
                                CAP_KILL and CAP_CHOWN"
            ),
            "{differing}"
        );
        // Each single missing bit is named, alone in `missing:`.
        for (bit, name) in [
            (CAP_SYS_CHROOT, "CAP_SYS_CHROOT"),
            (CAP_SETUID, "CAP_SETUID"),
            (CAP_SETGID, "CAP_SETGID"),
            (CAP_KILL, "CAP_KILL"),
            (CAP_CHOWN, "CAP_CHOWN"),
        ] {
            let mask = if bit == CAP_CHOWN {
                all_with_chown & !(1u64 << bit)
            } else {
                all & !(1u64 << bit)
            };
            let fc_uid = if bit == CAP_CHOWN { 1001 } else { 1000 };
            let error = jail_privilege_decision(1000, Some(mask), fc_uid).unwrap_err();
            assert!(
                error.contains(&format!("missing: {name};")),
                "bit {bit} must be named alone: {error}"
            );
        }
    }

    /// J1: the post-jailer KVM verification is a pure table over the
    /// stat result: a character device the VMM identity can read and
    /// write passes; missing, a symlink, a regular file, and a character
    /// device lacking read or write for the VMM identity all refuse,
    /// naming what was found. (The provider never creates the node — the
    /// jailer does — so no test can build one on this host; the stat
    /// inputs are synthetic.)
    #[test]
    fn jail_kvm_verdict_accepts_only_a_rw_character_device() {
        let root_device = JailKvmStat {
            character_device: true,
            symbolic_link: false,
            uid: 0,
            gid: 0,
            mode: 0o60666,
        };
        // The jailer's node (`crw 10:232`, mode 0666, root-owned): the VMM
        // identity passes through the other-bits class.
        assert_eq!(jail_kvm_verdict(Some(root_device), 1000, 1000), Ok(()));
        // Missing: no node at all.
        assert_eq!(
            jail_kvm_verdict(None, 1000, 1000),
            Err("nothing (no dev/kvm in the jail)".to_string())
        );
        // A symlink is refused outright, even to a usable node.
        let link = JailKvmStat {
            character_device: false,
            symbolic_link: true,
            uid: 0,
            gid: 0,
            mode: 0o120777,
        };
        assert_eq!(
            jail_kvm_verdict(Some(link), 1000, 1000),
            Err("a symbolic link, never accepted (mode 777)".to_string())
        );
        // A regular file (the live-run stand-in) never counts.
        let regular = JailKvmStat {
            character_device: false,
            symbolic_link: false,
            uid: 1000,
            gid: 1000,
            mode: 0o100666,
        };
        assert_eq!(
            jail_kvm_verdict(Some(regular), 1000, 1000),
            Err("not a character device (mode 666)".to_string())
        );
        // Root-owned 0600: neither read nor write for the VMM identity.
        let locked = JailKvmStat {
            character_device: true,
            symbolic_link: false,
            uid: 0,
            gid: 0,
            mode: 0o20600,
        };
        assert_eq!(
            jail_kvm_verdict(Some(locked), 1000, 1000),
            Err("a character device fc_uid 1000 cannot read (uid 0 gid 0 mode 600)".to_string())
        );
        // Group-writable but not group-readable: read is checked first.
        let write_only = JailKvmStat {
            character_device: true,
            symbolic_link: false,
            uid: 1001,
            gid: 1000,
            mode: 0o20020,
        };
        assert_eq!(
            jail_kvm_verdict(Some(write_only), 1002, 1000),
            Err(
                "a character device fc_uid 1002 cannot read (uid 1001 gid 1000 mode 20)"
                    .to_string()
            )
        );
        // Readable through the group but not writable: write is named.
        let read_only = JailKvmStat {
            character_device: true,
            symbolic_link: false,
            uid: 1001,
            gid: 1000,
            mode: 0o20040,
        };
        assert_eq!(
            jail_kvm_verdict(Some(read_only), 1002, 1000),
            Err(
                "a character device fc_uid 1002 cannot write (uid 1001 gid 1000 mode 40)"
                    .to_string()
            )
        );
        // Root as the VMM identity bypasses mode bits.
        assert_eq!(jail_kvm_verdict(Some(locked), 0, 0), Ok(()));
    }

    /// F3: a jailer that exits non-zero before daemonizing is a typed
    /// error carrying the (trimmed) head of its log; exit 0 and a jailer
    /// still running fall through to the socket wait.
    #[cfg(unix)]
    #[test]
    fn jailer_exit_verdict_passes_daemonize_and_running_and_reports_failures() {
        use std::os::unix::process::ExitStatusExt;
        let exited_zero = std::process::ExitStatus::from_raw(0);
        let exited_one = std::process::ExitStatus::from_raw(1 << 8);
        // Still running: not a failure, never killed, never blocked on.
        assert_eq!(jailer_exit_verdict(None, "partial output"), Ok(()));
        // A daemonizing jailer exits 0 at once.
        assert_eq!(jailer_exit_verdict(Some(exited_zero), ""), Ok(()));
        let logged = jailer_exit_verdict(Some(exited_one), "  cannot chroot: Permission denied\n")
            .unwrap_err();
        assert!(
            logged.starts_with("firecracker-preflight: jailer exited with exit status: 1"),
            "{logged}"
        );
        assert!(
            logged.contains("cannot chroot: Permission denied"),
            "{logged}"
        );
        // An empty log still names the typed failure.
        let empty = jailer_exit_verdict(Some(exited_one), "").unwrap_err();
        assert!(empty.ends_with("exit status: 1: "), "{empty}");
    }

    /// F4: the cleanup plan is intent-scoped (resume removes only the
    /// attempt directory), and the removal routine unlinks files, sockets
    /// and fifos, removes a planted symlink as a link (never its target),
    /// and keeps a non-empty instance directory — named for an unknown
    /// leftover (K3), kept silently when only the co-tenant's
    /// `instance.conf` registry remains. Jail membership is a pure
    /// classification of its own: see
    /// `classify_root_and_sweep_passes_fail_closed`.
    #[test]
    fn failed_spawn_cleanup_plan_and_removal_are_scoped_and_symlink_safe() {
        let attempt_dir = PathBuf::from("/state/firecracker/0123456789abcdef");
        let created = CreatedArtifacts {
            attempt_dir: Some(attempt_dir.clone()),
            workspace: Some(PathBuf::from("/state/workspace-demo-g1.ext4")),
            metadata: Some(PathBuf::from("/state/demo/disk.json")),
            provider_manifest: Some(PathBuf::from("/state/demo/provider.json")),
            instance_dir: Some(PathBuf::from("/state/demo")),
        };
        assert_eq!(
            failed_spawn_cleanup_plan("create", &created),
            vec![
                PathBuf::from("/state/workspace-demo-g1.ext4"),
                PathBuf::from("/state/demo/disk.json"),
                PathBuf::from("/state/demo/provider.json"),
                PathBuf::from("/state/demo"),
                attempt_dir.clone(),
            ],
            "create removes its own files, the instance directory when empty, and the jail"
        );
        assert_eq!(
            failed_spawn_cleanup_plan("resume", &created),
            vec![attempt_dir.clone()],
            "resume never removes a workspace that existed before"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // A short literal root: the unix socket below must fit into a
            // sockaddr_un, and macOS default temp directories exceed it.
            let root = PathBuf::from(format!("/tmp/vmicro-fc-cleanup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let instance_dir = root.join("demo");
            let attempt_dir = root.join("firecracker").join("0123456789abcdef");
            let jail_root = attempt_dir.join("root");
            std::fs::create_dir_all(jail_root.join("run")).unwrap();
            std::fs::create_dir_all(&instance_dir).unwrap();
            std::fs::write(instance_dir.join("operator-file"), b"keep me").unwrap();
            std::fs::write(instance_dir.join("disk.json"), b"{}").unwrap();
            std::fs::write(root.join("workspace-demo-g1.ext4"), b"disk").unwrap();
            std::fs::write(jail_root.join("vmlinux"), b"kernel").unwrap();
            std::fs::write(jail_root.join("rootfs.ext4"), b"rootfs").unwrap();
            // Stand-ins for the sockets and the kvm node, plus a symlink
            // planted exactly where the workspace link would be.
            let listener =
                std::os::unix::net::UnixListener::bind(jail_root.join("run/api.sock")).unwrap();
            std::fs::create_dir_all(jail_root.join("dev")).unwrap();
            let fifo = jail_root.join("dev/kvm");
            // SAFETY: mkfifo takes a path pointer and a mode.
            unsafe {
                libc::mkfifo(
                    std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                        .unwrap()
                        .as_ptr(),
                    0o600,
                )
            };
            // The link target lives OUTSIDE the removed tree: it must
            // survive the attempt directory's recursive removal only if
            // the routine treats the link as a link.
            let target = root.join("real-workspace.img");
            std::fs::write(&target, b"the real inode").unwrap();
            symlink(
                "../../../real-workspace.img",
                jail_root.join("workspace.img"),
            )
            .unwrap();

            let created = CreatedArtifacts {
                attempt_dir: Some(attempt_dir.clone()),
                workspace: Some(root.join("workspace-demo-g1.ext4")),
                metadata: Some(instance_dir.join("disk.json")),
                provider_manifest: Some(instance_dir.join("provider.json")),
                instance_dir: Some(instance_dir.clone()),
            };
            let plan = failed_spawn_cleanup_plan("create", &created);
            let failures = remove_created_artifacts(&plan, Some(&attempt_dir));
            assert!(!root.join("workspace-demo-g1.ext4").exists());
            assert!(!instance_dir.join("disk.json").exists());
            assert!(!attempt_dir.exists(), "the jail is removed recursively");
            assert!(
                instance_dir.join("operator-file").exists(),
                "a non-empty instance directory stays"
            );
            // The only removal failure is the kept non-empty instance
            // directory, and it is NAMED, never fatal.
            assert_eq!(failures.len(), 1, "{failures:?}");
            assert!(
                failures[0].starts_with(&format!("{}:", instance_dir.display()))
                    && failures[0].contains("Directory not empty"),
                "{failures:?}"
            );
            assert!(
                target.exists() && std::fs::read(&target).unwrap() == b"the real inode",
                "the removal never followed the planted symlink"
            );
            drop(listener);
            let _ = std::fs::remove_dir_all(root);

            // K3: an instance directory kept ONLY by the co-tenant's
            // `instance.conf` registry stays kept and names NO failure —
            // nothing of this spawn is left, the file is untouched.
            let conf_root = PathBuf::from(format!(
                "/tmp/vmicro-fc-cleanup-conf-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&conf_root);
            let conf_dir = conf_root.join("demo");
            std::fs::create_dir_all(&conf_dir).unwrap();
            std::fs::write(conf_dir.join("instance.conf"), b"registry").unwrap();
            std::fs::write(conf_root.join("workspace-demo-g2.ext4"), b"disk").unwrap();
            let conf_created = CreatedArtifacts {
                attempt_dir: None,
                workspace: Some(conf_root.join("workspace-demo-g2.ext4")),
                metadata: Some(conf_dir.join("disk.json")),
                provider_manifest: Some(conf_dir.join("provider.json")),
                instance_dir: Some(conf_dir.clone()),
            };
            let plan = failed_spawn_cleanup_plan("create", &conf_created);
            let failures = remove_created_artifacts(&plan, None);
            assert!(
                !conf_root.join("workspace-demo-g2.ext4").exists(),
                "this spawn's own files are still removed"
            );
            assert!(
                conf_dir.is_dir(),
                "the instance directory stays with the co-tenant's registry"
            );
            assert_eq!(
                std::fs::read(conf_dir.join("instance.conf")).unwrap(),
                b"registry",
                "the co-tenant's instance.conf is untouched"
            );
            assert!(failures.is_empty(), "no failure is named: {failures:?}");
            let _ = std::fs::remove_dir_all(conf_root);
        }
    }

    /// K3: the instance-directory leftover verdict keeps the directory
    /// silently ONLY when nothing remained except the co-tenant's regular
    /// `instance.conf` registry file — which
    /// `unaccepted_instance_dir_leftovers` already filtered out, so an
    /// empty list proves exactly that. Anything the caller could not
    /// accept (another name, a second entry, an `instance.conf` that is
    /// not a regular file) is named, as before.
    #[cfg(unix)]
    #[test]
    fn instance_dir_leftover_verdict_keeps_only_the_co_tenant_registry() {
        use std::ffi::OsString;
        assert_eq!(
            instance_dir_leftover_verdict(&[]),
            InstanceDirLeftover::KeepSilently,
            "only the co-tenant's instance.conf remained"
        );
        // A passed `instance.conf` was NOT a regular file (a symlink or a
        // directory under that name): named.
        assert_eq!(
            instance_dir_leftover_verdict(&[OsString::from("instance.conf")]),
            InstanceDirLeftover::Name
        );
        assert_eq!(
            instance_dir_leftover_verdict(&[OsString::from("operator-file")]),
            InstanceDirLeftover::Name
        );
        assert_eq!(
            instance_dir_leftover_verdict(&[
                OsString::from("instance.conf"),
                OsString::from("operator-file")
            ]),
            InstanceDirLeftover::Name
        );
    }

    /// G3: the attempt directory is a guarded artifact from the moment
    /// its exclusive create succeeds — a refused create records nothing,
    /// and the skeleton that runs afterwards prepares the attempt
    /// directory itself plus root/run at the fixed 0755 modes (dev is the
    /// jailer's, never pre-created).
    #[cfg(unix)]
    #[test]
    fn attempt_dir_is_guarded_the_moment_its_exclusive_create_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        let root = PathBuf::from(format!("/tmp/vmicro-fc-arm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = firecracker_layout(&root, "firecracker", "0123456789abcdef").unwrap();
        let mut created = CreatedArtifacts::default();
        create_attempt_dir_exclusively(&layout, &mut created).unwrap();
        assert_eq!(
            created.attempt_dir.as_deref(),
            Some(layout.attempt_dir.as_path()),
            "recorded the moment the create succeeds"
        );
        prepare_jail_skeleton(&layout).unwrap();
        let exec_mode = std::fs::metadata(layout.attempt_dir.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(exec_mode & 0o777, 0o755, "the exec dir mode");
        for dir in [
            layout.attempt_dir.clone(),
            layout.jail_root.clone(),
            layout.jail_root.join("run"),
        ] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{}", dir.display());
        }
        // The never-reused rule stays atomic: a second exclusive create
        // is the typed refusal and records nothing.
        let mut again = CreatedArtifacts::default();
        let error = create_attempt_dir_exclusively(&layout, &mut again).unwrap_err();
        assert!(error.contains("firecracker_jail_already_exists"), "{error}");
        assert!(
            again.attempt_dir.is_none(),
            "a refused create records nothing"
        );
        assert!(
            !layout.jail_root.join("dev").exists(),
            "the jailer owns dev; the skeleton never pre-creates it"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// The id classifier is a pure table: equal ids prove the jail, a
    /// different device or a different inode proves elsewhere, NotFound
    /// proves the process is gone, and every other read error (a VMM
    /// running as another uid the caller may not inspect) proves NOTHING.
    #[test]
    fn classify_root_table_compares_directory_ids_fail_closed() {
        let jail = DirectoryId { dev: 3, ino: 646 };
        // Equal ids: in the jail.
        assert_eq!(classify_root(Ok(jail), jail), RootLinkClass::InJail);
        // Same inode number on another device: a different directory.
        assert_eq!(
            classify_root(Ok(DirectoryId { dev: 9, ino: 646 }), jail),
            RootLinkClass::Outside
        );
        // A different inode: outside.
        assert_eq!(
            classify_root(Ok(DirectoryId { dev: 3, ino: 647 }), jail),
            RootLinkClass::Outside
        );
        // ENOENT: the process exited between the /proc listing and the
        // stat — gone, not unknown.
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::ENOENT)), jail),
            RootLinkClass::Gone
        );
        // EACCES/EPERM: a process the caller may not inspect — unknown,
        // never "outside".
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::EACCES)), jail),
            RootLinkClass::Unknown
        );
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::EPERM)), jail),
            RootLinkClass::Unknown
        );
    }

    /// The lab fact the classifier encodes (r3l4 boots 2/2b/2c, three
    /// reproductions): the jailer-launched VMM's `/proc/<pid>/root`
    /// READLINK renders `/` while the directory it resolves to IS the
    /// jail root — stat sees the same dev and inode on both sides
    /// (device 3, inode 646 == 646). The old byte-equality on the link
    /// string refused every such VMM ("the VMM root is outside the
    /// jail") because the strings can never match; the id classifier
    /// does not take the readlink string as an input at all, so the same
    /// lab situation classifies InJail.
    #[test]
    fn jailer_vmm_root_link_renders_slash_but_ids_match_still_in_jail() {
        // The ids the lab observed: the VMM's proc root IS the jail root.
        let jail = DirectoryId { dev: 3, ino: 646 };
        assert_eq!(classify_root(Ok(jail), jail), RootLinkClass::InJail);
    }

    /// Real directories, real ids: the same directory proves the jail, a
    /// second directory on the same device proves elsewhere.
    #[cfg(unix)]
    #[test]
    fn purge_jail_preflight_refuses_partial_paths_and_incomplete_visibility() {
        let state = PathBuf::from(format!(
            "/tmp/vmicro-purge-jail-proof-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&state).unwrap();
        let jail = state.join("firecracker/0123456789abcdef");
        type Scan = fn(DirectoryId) -> std::io::Result<(Vec<u32>, Option<u32>)>;
        let check =
            |euid, scan: Scan| require_quiet_jails(&state, std::slice::from_ref(&jail), euid, scan);
        assert!(check(0, |_| panic!("an absent jail has nothing to scan")).is_ok());

        std::fs::create_dir_all(&jail).unwrap();
        assert!(check(0, |_| panic!("missing jail root must refuse before scan")).is_err());
        std::os::unix::fs::symlink(&state, jail.join("root")).unwrap();
        assert!(check(0, |_| panic!("a symlink must refuse before scan")).is_err());
        std::fs::remove_file(jail.join("root")).unwrap();
        std::fs::create_dir(jail.join("root")).unwrap();

        assert_eq!(
            check(0, |_| Ok((vec![42], None))).unwrap_err(),
            "firecracker_jail_still_in_use: 42"
        );
        assert!(
            check(0, |_| Ok((vec![], Some(42))))
                .unwrap_err()
                .contains("/proc/42/root")
        );
        assert!(check(1000, |_| Ok((vec![], None))).is_err());
        assert!(
            check(0, |_| Err(std::io::Error::from_raw_os_error(libc::EACCES)))
                .unwrap_err()
                .contains("cannot inspect /proc")
        );
        assert!(check(0, |_| Ok((vec![], None))).is_ok());
        assert!(jail.is_dir(), "preflight never removes anything");
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_ids_classify_real_directories() {
        let root = std::env::temp_dir().join(format!("vmicro-fc-rootid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let jail = root.join("jail");
        let other = root.join("other");
        std::fs::create_dir(&jail).unwrap();
        std::fs::create_dir(&other).unwrap();
        let jail_id = directory_id(&jail).unwrap();
        let other_id = directory_id(&other).unwrap();
        assert_ne!(jail_id, other_id, "two created directories differ by id");
        // A /proc root that resolves into the jail directory: in the jail.
        assert_eq!(
            classify_root(directory_id(&jail), jail_id),
            RootLinkClass::InJail
        );
        // A /proc root that resolves into a different directory on the
        // same device: outside.
        assert_eq!(classify_root(Ok(other_id), jail_id), RootLinkClass::Outside);
        let _ = std::fs::remove_dir_all(root);
    }

    /// G2: the sweep fails CLOSED on a proc root it cannot read. The
    /// per-pid classification is a pure table: equal directory ids prove
    /// the process is inside THIS jail, a different id proves it is
    /// elsewhere, NotFound proves it is gone, and every other read
    /// error (a VMM running as another uid the caller may not inspect)
    /// proves NOTHING. A jail root that could not be canonicalized makes
    /// the WHOLE sweep Undetermined, and a pass with an unreadable root
    /// is Undetermined naming the first such pid.
    #[test]
    fn classify_root_and_sweep_passes_fail_closed() {
        let canonical = PathBuf::from("/srv/vmicro/firecracker/0123456789abcdef/root");
        let jail = DirectoryId { dev: 3, ino: 646 };
        // Equal ids: in the jail. (The readlink string plays no part.)
        assert_eq!(classify_root(Ok(jail), jail), RootLinkClass::InJail);
        // A different root directory: outside.
        assert_eq!(
            classify_root(Ok(DirectoryId { dev: 3, ino: 647 }), jail),
            RootLinkClass::Outside
        );
        // NotFound: the process exited between the listing and the
        // stat — gone, not unknown.
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::ENOENT)), jail),
            RootLinkClass::Gone
        );
        // EACCES/EPERM: a process the caller may not inspect — unknown,
        // never "outside".
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::EACCES)), jail),
            RootLinkClass::Unknown
        );
        assert_eq!(
            classify_root(Err(std::io::Error::from_raw_os_error(libc::EPERM)), jail),
            RootLinkClass::Unknown
        );

        // A jail root that could not be canonicalized: the WHOLE sweep is
        // Undetermined (no proof, no removal), names no pid, and carries
        // the unreadable reason; a resolved root carries the sweep.
        assert_eq!(
            canonical_jail_root(Err(std::io::Error::from_raw_os_error(libc::EACCES))),
            Err(SweepVerdict::Undetermined {
                pid: None,
                reason: KeepReason::Unreadable
            })
        );
        assert_eq!(
            canonical_jail_root(Ok(canonical.clone())),
            Ok(canonical.clone())
        );

        // One /proc pass: an unreadable root fails the pass closed even
        // when residents were also seen (they were killed first), a
        // resident keeps the sweep going, and nothing to kill and nothing
        // unreadable proves the jail empty.
        assert_eq!(
            sweep_pass_verdict(&[7, 8], Some(9)),
            Some(SweepVerdict::Undetermined {
                pid: Some(9),
                reason: KeepReason::Unreadable
            })
        );
        assert_eq!(
            sweep_pass_verdict(&[], Some(9)),
            Some(SweepVerdict::Undetermined {
                pid: Some(9),
                reason: KeepReason::Unreadable
            })
        );
        assert_eq!(sweep_pass_verdict(&[7], None), None);
        assert_eq!(sweep_pass_verdict(&[], None), Some(SweepVerdict::Empty));
    }

    /// J4 (the review's S-1): the sweep's final verdict downgrades an
    /// `Empty` pass to Undetermined for a NON-ROOT caller — under a
    /// hidepid /proc mount other users' processes are invisible rather
    /// than unreadable, so the empty listing proves nothing. Root keeps
    /// the pass verdict; Occupied and Undetermined pass through either
    /// way.
    #[test]
    fn sweep_final_verdict_downgrades_an_empty_pass_for_a_non_root_caller() {
        use KeepReason::{Invisible, Unreadable};
        // Root keeps every pass verdict.
        assert_eq!(
            sweep_final_verdict(0, SweepVerdict::Empty),
            SweepVerdict::Empty
        );
        assert_eq!(
            sweep_final_verdict(
                0,
                SweepVerdict::Undetermined {
                    pid: Some(9),
                    reason: Unreadable
                }
            ),
            SweepVerdict::Undetermined {
                pid: Some(9),
                reason: Unreadable
            }
        );
        assert_eq!(
            sweep_final_verdict(
                0,
                SweepVerdict::Undetermined {
                    pid: None,
                    reason: Invisible
                }
            ),
            SweepVerdict::Undetermined {
                pid: None,
                reason: Invisible
            }
        );
        // A non-root caller: Empty becomes Undetermined with the
        // non-root reason and no pid.
        assert_eq!(
            sweep_final_verdict(1000, SweepVerdict::Empty),
            SweepVerdict::Undetermined {
                pid: None,
                reason: Invisible
            }
        );
        // Anything else is already fail-closed and passes through.
        assert_eq!(
            sweep_final_verdict(1000, SweepVerdict::Occupied { pid: Some(4242) }),
            SweepVerdict::Occupied { pid: Some(4242) }
        );
        assert_eq!(
            sweep_final_verdict(
                1000,
                SweepVerdict::Undetermined {
                    pid: Some(4243),
                    reason: Unreadable
                }
            ),
            SweepVerdict::Undetermined {
                pid: Some(4243),
                reason: Unreadable
            }
        );
    }

    /// G1: the guard's decision is a pure table over "did the jailer
    /// start" and the sweep verdict: before the jailer started the
    /// artifacts are removed; after it started ONLY a sweep that proved
    /// the jail empty removes — a live process or an undetermined sweep
    /// keeps the jail (fail closed), naming the pid when one is known and
    /// the non-root reason when the sweep was downgraded (J4).
    #[test]
    fn guard_verdict_removes_only_when_the_jail_is_provably_empty() {
        use GuardDecision::{Keep, Remove};
        use KeepReason::{Invisible, Unreadable};
        use SweepVerdict::{Empty, Occupied, Undetermined};
        // Before the jailer started nothing can be inside the jail; the
        // sweep was never run (None) and the artifacts go.
        assert_eq!(guard_verdict(false, None), Remove);
        assert_eq!(guard_verdict(false, Some(Empty)), Remove);
        // After the jailer started only a proven-empty sweep removes.
        assert_eq!(guard_verdict(true, Some(Empty)), Remove);
        // A live process keeps the jail, naming the pid when it has one.
        assert_eq!(
            guard_verdict(true, Some(Occupied { pid: Some(4242) })),
            Keep {
                pid: Some(4242),
                reason: Unreadable
            }
        );
        assert_eq!(
            guard_verdict(true, Some(Occupied { pid: None })),
            Keep {
                pid: None,
                reason: Unreadable
            }
        );
        // An undetermined sweep (an unreadable process, or J4's
        // non-root downgrade) keeps the jail with its own reason.
        assert_eq!(
            guard_verdict(
                true,
                Some(Undetermined {
                    pid: Some(4243),
                    reason: Unreadable
                })
            ),
            Keep {
                pid: Some(4243),
                reason: Unreadable
            }
        );
        assert_eq!(
            guard_verdict(
                true,
                Some(Undetermined {
                    pid: None,
                    reason: Invisible
                })
            ),
            Keep {
                pid: None,
                reason: Invisible
            }
        );
        // A missing verdict after the jailer started proves nothing.
        assert_eq!(
            guard_verdict(true, None),
            Keep {
                pid: None,
                reason: Unreadable
            }
        );

        // The kept-jail text names the pid, an unreadable process, or the
        // non-root visibility reason (never misstating hidepid).
        let jail = Path::new("/state/firecracker/0123456789abcdef");
        assert!(
            kept_jail_text(jail, Some(7), Unreadable)
                .contains("was kept: 7 could not be provably stopped")
        );
        assert!(
            kept_jail_text(jail, None, Unreadable)
                .contains("was kept: an unreadable process could not be provably stopped")
        );
        assert_eq!(
            kept_jail_text(jail, None, Invisible),
            format!(
                "; the jail {} was kept: {}",
                jail.display(),
                INVISIBLE_PROCESSES_REASON
            )
        );
        assert_eq!(
            INVISIBLE_PROCESSES_REASON,
            "the caller is not root; other users' processes may be invisible"
        );
        // A named pid wins over the reason text.
        assert!(
            kept_jail_text(jail, Some(9), Invisible)
                .contains("was kept: 9 could not be provably stopped")
        );
    }

    /// G1: a failure AFTER the jailer started whose sweep proved the jail
    /// empty removes exactly this spawn's artifacts, so the SAME `create`
    /// command can be retried: no attempt directory, no workspace, no
    /// disk.json, no provider.json, and `<state>/<name>` gone.
    #[cfg(unix)]
    #[test]
    fn jailer_started_empty_sweep_removes_every_created_artifact_for_a_retry() {
        let root = PathBuf::from(format!("/tmp/vmicro-fc-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let instance_dir = root.join("demo");
        let attempt_dir = root.join("firecracker").join("0123456789abcdef");
        let jail_root = attempt_dir.join("root");
        std::fs::create_dir_all(jail_root.join("run")).unwrap();
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(root.join("workspace-demo-g1.ext4"), b"disk").unwrap();
        std::fs::write(instance_dir.join("disk.json"), b"{}").unwrap();
        std::fs::write(instance_dir.join("provider.json"), b"{}").unwrap();
        std::fs::write(jail_root.join("vmlinux"), b"kernel").unwrap();
        let created = CreatedArtifacts {
            attempt_dir: Some(attempt_dir.clone()),
            workspace: Some(root.join("workspace-demo-g1.ext4")),
            metadata: Some(instance_dir.join("disk.json")),
            provider_manifest: Some(instance_dir.join("provider.json")),
            instance_dir: Some(instance_dir.clone()),
        };
        // The guard's decision for "jailer started, the sweep proved the
        // jail empty", then exactly the guard's removal steps.
        let decision = guard_verdict(true, Some(SweepVerdict::Empty));
        assert_eq!(decision, GuardDecision::Remove);
        let plan = failed_spawn_cleanup_plan("create", &created);
        let failures = remove_created_artifacts(&plan, Some(&attempt_dir));
        assert!(failures.is_empty(), "{failures:?}");
        assert!(!attempt_dir.exists(), "the attempt directory is gone");
        assert!(!root.join("workspace-demo-g1.ext4").exists());
        assert!(!instance_dir.join("disk.json").exists());
        assert!(!instance_dir.join("provider.json").exists());
        assert!(
            !instance_dir.exists(),
            "<state>/<name> is gone when only this spawn's files were in it"
        );
        // The retry property: neither refusal the same command would hit
        // fires anymore.
        assert!(refuse_existing_jail(&attempt_dir).is_ok());
        assert!(
            !root.join("workspace-demo-g1.ext4").exists()
                && !instance_dir.join("disk.json").exists(),
            "no workspace_already_exists on retry"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// F3: access(2)-equivalent reasoning over a stat result, including the
    /// root bypass and the exact single-group rule of the jailer identity.
    #[test]
    fn access_as_matches_access_semantics() {
        let (uid, gid, fuid, fgid, mode) = (1000, 1000, 1000, 1000, 0o640);
        // Owner class of an rw-r----- file: read and write.
        assert!(access_as((uid, gid), (fuid, fgid), mode, AccessCheck::Read));
        assert!(access_as(
            (uid, gid),
            (fuid, fgid),
            mode,
            AccessCheck::Write
        ));
        // Group class of the same file for a non-owner in the same group:
        // read-only.
        assert!(access_as(
            (1001, 1000),
            (fuid, fgid),
            mode,
            AccessCheck::Read
        ));
        assert!(!access_as(
            (1001, 1000),
            (fuid, fgid),
            mode,
            AccessCheck::Write
        ));
        // Other class is denied entirely.
        assert!(!access_as(
            (1002, 1002),
            (fuid, fgid),
            mode,
            AccessCheck::Read
        ));
        // An r-------- owner file denies the owner's write.
        assert!(!access_as(
            (uid, gid),
            (fuid, fgid),
            0o400,
            AccessCheck::Write
        ));
        // The root bypass and directory traversal.
        assert!(access_as((0, 0), (fuid, fgid), 0o400, AccessCheck::Write));
        assert!(access_as(
            (uid, gid),
            (fuid, fgid),
            0o750,
            AccessCheck::Execute
        ));
        assert!(!access_as(
            (uid, gid),
            (fuid, fgid),
            0o644,
            AccessCheck::Execute
        ));
    }

    /// F3: staging rules — hard link on the same filesystem, verified copy
    /// fallback, and the never-proceed-on-mismatch rule. F5: a hard link
    /// shares the inode, so the link branch NEVER chmods — a 0600 source
    /// stays 0600 through staging (the source must already be readable by
    /// the VMM identity; `image add` publishes objects at 0644) — while
    /// the copy branch yields 0644 on its own new inode.
    #[cfg(unix)]
    #[test]
    fn staging_links_pins_and_refuses_mismatched_copies() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = PathBuf::from(format!("/tmp/vmicro-fc-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let pin = root.join("vmlinux");
        std::fs::write(&pin, b"kernel-bytes").unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o600)).unwrap();
        let staged = root.join("jail").join(JAIL_KERNEL_PATH);
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        let digest = |path: &Path| {
            std::fs::read(path)
                .map_err(|e| e.to_string())
                .map(|bytes| format!("len:{}", bytes.len()))
        };
        stage_bundle_asset(&pin, &staged, &digest).unwrap();
        let staged_meta = std::fs::symlink_metadata(&staged).unwrap();
        let pin_meta = std::fs::symlink_metadata(&pin).unwrap();
        assert_eq!(
            staged_meta.ino(),
            pin_meta.ino(),
            "a hard link shares the inode"
        );
        assert_eq!(
            staged_meta.permissions().mode() & 0o777,
            0o600,
            "the link shares the source inode, so its mode is the source's"
        );
        assert_eq!(
            std::fs::symlink_metadata(&pin)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "staging a hard link never rewrites the source mode"
        );
        // The copy fallback verifies the copy against the pinned bytes and
        // removes a mismatching copy instead of staging it.
        std::fs::remove_file(&staged).unwrap();
        let lying_digest = |path: &Path| {
            if path == staged {
                Ok("len:other".into())
            } else {
                digest(path)
            }
        };
        let error = copy_verified(&pin, &staged, &lying_digest).unwrap_err();
        assert!(
            error.contains("firecracker_staged_copy_mismatch"),
            "{error}"
        );
        assert!(!staged.exists(), "a mismatching copy is not staged");
        // A verified copy passes when the digests agree, lands at 0644 on
        // the NEW inode, and leaves the 0600 source untouched.
        copy_verified(&pin, &staged, &digest).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"kernel-bytes");
        assert_eq!(
            std::fs::symlink_metadata(&staged)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "the copy branch sets 0644 on its own new inode"
        );
        assert_eq!(
            std::fs::symlink_metadata(&pin)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "the copy branch never touches the source mode"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// F7: a copy never overwrites an existing destination — the old
    /// bytes survive and the refusal names the staged path.
    #[cfg(unix)]
    #[test]
    fn copy_verified_refuses_an_existing_destination_instead_of_overwriting() {
        let root = PathBuf::from(format!("/tmp/vmicro-fc-copyx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("vmlinux");
        std::fs::write(&source, b"new-bytes").unwrap();
        let staged = root.join("staged-vmlinux");
        std::fs::write(&staged, b"keep-me").unwrap();
        let digest = |path: &Path| {
            std::fs::read(path)
                .map_err(|e| e.to_string())
                .map(|bytes| format!("len:{}", bytes.len()))
        };
        let error = copy_verified(&source, &staged, &digest).unwrap_err();
        assert!(error.contains("already staged"), "{error}");
        assert!(error.contains("staged-vmlinux"), "{error}");
        assert_eq!(std::fs::read(&staged).unwrap(), b"keep-me");
        let _ = std::fs::remove_dir_all(root);
    }

    /// F3: the workspace disk links into the jail and the ownership
    /// decision applies to the VM's own disk with staged mode 0600.
    #[cfg(unix)]
    #[test]
    fn workspace_staging_applies_ownership_to_the_vm_disk_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vmicro-fc-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let workspace = root.join("workspace-demo-g1.ext4");
        std::fs::write(&workspace, b"disk").unwrap();
        let staged = root.join("jail/workspace.img");
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        stage_workspace_disk(&workspace, &staged).unwrap();
        // The invoking user already owns the disk: the Unchanged decision
        // must not chown but still stages mode 0600.
        apply_workspace_ownership(&workspace, WorkspaceOwnership::Unchanged, 4242, 4242).unwrap();
        let mode = std::fs::metadata(&workspace).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o600,
            "the jail link shares the inode"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// F3: the post-staging re-verification refuses when any staged file is
    /// not accessible to the VMM identity.
    #[cfg(unix)]
    #[test]
    fn verify_stage_access_refuses_unreadable_or_unwritable_staged_files() {
        use std::os::unix::fs::PermissionsExt;
        // A short state root: the layout refuses paths beyond the unix
        // socket bound, and macOS default temp directories exceed it.
        let root = PathBuf::from(format!("/tmp/vmicro-fc-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let exec_dir = root.join("firecracker");
        let attempt_dir = exec_dir.join("0123456789abcdef");
        let jail_root = attempt_dir.join("root");
        std::fs::create_dir_all(jail_root.join("run")).unwrap();
        let jail_id = "0123456789abcdef";
        let layout = firecracker_layout(&root, "firecracker", jail_id).unwrap();
        for name in [JAIL_KERNEL_PATH, JAIL_ROOTFS_PATH, JAIL_WORKSPACE_PATH] {
            std::fs::write(jail_root.join(name), b"x").unwrap();
        }
        // A uid that is never ours: the checks exercise the other class.
        let (uid, gid) = (1_000_000u32, 1_000_000u32);
        let mode = |path: &Path, bits: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        for dir in [
            exec_dir.clone(),
            attempt_dir.clone(),
            jail_root.clone(),
            jail_root.join("run"),
        ] {
            mode(&dir, 0o755);
        }
        for name in [JAIL_KERNEL_PATH, JAIL_ROOTFS_PATH] {
            mode(&jail_root.join(name), 0o644);
        }
        mode(&jail_root.join(JAIL_WORKSPACE_PATH), 0o604);
        assert!(
            verify_stage_access(&layout, uid, gid).is_err(),
            "the workspace must be writable for fc_uid"
        );
        mode(&jail_root.join(JAIL_WORKSPACE_PATH), 0o646);
        assert!(verify_stage_access(&layout, uid, gid).is_ok());
        // A jail directory without the traversal bit refuses too.
        mode(&attempt_dir, 0o700);
        assert!(verify_stage_access(&layout, uid, gid).is_err());
        mode(&attempt_dir, 0o755);
        // And an unreadable kernel.
        mode(&jail_root.join(JAIL_KERNEL_PATH), 0o600);
        assert!(verify_stage_access(&layout, uid, gid).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn kvm_minor_parse_ignores_other_devices() {
        assert_eq!(
            kvm_minor_from_proc_misc(" 37 vhost-net\n 10 network\n"),
            None,
            "no kvm line means no minor"
        );
        assert_eq!(kvm_minor_from_proc_misc("238 kvm\n"), Some(238));
        assert_eq!(kvm_minor_from_proc_misc(""), None);
        assert_eq!(kvm_minor_from_proc_misc("x kvm\n"), None);
        assert_eq!(kvm_minor_from_proc_misc(" 238 kvm_extra\n"), None);
    }

    /// K2: the /proc stat parsers survive a comm field containing parens
    /// and spaces, and refuse a truncated line — the start token is one of
    /// the three identity cross-checks ([`identity_verdict`]).
    #[test]
    fn stat_ticks_parse_fail_closed() {
        let stat = "4242 (firecracker: --api-sock) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 77777 1 1 18446744073709551615 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1";
        assert_eq!(start_ticks_from_stat(stat), Some(77777));
        assert_eq!(process_state_from_stat(stat), Some('S'));
        assert_eq!(start_ticks_from_stat("4242 (x) S 1"), None);
    }

    #[test]
    fn terminal_stop_evidence_requires_process_gone_and_socket_silent() {
        assert_eq!(terminal_stop_evidence(true, ApiProbe::Silent), Ok(()));
        assert_eq!(
            terminal_stop_evidence(false, ApiProbe::Silent),
            Err("vmm_process_still_alive")
        );
        assert_eq!(
            terminal_stop_evidence(true, ApiProbe::Answering),
            Err("api_socket_still_answers")
        );
        assert_eq!(
            terminal_stop_evidence(true, ApiProbe::Unknown("probe failed")),
            Err("api_socket_evidence_unknown"),
            "an undecided probe is evidence absent, never a confirmed stop"
        );
    }

    #[cfg(unix)]
    #[test]
    fn api_socket_probe_distinguishes_listening_silent_and_not_a_socket() {
        use std::os::unix::net::UnixListener;
        let root = std::env::temp_dir().join(format!("vmicro-fc-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("firecracker.socket");
        let listener = UnixListener::bind(&path).unwrap();
        assert_eq!(probe_api_socket(&path), ApiProbe::Answering);
        drop(listener);
        assert_eq!(
            probe_api_socket(&path),
            ApiProbe::Silent,
            "a stale, unchanged socket is silent"
        );
        let link = root.join("alias.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            probe_api_socket(&link),
            ApiProbe::Unknown("api socket is not a socket")
        );

        assert_eq!(
            probe_api_socket(&root.join("missing/run/api.sock")),
            ApiProbe::Unknown("api socket parent directory cannot be verified")
        );
        let pending = proc_identity::probe_api_socket_with_connect(&root, &path, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
        });
        assert_eq!(
            pending,
            ApiProbe::Unknown("api socket connection did not complete immediately")
        );
        let run = root.join("real-run");
        std::fs::create_dir(&run).unwrap();
        let run_alias = root.join("alias-run");
        std::os::unix::fs::symlink(&run, &run_alias).unwrap();
        assert_eq!(
            probe_api_socket_in_state(&root, &run_alias.join("api.sock")),
            ApiProbe::Unknown("api socket parent directory cannot be verified")
        );

        let displaced = root.join("displaced.sock");
        let verdict = proc_identity::probe_api_socket_with_connect(&root, &path, |path| {
            std::fs::rename(path, displaced).unwrap();
            let replacement = UnixListener::bind(path).unwrap();
            drop(replacement);
            Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
        });
        assert_eq!(
            verdict,
            ApiProbe::Unknown("api socket changed during probe"),
            "a refused connection cannot establish silence after the socket was replaced"
        );
        let run_socket = run.join("api.sock");
        drop(UnixListener::bind(&run_socket).unwrap());
        let moved_run = root.join("moved-run");
        assert_eq!(
            proc_identity::probe_api_socket_with_connect(&root, &run_socket, |path| {
                std::fs::rename(&run, &moved_run).unwrap();
                std::fs::create_dir(&run).unwrap();
                std::fs::rename(moved_run.join("api.sock"), path).unwrap();
                Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
            }),
            ApiProbe::Unknown("api socket parent directory changed during probe")
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(probe_api_socket(&path), ApiProbe::Silent);
        assert_eq!(
            probe_api_socket(&root.join("does-not-exist.sock")),
            ApiProbe::Silent
        );
        let plain = root.join("plain.txt");
        std::fs::write(&plain, b"not a socket").unwrap();
        assert!(matches!(probe_api_socket(&plain), ApiProbe::Unknown(_)));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn held_firecracker_root_refuses_live_or_non_socket_api_and_unknown_missing_run() {
        let root = PathBuf::from(format!("/tmp/vmicro-held-api-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let held = std::fs::File::open(&root).unwrap();
        assert!(matches!(
            probe_held_api_socket(&held, false),
            ApiProbe::Unknown(_)
        ));
        assert_eq!(probe_held_api_socket(&held, true), ApiProbe::Silent);
        std::fs::create_dir(root.join("run")).unwrap();
        let path = root.join("run/api.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let stage = root.with_extension("staged");
        std::fs::rename(&root, &stage).unwrap();
        assert_eq!(probe_held_api_socket(&held, false), ApiProbe::Answering);
        drop(listener);
        assert_eq!(probe_held_api_socket(&held, false), ApiProbe::Silent);
        std::fs::remove_file(stage.join("run/api.sock")).unwrap();
        std::fs::write(stage.join("run/api.sock"), b"not a socket").unwrap();
        assert!(matches!(
            probe_held_api_socket(&held, false),
            ApiProbe::Unknown(_)
        ));
        std::fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn allocate_cid_picks_the_smallest_free_guest_cid() {
        assert_eq!(allocate_cid([]), FIRST_GUEST_CID);
        assert_eq!(allocate_cid([3, 4, 6]), 5);
        assert_eq!(allocate_cid([3, 4, 5]), 6);
        assert_eq!(
            allocate_cid([FIRST_GUEST_CID - 1]),
            FIRST_GUEST_CID,
            "the host CID 2 is never allocated to a guest"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_used_vsock_cids_collects_stored_and_legacy_cids() {
        let state = std::env::temp_dir().join(format!("vmicro-cid-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("a")).unwrap();
        std::fs::create_dir_all(state.join("b")).unwrap();
        std::fs::create_dir_all(state.join("receipts")).unwrap();
        std::fs::write(
            state.join("a").join("instance.json"),
            br#"{"pid":1,"vsock_cid":9}"#,
        )
        .unwrap();
        // A legacy record without a stored CID reserves its name-derived
        // CID so a fresh allocation cannot collide with a running legacy VM.
        std::fs::write(state.join("b").join("instance.json"), br#"{"pid":1}"#).unwrap();
        let used = scan_used_vsock_cids(&state).unwrap();
        assert!(used.contains(&9));
        assert!(used.contains(&cid_for("b")));
        assert!(!used.contains(&cid_for("unused-name")));
        // An invalid record refuses the scan: a hidden collision is worse
        // than a refused spawn.
        std::fs::write(state.join("a").join("instance.json"), b"{").unwrap();
        assert!(scan_used_vsock_cids(&state).is_err());
        let _ = std::fs::remove_dir_all(state);
    }

    #[test]
    fn provider_terminal_evidence_path_is_per_attempt_and_validated() {
        let jail_id = "0123456789abcdef";
        let socket = firecracker_layout(Path::new("/state"), "firecracker", jail_id)
            .unwrap()
            .api_socket;
        assert_eq!(
            socket,
            Path::new("/state/firecracker/0123456789abcdef/root/run/api.sock")
        );
        assert!(firecracker_layout(Path::new("/state"), "firecracker", "short").is_err());
    }

    /// G5/F6: the provider manifest parses fail closed — exactly the
    /// three fields, a NON-EMPTY list of safe jails under <state> without
    /// duplicates, and the instance's own generation-suffixed workspace;
    /// everything else is an error.
    #[test]
    fn provider_artifacts_parse_fails_closed() {
        let state = Path::new("/state");
        let manifest = |jails: &str, workspace: &str, provider: &str| {
            format!(r#"{{"provider":"{provider}","jails":{jails},"workspace":"{workspace}"}}"#)
        };
        let valid = manifest(
            r#"["firecracker/0123456789abcdef"]"#,
            "workspace-demo-ab12cd34ef56.ext4",
            "firecracker",
        );
        let artifacts = ProviderArtifacts::parse(valid.as_bytes(), state, "demo").unwrap();
        assert_eq!(artifacts.jails, vec!["firecracker/0123456789abcdef"]);
        assert_eq!(
            artifacts.jail_dirs(state),
            vec![PathBuf::from("/state/firecracker/0123456789abcdef")]
        );
        assert_eq!(artifacts.workspace, "workspace-demo-ab12cd34ef56.ext4");
        // A 64-hex-digit generation is the maximum and still valid.
        let long = ProviderArtifacts::parse(
            manifest(
                r#"["firecracker/0123456789abcdef"]"#,
                &format!("workspace-demo-{}.ext4", "a".repeat(64)),
                "firecracker",
            )
            .as_bytes(),
            state,
            "demo",
        )
        .unwrap();
        assert_eq!(
            long.workspace,
            format!("workspace-demo-{}.ext4", "a".repeat(64))
        );
        // Two entries parse in manifest order: a resume between its
        // pre-jailer write and its verified rewrite names both jails.
        let two = ProviderArtifacts::parse(
            manifest(
                r#"["firecracker/0123456789abcdef","firecracker/fedcba9876543210"]"#,
                "workspace-demo-ab12cd34ef56.ext4",
                "firecracker",
            )
            .as_bytes(),
            state,
            "demo",
        )
        .unwrap();
        assert_eq!(
            two.jail_dirs(state),
            vec![
                PathBuf::from("/state/firecracker/0123456789abcdef"),
                PathBuf::from("/state/firecracker/fedcba9876543210"),
            ]
        );

        // An EMPTY jail list is refused (it would name no removable jail).
        let error = ProviderArtifacts::parse(
            manifest("[]", "workspace-demo-ab12cd34ef56.ext4", "firecracker").as_bytes(),
            state,
            "demo",
        )
        .unwrap_err();
        assert!(error.contains("jails must be a non-empty list"), "{error}");
        // A duplicate entry is refused.
        let error = ProviderArtifacts::parse(
            manifest(
                r#"["firecracker/0123456789abcdef","firecracker/0123456789abcdef"]"#,
                "workspace-demo-ab12cd34ef56.ext4",
                "firecracker",
            )
            .as_bytes(),
            state,
            "demo",
        )
        .unwrap_err();
        assert!(error.contains("is listed twice"), "{error}");
        // `..` in a jail entry is never a safe path component.
        let error = ProviderArtifacts::parse(
            manifest(
                r#"["../elsewhere/0123456789abcdef"]"#,
                "workspace-demo-ab12cd34ef56.ext4",
                "firecracker",
            )
            .as_bytes(),
            state,
            "demo",
        )
        .unwrap_err();
        assert!(error.contains("invalid provider.json"), "{error}");
        // A jail outside <state> (an absolute path) is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["/elsewhere/0123456789abcdef"]"#,
                    "workspace-demo-ab12cd34ef56.ext4",
                    "firecracker"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // Uppercase hex in a jail id is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["firecracker/0123456789ABCDEF"]"#,
                    "workspace-demo-ab12cd34ef56.ext4",
                    "firecracker"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // A jail entry without the exec/id shape is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["just-a-name"]"#,
                    "workspace-demo-ab12cd34ef56.ext4",
                    "firecracker"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // A non-string entry is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(r#"[7]"#, "workspace-demo-ab12cd34ef56.ext4", "firecracker").as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // A singular "jail" field (the pre-list form) is unrecognized.
        let singular = r#"{"provider":"firecracker","jail":"firecracker/0123456789abcdef","workspace":"workspace-demo-ab12cd34ef56.ext4"}"#;
        assert!(ProviderArtifacts::parse(singular.as_bytes(), state, "demo").is_err());
        // A workspace of ANOTHER instance is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["firecracker/0123456789abcdef"]"#,
                    "workspace-other-ab12cd34ef56.ext4",
                    "firecracker"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // Uppercase generation hex is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["firecracker/0123456789abcdef"]"#,
                    "workspace-demo-AB12CD34EF56.ext4",
                    "firecracker"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // A wrong provider field is refused.
        assert!(
            ProviderArtifacts::parse(
                manifest(
                    r#"["firecracker/0123456789abcdef"]"#,
                    "workspace-demo-ab12cd34ef56.ext4",
                    "vz"
                )
                .as_bytes(),
                state,
                "demo",
            )
            .is_err()
        );
        // Trailing junk after the JSON object is refused.
        let junk = format!("{valid} trailing");
        assert!(ProviderArtifacts::parse(junk.as_bytes(), state, "demo").is_err());
        // An unrecognized extra field is refused (fail closed).
        let extra = r#"{"provider":"firecracker","jails":["firecracker/0123456789abcdef"],"workspace":"workspace-demo-ab12cd34ef56.ext4","extra":1}"#;
        assert!(ProviderArtifacts::parse(extra.as_bytes(), state, "demo").is_err());
    }

    #[test]
    fn resume_retains_one_previous_jail_and_never_silently_rewrites_history() {
        let old = "firecracker/aaaaaaaaaaaaaaaa".to_owned();
        let new = "firecracker/bbbbbbbbbbbbbbbb".to_owned();
        let previous = ProviderArtifacts {
            jails: vec![old.clone()],
            workspace: "workspace-demo-acde.ext4".into(),
        };
        assert_eq!(
            resume_manifest_entries(&previous, "firecracker", "bbbbbbbbbbbbbbbb").unwrap(),
            [old.clone(), new.clone()]
        );
        assert!(resume_manifest_entries(&previous, "firecracker", "aaaaaaaaaaaaaaaa").is_err());
        let multiple = ProviderArtifacts {
            jails: vec![old.clone(), new],
            ..previous.clone()
        };
        assert!(resume_manifest_entries(&multiple, "firecracker", "cccccccccccccccc").is_err());
        assert_eq!(previous.jails, [old]);
    }

    // Firecracker v1.19.0 (src/vmm/src/devices/virtio/vsock/unix/muxer.rs):
    // a host-initiated connection over the vsock UDS is ONE text line —
    // `connect <port>\n` — the VMM answers `OK <local_port>\n`, and from
    // then on the stream is RAW bytes in both directions. The fake peers
    // below speak exactly that protocol.

    // A unique per-test UDS path: tests run in parallel in one process.
    #[cfg(unix)]
    fn vsock_test_socket(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("vmicro-fc-vsock-{tag}-{}.sock", std::process::id()))
    }

    #[cfg(unix)]
    fn read_vsock_test_line(stream: &mut impl std::io::Read) -> Vec<u8> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).unwrap();
            assert!(n > 0);
            line.push(byte[0]);
            if byte[0] == b'\n' {
                return line;
            }
        }
    }

    // A fake VMM peer: accepts one connection, reads the ONE request line
    // byte-by-byte up to its newline, then hands the line and the stream to
    // `serve` (raw bytes from here on).
    #[cfg(unix)]
    fn fake_vsock_peer(
        path: &Path,
        serve: impl FnOnce(Vec<u8>, &mut std::os::unix::net::UnixStream) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let line = read_vsock_test_line(&mut s);
            serve(line, &mut s);
        })
    }

    // A fake VMM peer that takes EXACTLY `count` connections, one after
    // another, handing each (0-based connection index, request line, stream)
    // to `serve`. Every accepted connection increments `accepted`; after the
    // last served connection any further queued connection is drained into
    // the counter too, so a test can assert how many connections the dialer
    // really made.
    #[cfg(unix)]
    fn fake_vsock_peer_seq(
        path: &Path,
        accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        count: usize,
        serve: impl Fn(usize, Vec<u8>, &mut std::os::unix::net::UnixStream) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        use std::sync::atomic::Ordering;
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for i in 0..count {
                let (mut s, _) = listener.accept().unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                let line = read_vsock_test_line(&mut s);
                serve(i, line, &mut s);
            }
            listener.set_nonblocking(true).unwrap();
            while listener.accept().is_ok() {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        })
    }

    // The deterministic payload pattern the raw-stream fixtures check.
    #[cfg(unix)]
    fn payload_byte(i: usize) -> u8 {
        (i % 251) as u8
    }

    // (a) The happy path: the request line, `OK 52\n` (split across two
    // peer writes so the dialer must reassemble the line across reads),
    // then raw bytes in both directions with a payload larger than one
    // underlying write.
    #[cfg(unix)]
    #[test]
    fn vsock_connect_text_handshake_then_raw_stream() {
        use std::io::{Read, Write};
        const REQUEST_LEN: usize = 32 * 1024;
        const REPLY_LEN: usize = 12 * 1024;
        let path = vsock_test_socket("text");
        let _ = std::fs::remove_file(&path);
        let peer = fake_vsock_peer(&path, |line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(b"OK ").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            s.write_all(b"52\n").unwrap();
            let mut request = vec![0u8; REQUEST_LEN];
            s.read_exact(&mut request).unwrap();
            assert!(
                request
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == payload_byte(i))
            );
            let half = REPLY_LEN / 2;
            s.write_all(&vec![b'a'; half]).unwrap();
            s.write_all(&vec![b'b'; REPLY_LEN - half]).unwrap();
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let mut s = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        use micro_rpc::ByteStream;
        s.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(5))
            .unwrap();
        let request: Vec<u8> = (0..REQUEST_LEN).map(payload_byte).collect();
        s.write_all(&request).unwrap();
        let mut reply = vec![0u8; REPLY_LEN];
        s.read_exact(&mut reply).unwrap();
        assert!(reply[..REPLY_LEN / 2].iter().all(|b| *b == b'a'));
        assert!(reply[REPLY_LEN / 2..].iter().all(|b| *b == b'b'));
        peer.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    // (b) A peer that closes before any reply line: the dial fails with
    // ConnectionReset and the message names the port (the likely causes:
    // the guest agent is not listening on it, or Firecracker closed the
    // connection).
    #[cfg(unix)]
    #[test]
    fn vsock_dial_eof_before_reply_is_connection_reset_naming_the_port() {
        let path = vsock_test_socket("eof");
        let _ = std::fs::remove_file(&path);
        let peer = fake_vsock_peer(&path, |line, _s| {
            assert_eq!(&line, b"connect 1024\n");
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .err()
        .expect("dial must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(
            error.to_string().contains("not listening on port 1024"),
            "{error}"
        );
        peer.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    // (c) Any reply line that is not exactly `OK <decimal u32>` is refused
    // with InvalidData quoting the line — including a line that never
    // terminates within 64 bytes.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_refuses_lines_that_are_not_ok_decimal_port() {
        use std::io::Write;
        let err_path = vsock_test_socket("err-line");
        let _ = std::fs::remove_file(&err_path);
        let err_peer = fake_vsock_peer(&err_path, |line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(b"ERR nope\n").unwrap();
        });
        let d = VsockDialer::new(err_path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .err()
        .expect("dial must fail");
        err_peer.join().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("ERR nope"), "{error}");
        let _ = std::fs::remove_file(err_path);

        let long_path = vsock_test_socket("long-line");
        let _ = std::fs::remove_file(&long_path);
        let long_peer = fake_vsock_peer(&long_path, |line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(&[b'A'; 70]).unwrap();
        });
        let d = VsockDialer::new(long_path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .err()
        .expect("dial must fail");
        long_peer.join().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("64 bytes"), "{error}");
        let _ = std::fs::remove_file(long_path);
    }

    // (d) A peer that accepts but never answers: the dial fails with
    // TimedOut under a short deadline, never an unbounded block (the fake
    // peer thread outlives the test by at most its own sleep).
    #[cfg(unix)]
    #[test]
    fn vsock_dial_times_out_when_the_peer_never_answers() {
        let path = vsock_test_socket("silent");
        let _ = std::fs::remove_file(&path);
        let _peer = fake_vsock_peer(&path, |line, _s| {
            assert_eq!(&line, b"connect 1024\n");
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_millis(300),
        )
        .err()
        .expect("dial must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("vsock dial deadline"), "{error}");
        let _ = std::fs::remove_file(path);
    }

    // (e) The request port appears in the line verbatim — a dialer bound
    // to a port other than 1024 sends exactly `connect <that port>\n`.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_request_line_carries_the_dialed_port_verbatim() {
        use std::io::Write;
        let path = vsock_test_socket("port");
        let _ = std::fs::remove_file(&path);
        let peer = fake_vsock_peer(&path, |line, s| {
            assert_eq!(&line, b"connect 7654\n");
            s.write_all(b"OK 9\n").unwrap();
        });
        let d = VsockDialer::new(path.clone(), 7654);
        let _stream = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        peer.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    // (f) After the handshake a peer close surfaces as EOF (`read` yields
    // 0, `read_exact` an UnexpectedEof error) under an armed deadline —
    // never a hang.
    #[cfg(unix)]
    #[test]
    fn vsock_stream_peer_close_after_handshake_is_eof_not_a_hang() {
        use std::io::{Read, Write};
        let path = vsock_test_socket("close");
        let _ = std::fs::remove_file(&path);
        let peer = fake_vsock_peer(&path, |line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(b"OK 5\n").unwrap();
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let mut s = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        peer.join().unwrap();
        use micro_rpc::ByteStream;
        s.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(2))
            .unwrap();
        let mut b = [0u8; 16];
        assert_eq!(Read::read(&mut s, &mut b).unwrap(), 0);
        let error = s.read_exact(&mut b).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        let _ = std::fs::remove_file(path);
    }

    // (g) The agent-not-listening-yet case (R3-L6 sixth run): the first
    // connection is closed without a reply and the dial RETRIES the whole
    // handshake — the second connection is answered `OK 52\n` and the raw
    // stream echoes. Exactly 2 connections are made.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_retries_a_closed_stream_until_the_agent_answers() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;
        const PAYLOAD_LEN: usize = 4096;
        let path = vsock_test_socket("retry-eof");
        let _ = std::fs::remove_file(&path);
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer = fake_vsock_peer_seq(&path, accepted.clone(), 2, |i, line, s| {
            assert_eq!(&line, b"connect 1024\n");
            if i == 0 {
                // The guest agent is not listening yet: the VMM closes the
                // stream without a reply.
                return;
            }
            s.write_all(b"OK 52\n").unwrap();
            let mut request = vec![0u8; PAYLOAD_LEN];
            s.read_exact(&mut request).unwrap();
            assert!(
                request
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == payload_byte(i))
            );
            s.write_all(&request).unwrap();
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let mut s = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        use micro_rpc::ByteStream;
        s.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(5))
            .unwrap();
        let request: Vec<u8> = (0..PAYLOAD_LEN).map(payload_byte).collect();
        s.write_all(&request).unwrap();
        let mut reply = vec![0u8; PAYLOAD_LEN];
        s.read_exact(&mut reply).unwrap();
        assert!(reply.iter().enumerate().all(|(i, b)| *b == payload_byte(i)));
        peer.join().unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(path);
    }

    // (h) A peer that closes EVERY connection without a reply: the retries
    // run until the deadline and the final error is byte-identical to the
    // single-attempt behaviour — ConnectionReset naming the port. At least
    // two accepted connections prove the dial really retried (the peer
    // thread is detached, so the test only bounds its accept loop).
    #[cfg(unix)]
    #[test]
    fn vsock_dial_always_closed_stream_keeps_the_connection_reset_message() {
        use std::sync::atomic::Ordering;
        let path = vsock_test_socket("retry-always-eof");
        let _ = std::fs::remove_file(&path);
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _peer = fake_vsock_peer_seq(&path, accepted.clone(), 16, |_i, line, _s| {
            assert_eq!(&line, b"connect 1024\n");
            // The stream drops here: closed without a reply, every time.
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_millis(700),
        )
        .err()
        .expect("dial must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            error.to_string(),
            "Firecracker closed the vsock negotiation before a reply: the guest \
             agent is not listening on port 1024, or Firecracker closed the connection"
        );
        assert!(
            accepted.load(Ordering::SeqCst) >= 2,
            "the dial must retry a closed stream"
        );
        let _ = std::fs::remove_file(path);
    }

    // (i) A present-but-wrong reply line is a protocol error: the dial fails
    // AT ONCE on the first connection, with no retry to mask it — exactly
    // 1 connection is made.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_bad_reply_line_fails_at_once_without_a_retry() {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        let path = vsock_test_socket("retry-err-line");
        let _ = std::fs::remove_file(&path);
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer = fake_vsock_peer_seq(&path, accepted.clone(), 1, |_i, line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(b"ERR nope\n").unwrap();
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .err()
        .expect("dial must fail");
        peer.join().unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("ERR nope"), "{error}");
        let _ = std::fs::remove_file(path);
    }

    // (j) A VMM socket nobody accepts (the dialer's connect lands in the
    // listen backlog): the request write succeeds and the reply read runs
    // out the deadline — TimedOut, byte-identical, with no retry, since a
    // reply read that overran the deadline is not a closed stream. The
    // holder thread outlives the test by at most its own sleep.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_times_out_when_the_peer_never_accepts() {
        let path = vsock_test_socket("retry-no-accept");
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            // Holds the listener open and never accepts: connections queue
            // in the backlog.
            std::thread::sleep(std::time::Duration::from_secs(2));
            drop(listener);
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let error = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_millis(300),
        )
        .err()
        .expect("dial must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("vsock dial deadline"), "{error}");
        let _ = std::fs::remove_file(path);
    }

    // (k) The reply arriving in two delayed parts still passes: a mid-line
    // wait is the split-read path, not a closed stream, so the retries must
    // not restart a handshake whose reply is merely slow. The raw stream
    // echoes after the handshake.
    #[cfg(unix)]
    #[test]
    fn vsock_dial_reply_in_two_delayed_parts_still_passes() {
        use std::io::{Read, Write};
        const PAYLOAD_LEN: usize = 4096;
        let path = vsock_test_socket("retry-split");
        let _ = std::fs::remove_file(&path);
        let peer = fake_vsock_peer(&path, |line, s| {
            assert_eq!(&line, b"connect 1024\n");
            s.write_all(b"OK ").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            s.write_all(b"52\n").unwrap();
            let mut request = vec![0u8; PAYLOAD_LEN];
            s.read_exact(&mut request).unwrap();
            assert!(
                request
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == payload_byte(i))
            );
            s.write_all(&request).unwrap();
        });
        let d = VsockDialer::new(path.clone(), 1024);
        let mut s = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        use micro_rpc::ByteStream;
        s.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(5))
            .unwrap();
        let request: Vec<u8> = (0..PAYLOAD_LEN).map(payload_byte).collect();
        s.write_all(&request).unwrap();
        let mut reply = vec![0u8; PAYLOAD_LEN];
        s.read_exact(&mut reply).unwrap();
        assert!(reply.iter().enumerate().all(|(i, b)| *b == payload_byte(i)));
        peer.join().unwrap();
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod fc_w1a_r4_model_tests {
    // =========================================================================
    // W1-A-R4: TEST-ONLY Starting-identity model, entirely under cfg(test),
    // compact rewrite per the exhaustive contract. No I/O, no start/stop/
    // status changes, no Windows runtime. Types first, then a pure reducer,
    // then table fixtures that drive exactly this reducer.
    // =========================================================================

    /// The expected attempt under the existing ID contract: strict
    /// case-exact ASCII, 32 hex characters.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ExpectedAttempt(String);

    impl ExpectedAttempt {
        pub(crate) fn parse(value: &str) -> Option<Self> {
            (value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| Self(value.to_owned()))
        }
    }

    /// A separately-typed observed attempt. An invalid raw value can NEVER
    /// become VerifiedMissing: it passes through as invalid evidence. The
    /// typed cross-comparison against the expected attempt is the exact,
    /// case-sensitive seam the reducer uses.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ObservedAttempt(String);

    impl PartialEq<ExpectedAttempt> for ObservedAttempt {
        fn eq(&self, other: &ExpectedAttempt) -> bool {
            self.0 == other.0
        }
    }

    impl ObservedAttempt {
        pub(crate) fn evidence_from_raw(raw: Option<&str>) -> Evidence<Self> {
            match raw {
                None => Evidence::Unobserved,
                Some(raw) if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    Evidence::Present(Self(raw.to_owned()))
                }
                Some(_) => Evidence::InvalidOrUnreadable,
            }
        }
    }

    /// Four-state evidence wrapper, one instance per evidence slot.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Evidence<T> {
        /// Positively confirmed absent.
        VerifiedMissing,
        /// Not looked at (or not reported): ambiguity, never a fact.
        Unobserved,
        /// Present but corrupt, partial, or unreadable.
        InvalidOrUnreadable,
        Present(T),
    }

    impl<T> Evidence<T> {
        fn is_invalid_or_unreadable(&self) -> bool {
            matches!(self, Evidence::InvalidOrUnreadable)
        }
        fn is_present(&self) -> bool {
            matches!(self, Evidence::Present(_))
        }
        fn is_verified_missing(&self) -> bool {
            matches!(self, Evidence::VerifiedMissing)
        }
    }

    /// The stored binding is a PAIR of (pid, birth).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct StoredPidBinding {
        pub(crate) pid: u32,
        pub(crate) birth: u64,
    }

    impl StoredPidBinding {
        /// Positively confirmed: the record holds no binding at all.
        pub(crate) fn verified_missing() -> Evidence<Self> {
            Evidence::VerifiedMissing
        }
        /// Decoded-record constructor: an successfully decoded record
        /// WITHOUT a pair maps positively to VerifiedMissing; a decoded
        /// half pair or zeros maps to InvalidOrUnreadable. An unknown or
        /// failed read is a DIFFERENT state (Evidence::Unobserved) and is
        /// never produced here.
        pub(crate) fn from_decoded_record_parts(
            pid: Option<u32>,
            birth: Option<u64>,
        ) -> Evidence<Self> {
            match (pid, birth) {
                (None, None) => Evidence::VerifiedMissing,
                (Some(pid), Some(birth)) if pid > 0 && birth > 0 => {
                    Evidence::Present(Self { pid, birth })
                }
                _ => Evidence::InvalidOrUnreadable,
            }
        }
    }

    /// The trusted jail PID file binding (PID + birth).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct CandidatePidBinding {
        pub(crate) pid: u32,
        pub(crate) birth: u64,
    }

    impl CandidatePidBinding {
        pub(crate) fn verified_missing() -> Evidence<Self> {
            Evidence::VerifiedMissing
        }
        /// Raw PID-file halves: an EMPTY EXISTING file (None, None) is
        /// corrupt evidence (InvalidOrUnreadable), NOT a confirmed absence —
        /// confirmed absence comes only from `verified_missing()` given
        /// positive proof the file is gone. A half pair or zeros are
        /// equally corrupt.
        pub(crate) fn from_raw_parts(pid: Option<u32>, birth: Option<u64>) -> Evidence<Self> {
            match (pid, birth) {
                (Some(pid), Some(birth)) if pid > 0 && birth > 0 => {
                    Evidence::Present(Self { pid, birth })
                }
                _ => Evidence::InvalidOrUnreadable,
            }
        }
    }

    /// Confirmed scope for one attempt. The first two variants imply a
    /// PROVEN canonical layout; the last two are facts or ambiguity.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ScopeEvidence {
        VerifiedEmptyFirecracker,
        DurableStartingFirecracker,
        ExplicitOtherProvider,
        UnverifiedOrConflicting,
    }

    /// The whole evidence set for one Starting attempt.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct StartingEvidence {
        pub(crate) scope: ScopeEvidence,
        pub(crate) stored: Evidence<StoredPidBinding>,
        pub(crate) candidate: Evidence<CandidatePidBinding>,
        pub(crate) api_peer_pid: Evidence<u32>,
        pub(crate) reported_attempt: Evidence<ObservedAttempt>,
        pub(crate) observed_birth: Evidence<u64>,
    }

    /// The Starting-identity verdict. Exact carries the attempt ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum StartingIdentity {
        /// VerifiedEmptyFirecracker with ALL five evidence slots positively
        /// VerifiedMissing. Not a CLI-absent claim; authorizes nothing.
        Fresh,
        /// Canonical scope with a valid candidate pair; confirmations
        /// incomplete. No mutation happens from here.
        Candidate { pid: u32, birth: u64 },
        /// A Candidate with peer PID, observed attempt, and observed birth
        /// all Present and matching. Carries the attempt ID.
        Exact {
            attempt: ExpectedAttempt,
            pid: u32,
            birth: u64,
        },
        /// Invalid evidence, invalid attempt, scope ambiguity, or any
        /// conflict. Never a stopped claim.
        Unknown(&'static str),
        /// An explicit other-provider scope with no contradicting
        /// Firecracker evidence.
        NotFirecracker,
    }

    /// The pure Starting reducer. Order: any InvalidOrUnreadable evidence,
    /// an invalid observed attempt, or an UnverifiedOrConflicting scope is
    /// Unknown FIRST; the expected-vs-observed attempt mismatch is a known
    /// negation checked before the scope verdicts; then per-scope rules.
    pub(crate) fn attribute_starting(
        evidence: &StartingEvidence,
        expected: &ExpectedAttempt,
    ) -> StartingIdentity {
        // 1. InvalidOrUnreadable anywhere — including an invalid observed
        // attempt, which can never be downgraded to VerifiedMissing.
        if evidence.stored.is_invalid_or_unreadable()
            || evidence.candidate.is_invalid_or_unreadable()
            || evidence.api_peer_pid.is_invalid_or_unreadable()
            || evidence.reported_attempt.is_invalid_or_unreadable()
            || evidence.observed_birth.is_invalid_or_unreadable()
        {
            return StartingIdentity::Unknown("evidence_invalid_or_unreadable");
        }
        // 2. A known negation: a present observed attempt that differs from
        // the expected one (case-exact) is a conflict before any scope rule.
        if let Evidence::Present(observed) = &evidence.reported_attempt
            && observed != expected
        {
            return StartingIdentity::Unknown("observed_attempt_conflicts_with_expected");
        }
        // 3. Scope rules.
        match evidence.scope {
            ScopeEvidence::UnverifiedOrConflicting => {
                StartingIdentity::Unknown("scope_unverified_or_conflicting")
            }
            ScopeEvidence::VerifiedEmptyFirecracker => {
                // Fresh ONLY when all five slots are positively
                // VerifiedMissing; anything else is Unknown.
                let all_missing = evidence.stored.is_verified_missing()
                    && evidence.candidate.is_verified_missing()
                    && evidence.api_peer_pid.is_verified_missing()
                    && evidence.reported_attempt.is_verified_missing()
                    && evidence.observed_birth.is_verified_missing();
                if all_missing {
                    StartingIdentity::Fresh
                } else {
                    StartingIdentity::Unknown("empty_scope_requires_verified_missing")
                }
            }
            ScopeEvidence::ExplicitOtherProvider => classify_other_provider(evidence),
            ScopeEvidence::DurableStartingFirecracker => classify_durable_start(evidence, expected),
        }
    }

    fn classify_other_provider(evidence: &StartingEvidence) -> StartingIdentity {
        // ANY Present Firecracker evidence conflicts — including a
        // MATCHING observed attempt and observed birth.
        let present_conflict = evidence.stored.is_present()
            || evidence.candidate.is_present()
            || evidence.api_peer_pid.is_present()
            || evidence.reported_attempt.is_present()
            || evidence.observed_birth.is_present();
        if present_conflict {
            StartingIdentity::Unknown("present_evidence_conflicts_with_scope")
        } else {
            // Strictly require VerifiedMissing for all five: an
            // Unobserved slot leaves the scope unresolved.
            let all_missing = evidence.stored.is_verified_missing()
                && evidence.candidate.is_verified_missing()
                && evidence.api_peer_pid.is_verified_missing()
                && evidence.reported_attempt.is_verified_missing()
                && evidence.observed_birth.is_verified_missing();
            if all_missing {
                StartingIdentity::NotFirecracker
            } else {
                StartingIdentity::Unknown("scope_evidence_unresolved")
            }
        }
    }

    fn classify_durable_start(
        evidence: &StartingEvidence,
        expected: &ExpectedAttempt,
    ) -> StartingIdentity {
        // Without a valid candidate pair: ALWAYS Unknown, even when
        // everything else reads VerifiedMissing.
        let Evidence::Present(candidate) = &evidence.candidate else {
            return StartingIdentity::Unknown("candidate_evidence_missing");
        };
        // Only positive values are accepted, even when a fixture or
        // caller constructed Evidence::Present directly around the
        // constructors.
        if candidate.pid == 0 || candidate.birth == 0 {
            return StartingIdentity::Unknown("candidate_evidence_invalid");
        }
        // Compare the whole PRESENT stored record against the
        // candidate; an unobserved record has nothing to compare.
        // Only positive values are accepted from directly built
        // Present evidence.
        if let Evidence::Present(stored) = &evidence.stored {
            // Only positive values are accepted from directly built
            // Present evidence.
            if stored.pid == 0 || stored.birth == 0 {
                return StartingIdentity::Unknown("stored_record_invalid");
            }
            if stored.pid != candidate.pid || stored.birth != candidate.birth {
                return StartingIdentity::Unknown("stored_record_conflicts_with_candidate");
            }
        }
        // Independent evidence: present mismatches are conflicts.
        if let Evidence::Present(peer) = &evidence.api_peer_pid {
            // Only positive values are accepted from directly built
            // Present evidence.
            if *peer == 0 {
                return StartingIdentity::Unknown("peer_pid_invalid");
            }
            if *peer != candidate.pid {
                return StartingIdentity::Unknown("peer_pid_conflicts_with_candidate");
            }
        }
        if let Evidence::Present(observed) = &evidence.observed_birth {
            // Only positive values are accepted from directly built
            // Present evidence.
            if *observed == 0 {
                return StartingIdentity::Unknown("observed_birth_invalid");
            }
            if *observed != candidate.birth {
                return StartingIdentity::Unknown("observed_birth_conflicts_with_candidate");
            }
        }
        // Exact needs the stored record positively confirmed
        // (VerifiedMissing, or a Present full non-zero binding that
        // matches the candidate) AND all three independent facts
        // Present AND matching. An Unobserved stored record can
        // never make an Exact verdict — it stays Candidate. No
        // mutation happens from here.
        let stored_confirmed = evidence.stored.is_verified_missing()
            || matches!(
                &evidence.stored,
                Evidence::Present(stored)
                    if stored
                        == &StoredPidBinding {
                        pid: candidate.pid,
                        birth: candidate.birth,
                    }
            );
        let peer_confirmed = evidence.api_peer_pid == Evidence::Present(candidate.pid);
        // Same typed borrowed comparison for the existing observed
        // attempt — no synthetic attempt is ever constructed.
        let attempt_confirmed = matches!(
            &evidence.reported_attempt,
            Evidence::Present(observed) if observed == expected
        );
        let birth_confirmed = evidence.observed_birth == Evidence::Present(candidate.birth);
        if stored_confirmed && peer_confirmed && attempt_confirmed && birth_confirmed {
            StartingIdentity::Exact {
                attempt: expected.clone(),
                pid: candidate.pid,
                birth: candidate.birth,
            }
        } else {
            StartingIdentity::Candidate {
                pid: candidate.pid,
                birth: candidate.birth,
            }
        }
    }

    const ATTEMPT: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "ffffffffffffffffffffffffffffffff";
    const BIRTH: u64 = 18446744073709551;

    fn expected() -> ExpectedAttempt {
        ExpectedAttempt::parse(ATTEMPT).unwrap()
    }

    fn all_missing(scope: ScopeEvidence) -> StartingEvidence {
        StartingEvidence {
            scope,
            stored: StoredPidBinding::verified_missing(),
            candidate: CandidatePidBinding::verified_missing(),
            api_peer_pid: Evidence::VerifiedMissing,
            reported_attempt: Evidence::VerifiedMissing,
            observed_birth: Evidence::VerifiedMissing,
        }
    }

    /// Identical VerifiedMissing ×5 evidence: VerifiedEmpty gives Fresh,
    /// DurableStarting gives Unknown (candidate always required),
    /// UnverifiedOrConflicting and ExplicitOther give their scope verdicts.
    #[test]
    fn identical_missing_evidence_is_decided_by_scope_alone() {
        assert_eq!(
            attribute_starting(
                &all_missing(ScopeEvidence::VerifiedEmptyFirecracker),
                &expected()
            ),
            StartingIdentity::Fresh
        );
        assert_eq!(
            attribute_starting(
                &all_missing(ScopeEvidence::DurableStartingFirecracker),
                &expected()
            ),
            StartingIdentity::Unknown("candidate_evidence_missing")
        );
        assert_eq!(
            attribute_starting(
                &all_missing(ScopeEvidence::UnverifiedOrConflicting),
                &expected()
            ),
            StartingIdentity::Unknown("scope_unverified_or_conflicting")
        );
        assert_eq!(
            attribute_starting(
                &all_missing(ScopeEvidence::ExplicitOtherProvider),
                &expected()
            ),
            StartingIdentity::NotFirecracker
        );
    }

    /// Fresh requires ALL five VerifiedMissing: changing ANY single slot to
    /// Invalid, Unobserved, or Present means Fresh is never returned.
    #[test]
    fn fresh_is_never_returned_when_any_slot_leaves_verified_missing() {
        let slots = [
            // (label, evidence with one slot replaced)
            (
                "stored invalid (pid half)",
                StartingEvidence {
                    stored: StoredPidBinding::from_decoded_record_parts(Some(878), None),
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "stored invalid (zero birth half)",
                StartingEvidence {
                    stored: StoredPidBinding::from_decoded_record_parts(None, Some(0)),
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "candidate invalid (birth half)",
                StartingEvidence {
                    candidate: CandidatePidBinding::from_raw_parts(None, Some(BIRTH)),
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "peer unobserved",
                StartingEvidence {
                    api_peer_pid: Evidence::Unobserved,
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "peer present",
                StartingEvidence {
                    api_peer_pid: Evidence::Present(878),
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "attempt unobserved",
                StartingEvidence {
                    reported_attempt: Evidence::Unobserved,
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "attempt present and MATCHING still blocks Fresh",
                StartingEvidence {
                    reported_attempt: ObservedAttempt::evidence_from_raw(Some(ATTEMPT)),
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
            (
                "birth invalid",
                StartingEvidence {
                    observed_birth: Evidence::InvalidOrUnreadable,
                    ..all_missing(ScopeEvidence::VerifiedEmptyFirecracker)
                },
            ),
        ];
        for (label, evidence) in slots {
            let verdict = attribute_starting(&evidence, &expected());
            assert_ne!(
                verdict,
                StartingIdentity::Fresh,
                "{label}: Fresh must require all five VerifiedMissing"
            );
        }
    }

    /// Pair constructors: a half pair or zeros map to InvalidOrUnreadable
    /// for BOTH stored and candidate; nothing recorded maps to
    /// VerifiedMissing; a full valid pair maps to Present.
    #[test]
    fn pair_constructors_map_halves_and_zeros_to_invalid() {
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(None, None),
            StoredPidBinding::verified_missing()
        );
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(Some(878), None),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(None, Some(BIRTH)),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(Some(0), Some(BIRTH)),
            Evidence::InvalidOrUnreadable
        );
        assert!(matches!(
            StoredPidBinding::from_decoded_record_parts(Some(878), Some(BIRTH)),
            Evidence::Present(_)
        ));
        // An EMPTY EXISTING PID file is corrupt evidence, never a confirmed
        // absence.
        assert_eq!(
            CandidatePidBinding::from_raw_parts(None, None),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            CandidatePidBinding::from_raw_parts(Some(878), None),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            CandidatePidBinding::from_raw_parts(None, Some(BIRTH)),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            CandidatePidBinding::from_raw_parts(Some(878), Some(0)),
            Evidence::InvalidOrUnreadable
        );
        assert!(matches!(
            CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            Evidence::Present(_)
        ));
    }

    /// An invalid raw observed attempt passes through as invalid evidence —
    /// it can never become VerifiedMissing; valid raw values present as
    /// typed attempts; case-exact matching is preserved.
    #[test]
    fn observed_attempt_invalid_raw_stays_invalid_and_case_exact() {
        assert_eq!(
            ObservedAttempt::evidence_from_raw(None),
            Evidence::<ObservedAttempt>::Unobserved
        );
        assert_eq!(
            ObservedAttempt::evidence_from_raw(Some("short")),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            ObservedAttempt::evidence_from_raw(Some(GUID_LIKE_NONHEX)),
            Evidence::InvalidOrUnreadable
        );
        assert!(matches!(
            ObservedAttempt::evidence_from_raw(Some(ATTEMPT)),
            Evidence::Present(_)
        ));
        // Case-exact: an uppercased observation is a DIFFERENT attempt.
        let expected = expected();
        let upper = StartingEvidence {
            reported_attempt: ObservedAttempt::evidence_from_raw(Some(&ATTEMPT.to_uppercase())),
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&upper, &expected),
            StartingIdentity::Unknown("observed_attempt_conflicts_with_expected")
        );
    }
    const GUID_LIKE_NONHEX: &str = "gggggggggggggggggggggggggggggggg";

    /// ExplicitOtherProvider: a MATCHING observed attempt and an observed
    /// birth EACH conflict independently; Unobserved leftovers leave the
    /// scope unresolved; all VerifiedMissing resolves NotFirecracker.
    #[test]
    fn explicit_other_provider_conflicts_independently() {
        let matching_attempt = StartingEvidence {
            reported_attempt: ObservedAttempt::evidence_from_raw(Some(ATTEMPT)),
            ..all_missing(ScopeEvidence::ExplicitOtherProvider)
        };
        assert_eq!(
            attribute_starting(&matching_attempt, &expected()),
            StartingIdentity::Unknown("present_evidence_conflicts_with_scope")
        );
        let matching_birth = StartingEvidence {
            observed_birth: Evidence::Present(BIRTH),
            ..all_missing(ScopeEvidence::ExplicitOtherProvider)
        };
        assert_eq!(
            attribute_starting(&matching_birth, &expected()),
            StartingIdentity::Unknown("present_evidence_conflicts_with_scope")
        );
        let unobserved = StartingEvidence {
            api_peer_pid: Evidence::Unobserved,
            ..all_missing(ScopeEvidence::ExplicitOtherProvider)
        };
        assert_eq!(
            attribute_starting(&unobserved, &expected()),
            StartingIdentity::Unknown("scope_evidence_unresolved")
        );
    }

    /// DurableStarting: a valid candidate with present conflicting stored /
    /// peer / birth records is Unknown; missing confirmations stay
    /// Candidate; all three present and matching give Exact that carries
    /// the attempt ID.
    #[test]
    fn durable_candidate_conflicts_and_exact_carries_attempt() {
        let base = StartingEvidence {
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&base, &expected()),
            StartingIdentity::Candidate {
                pid: 878,
                birth: BIRTH
            }
        );
        let stored_conflict = StartingEvidence {
            stored: StoredPidBinding::from_decoded_record_parts(Some(876), Some(7)),
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&stored_conflict, &expected()),
            StartingIdentity::Unknown("stored_record_conflicts_with_candidate")
        );
        let peer_conflict = StartingEvidence {
            api_peer_pid: Evidence::Present(999),
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&peer_conflict, &expected()),
            StartingIdentity::Unknown("peer_pid_conflicts_with_candidate")
        );
        let birth_conflict = StartingEvidence {
            observed_birth: Evidence::Present(BIRTH + 1),
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&birth_conflict, &expected()),
            StartingIdentity::Unknown("observed_birth_conflicts_with_candidate")
        );
        let exact = StartingEvidence {
            api_peer_pid: Evidence::Present(878),
            reported_attempt: ObservedAttempt::evidence_from_raw(Some(ATTEMPT)),
            observed_birth: Evidence::Present(BIRTH),
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            ..all_missing(ScopeEvidence::DurableStartingFirecracker)
        };
        assert_eq!(
            attribute_starting(&exact, &expected()),
            StartingIdentity::Exact {
                attempt: expected(),
                pid: 878,
                birth: BIRTH,
            }
        );
    }
}

#[cfg(test)]
mod fc_w1a_r5_tests {
    use super::fc_w1a_r4_model_tests::{
        CandidatePidBinding, Evidence, ExpectedAttempt, ObservedAttempt, ScopeEvidence,
        StartingEvidence, StartingIdentity, StoredPidBinding, attribute_starting,
    };

    const ATTEMPT: &str = "0123456789abcdef0123456789abcdef";
    const BIRTH: u64 = 18446744073709551;
    const OTHER_BIRTH: u64 = 12345;

    fn expected() -> ExpectedAttempt {
        ExpectedAttempt::parse(ATTEMPT).unwrap()
    }

    /// Full evidence set with the candidate present and ALL THREE
    /// independent confirmations matching; `stored` is the parameter.
    fn durable_with_stored(stored: Evidence<StoredPidBinding>) -> StartingEvidence {
        StartingEvidence {
            scope: ScopeEvidence::DurableStartingFirecracker,
            stored,
            candidate: CandidatePidBinding::from_raw_parts(Some(878), Some(BIRTH)),
            api_peer_pid: Evidence::Present(878),
            reported_attempt: ObservedAttempt::evidence_from_raw(Some(ATTEMPT)),
            observed_birth: Evidence::Present(BIRTH),
        }
    }

    /// (1) With every other fact fully matched, a stored Unobserved record
    /// never yields Exact — it stays Candidate.
    #[test]
    fn stored_unobserved_with_matched_facts_stays_candidate() {
        let evidence = durable_with_stored(Evidence::Unobserved);
        assert_eq!(
            attribute_starting(&evidence, &expected()),
            StartingIdentity::Candidate {
                pid: 878,
                birth: BIRTH
            }
        );
    }

    /// (1) A positively empty stored record, or a present full non-zero
    /// binding that matches the candidate, confirms Exact.
    #[test]
    fn stored_verified_missing_or_matching_present_confirms_exact() {
        let missing = durable_with_stored(StoredPidBinding::verified_missing());
        assert_eq!(
            attribute_starting(&missing, &expected()),
            StartingIdentity::Exact {
                attempt: expected(),
                pid: 878,
                birth: BIRTH,
            }
        );
        let present_matching = durable_with_stored(StoredPidBinding::from_decoded_record_parts(
            Some(878),
            Some(BIRTH),
        ));
        assert_eq!(
            attribute_starting(&present_matching, &expected()),
            StartingIdentity::Exact {
                attempt: expected(),
                pid: 878,
                birth: BIRTH,
            }
        );
    }

    /// (3) Zero PID/birth values are refused inside the reducer even when
    /// Evidence::Present was constructed directly around the constructors.
    #[test]
    fn zero_values_directly_in_present_are_refused() {
        // candidate
        let zero_candidate = StartingEvidence {
            candidate: Evidence::Present(CandidatePidBinding { pid: 0, birth: 0 }),
            ..durable_with_stored(StoredPidBinding::verified_missing())
        };
        assert_eq!(
            attribute_starting(&zero_candidate, &expected()),
            StartingIdentity::Unknown("candidate_evidence_invalid")
        );
        // stored
        let zero_stored = StartingEvidence {
            stored: Evidence::Present(StoredPidBinding { pid: 0, birth: 0 }),
            ..durable_with_stored(Evidence::Unobserved)
        };
        assert_eq!(
            attribute_starting(&zero_stored, &expected()),
            StartingIdentity::Unknown("stored_record_invalid")
        );
        // peer
        let zero_peer = StartingEvidence {
            api_peer_pid: Evidence::Present(0),
            ..durable_with_stored(StoredPidBinding::verified_missing())
        };
        assert_eq!(
            attribute_starting(&zero_peer, &expected()),
            StartingIdentity::Unknown("peer_pid_invalid")
        );
        // birth
        let zero_birth = StartingEvidence {
            observed_birth: Evidence::Present(0),
            ..durable_with_stored(StoredPidBinding::verified_missing())
        };
        assert_eq!(
            attribute_starting(&zero_birth, &expected()),
            StartingIdentity::Unknown("observed_birth_invalid")
        );
    }

    /// (2) The three stored-record states are distinct: a decoded record
    /// without a pair is positively VerifiedMissing; an unknown or failed
    /// read is separately Unobserved; a half pair is
    /// InvalidOrUnreadable. Both halves are covered.
    #[test]
    fn decoded_pair_unknown_read_and_halves_are_three_distinct_states() {
        // Decoded without a pair → VerifiedMissing.
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(None, None),
            StoredPidBinding::verified_missing()
        );
        // Unknown read → separately Unobserved (the caller maps it).
        let unknown_read: Evidence<StoredPidBinding> = Evidence::Unobserved;
        assert_eq!(unknown_read, Evidence::Unobserved);
        // Half pairs → InvalidOrUnreadable, both halves.
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(Some(878), None),
            Evidence::InvalidOrUnreadable
        );
        assert_eq!(
            StoredPidBinding::from_decoded_record_parts(None, Some(BIRTH)),
            Evidence::InvalidOrUnreadable
        );
        // Other-attempt birth with matching PID still conflicts at the
        // reducer level (stored Present must match the candidate exactly).
        let other_birth_stored = durable_with_stored(StoredPidBinding::from_decoded_record_parts(
            Some(878),
            Some(OTHER_BIRTH),
        ));
        assert_eq!(
            attribute_starting(&other_birth_stored, &expected()),
            StartingIdentity::Unknown("stored_record_conflicts_with_candidate")
        );
    }
}

#[cfg(test)]
#[path = "firecracker_b0_tests.rs"]
mod firecracker_b0_tests;
