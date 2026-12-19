//! Linux Firecracker provider and its host-side vsock UDS adapter.

// The private provider also holds planning helpers and fixture models that
// are not referenced by the native binary yet. Keep their existing lint scope.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

#[cfg(unix)]
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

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

pub fn kvm_accessible_from_probe(metadata_is_file: bool, open_succeeded: bool) -> bool {
    metadata_is_file && open_succeeded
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

#[derive(Debug, Eq, PartialEq)]
pub struct FirecrackerLayout {
    pub jail_root: PathBuf,
    pub api_socket: PathBuf,
    pub guest_channel_base: PathBuf,
    pub guest_control_listener: PathBuf,
}

/// Syntactic layout only; callers must separately prove ownership of base.
pub fn firecracker_layout(
    verified_base: &Path,
    pinned_executable_name: &str,
    attempt: &str,
    port: u16,
) -> Result<FirecrackerLayout, &'static str> {
    if !verified_base.is_absolute()
        || pinned_executable_name != "firecracker"
        || attempt.len() != 32
        || !attempt.bytes().all(|c| c.is_ascii_hexdigit())
        || port == 0
    {
        return Err("invalid_firecracker_layout");
    }
    let jail_root = verified_base
        .join(pinned_executable_name)
        .join(attempt)
        .join("root");
    let run = jail_root.join("run");
    let layout = FirecrackerLayout {
        api_socket: run.join("firecracker.socket"),
        guest_channel_base: run.join("bewray-vsock"),
        guest_control_listener: run.join(format!("bewray-vsock_{port}")),
        jail_root,
    };
    // sockaddr_un.sun_path includes a trailing NUL on Linux (108 bytes).
    if layout.api_socket.as_os_str().as_encoded_bytes().len() >= 108
        || layout
            .guest_control_listener
            .as_os_str()
            .as_encoded_bytes()
            .len()
            >= 108
    {
        return Err("firecracker_unix_path_too_long");
    }
    Ok(layout)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Eq, PartialEq)]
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
    let bytes = serde_json::to_vec(identity).map_err(|e| e.to_string())?;
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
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
/// time, the same token `crate::process_start_token` re-derives later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmIdentity {
    pub pid: u32,
    pub proc_start: u64,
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

/// One `/proc/net/unix` data row: `(inode, bound path)`. Rows with fewer
/// columns, or without a bound path (unbound sockets), parse to `None` or
/// an empty path and never match a real socket path.
pub fn parse_socket_row(line: &str) -> Option<(u64, &str)> {
    let mut columns = line.splitn(8, ' ');
    let inode = columns.nth(6)?.parse().ok()?;
    Some((inode, columns.next().unwrap_or("")))
}

/// The inode of the unix socket bound to exactly `path`, parsed from
/// `/proc/net/unix` text. Multiple distinct bindings for one path are
/// refused — a single listener is the only unambiguous VMM identity.
pub fn api_socket_inode(table: &str, path: &str) -> Result<u64, &'static str> {
    let mut found: Option<u64> = None;
    for line in table.lines() {
        let Some((inode, bound_path)) = parse_socket_row(line) else {
            continue;
        };
        if bound_path != path {
            continue;
        }
        match found {
            Some(existing) if existing != inode => return Err("ambiguous_socket_bindings"),
            _ => found = Some(inode),
        }
    }
    found.ok_or("socket_binding_not_found")
}

/// Parse a `/proc/<pid>/fd/<n>` readlink payload of the shape `socket:[ino]`.
pub fn socket_inode_from_link(link: &str) -> Option<u64> {
    let inner = link.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse().ok()
}

/// The pid whose open descriptor refers to `inode`. Inputs are
/// `(pid, readlink payload)` rows gathered from `/proc/<pid>/fd`.
pub fn owner_pid_of_socket<'a>(
    links: impl IntoIterator<Item = &'a (u32, String)>,
    inode: u64,
) -> Option<u32> {
    let mut owner: Option<u32> = None;
    for (pid, link) in links {
        if socket_inode_from_link(link) == Some(inode) {
            match owner {
                Some(existing) if existing != *pid => return None,
                _ => owner = Some(*pid),
            }
        }
    }
    owner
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

/// The per-attempt Firecracker API socket path used for terminal evidence.
/// The full layout validation still runs; the port only shapes the guest
/// listener name and does not affect this path.
pub fn api_socket_path(base: &Path, attempt: &str) -> Result<PathBuf, &'static str> {
    firecracker_layout(base, "firecracker", attempt, 1024).map(|layout| layout.api_socket)
}

/// The VMM pid is derived from who owns the API socket, never from the
/// short-lived `--daemonize` jailer launcher: only the long-lived VMM binds
/// that socket, so socket ownership is the provider identity. The /proc
/// readers below are Linux-only; the socket probe is host-testable.
#[cfg(any(target_os = "linux", test))]
mod proc_identity {
    use super::ApiProbe;
    use std::path::Path;

    /// Observe the per-attempt API socket for teardown evidence: a vanished
    /// socket file, or a socket file with no listener behind it, means
    /// nothing answers; an unexpected probe error is evidence absent.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn probe_api_socket(path: &Path) -> ApiProbe {
        use std::os::unix::net::UnixStream;
        match UnixStream::connect(path) {
            Ok(_) => ApiProbe::Answering,
            Err(error) => match error.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::ECONNREFUSED) => ApiProbe::Silent,
                Some(libc::ENOTSOCK) => ApiProbe::Unknown("api socket is not a socket"),
                _ => ApiProbe::Unknown("api socket probe failed"),
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn read_socket_inode(api_socket: &Path) -> Result<u64, &'static str> {
        let table =
            std::fs::read_to_string("/proc/net/unix").map_err(|_| "proc_net_unix_unreadable")?;
        super::api_socket_inode(&table, &api_socket.display().to_string())
    }

    /// Scan `/proc/<pid>/fd` for the open descriptor referring to `inode`.
    #[cfg(target_os = "linux")]
    fn socket_owner(inode: u64) -> Result<Option<u32>, &'static str> {
        let mut links = Vec::new();
        let entries = std::fs::read_dir("/proc").map_err(|_| "proc_unreadable")?;
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue; // descriptors of foreign processes stay unreadable
            };
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    links.push((pid, link.to_string_lossy().into_owned()));
                }
            }
        }
        Ok(super::owner_pid_of_socket(&links, inode))
    }

    /// Resolve the VMM identity behind `api_socket`, polling until
    /// `deadline` because the listener may still be starting. A deadline
    /// exhaustion, an ambiguous owner, or an unreadable stat line is an
    /// error — spawn then fails closed instead of recording a guess.
    #[cfg(target_os = "linux")]
    pub fn resolve_vmm_identity(
        api_socket: &Path,
        deadline: std::time::Instant,
    ) -> Result<super::VmmIdentity, String> {
        let mut last = "identity unresolved".to_string();
        while std::time::Instant::now() < deadline {
            match read_socket_inode(api_socket)
                .and_then(|inode| socket_owner(inode).map(|owner| (inode, owner)))
            {
                Err(reason) => last = reason.to_string(),
                Ok((_inode, Some(pid))) => {
                    return match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                        Ok(stat) => match super::start_ticks_from_stat(&stat) {
                            Some(proc_start) => Ok(super::VmmIdentity { pid, proc_start }),
                            None => Err(format!("cannot parse /proc/{pid}/stat start time")),
                        },
                        Err(error) => Err(format!("cannot read /proc/{pid}/stat: {error}")),
                    };
                }
                Ok((_inode, None)) => last = "no process owns the API socket".to_string(),
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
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
pub use proc_identity::probe_api_socket;
#[cfg(target_os = "linux")]
pub use proc_identity::{resolve_vmm_identity, terminate_vmm};

pub fn config_json(
    kernel: &Path,
    rootfs: &Path,
    workspace: &Path,
    cpu: u32,
    memory_mb: u32,
    cid: u32,
    guest_channel_base: &Path,
) -> serde_json::Value {
    serde_json::json!({
        "boot-source": boot_json(kernel),
        "machine-config": machine_json(cpu, memory_mb),
        "drives": [drive_json(rootfs, true), drive_json(workspace, false)],
        "vsock": vsock_json(cid, guest_channel_base),
    })
}

/// Configure and start one VMM through its private HTTP API socket.
#[cfg(unix)]
pub fn configure_and_start(
    api_socket: &Path,
    spec: &SpawnSpec,
    workspace: &Path,
    cid: u32,
    channel: &Path,
) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    for (path, body) in [
        ("/boot-source", boot_json(&spec.kernel)),
        ("/drives/rootfs", drive_json(&spec.rootfs, true)),
        ("/drives/workspace", drive_json(workspace, false)),
        ("/vsock", vsock_json(cid, channel)),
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
    use std::os::unix::net::UnixStream;
    listener.set_nonblocking(true)?;
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match listener.accept() {
            Ok((mut incoming, _)) => {
                let upstream = upstream.clone();
                std::thread::spawn(move || {
                    if let Ok(mut peer) = UnixStream::connect(upstream)
                        && let (Ok(mut reverse), Ok(mut inbound)) =
                            (peer.try_clone(), incoming.try_clone())
                    {
                        let _ = std::thread::spawn(move || io::copy(&mut inbound, &mut reverse));
                        let _ = io::copy(&mut peer, &mut incoming);
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
    pub attempt_id: String,
    pub port: u16,
    /// The vsock CID allocated for this attempt (D6): allocated by the
    /// supervisor under the lifecycle lock, persisted in the record, and
    /// dialed from the record — never derived from the instance name.
    pub cid: u32,
}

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
    ]
}

pub fn boot_json(kernel: &Path) -> serde_json::Value {
    serde_json::json!({"kernel_image_path":kernel,"boot_args":"console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent --vsock"})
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
fn resolve_executable(path: &Path, label: &str) -> Result<PathBuf, String> {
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
struct LaunchTools {
    firecracker: PathBuf,
    jailer: PathBuf,
    mkfs: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
fn resolve_launch_tools(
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
/// process identity plus the guest control socket for this attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnedVmm {
    pub pid: u32,
    pub proc_start: u64,
    pub vsock_socket: PathBuf,
}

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
) -> Result<SpawnedVmm, String> {
    use std::process::Command;
    // This profile has no NIC, and the jailer is not joined to a custom
    // network namespace. Its provider and disk tools are the only dependencies.
    let LaunchTools {
        firecracker: fc,
        jailer,
        mkfs,
    } = resolve_launch_tools(fc, jailer, mkfs, resolve_executable)?;
    for (label, p) in [
        ("firecracker", &fc),
        ("jailer", &jailer),
        ("mkfs.ext4", &mkfs),
    ] {
        if !p.is_file() {
            return Err(format!("{label} binary is missing: {}", p.display()));
        }
    }
    for p in [&spec.kernel, &spec.rootfs] {
        if !p.is_file() {
            return Err(format!("required image file is missing: {}", p.display()));
        }
    }
    let jailer_version = Command::new(&jailer)
        .arg("--version")
        .output()
        .map_err(|e| format!("cannot probe jailer version: {e}"))?;
    if !jailer_version.status.success() {
        return Err("firecracker-preflight: jailer --version failed".into());
    }
    let jailer_version = parse_version_output(&String::from_utf8_lossy(&jailer_version.stdout))
        .ok_or("firecracker-preflight: cannot parse jailer version")?;
    std::fs::create_dir_all(state)
        .map_err(|e| format!("cannot create Firecracker state directory: {e}"))?;
    let layout = firecracker_layout(state, "firecracker", &spec.attempt_id, spec.port)
        .map_err(str::to_string)?;
    let workspace = state.join(format!("workspace-{}-{}.ext4", spec.name, spec.generation));
    let metadata = state.join(&spec.name).join("disk.json");
    let identity = WorkspaceIdentity {
        disk_id: spec.disk_id.clone(),
        digest: spec.digest.clone(),
    };
    if spec.intent == "create" {
        let instance_marker = state.join(&spec.name).join("instance.json");
        if std::fs::symlink_metadata(&metadata).is_ok()
            || std::fs::symlink_metadata(&instance_marker).is_ok()
            || workspace.exists()
        {
            return Err("workspace_already_exists".into());
        }
    } else {
        open_workspace_disk(&workspace, &metadata, &identity)?;
    }
    // Generation-suffixed working files: two generations of one name never
    // share (or destroy) each other's disks.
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
    std::fs::create_dir_all(layout.jail_root.join("run"))
        .map_err(|e| format!("cannot create jail run directory: {e}"))?;
    let args = jailer_argv(&spec.attempt_id, &fc, state, uid, gid);
    Command::new(&jailer)
        .args(args)
        .spawn()
        .map_err(|e| format!("cannot start jailer: {e}"))?;
    let fc_socket = layout.api_socket.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !fc_socket.exists() {
        if std::time::Instant::now() > deadline {
            return Err("firecracker-socket-timeout: control socket did not appear".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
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
    // configured: the jailer launcher exits on --daemonize, and only the
    // VMM itself binds the socket, so socket ownership is the provider
    // identity recorded in the instance registry.
    let vsock = layout.guest_control_listener.clone();
    let identity_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let identity = resolve_vmm_identity(&fc_socket, identity_deadline)?;
    let cid = spec.cid;
    configure_and_start(
        &fc_socket,
        spec,
        &workspace,
        cid,
        &layout.guest_channel_base,
    )
    .inspect_err(|_| {
        // The VMM is identified and the VM start failed: do not leave an
        // orphan provider running with no instance record.
        terminate_vmm(identity.pid);
    })?;
    Ok(SpawnedVmm {
        pid: identity.pid,
        proc_start: identity.proc_start,
        vsock_socket: vsock,
    })
}

// firecracker vsock protocol (published): each packet has an 8-byte LE
// {op,len} header. REQUEST carries a 24-byte address payload; RESPONSE echoes
// the address, and subsequent stream data uses RW packets.
const VSOCK_REQUEST: u32 = 1;
const VSOCK_RESPONSE: u32 = 2;
const VSOCK_RST: u32 = 3;
const VSOCK_RW: u32 = 4;
const VSOCK_CREDIT_UPDATE: u32 = 6;
const VSOCK_HEADER_LEN: usize = 8;
const VSOCK_CONNECT_LEN: usize = 24;
pub struct VsockDialer {
    path: PathBuf,
    cid: u32,
    port: u32,
}
impl VsockDialer {
    pub fn new(path: PathBuf, cid: u32, port: u32) -> Self {
        Self { path, cid, port }
    }
}
pub struct VsockStream {
    socket: std::os::unix::net::UnixStream,
    read_buf: Vec<u8>,
    read_offset: usize,
}
impl std::io::Read for VsockStream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        loop {
            if self.read_offset < self.read_buf.len() {
                let n = b.len().min(self.read_buf.len() - self.read_offset);
                b[..n].copy_from_slice(&self.read_buf[self.read_offset..self.read_offset + n]);
                self.read_offset += n;
                if self.read_offset == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_offset = 0;
                }
                return Ok(n);
            }
            let (op, len) = read_vsock_header(&mut self.socket)?;
            match op {
                VSOCK_RW => {
                    self.read_buf.resize(len, 0);
                    self.socket.read_exact(&mut self.read_buf)?;
                    if len == 0 {
                        continue;
                    }
                }
                VSOCK_CREDIT_UPDATE => {
                    discard_vsock_payload(&mut self.socket, len)?;
                }
                VSOCK_RST => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "Firecracker vsock reset",
                    ));
                }
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unexpected Firecracker vsock op {op}"),
                    ));
                }
            }
        }
    }
}
impl std::io::Write for VsockStream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        write_vsock_packet(&mut self.socket, VSOCK_RW, b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}
impl micro_rpc::ByteStream for VsockStream {
    fn set_deadline(&mut self, d: std::time::Instant) -> std::io::Result<()> {
        let t = d
            .saturating_duration_since(std::time::Instant::now())
            .max(std::time::Duration::from_millis(1));
        self.socket.set_read_timeout(Some(t))?;
        self.socket.set_write_timeout(Some(t))
    }
}
impl micro_rpc::ByteStreamDialer for VsockDialer {
    type Stream = VsockStream;
    fn dial(&self, d: std::time::Instant) -> std::io::Result<VsockStream> {
        use std::io::Read;
        if std::time::Instant::now() >= d {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "vsock dial deadline",
            ));
        }
        let mut s = std::os::unix::net::UnixStream::connect(&self.path)?;
        let mut p = Vec::with_capacity(VSOCK_CONNECT_LEN);
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&u64::from(self.cid).to_le_bytes());
        let src_port = ephemeral_vsock_port();
        p.extend_from_slice(&src_port.to_le_bytes());
        p.extend_from_slice(&self.port.to_le_bytes());
        write_vsock_packet(&mut s, VSOCK_REQUEST, &p)?;
        let timeout = d
            .saturating_duration_since(std::time::Instant::now())
            .max(std::time::Duration::from_millis(1));
        s.set_read_timeout(Some(timeout))?;
        let (op, len) = read_vsock_header(&mut s)?;
        if op == VSOCK_RST {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "Firecracker rejected vsock connection",
            ));
        }
        if op != VSOCK_RESPONSE || len != VSOCK_CONNECT_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid Firecracker vsock RESPONSE",
            ));
        }
        let mut response = [0u8; VSOCK_CONNECT_LEN];
        s.read_exact(&mut response)?;
        if u64::from_le_bytes(response[0..8].try_into().unwrap()) != 0
            || u64::from_le_bytes(response[8..16].try_into().unwrap()) != u64::from(self.cid)
            || u32::from_le_bytes(response[16..20].try_into().unwrap()) != src_port
            || u32::from_le_bytes(response[20..24].try_into().unwrap()) != self.port
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Firecracker vsock RESPONSE address mismatch",
            ));
        }
        Ok(VsockStream {
            socket: s,
            read_buf: Vec::new(),
            read_offset: 0,
        })
    }
}

fn ephemeral_vsock_port() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(49152);
    49152 + (NEXT.fetch_add(1, Ordering::Relaxed) - 49152) % (65536 - 49152)
}

fn write_vsock_packet(
    s: &mut std::os::unix::net::UnixStream,
    op: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    let len = u32::try_from(payload.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "vsock packet too large")
    })?;
    s.write_all(&op.to_le_bytes())?;
    s.write_all(&len.to_le_bytes())?;
    s.write_all(payload)
}

fn read_vsock_header(s: &mut std::os::unix::net::UnixStream) -> std::io::Result<(u32, usize)> {
    use std::io::Read;
    let mut h = [0u8; VSOCK_HEADER_LEN];
    s.read_exact(&mut h)?;
    let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
    Ok((u32::from_le_bytes(h[0..4].try_into().unwrap()), len))
}

fn discard_vsock_payload(
    s: &mut std::os::unix::net::UnixStream,
    len: usize,
) -> std::io::Result<()> {
    use std::io::Read;
    let mut remaining = len;
    let mut buf = [0u8; 1024];
    while remaining > 0 {
        let n = remaining.min(buf.len());
        s.read_exact(&mut buf[..n])?;
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_rejects_untrusted_inputs_and_checks_unix_boundary() {
        let attempt = "0123456789abcdef0123456789abcdef";
        assert!(firecracker_layout(Path::new("relative"), "firecracker", attempt, 1024).is_err());
        assert!(firecracker_layout(Path::new("/tmp/fc"), "other", attempt, 1024).is_err());
        assert!(firecracker_layout(Path::new("/tmp/fc"), "firecracker", "bad", 1024).is_err());
        assert!(firecracker_layout(Path::new("/tmp/fc"), "firecracker", attempt, 0).is_err());
        let layout =
            firecracker_layout(Path::new("/tmp/fc"), "firecracker", attempt, 1024).unwrap();
        assert_eq!(
            layout.api_socket,
            Path::new("/tmp/fc/firecracker")
                .join(attempt)
                .join("root/run/firecracker.socket")
        );
        let long = PathBuf::from(format!("/{}", "b".repeat(70)));
        assert_eq!(
            firecracker_layout(&long, "firecracker", attempt, 1024),
            Err("firecracker_unix_path_too_long")
        );
        assert!(
            firecracker_layout(
                Path::new(&format!("/{}", "b".repeat(10))),
                "firecracker",
                attempt,
                1024
            )
            .is_ok()
        );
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
            Path::new("/run/bewray-vsock"),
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
            jailer_argv("x", Path::new("/fc"), Path::new("/jail"), 1000, 1000),
            [
                "--chroot-base-dir",
                "/jail",
                "--exec-file",
                "/fc",
                "--id",
                "x",
                "--uid",
                "1000",
                "--gid",
                "1000",
                "--daemonize"
            ]
        );
        let b = boot_json(Path::new("/img/vmlinux"));
        assert_eq!(b["kernel_image_path"], "/img/vmlinux");
        assert!(
            b["boot_args"]
                .as_str()
                .unwrap()
                .contains("init=/vmagent --vsock")
        );
        assert_eq!(
            machine_json(2, 512),
            serde_json::json!({"vcpu_count":2,"mem_size_mib":512})
        );
        assert_eq!(drive_json(Path::new("/root"), true)["is_read_only"], true);
        assert_eq!(vsock_json(3, Path::new("/sock"))["guest_cid"], 3);
    }

    #[test]
    fn api_socket_inode_matches_one_exact_binding() {
        let table = "\
0000000000000000: 00000002 00000000 00010000 0001 01 12019 /jail/firecracker/attempt/root/run/firecracker.socket
0000000000000000: 00000002 00000000 00010000 0001 01 12020 /other/rpc.sock
0000000000000000: 00000003 00000000 00000000 0002 01 12021 /jail/firecracker/attempt/root/run/firecracker.socket
";
        assert_eq!(
            api_socket_inode(
                table,
                "/jail/firecracker/attempt/root/run/firecracker.socket"
            ),
            Err("ambiguous_socket_bindings")
        );
        let table = "\
0000000000000000: 00000002 00000000 00010000 0001 01 12019 /jail/firecracker/attempt/root/run/firecracker.socket
0000000000000000: 00000002 00000000 00010000 0001 01 12020 /other/rpc.sock
";
        assert_eq!(
            api_socket_inode(
                table,
                "/jail/firecracker/attempt/root/run/firecracker.socket"
            ),
            Ok(12019)
        );
        assert_eq!(
            api_socket_inode(table, "/other/rpc.sock"),
            Ok(12020),
            "an unbound trailing entry without a path column must not break parsing"
        );
        assert_eq!(
            api_socket_inode(table, "/missing.sock"),
            Err("socket_binding_not_found")
        );
    }

    #[test]
    fn socket_owner_and_stat_ticks_parse_fail_closed() {
        assert_eq!(socket_inode_from_link("socket:[12019]"), Some(12019));
        assert_eq!(socket_inode_from_link("socket:[x]"), None);
        assert_eq!(socket_inode_from_link("[12019]"), None);
        let links = [
            (4242u32, "socket:[12019]".to_string()),
            (99u32, "socket:[12020]".to_string()),
            (7u32, "/run/firecracker.socket".to_string()),
        ];
        assert_eq!(owner_pid_of_socket(&links, 12019), Some(4242));
        assert_eq!(owner_pid_of_socket(&links, 12020), Some(99));
        assert_eq!(owner_pid_of_socket(&links, 1), None);
        // Two different pids owning the same socket inode is ambiguous.
        let conflicting = [
            (4242u32, "socket:[12019]".to_string()),
            (4243u32, "socket:[12019]".to_string()),
        ];
        assert_eq!(owner_pid_of_socket(&conflicting, 12019), None);
        // The stat parser must survive a comm field containing parens and
        // spaces, and refuse a truncated line.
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
        let attempt = "0123456789abcdef0123456789abcdef";
        let socket = api_socket_path(Path::new("/state"), attempt).unwrap();
        assert_eq!(
            socket,
            Path::new("/state/firecracker")
                .join(attempt)
                .join("root/run/firecracker.socket")
        );
        assert!(api_socket_path(Path::new("/state"), "short").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn vsock_connect_handshake_then_rw_stream() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let path =
            std::env::temp_dir().join(format!("vmicro-fc-vsock-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let peer = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut h = [0; 8];
            s.read_exact(&mut h).unwrap();
            assert_eq!(
                u32::from_le_bytes(h[..4].try_into().unwrap()),
                VSOCK_REQUEST
            );
            let len = u32::from_le_bytes(h[4..].try_into().unwrap());
            assert_eq!(len, 24);
            let mut p = vec![0; len as usize];
            s.read_exact(&mut p).unwrap();
            assert_eq!(u64::from_le_bytes(p[0..8].try_into().unwrap()), 0);
            assert_eq!(u64::from_le_bytes(p[8..16].try_into().unwrap()), 7);
            assert!((49152..65536).contains(&u32::from_le_bytes(p[16..20].try_into().unwrap())));
            assert_eq!(u32::from_le_bytes(p[20..24].try_into().unwrap()), 1024);
            assert_eq!(VSOCK_HEADER_LEN + len as usize, 32);
            s.write_all(&VSOCK_RESPONSE.to_le_bytes()).unwrap();
            s.write_all(&24u32.to_le_bytes()).unwrap();
            s.write_all(&p).unwrap();
            let (op, len) = read_vsock_header(&mut s).unwrap();
            assert_eq!(op, VSOCK_RW);
            assert_eq!(len, 4);
            let mut b = [0; 4];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(&VSOCK_RW.to_le_bytes()).unwrap();
            s.write_all(&2u32.to_le_bytes()).unwrap();
            s.write_all(b"po").unwrap();
            s.write_all(&VSOCK_RW.to_le_bytes()).unwrap();
            s.write_all(&2u32.to_le_bytes()).unwrap();
            s.write_all(b"ng").unwrap();
        });
        let d = VsockDialer::new(path.clone(), 7, 1024);
        let mut s = micro_rpc::ByteStreamDialer::dial(
            &d,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        use micro_rpc::ByteStream;
        s.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(2))
            .unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0; 4];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"pong");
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
            ScopeEvidence::ExplicitOtherProvider => {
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
            ScopeEvidence::DurableStartingFirecracker => {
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
                        return StartingIdentity::Unknown(
                            "observed_birth_conflicts_with_candidate",
                        );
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
