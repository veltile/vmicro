//! Linux Firecracker provider and its host-side vsock UDS adapter.
//!
//! ## Privilege model (Linux)
//!
//! Every spawn runs the VMM inside a jailer chroot; there is no unjailed
//! path. Before any effect a spawn decides the caller's privilege
//! ([`jail_privilege_decision`]): root passes; anyone else needs ALL of
//! `CAP_SYS_CHROOT`, `CAP_SETUID`, `CAP_SETGID`, and `CAP_KILL`, plus
//! `CAP_CHOWN` when the configured `fc_uid` differs from the caller. The
//! capability path follows from what the jailer and the provider do;
//! historical live checks only exercised the root path. The jailer
//! creates the jail's `dev/kvm` device node itself (it exits before
//! daemonizing when the node already exists), so the provider never
//! creates it and only verifies it — once the API socket proves the
//! jailer has finished, `<jail_root>/dev/kvm` must be a character device
//! the VMM identity can read and write by mode bits
//! ([`jail_kvm_verdict`]). An unprivileged caller without these
//! capabilities is refused with a typed error before any effect — never a
//! silent fallback — and an unreadable capability mask counts as no
//! capability. `mkfs.ext4` must be installed, and the
//! VMM identity (`fc_uid`/`fc_group`, default 1000) needs read and write
//! access to KVM through the jail's device node.
//!
//! The supervised jailer does not daemonize. It must exec Firecracker
//! as the direct child whose real exit status the supervisor records.
//! Stdout (including the guest console) is not captured; the child stderr
//! is held in `jailer.log` in the attempt directory.

//! Bin-crate note: this module's items are consumed across the crate-root
//! boundary (`main.rs`, and the integration-test `#[path]` includes) in a
//! tree where no module is exportable, so cross-module items keep
//! `pub(super)`/`pub(crate)` visibility. `clippy::redundant_pub_crate` cannot
//! model that consumption and is allowed at this module boundary, once, with
//! this justification; item-level visibility stays as narrow as it can be.
#![allow(clippy::redundant_pub_crate)]
// The private provider also holds planning helpers and fixture models that
// are not referenced by the native binary yet. Keep their existing lint scope.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Child;

#[cfg(target_os = "linux")]
#[path = "firecracker/preflight.rs"]
mod preflight;
#[cfg(target_os = "linux")]
#[allow(
    unused_imports,
    reason = "Standalone provider fixtures do not consume the CLI preflight"
)]
pub(super) use preflight::{
    EnrolledPins, EnrolledToolSeal, HostPaths, HostPreflight, LaunchPreflight, PreflightPaths,
    preflight_enrolled_launch, preflight_host, preflight_launch,
};

#[cfg(target_os = "linux")]
#[path = "firecracker/held_peer.rs"]
mod held_peer;
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "Direct reaper primitive stays closed pending persistent supervisor handoff"
)]
#[path = "firecracker/supervisor.rs"]
mod supervisor;
#[cfg(target_os = "linux")]
pub(super) use held_peer::ObservedProviderExit;
#[cfg(target_os = "linux")]
pub(super) use held_peer::WorkerParentProof;
#[cfg(target_os = "linux")]
#[allow(
    unused_imports,
    reason = "Child observation is consumed by the private qualified terminal journal"
)]
pub(super) use supervisor::{
    BoundChild, CgroupEnrollment, CgroupSeal, ChildExit, DirectChildIdentity, EarlyFailureStage,
    HeldProviderCgroup, PendingChildSeal, ProviderBudget, ProviderLimits, UncommittedChild,
    UncommittedExit, WaitOutcome,
};
#[cfg(all(target_os = "linux", test))]
#[allow(
    unused_imports,
    reason = "Standalone provider fixture target does not include journal tests"
)]
pub(super) use supervisor::{fixture_observation, fixture_uncommitted};

#[cfg(unix)]
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The jail-relative kernel path the VMM is configured with. The jailer
/// chroots to the attempt's `root` directory, so the path is resolved
/// inside the jail, and the staged hard link carries the same name.
pub(super) const JAIL_KERNEL_PATH: &str = "./vmlinux";
/// The jail-relative read-only rootfs path (see [`JAIL_KERNEL_PATH`]).
pub(super) const JAIL_ROOTFS_PATH: &str = "./rootfs.ext4";
/// The jail-relative writable workspace path (see [`JAIL_KERNEL_PATH`]).
pub(super) const JAIL_WORKSPACE_PATH: &str = "./workspace.img";
/// The API socket path the jailer passes to the VMM (`--api-sock` after
/// `--`), inside the chroot; the host-side path is `<jail_root>/run/api.sock`.
const JAIL_API_SOCK: &str = "/run/api.sock";
/// The `uds_path` of `PUT /vsock` (the host→guest endpoint), inside the
/// chroot; the host-side path is `<jail_root>/run/vsock.sock`.
pub(super) const JAIL_VSOCK_UDS: &str = "/run/vsock.sock";

#[cfg(unix)]
#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct ApiResponse {
    pub status: u16,
    pub fault_message: Option<String>,
    pub body: serde_json::Value,
}

/// Parse upstream `--version` output or `/version` JSON without touching the host.
pub(super) fn parse_version_output(output: &str) -> Option<String> {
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

/// Necessary-only fixture for a KVM device probe; not runtime qualification.
/// The host's `/dev/kvm`
/// must be a CHARACTER DEVICE (never a regular file — the live run proved
/// a regular-file stand-in still answers the open) AND the real open for
/// read and write must succeed — the same probe the spawn path's
/// `kvm_available` uses. Pure and table-tested.
#[cfg(test)]
pub(super) const fn kvm_accessible_from_probe(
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

// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(unix)]
fn api_call(
    stream: &mut std::os::unix::net::UnixStream,
    path: &str,
    request: &ApiRequest<'_>,
) -> Result<ApiResponse, String> {
    use std::fmt::Write as _;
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
        // fmt::Write for `String` is infallible; the result carries no error.
        let _ = write!(
            headers,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    headers.push_str("\r\n");
    stream
        .write_all(headers.as_bytes())
        .and_then(|()| {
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
pub(super) struct FirecrackerLayout {
    /// `<state>/<exec>/<jail id>/`: the per-attempt jail directory. It is
    /// never reused: a spawn refuses when it already exists.
    pub attempt_dir: PathBuf,
    /// `<attempt_dir>/root`: the directory the jailer chroots to; the
    /// staged assets and both sockets live inside it.
    pub jail_root: PathBuf,
    /// The jail id — 16 lowercase hex digits, the jail directory name and
    /// the jailer's `--id`. It is derived from the WHOLE 32-hex-digit
    /// attempt id (the first 16 hex of its SHA-256), so attempt ids that
    /// share a prefix never share a jail.
    pub short_id: String,
    /// Host-side path of [`JAIL_API_SOCK`]: what vmicro dials and probes.
    pub api_socket: PathBuf,
    /// Host-side path of [`JAIL_VSOCK_UDS`]: the dialer's endpoint.
    pub vsock_socket: PathBuf,
}

/// The jail directory name for an executable: the resolved binary's file
/// name (normally installed as `firecracker`). A path without a usable
/// final component is refused — it could never name the jailer's
/// `<chroot-base-dir>/<exec file name>/` directory.
pub(super) fn exec_file_name(executable: &Path) -> Result<String, &'static str> {
    let name = executable.file_name().ok_or("invalid_firecracker_layout")?;
    valid_exec_file_name(name.to_str().ok_or("invalid_firecracker_layout")?).map(str::to_owned)
}

/// A single path component: no separator, never a relative traversal.
fn valid_exec_file_name(name: &str) -> Result<&str, &'static str> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err("invalid_firecracker_layout");
    }
    Ok(name)
}

/// Syntactic layout only; callers must separately prove ownership of base.
/// `jail_id` is the jail directory name and the jailer's `--id` for
/// `--chroot-base-dir <base>`: exactly 16 LOWERCASE hex digits, derived by
/// the caller from the whole 32-hex-digit attempt id (`jail_short_id` in
/// the supervisor), so two attempt ids sharing a prefix never share a jail.
pub(super) fn firecracker_layout(
    verified_base: &Path,
    resolved_executable_name: &str,
    jail_id: &str,
) -> Result<FirecrackerLayout, String> {
    if !verified_base.is_absolute()
        || jail_id.len() != 16
        || !jail_id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("invalid_firecracker_layout".into());
    }
    let exec = valid_exec_file_name(resolved_executable_name)?;
    let short_id = jail_id.to_owned();
    let attempt_dir = verified_base.join(exec).join(&short_id);
    let jail_root = attempt_dir.join("root");
    let run = jail_root.join("run");
    let layout = FirecrackerLayout {
        api_socket: run.join("api.sock"),
        attempt_dir,
        jail_root,
        short_id,
        vsock_socket: run.join("vsock.sock"),
    };
    // sockaddr_un.sun_path includes a trailing NUL on Linux (108 bytes);
    // the check must let an operator compute the limit, so the refusal
    // names the offending path and its byte length.
    for path in [&layout.api_socket, &layout.vsock_socket] {
        let length = path.as_os_str().as_encoded_bytes().len();
        if length >= 108 {
            return Err(format!(
                "firecracker_unix_path_too_long: {} is {length} bytes; the state directory \
                 must be shorter",
                path.display()
            ));
        }
    }
    Ok(layout)
}

/// A jail directory is never reused: a spawn with an attempt id whose jail
/// directory already exists refuses before any staging effect.
#[cfg(unix)]
fn refuse_existing_jail(attempt_dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(attempt_dir) {
        Ok(_) => Err(format!(
            "firecracker_jail_already_exists: {}",
            attempt_dir.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot inspect proposed Firecracker jail: {error}")),
    }
}

/// The provider footprint of one Firecracker instance, self-describing in
/// `<state>/<name>/provider.json`: EVERY jail directory that may hold a
/// live VMM for the instance (normally one; a resume between its
/// pre-jailer write and its verified rewrite lists the previous jails
/// ahead of the new one), plus the workspace (disk file) — exactly what
/// a `purge` — and a verified `resume` retiring its previous attempts —
/// must remove beyond the generic instance files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProviderArtifacts {
    /// Every jail entry `<exec file name>/<jail id>` that may hold a
    /// live VMM for this instance, in manifest order.
    pub jails: Vec<String>,
    /// The workspace disk FILE NAME under `<state>`.
    pub workspace: String,
}

/// The exact field set a provider.json may carry; anything else is an
/// error (fail closed).
const PROVIDER_MANIFEST_FIELDS: [&str; 3] = ["provider", "jails", "workspace"];

/// Validate one manifest jail entry `<exec file name>/<jail id>` with
/// the layout rules (one safe path component over exactly 16 lowercase
/// hex digits) and return its directory under `state`.
fn parse_jail_entry(entry: &str, state: &Path) -> Result<PathBuf, String> {
    let (exec, jail_id) = entry
        .split_once('/')
        .ok_or("invalid provider.json: every jail must be <exec file name>/<jail id>")?;
    if valid_exec_file_name(exec).is_err() {
        return Err(format!(
            "invalid provider.json: jail {entry:?} is not a safe path under the state root"
        ));
    }
    // Rebuild the layout: the jail id must be exactly 16 lowercase hex
    // digits, so the path provably resolves under <state> as one
    // `<exec>/<jail id>` component pair.
    let layout = firecracker_layout(state, exec, jail_id)
        .map_err(|error| format!("invalid provider.json: jail {entry:?}: {error}"))?;
    Ok(layout.attempt_dir)
}

impl ProviderArtifacts {
    /// The jail DIRECTORIES under `state`, in manifest order — what a
    /// purge and a verified resume sweep and remove.
    pub(super) fn jail_dirs(&self, state: &Path) -> Vec<PathBuf> {
        self.jails.iter().map(|jail| state.join(jail)).collect()
    }

    /// Parse and validate a provider.json payload. Fail closed:
    /// `provider` must be `firecracker`; `jails` must be a NON-EMPTY
    /// list of `<one safe path component>/<16 lowercase hex digits>`
    /// entries — each, rebuilt through [`firecracker_layout`], provably
    /// resolving under `<state>`, without duplicates; `workspace` must be
    /// exactly
    /// `workspace-<name>-<generation: up to 64 lowercase hex digits>.ext4`;
    /// unknown fields and trailing bytes are errors.
    /// The jail list of a provider manifest: every entry is a well-formed
    /// `<exec>/<jail id>` path inside `state`, and no entry is listed twice.
    fn parse_jails(jails_value: &[serde_json::Value], state: &Path) -> Result<Vec<String>, String> {
        let mut jails = Vec::new();
        for entry in jails_value {
            let jail = entry
                .as_str()
                .ok_or("invalid provider.json: every jail must be a string")?;
            parse_jail_entry(jail, state)?;
            if jails.iter().any(|listed| listed == jail) {
                return Err(format!(
                    "invalid provider.json: jail {jail:?} is listed twice"
                ));
            }
            jails.push(jail.to_owned());
        }
        Ok(jails)
    }

    pub(super) fn parse(bytes: &[u8], state: &Path, name: &str) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| format!("invalid provider.json: {error}"))?;
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| format!("invalid provider.json: {error}"))?;
        let object = value
            .as_object()
            .ok_or("invalid provider.json: expected a JSON object")?;
        for key in object.keys() {
            if !PROVIDER_MANIFEST_FIELDS.contains(&key.as_str()) {
                return Err(format!("invalid provider.json: unrecognized field {key:?}"));
            }
        }
        if object.get("provider").and_then(serde_json::Value::as_str) != Some("firecracker") {
            return Err("invalid provider.json: provider must be \"firecracker\"".into());
        }
        let jails_value = object
            .get("jails")
            .and_then(serde_json::Value::as_array)
            .ok_or("invalid provider.json: jails must be a non-empty list")?;
        if jails_value.is_empty() {
            return Err("invalid provider.json: jails must be a non-empty list".into());
        }
        let jails = Self::parse_jails(jails_value, state)?;
        let workspace = object
            .get("workspace")
            .and_then(serde_json::Value::as_str)
            .ok_or("invalid provider.json: workspace must be a string")?;
        let generation = workspace
            .strip_prefix(format!("workspace-{name}-").as_str())
            .and_then(|rest| rest.strip_suffix(".ext4"))
            .ok_or_else(|| {
                format!(
                    "invalid provider.json: workspace must be exactly workspace-{name}-<generation>.ext4"
                )
            })?;
        let generation_is_valid = !generation.is_empty()
            && generation.len() <= 64
            && generation
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !generation_is_valid {
            return Err(
                "invalid provider.json: workspace generation must be 1..=64 lowercase hex digits"
                    .into(),
            );
        }
        Ok(Self {
            jails,
            workspace: workspace.to_owned(),
        })
    }
}

/// Write `<state>/<name>/provider.json` — the instance's self-describing
/// provider footprint naming EVERY jail that may hold a live VMM for the
/// instance. Always written AFTER the workspace exists and BEFORE the
/// jailer starts, so a parseable manifest always names a real workspace.
/// Every jail entry is validated with the same rule the parser applies,
/// so a manifest this function wrote always parses.
#[cfg(unix)]
fn write_provider_manifest(path: &Path, jails: &[String], workspace: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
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
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// The jail entries a RESUME writes before its jailer starts: the
/// previous manifest's entries (a manifest that no longer parses names
/// no removable jail and is dropped) ahead of this attempt's jail —
/// through the two-jail window, every jail that may hold a live VMM
/// stays named. Pure and table-tested; the Linux spawn applies it
/// verbatim.
fn resume_manifest_entries(
    previous: Option<&ProviderArtifacts>,
    exec: &str,
    jail_id: &str,
) -> Vec<String> {
    let this_jail = format!("{exec}/{jail_id}");
    let mut entries = previous.map_or_else(Vec::new, |artifacts| artifacts.jails.clone());
    entries.retain(|jail| *jail != this_jail);
    entries.push(this_jail);
    entries
}

/// The jail entries a verified resume's manifest finally lists: this
/// attempt's jail, then every previous jail whose retirement did not
/// complete (still live, or its removal failed) — a leftover stays
/// named, so a later purge still sees it. Pure and table-tested; the
/// Linux retire applies it verbatim.
fn retired_manifest_entries(this_jail: String, unretired: Vec<String>) -> Vec<String> {
    let mut entries = vec![this_jail];
    entries.extend(unretired);
    entries
}

/// Refuse while a process is still chrooted into ANY jail the manifest
/// names: the typed `firecracker_jail_still_in_use: <pid>` names the
/// first blocking pid. A jail whose root cannot be canonicalized is
/// already gone (nothing can be in use — the retry path); one whose
/// canonical directory cannot be stat-ed fails the refusal closed
/// through the same "cannot inspect /proc" channel — residency is
/// decided by directory ids, never by how the root link renders.
/// Without /proc (a non-Linux host) no Firecracker jail can be running,
/// so nothing blocks here; the jail directory removal below still
/// proves the footprint gone or fails.
// On non-Linux hosts no Firecracker jail can exist, so this fn is the
// trivial `Ok(())` there while the Linux body returns real refusals; both
// lints below are cfg-shaped, not real debt.
#[cfg(unix)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)
)]
pub(super) fn refuse_jail_in_use(jails: &[PathBuf]) -> Result<(), String> {
    // Without /proc (a non-Linux host) no Firecracker jail can be running,
    // so nothing can block here.
    #[cfg(not(target_os = "linux"))]
    let _ = jails;
    #[cfg(target_os = "linux")]
    for jail_dir in jails {
        let jail_root = jail_dir.join("root");
        // A jail whose root cannot be canonicalized is already gone
        // (nothing can be in use — the retry path).
        let Ok(jail_root_canonical) = std::fs::canonicalize(&jail_root) else {
            continue;
        };
        let in_jail = pids_chrooted_into(&jail_root_canonical)
            .map_err(|error| format!("cannot inspect /proc: {error}"))?;
        if let Some(pid) = in_jail.first() {
            return Err(format!("firecracker_jail_still_in_use: {pid}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Eq, PartialEq)]
pub(super) struct WorkspaceIdentity {
    pub disk_id: String,
    pub digest: String,
}

/// Creates and formats a workspace exactly once, then publishes its identity.
pub(super) fn create_workspace_disk(
    path: &Path,
    metadata: &Path,
    identity: &WorkspaceIdentity,
    size: u64,
    format: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    use std::io::Write;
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
    out.write_all(&bytes)
        .and_then(|()| out.sync_all())
        .map_err(|e| format!("cannot publish workspace identity: {e}"))
}

/// The workspace format callback ([`create_workspace_disk`]): run
/// `mkfs.ext4` on the freshly created disk file and turn a non-zero exit
/// into the typed workspace failure. Pure glue over the tool call; the
/// spawn path passes it per attempt so the tool path stays configurable.
#[cfg(target_os = "linux")]
fn format_workspace_disk(mkfs: &Path, path: &Path) -> Result<(), String> {
    let mut command = std::process::Command::new(mkfs);
    command.args([
        "-t",
        "ext4",
        "-F",
        path.to_str().ok_or("workspace path is not UTF-8")?,
    ]);
    preflight::capture_owned_tool(&mut command, std::time::Duration::from_secs(60))
        .map_err(|error| format!("workspace-format-failed: {error}"))?;
    Ok(())
}

/// Verifies identity before opening an existing disk, without modifying it.
pub(super) fn open_workspace_disk(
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
pub(super) enum Evidence<T> {
    Known(T),
    Unknown(&'static str),
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct HostReport {
    pub kvm_accessible: Evidence<bool>,
    pub vmm_version: Evidence<String>,
    pub jailer_version: Evidence<String>,
    pub image_digest: Evidence<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ProviderHandle {
    pub api_socket: PathBuf,
    pub jail_root: PathBuf,
    pub attempt_id: String,
    pub process_identity: Evidence<(u32, u64)>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) enum ProviderResult<T> {
    Confirmed(T),
    Unknown(&'static str),
    Refused(&'static str),
}

fn preflight_report(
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
pub(super) fn compare_provider_versions(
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

#[cfg(test)]
pub(super) fn stop_provider(
    binding: crate::lifecycle::Binding<'_>,
    runtime: crate::lifecycle::Runtime,
    receipt: crate::lifecycle::ReceiptState<'_>,
) -> ProviderResult<crate::lifecycle::StopAction> {
    use crate::lifecycle::StopAction;
    let action = crate::lifecycle::plan_stop(binding, runtime, receipt, false);
    match action {
        StopAction::RequestShutdown
        | StopAction::AlreadyStopped
        | StopAction::FinishMarkerCleanup
        | StopAction::BeginFlush => ProviderResult::Confirmed(action),
        StopAction::Refuse(_) => ProviderResult::Refused("lifecycle_stop_refused"),
    }
}

/// The VMM process identity recorded for one spawn attempt: the pid of the
/// long-lived Firecracker process itself plus its `/proc/<pid>/stat` start
/// time, the same token `crate::process_start_token` re-derives later. The
/// pid is proven with the API socket's peer credentials
/// ([`identity_verdict`]), never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VmmIdentity {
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
pub(super) struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// The pure VMM-identity decision behind the Linux
/// `held_peer::HeldProvider`: the peer credentials of a
/// fresh connection to the API socket, the process's `/proc/<pid>/stat`
/// start token, and the directory identity of its `/proc/<pid>/root`
/// against the canonical jail root's must ALL hold, or nothing is
/// recorded. The order of the checks is the order a lying or stale peer
/// fails in: identity first, then the /proc cross-checks. The typed
/// error stays `firecracker-vmm-identity-unknown: <reason>` (the caller
/// prefixes it); every branch fails closed. Pure and table-tested.
pub(super) fn identity_verdict(
    peer: std::io::Result<PeerCred>,
    start_ticks: Option<u64>,
    root: RootLinkClass,
    fc_uid: u32,
    fc_group: u32,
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
    if credentials.gid != fc_group {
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
pub(super) enum ApiProbe {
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
pub(super) const fn terminal_stop_evidence(
    pid_gone: bool,
    api: ApiProbe,
) -> Result<(), &'static str> {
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
pub(super) fn start_ticks_from_stat(stat: &str) -> Option<u64> {
    let end = stat.rfind(')')?;
    stat[end + 2..].split_whitespace().nth(19)?.parse().ok()
}

/// The single-character process state (field 3 of `/proc/<pid>/stat`),
/// parsed after the comm field for the same reason.
pub(super) fn process_state_from_stat(stat: &str) -> Option<char> {
    let end = stat.rfind(')')?;
    stat[end + 2..].chars().next()
}

/// The per-attempt Firecracker API socket path used for terminal evidence.
/// The full layout validation still runs; the executable name is the jail
/// directory name the spawn used (the configured binary's file name) and
/// `jail_id` is the spawn's jail id (the supervisor re-derives it from the
/// recorded attempt id with `jail_short_id`).
pub(super) fn api_socket_path(
    base: &Path,
    exec_file_name: &str,
    jail_id: &str,
) -> Result<PathBuf, &'static str> {
    firecracker_layout(base, exec_file_name, jail_id)
        .map(|layout| layout.api_socket)
        .map_err(|error| match error.as_str() {
            "invalid_firecracker_layout" => "invalid_firecracker_layout",
            _ => "firecracker_unix_path_too_long",
        })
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
    #[cfg(test)]
    use super::ApiProbe;
    #[cfg(test)]
    use std::path::Path;

    #[cfg(test)]
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    #[cfg(test)]
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

    /// Filesystem entry identity for a conservative socket observation.
    /// This is not provider identity or permission to retire a generation.
    #[cfg(test)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct EntryIdentity {
        device: u64,
        inode: u64,
        mode: u32,
        ctime: i64,
        ctime_nsec: i64,
    }

    #[cfg(test)]
    impl EntryIdentity {
        fn from_metadata(metadata: &Metadata) -> Self {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        }
    }

    #[cfg(test)]
    fn socket_entry(path: &Path) -> Result<Option<EntryIdentity>, &'static str> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                Ok(Some(EntryIdentity::from_metadata(&metadata)))
            }
            Ok(_) => Err("api socket entry is not a socket"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("api socket entry could not be inspected"),
        }
    }

    #[cfg(test)]
    fn hold_parent(parent: &Path) -> io::Result<File> {
        // Resolve only the exact canonical pathname, not an ancestor alias.
        // A missing parent or a symlink is uncertainty, not a silent socket.
        if parent.canonicalize()? != parent {
            return Err(io::Error::other("api socket parent was not canonical"));
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
    }

    #[cfg(test)]
    fn parent_unchanged(parent: &Path, held: &File, expected: EntryIdentity) -> bool {
        parent.canonicalize().is_ok_and(|path| path == parent)
            && std::fs::symlink_metadata(parent).is_ok_and(|metadata| {
                metadata.is_dir() && EntryIdentity::from_metadata(&metadata) == expected
            })
            && held.metadata().is_ok_and(|metadata| {
                metadata.is_dir() && EntryIdentity::from_metadata(&metadata) == expected
            })
    }

    /// Observe a named API socket only within a stable held direct parent.
    /// Linux reports ECONNREFUSED for ordinary files as well as stale Unix
    /// sockets; it is evidence of silence ONLY for the same socket inode.
    /// An alias, replacement, disappearance during the probe, or permission
    /// error is unknown. This path observation never replaces the managed
    /// launch journal's same-stream provider identity and terminal receipt.
    #[cfg(test)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[allow(clippy::redundant_pub_crate)]
    pub(crate) fn probe_api_socket(path: &Path) -> ApiProbe {
        use micro_rpc::{ByteStreamDialer as _, UnixSocketDialer};
        probe_api_socket_with(path, || {
            let dialer = UnixSocketDialer::new(path).map_err(io::Error::other)?;
            dialer
                .dial(std::time::Instant::now() + super::API_TIMEOUT)
                .map(drop)
        })
    }

    #[cfg(test)]
    pub(super) fn probe_api_socket_with(
        path: &Path,
        connect: impl FnOnce() -> io::Result<()>,
    ) -> ApiProbe {
        let Some(parent) = path.parent() else {
            return ApiProbe::Unknown("api socket has no direct parent");
        };
        let Ok(held) = hold_parent(parent) else {
            return ApiProbe::Unknown("api socket parent unavailable or aliased");
        };
        let Ok(metadata) = held.metadata() else {
            return ApiProbe::Unknown("api socket parent could not be inspected");
        };
        let expected_parent = EntryIdentity::from_metadata(&metadata);
        if !parent_unchanged(parent, &held, expected_parent) {
            return ApiProbe::Unknown("api socket parent changed");
        }
        let before = match socket_entry(path) {
            Ok(identity) => identity,
            Err(reason) => return ApiProbe::Unknown(reason),
        };
        let result = before.map(|_| connect());
        if !parent_unchanged(parent, &held, expected_parent) || socket_entry(path) != Ok(before) {
            return ApiProbe::Unknown("api socket entry or parent changed during probe");
        }
        match result {
            None => ApiProbe::Silent,
            Some(Ok(())) => ApiProbe::Answering,
            Some(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                ApiProbe::Silent
            }
            Some(Err(_)) => ApiProbe::Unknown("api socket probe failed"),
        }
    }

    /// The peer credentials of an established connection to the API
    /// socket (`SO_PEERCRED`): the pid, uid and gid in effect when the
    /// peer called `listen(2)` — for that socket, the VMM itself. Linux
    /// only; this is the only code that touches the Linux-only
    /// `libc::ucred`, so the musl cross-check is its compile.
    #[cfg(target_os = "linux")]
    pub(super) fn peer_credentials(
        stream: &std::os::unix::net::UnixStream,
    ) -> io::Result<super::PeerCred> {
        use std::os::fd::AsRawFd;
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        // UAPI invariant: `libc::ucred` is three `u32` fields, so its size
        // always fits a `socklen_t` without truncation.
        #[allow(clippy::cast_possible_truncation)]
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt(SO_PEERCRED) fills exactly the `ucred` the
        // declared length names.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(credentials).cast(),
                std::ptr::addr_of_mut!(length),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if length as usize != size_of::<libc::ucred>() || credentials.pid <= 1 {
            return Err(io::Error::other("invalid provider peer credentials"));
        }
        Ok(super::PeerCred {
            pid: u32::try_from(credentials.pid).map_err(io::Error::other)?,
            uid: credentials.uid,
            gid: credentials.gid,
        })
    }
}
#[cfg(test)]
pub(super) use proc_identity::probe_api_socket;

#[allow(clippy::too_many_arguments)]
pub(super) fn config_json(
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

/// The guest kernel command line, shared by the API `boot-source` body and
/// the forwarded-cmdline builder so both can never drift. The console is
/// per architecture (Firecracker's PL011 is ttyAMA0 on aarch64, the serial
/// port ttyS0 on `x86_64`); the guest agent runs as PID 1 and listens for
/// host-initiated vsock connections (`--vsock-listen`, default port 1024).
/// `i8042.noaux` is an x86 parameter; the lab boot log shows no rejection
/// on aarch64 and Linux ignores unknown parameters, so it stays on both.
pub(super) fn guest_boot_args(arch: &str) -> Result<&'static str, &'static str> {
    match arch {
        "aarch64" => Ok(
            "console=ttyAMA0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent \
             --vsock-listen",
        ),
        "x86_64" => Ok(
            "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet init=/vmagent \
             --vsock-listen",
        ),
        _ => Err("firecracker_unsupported_guest_architecture"),
    }
}

/// Configure and start one VMM through its private HTTP API socket. All
/// asset paths are jail-relative (the VMM is chrooted to the jail root):
/// the staged `./vmlinux`, `./rootfs.ext4`, and `./workspace.img`, and the
/// vsock endpoint `/run/vsock.sock` inside the jail.
#[cfg(test)]
pub(super) fn configure_and_start(
    api_socket: &Path,
    spec: &SpawnSpec,
    boot_args: &str,
    cid: u32,
) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    configure_with(spec, boot_args, cid, |path, request| {
        api_call(&mut stream, path, request)
    })
}

fn configure_with(
    spec: &SpawnSpec,
    boot_args: &str,
    cid: u32,
    mut request: impl FnMut(&str, &ApiRequest<'_>) -> Result<ApiResponse, String>,
) -> Result<(), String> {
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
        request(path, &ApiRequest::Put(&body))?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn stop_api(api_socket: &Path) -> Result<ApiResponse, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    api_call(
        &mut stream,
        "/vm",
        &ApiRequest::Patch(&serde_json::json!({"state":"Paused"})),
    )
}

#[cfg(unix)]
pub(super) fn api_get(api_socket: &Path, path: &str) -> Result<ApiResponse, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(api_socket)
        .map_err(|e| format!("cannot connect Firecracker API: {e}"))?;
    api_call(&mut stream, path, &ApiRequest::Get)
}

/// Forwards accepted Firecracker guest-initiated UDS streams to a local RPC
/// consumer. This is a plain byte relay; it does not speak Firecracker's
/// host-initiated vsock packet protocol.
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[cfg(unix)]
pub(super) fn relay_guest_connections(
    listener: &std::os::unix::net::UnixListener,
    upstream: &Path,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    use std::io;
    use std::os::unix::net::UnixStream;
    listener.set_nonblocking(true)?;
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match listener.accept() {
            Ok((mut incoming, _)) => {
                let upstream = upstream.to_path_buf();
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
pub(super) struct SpawnSpec {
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
fn jailer_argv(name: &str, fc: &Path, chroot: &Path, uid: u32, gid: u32) -> Vec<String> {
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

/// Provider-independent held staging authorization. The production
/// implementation can only be constructed from a durable launch intent.
#[cfg(target_os = "linux")]
pub(super) trait DirectLaunchGuard {
    /// A durable intent alone is not a native provider admission.
    fn verify_provider_admission(&self) -> std::io::Result<()>;
    fn provider_cgroup(&self) -> std::io::Result<&HeldProviderCgroup>;
    fn persist_pending_provider(
        &self,
        child: PendingChildSeal,
        cgroup: CgroupSeal,
        outputs: [&std::fs::File; 2],
    ) -> std::io::Result<()>;
    fn verify_effect_scope(&self, state: &Path, jail_id: &str) -> std::io::Result<()>;
    fn prepare_effect_jail(&self, state: &Path, jail_id: &str) -> std::io::Result<()>;
    fn stage_effect_assets(&self) -> std::io::Result<()>;
    fn verify_effect_assets(&self) -> std::io::Result<()>;
    fn open_supervised_jailer_log(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
    ) -> std::io::Result<std::fs::File>;
    fn open_supervised_jailer_audit(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
    ) -> std::io::Result<std::fs::File>;
    fn verify_supervised_jailer_outputs(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
        outputs: [&std::fs::File; 2],
    ) -> std::io::Result<()>;
}

/// Arguments for the next direct-child supervisor route. Unlike the legacy
/// detached launch, the jailer must exec the provider as the same child.
#[cfg(target_os = "linux")]
struct SupervisedJailer<'a> {
    name: &'a str,
    fc: &'a Path,
    state: &'a Path,
    uid: u32,
    gid: u32,
    executable: &'a Path,
}

#[cfg(target_os = "linux")]
fn supervised_jailer_argv(name: &str, fc: &Path, state: &Path, uid: u32, gid: u32) -> Vec<String> {
    let mut args = jailer_argv(name, fc, state, uid, gid);
    args.retain(|arg| arg != "--daemonize");
    args
}

/// The kernel capability bits this provider's privilege model needs.
/// `CAP_CHOWN` covers `chown(2)` on the staged workspace disk when the VMM
/// identity differs from the caller; `CAP_KILL` covers stopping a failed
/// VMM that may run as another uid; `CAP_SETUID`/`CAP_SETGID` cover the
/// jailer's identity drop; `CAP_SYS_CHROOT` covers the jailer's
/// `chroot(2)`. The jail's `dev/kvm` node needs no capability here: the
/// jailer creates it inside the jail itself.
const CAP_CHOWN: u32 = 0;
const CAP_KILL: u32 = 5;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SYS_CHROOT: u32 = 18;

/// Whether a caller may `chown`: root, or an explicit `CAP_CHOWN` in the
/// effective set. An absent capability mask assumes nothing.
fn can_chown(caller_euid: u32, effective_capabilities: Option<u64>) -> bool {
    caller_euid == 0 || capability_bit_set(effective_capabilities, CAP_CHOWN)
}

/// Whether `bit` is set in the effective capability mask (`None` means no
/// mask was readable, so no capability is assumed).
fn capability_bit_set(capabilities: Option<u64>, bit: u32) -> bool {
    bit < 64 && capabilities.is_some_and(|caps| caps & (1u64 << bit) != 0)
}

/// The `CapEff:` hex mask from a `/proc/self/status` text. An absent or
/// malformed line yields `None` — no capability is then assumed.
fn parse_cap_eff(status: &str) -> Option<u64> {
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
pub(super) enum WorkspaceOwnership {
    Chown,
    Unchanged,
}

const fn workspace_ownership_decision(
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
fn jail_privilege_decision(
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
/// `(fc_uid, fc_group)` — the jailer drops to that pair, and no
/// supplementary group survives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessCheck {
    Read,
    Write,
    Execute,
}

// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
const fn access_as(
    uid: u32,
    group: u32,
    file_uid: u32,
    file_group: u32,
    mode: u32,
    check: AccessCheck,
) -> bool {
    if uid == 0 {
        return true;
    }
    let (owner, group_bits, other) = match check {
        AccessCheck::Read => (0o400, 0o040, 0o004),
        AccessCheck::Write => (0o200, 0o020, 0o002),
        AccessCheck::Execute => (0o100, 0o010, 0o001),
    };
    if uid == file_uid {
        return mode & owner != 0;
    }
    if group == file_group {
        return mode & group_bits != 0;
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
pub(super) fn create_attempt_dir_exclusively(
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
pub(super) fn prepare_jail_skeleton(layout: &FirecrackerLayout) -> Result<(), String> {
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
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    let table = std::fs::read_to_string("/proc/misc")
        .map_err(|error| format!("cannot read /proc/misc: {error}"))?;
    let minor = kvm_minor_from_proc_misc(&table)
        .ok_or_else(|| "no kvm device in /proc/misc".to_string())?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open("/dev/kvm")
        .map_err(|error| format!("cannot open /dev/kvm: {error}"))?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    require_kvm_device(meta.file_type().is_char_device(), meta.rdev(), minor)?;
    query_kvm_api(file.as_raw_fd(), kvm_ioctl)
}

#[cfg(target_os = "linux")]
fn kvm_ioctl(
    fd: std::os::fd::RawFd,
    request: u16,
    argument: libc::c_ulong,
) -> std::io::Result<i32> {
    // SAFETY: the caller retains a live device fd, and this no-pointer ioctl
    // passes an explicit integer third argument required by Linux KVM.
    let result = unsafe { libc::ioctl(fd, request.into(), argument) };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn query_kvm_api(
    fd: std::os::fd::RawFd,
    invoke: impl FnOnce(std::os::fd::RawFd, u16, libc::c_ulong) -> std::io::Result<i32>,
) -> Result<(), String> {
    // KVM_GET_API_VERSION = _IO(KVMIO=0xAE, 0x00). The kernel requires
    // a zero raw argument, not an omitted C variadic argument.
    let version = invoke(fd, 0xAE00, 0)
        .map_err(|error| format!("KVM_GET_API_VERSION ioctl failed: {error}"))?;
    require_kvm_api(version)
}

#[cfg(target_os = "linux")]
fn require_kvm_device(character: bool, rdev: u64, minor: u32) -> Result<(), String> {
    if !character || rdev != libc::makedev(10, minor) {
        return Err("/dev/kvm is not the kernel-advertised misc character device".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_kvm_api(version: i32) -> Result<(), String> {
    if version != 12 {
        return Err(format!(
            "KVM_GET_API_VERSION must return 12; observed {version}"
        ));
    }
    Ok(())
}

/// The VMM identity must be able to READ the kernel and the rootfs by
/// mode bits BEFORE any effect: staging hard-links the pinned objects and
/// the link shares the source inode, so no mode change after staging can
/// rescue an unreadable bundle. The refusal names the file's identity so
/// an operator can make the bundle readable by that identity.
#[cfg(unix)]
fn bundle_readable_by(path: &Path, fc_uid: u32, fc_group: u32, what: &str) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot inspect {what} {}: {error}", path.display()))?;
    if access_as(
        fc_uid,
        fc_group,
        metadata.uid(),
        metadata.gid(),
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
fn copy_verified(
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
pub(super) fn stage_bundle_asset(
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
pub(super) fn stage_workspace_disk(workspace: &Path, staged: &Path) -> Result<(), String> {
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
pub(super) fn apply_workspace_ownership(
    workspace: &Path,
    decision: WorkspaceOwnership,
    fc_uid: u32,
    fc_group: u32,
) -> Result<(), String> {
    if decision == WorkspaceOwnership::Chown {
        std::os::unix::fs::chown(workspace, Some(fc_uid), Some(fc_group)).map_err(|error| {
            format!(
                "cannot chown workspace {} to ({fc_uid}, {fc_group}): {error}",
                workspace.display()
            )
        })?;
    }
    set_file_mode(workspace, 0o600)
}

/// The kvm minor number from a `/proc/misc` text (`<minor> kvm` lines).
#[cfg(any(target_os = "linux", test))]
fn kvm_minor_from_proc_misc(table: &str) -> Option<u32> {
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
struct JailKvmStat {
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
fn jail_kvm_verdict(stat: Option<JailKvmStat>, fc_uid: u32, fc_group: u32) -> Result<(), String> {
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
        if !access_as(fc_uid, fc_group, stat.uid, stat.gid, stat.mode, check) {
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
fn jail_kvm_unavailable(what: &str) -> String {
    format!("firecracker_kvm_unavailable: the jailer did not provide dev/kvm in the jail ({what})")
}

/// The Linux glue: stat `<jail_root>/dev/kvm` (symlinks unresolved) and
/// apply [`jail_kvm_verdict`]. Runs AFTER the API socket appeared — the
/// jailer has finished by then — inside the failure guard.
#[cfg(target_os = "linux")]
fn verify_jail_kvm(jail_root: &Path, fc_uid: u32, fc_group: u32) -> Result<(), String> {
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
    jail_kvm_verdict(stat, fc_uid, fc_group).map_err(|e| jail_kvm_unavailable(&e))
}

/// One access(2)-style check against the real file's stat result.
#[cfg(unix)]
fn verify_access_as(
    path: &Path,
    fc_uid: u32,
    fc_group: u32,
    check: AccessCheck,
    what: &str,
) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot inspect staged {what} {}: {error}", path.display()))?;
    if !access_as(
        fc_uid,
        fc_group,
        metadata.uid(),
        metadata.gid(),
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
pub(super) fn verify_stage_access(
    layout: &FirecrackerLayout,
    fc_uid: u32,
    fc_group: u32,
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
        verify_access_as(dir, fc_uid, fc_group, AccessCheck::Execute, "traversal")?;
    }
    verify_access_as(
        &layout.jail_root.join(JAIL_KERNEL_PATH),
        fc_uid,
        fc_group,
        AccessCheck::Read,
        "kernel",
    )?;
    verify_access_as(
        &layout.jail_root.join(JAIL_ROOTFS_PATH),
        fc_uid,
        fc_group,
        AccessCheck::Read,
        "rootfs",
    )?;
    for check in [AccessCheck::Read, AccessCheck::Write] {
        verify_access_as(
            &layout.jail_root.join(JAIL_WORKSPACE_PATH),
            fc_uid,
            fc_group,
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

pub(super) fn boot_json(kernel: &Path, boot_args: &str) -> serde_json::Value {
    serde_json::json!({"kernel_image_path":kernel,"boot_args":boot_args})
}
fn machine_json(cpu: u32, memory: u32) -> serde_json::Value {
    serde_json::json!({"vcpu_count":cpu,"mem_size_mib":memory})
}
pub(super) fn drive_json(path: &Path, read_only: bool) -> serde_json::Value {
    serde_json::json!({"drive_id":if read_only {"rootfs"} else {"workspace"},"path_on_host":path,"is_root_device":read_only,"is_read_only":read_only})
}
pub(super) fn vsock_json(cid: u32, path: &Path) -> serde_json::Value {
    serde_json::json!({"guest_cid":cid,"uds_path":path})
}

/// The CID a LEGACY record (which predates persisted CIDs) would have
/// dialed. Not an allocator: new CIDs come only from `allocate_cid`; this
/// reservation keeps a new allocation from colliding with a still-running
/// legacy VM.
pub(super) fn cid_for(name: &str) -> u32 {
    3 + name.bytes().fold(2_166_136_261u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(16_777_619)
    }) % 29
}

/// The lowest guest vsock CID; 0 is invalid and 2 is the host.
pub(super) const FIRST_GUEST_CID: u32 = 3;

/// D6: the smallest guest vsock CID not in `used`. The supervisor calls
/// this under the lifecycle lock and persists the value in the instance
/// record; the dialer reads it back from the record.
pub(super) fn allocate_cid(used: impl IntoIterator<Item = u32>) -> u32 {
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
#[cfg(all(unix, test))]
pub(super) fn scan_used_vsock_cids(
    state: &Path,
) -> Result<std::collections::BTreeSet<u32>, String> {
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
            Some(cid) => match u32::try_from(cid) {
                Ok(cid) if cid > 0 => {
                    used.insert(cid);
                }
                _ => return Err(format!("instance {name} records an invalid vsock CID")),
            },
            None => {
                used.insert(cid_for(&name));
            }
        }
    }
    Ok(used)
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_executable(path: &Path, label: &str) -> Result<PathBuf, String> {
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
pub(super) struct LaunchTools {
    pub firecracker: PathBuf,
    pub jailer: PathBuf,
    pub mkfs: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn resolve_launch_tools(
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

/// Durable projection of the same-stream kernel process witness. This
/// projection alone cannot authorize an effect.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderLifetime {
    pub pid: u32,
    pub birth: u64,
    pub pidfs_device: u64,
    pub pidfs_inode: u64,
}

/// A prepared VMM and retained proof for the same provider process.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct SpawnedVmm {
    pub vsock_socket: PathBuf,
    held: held_peer::HeldProvider,
}

#[cfg(target_os = "linux")]
impl SpawnedVmm {
    pub(super) fn provider_witness(&self) -> Result<ProviderLifetime, String> {
        self.held.witness()
    }

    pub(super) fn reattach(
        layout: &FirecrackerLayout,
        uid: u32,
        gid: u32,
        expected: ProviderLifetime,
    ) -> Result<Self, String> {
        let held = held_peer::HeldProvider::open(&layout.api_socket, &layout.jail_root, uid, gid)?;
        if held.witness()? != expected {
            return Err("HOLD: provider behind the API does not match the committed launch".into());
        }
        Ok(Self {
            vsock_socket: layout.vsock_socket.clone(),
            held,
        })
    }

    pub(super) fn observe_guest_poweroff(
        self,
        expected: ProviderLifetime,
        deadline: std::time::Instant,
    ) -> Result<ObservedProviderExit, String> {
        self.held.observe_guest_poweroff(expected, deadline)
    }
}

/// What one spawn attempt created so far. The failure guard removes
/// exactly these artifacts — never anything the caller, an operator, or
/// another attempt owned.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct CreatedArtifacts {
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
fn failed_spawn_cleanup_plan(intent: &str, created: &CreatedArtifacts) -> Vec<PathBuf> {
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
            plan.push(path.clone());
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
pub(super) enum RootLinkClass {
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
struct DirectoryId {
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
fn classify_root(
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
enum SweepVerdict {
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
pub(super) enum KeepReason {
    Unreadable,
    Invisible,
}

/// The reason a non-root sweep cannot prove a jail empty (J4), rendered
/// verbatim in the kept-jail texts.
pub(super) const INVISIBLE_PROCESSES_REASON: &str =
    "the caller is not root; other users' processes may be invisible";

/// Whether a failed spawn removes its artifacts (the retry property) or
/// keeps the jail and names what could not be provably stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GuardDecision {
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
const fn guard_verdict(jailer_started: bool, sweep: Option<SweepVerdict>) -> GuardDecision {
    match (jailer_started, sweep) {
        (false, _) | (true, Some(SweepVerdict::Empty)) => GuardDecision::Remove,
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
fn kept_jail_reason_text(pid: Option<u32>, reason: KeepReason) -> String {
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
fn kept_jail_text(jail: &Path, pid: Option<u32>, reason: KeepReason) -> String {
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
enum InstanceDirLeftover {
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
const fn instance_dir_leftover_verdict(entries: &[std::ffi::OsString]) -> InstanceDirLeftover {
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
    let Ok(entries) = std::fs::read_dir(dir) else {
        return vec![dir.as_os_str().to_owned()];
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
// Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[cfg(unix)]
fn remove_created_artifacts(plan: &[PathBuf], attempt_dir: Option<&Path>) -> Vec<String> {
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
        let is_dir = std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
        let result = if is_dir {
            if attempt_dir == Some(path.as_path()) {
                std::fs::remove_dir_all(path)
            } else {
                match std::fs::remove_dir(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                        match instance_dir_leftover_verdict(&unaccepted_instance_dir_leftovers(
                            path,
                        )) {
                            InstanceDirLeftover::KeepSilently => Ok(()),
                            InstanceDirLeftover::Name => Err(error),
                        }
                    }
                    other => other,
                }
            }
        } else {
            std::fs::remove_file(path)
        };
        if let Err(error) = result {
            failures.push(format!("{}: {error}", path.display()));
        }
    }
    failures
}

/// One /proc pass over THIS jail's directory id: the pids PROVEN
/// chrooted into the jail, and the FIRST pid whose root cannot be
/// stat-ed at all ([`classify_root`]'s `Unknown`). An unreadable /proc
/// itself is an error, never an empty jail. Ids and never path strings:
/// with the old readlink-string comparison a jailer-launched VMM (whose
/// root link renders `/` on this lab's kernel, r3l4 boots 2/2b/2c) was
/// never classified `InJail`, so the sweep proved a live jail "Empty" and
/// the guard removed the attempt directory underneath it.
#[cfg(target_os = "linux")]
fn classify_proc_roots(jail: DirectoryId) -> std::io::Result<(Vec<u32>, Option<u32>)> {
    let mut residents = Vec::new();
    let mut first_unreadable = None;
    for entry in std::fs::read_dir("/proc")?.flatten() {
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

/// The pids PROVEN chrooted into the jail: their root directory's id
/// equals the jail root's. The jail root's id is read ONCE from the
/// canonical path the caller resolved — ids and never path strings,
/// because the jailer-launched VMM's root link readlinks as `/` on this
/// lab's kernel (r3l4 boots 2/2b/2c) while its root directory IS the
/// jail, so the string comparison never found a resident in a live
/// jail. Used by the purge-time in-use refusal (defense in depth behind
/// the stop receipts): a jail root that cannot be stat-ed and an
/// unreadable /proc are errors here; pids whose root cannot be stat-ed
/// are invisible here — never an empty jail on that account alone. The
/// This legacy observation alone is not authority to remove a jail.
#[cfg(target_os = "linux")]
fn pids_chrooted_into(jail_root_canonical: &Path) -> std::io::Result<Vec<u32>> {
    Ok(classify_proc_roots(directory_id(jail_root_canonical)?)?.0)
}

/// The sweep's first step, pure so the fail-closed rule is testable on
/// every host: a jail root that cannot be canonicalized (it just
/// vanished, or the path cannot be resolved at all) makes the WHOLE
/// sweep [`SweepVerdict::Undetermined`] — nothing about the jail can be
/// proven, so nothing may be removed. Callers read the resolved
/// directory's [`DirectoryId`] once next to this call (the
/// canonicalization stays for this fail-closed "cannot resolve" case).
fn canonical_jail_root(canonicalized: std::io::Result<PathBuf>) -> Result<PathBuf, SweepVerdict> {
    canonicalized.map_err(|_| SweepVerdict::Undetermined {
        pid: None,
        reason: KeepReason::Unreadable,
    })
}

/// One sweep pass's verdict, pure: the first unreadable proc root fails
/// the pass closed ([`SweepVerdict::Undetermined`], the pid named); no
/// proven resident and nothing unreadable proves the jail empty; a
/// proven resident returns None so the sweep kills and re-reads.
const fn sweep_pass_verdict(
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

/// Historical sweep reasoning retained for the fixture model: when
/// the caller's euid is NOT 0, an `Empty`
/// pass proves nothing — with a `hidepid` /proc mount other users'
/// processes are invisible rather than unreadable, so the empty listing
/// is downgraded to [`SweepVerdict::Undetermined`] carrying
/// [`KeepReason::Invisible`] and no pid. Root keeps the pass verdict.
/// The observation does not perform a signal or grant removal authority.
const fn sweep_final_verdict(euid: u32, pass: SweepVerdict) -> SweepVerdict {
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

/// Spawn failures retain the attempt for reconciliation. A path, a numeric
/// process ID, or an empty /proc listing is not authority to stop or remove it.
#[cfg(target_os = "linux")]
pub(super) fn retain_spawn_failure(what: &str) -> String {
    format!("{what}; HOLD: provider state retained for reconciliation")
}

/// The message for a failure of the supervisor AFTER the provider spawn
/// returned: names what failed, then how the started VMM was disposed of
/// — stopped with its jail removed (the guard's Remove verdict), or the
/// jail kept with the pid (or "an unreadable process") that could not be
/// provably stopped, or with the non-root visibility reason
/// ([`KeepReason::Invisible`]). Pure: the wording is table-tested on
/// every host.
pub(super) fn supervisor_failure_message(what: &str, decision: &GuardDecision) -> String {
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

/// The preflight verdict for a jailer running with its own stdio: a
/// jailer that exits non-zero before daemonizing never produces a VMM,
/// so the typed error carries the first bytes of its log and the failure
/// is visible at once instead of as a socket timeout. An exit 0 (a
/// daemonizing jailer hands off at once) or a jailer still running keeps
/// the spawn on the normal socket wait; the child is never killed nor
/// waited on here.
fn jailer_exit_verdict(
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

/// A failed provider launch either never created a child, or still owns
/// the exact directly created child. The latter must be reaped through
/// its distinct uncertainty journal, never a provider name or PID.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) enum SpawnFailure {
    BeforeChild(String),
    AfterChild {
        error: String,
        stage: EarlyFailureStage,
        child: UncommittedChild,
    },
}

#[cfg(target_os = "linux")]
impl From<String> for SpawnFailure {
    fn from(error: String) -> Self {
        Self::BeforeChild(error)
    }
}

#[cfg(target_os = "linux")]
impl From<&str> for SpawnFailure {
    fn from(error: &str) -> Self {
        Self::BeforeChild(error.into())
    }
}

#[cfg(target_os = "linux")]
fn retain_spawn_attempt_failure(
    error: &str,
    direct: Option<supervisor::DirectChild>,
    stage: EarlyFailureStage,
) -> SpawnFailure {
    let error = retain_spawn_failure(error);
    match direct {
        Some(child) => SpawnFailure::AfterChild {
            error,
            stage,
            child: child.retain_uncommitted(),
        },
        None => SpawnFailure::BeforeChild(error),
    }
}

/// Native atomic child acquisition must be available before publishing
/// any cache or CID reservation in the owning worker.
#[cfg(target_os = "linux")]
pub(super) fn require_atomic_provider_launch() -> Result<(), String> {
    supervisor::DirectChild::require_atomic_launch().map_err(|error| error.to_string())
}

/// One jailed spawn attempt. Every refusal runs BEFORE any effect; the
/// effects then happen in a fixed order (state directory, exclusive jail
/// skeleton, workspace, staging, jailer and API probes). Failures retain
/// owned observations; a missing or ambiguous outcome is HOLD, not retry
/// or permission to delete. The jailer does not capture guest console;
/// only its own stderr is recorded in the per-attempt jailer log.
// Structural debt (r18-p1b inventory): long provider spawn orchestration; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    spec: &SpawnSpec,
    prepared: &LaunchPreflight,
    file_digest: &dyn Fn(&Path) -> Result<String, String>,
    attempt: &str,
    boot_args: &str,
    launch: &dyn DirectLaunchGuard,
) -> Result<(SpawnedVmm, BoundChild), SpawnFailure> {
    if (attempt.len() != 32 || !attempt.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || !matches!(spec.intent.as_str(), "create" | "resume")
        || spec.port != 1024
        || spec.jail_id != prepared.layout().short_id
    {
        return Err("HOLD: invalid provider attempt binding".into());
    }
    if boot_args.len() > 2048 || boot_args.as_bytes().contains(&0) {
        return Err("HOLD: invalid boot command line".into());
    }
    // Repeat the exact host and executable custody checks before effects.
    // A host that was initially unsupported never consumed an attempt;
    // a change after durable reservation is instead retained on HOLD.
    prepared.revalidate(file_digest)?;
    prepared.check_bundle(&spec.kernel, &spec.rootfs)?;
    launch
        .verify_provider_admission()
        .map_err(|error| error.to_string())?;
    require_atomic_provider_launch()?;
    let state = prepared.state();
    let fc = prepared.firecracker();
    let jailer = prepared.jailer();
    let mkfs = prepared.mkfs();
    let layout = prepared.layout();
    let (uid, gid) = prepared.identity();
    let ownership = prepared.ownership();
    let exec = exec_file_name(fc).map_err(str::to_string)?;
    // State root already exists under the original held lifecycle lease.
    // Never recreate a missing/replaced root in the provider path.
    launch
        .verify_effect_scope(state, &layout.short_id)
        .map_err(|error| error.to_string())?;
    let workspace_file_name = format!("workspace-{}-{}.ext4", spec.name, spec.generation);
    let workspace = state.join(&workspace_file_name);
    let metadata = state.join(&spec.name).join("disk.json");
    let instance_dir = state.join(&spec.name);
    let attempts_dir = instance_dir.join("attempts");
    let attempt_storage = attempts_dir.join(attempt);
    let manifest = attempt_storage.join("provider.json");
    let identity = WorkspaceIdentity {
        disk_id: spec.disk_id.clone(),
        digest: spec.digest.clone(),
    };
    // The app stores companion metadata in its own scope, never in the
    // engine slot. Creation refuses all foreign, legacy or mixed slots.
    if spec.intent == "create" {
        for path in [&instance_dir, &workspace] {
            match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!("cannot inspect {}: {error}", path.display()).into());
                }
                Ok(_) => {
                    return Err(format!("retained or foreign object: {}", path.display()).into());
                }
            }
        }
    } else {
        open_workspace_disk(&workspace, &metadata, &identity)?;
    }
    // Keep custody outside the fallible provider closure. Every later
    // refusal transfers the exact child instead of dropping it on ?.
    let mut direct = None;
    let mut failure_stage = EarlyFailureStage::ApiReadiness;
    // From here, every failure leaves the created attempts in HOLD.
    let outcome = (|| -> Result<(SpawnedVmm, BoundChild), String> {
        // The attempt directory is created EXCLUSIVELY (`create_dir`) —
        // the never-reused rule stays atomic against races — and is a
        // named artifact from that moment. A partial skeleton is evidence,
        // never authorization to remove or automatically retry.
        launch
            .verify_effect_scope(state, &layout.short_id)
            .map_err(|error| error.to_string())?;
        launch
            .prepare_effect_jail(state, &layout.short_id)
            .map_err(|error| error.to_string())?;
        launch
            .verify_effect_scope(state, &layout.short_id)
            .map_err(|error| error.to_string())?;
        // (4) the workspace create/mkfs. Generation-suffixed working
        // files: two generations of one name never share (or destroy)
        // each other's disks.
        if spec.intent == "create" {
            std::fs::create_dir(&instance_dir)
                .and_then(|()| std::fs::create_dir(&attempts_dir))
                .map_err(|e| format!("cannot create exclusive engine directory: {e}"))?;
            create_workspace_disk(
                &workspace,
                &metadata,
                &identity,
                2 * 1024 * 1024 * 1024,
                |path| {
                    launch
                        .verify_effect_scope(state, &layout.short_id)
                        .map_err(|error| error.to_string())?;
                    prepared.verify_formatter(file_digest)?;
                    format_workspace_disk(mkfs, path)
                },
            )?;
        }
        launch
            .verify_effect_scope(state, &layout.short_id)
            .map_err(|error| error.to_string())?;
        std::fs::create_dir(&attempt_storage)
            .map_err(|e| format!("cannot create exclusive attempt metadata directory: {e}"))?;
        // Persist the footprint before starting the jailer. No caller
        // can overwrite an earlier attempt's manifest.
        write_provider_manifest(
            &manifest,
            &[format!("{exec}/{}", layout.short_id)],
            &workspace_file_name,
        )?;
        // (6) staging: directories the VMM uid can traverse (done above),
        // the pinned kernel and rootfs as hard links (or a verified copy),
        // and the VM's own workspace disk linked and owned by the jail
        // identity. The jail's dev/kvm node is NOT staged: the jailer
        // creates it itself and refuses over an existing node.
        launch
            .stage_effect_assets()
            .map_err(|error| error.to_string())?;
        stage_workspace_disk(&workspace, &layout.jail_root.join(JAIL_WORKSPACE_PATH))?;
        apply_workspace_ownership(&workspace, ownership, uid, gid)?;
        verify_stage_access(layout, uid, gid)?;
        prepared.verify_provider_tools(file_digest)?;
        launch
            .verify_effect_assets()
            .map_err(|error| error.to_string())?;
        launch
            .verify_effect_scope(state, &layout.short_id)
            .map_err(|error| error.to_string())?;
        failure_stage = EarlyFailureStage::ProviderClone;
        match supervisor::DirectChild::launch_jailer(
            launch,
            &SupervisedJailer {
                name: &layout.short_id,
                fc,
                state,
                uid,
                gid,
                executable: jailer,
            },
            prepared,
            file_digest,
        ) {
            Ok(child) => direct = Some(child),
            Err(supervisor::AtomicLaunchError::Before(error)) => return Err(error.to_string()),
            Err(supervisor::AtomicLaunchError::After { child, error }) => {
                direct = Some(child);
                return Err(error.to_string());
            }
        }
        failure_stage = EarlyFailureStage::ApiReadiness;
        let jailer_child = direct.as_ref().ok_or("HOLD: direct child missing")?;
        // The supervisor remains the real parent. No daemonizing or
        // process sweep: the API peer must be this exact child.
        let fc_socket = layout.api_socket.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !fc_socket.exists() {
            jailer_child
                .ensure_running()
                .map_err(|error| error.to_string())?;
            if std::time::Instant::now() > deadline {
                return Err("firecracker-socket-timeout: control socket did not appear".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        verify_jail_kvm(&layout.jail_root, uid, gid)?;
        // Bind version checks and all configuration writes to the same
        // authenticated, held peer stream. Never reconnect by path after
        // proving the identity.
        failure_stage = EarlyFailureStage::ApiIdentity;
        let mut held = held_peer::HeldProvider::open(&fc_socket, &layout.jail_root, uid, gid)?;
        jailer_child.authenticate(&held)?;
        held.verify_executable(
            &layout.jail_root.join(&exec),
            prepared.provider_digest(),
            file_digest,
        )?;
        held.request("/", &ApiRequest::Get)?;
        let version = held.request("/version", &ApiRequest::Get)?;
        let vmm_version = version
            .body
            .get("firecracker_version")
            .or_else(|| version.body.get("version"))
            .and_then(serde_json::Value::as_str)
            .ok_or("firecracker-preflight: /version omitted version")?;
        compare_provider_versions(
            vmm_version,
            prepared.jailer_version(),
            Some(prepared.provider_version()),
        )?;
        failure_stage = EarlyFailureStage::ApiConfiguration;
        configure_with(spec, boot_args, spec.cid, |path, request| {
            held.request(path, request)
        })?;
        held.verify_executable(
            &layout.jail_root.join(&exec),
            prepared.provider_digest(),
            file_digest,
        )?;
        let witness = jailer_child.authenticate(&held)?;
        let candidate = direct.take().ok_or("HOLD: direct child missing")?;
        let bound = match candidate.finish_binding(witness) {
            Ok(bound) => bound,
            Err((child, error)) => {
                direct = Some(child);
                return Err(error.to_string());
            }
        };
        Ok((
            SpawnedVmm {
                vsock_socket: layout.vsock_socket.clone(),
                held,
            },
            bound,
        ))
    })();
    outcome.map_err(|error| retain_spawn_attempt_failure(&error, direct, failure_stage))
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
pub(super) struct VsockDialer {
    path: PathBuf,
    port: u32,
    #[cfg(target_os = "linux")]
    expected_provider: Option<ProviderLifetime>,
}
impl VsockDialer {
    pub(super) const fn new(path: PathBuf, port: u32) -> Self {
        Self {
            path,
            port,
            #[cfg(target_os = "linux")]
            expected_provider: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) const fn owned(path: PathBuf, port: u32, expected: ProviderLifetime) -> Self {
        Self {
            path,
            port,
            expected_provider: Some(expected),
        }
    }

    // ONE handshake attempt over the vsock UDS: connect, write the request
    // line, read and parse the reply line. The failure is classified for
    // the retry loop in `dial`; both socket directions are bounded by the
    // remaining dial deadline.
    fn connect_once(&self, d: std::time::Instant) -> Result<VsockStream, VsockAttemptError> {
        use std::io::Write;
        let mut s = std::os::unix::net::UnixStream::connect(&self.path)
            .map_err(VsockAttemptError::Connect)?;
        #[cfg(target_os = "linux")]
        if let Some(expected) = self.expected_provider {
            held_peer::verify_guest_peer(&s, expected).map_err(VsockAttemptError::Fatal)?;
        }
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
        let line = read_negotiation_line(&mut s, self.port)?;
        // Exactly `OK <decimal u32>\n`; any other line is refused (quoted,
        // bounded at the 64 bytes read). The VMM's local port is accepted
        // but not used: from here the stream is raw bytes in both
        // directions.
        let ok_port = line
            .strip_suffix(b"\n")
            .and_then(|l| l.strip_prefix(b"OK "))
            .filter(|p| !p.is_empty() && p.iter().all(u8::is_ascii_digit))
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
/// One vsock negotiation reply line: byte-by-byte up to and including the
/// newline, at most 64 bytes, under the socket deadlines already set on the
/// stream. Pinned by `exec_dead_agent_fails_during_negotiation`.
fn read_negotiation_line(
    s: &mut std::os::unix::net::UnixStream,
    port: u32,
) -> Result<Vec<u8>, VsockAttemptError> {
    use std::io::Read;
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
                         guest agent is not listening on port {port}, or Firecracker closed \
                         the connection"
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
    Ok(line)
}

pub(super) struct VsockStream {
    socket: std::os::unix::net::UnixStream,
}
#[cfg(target_os = "linux")]
impl VsockStream {
    /// Re-observe the process bound to this exact, retained socket.
    pub(super) fn verify_owned_peer(&self, expected: ProviderLifetime) -> std::io::Result<()> {
        held_peer::verify_guest_peer(&self.socket, expected)
    }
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
impl micro_rpc::ByteStreamDialer for VsockDialer {
    type Stream = VsockStream;
    // Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    fn dial(&self, d: std::time::Instant) -> std::io::Result<VsockStream> {
        const ATTEMPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);
        // The pre-dial passed-deadline check stays first.
        if std::time::Instant::now() >= d {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "vsock dial deadline",
            ));
        }
        // A command issued right after `spawn` finds the guest agent not
        // listening yet: the VMM closes the negotiation stream, which one
        // attempt reports as ConnectionReset at once (the R3-L6 sixth run).
        // Retry the WHOLE handshake — connect again, write the line again,
        // read the reply again — until the caller's deadline, with a short
        // constant pause between attempts; the final wait is capped at the
        // deadline, so it never overshoots it by more than the pause.
        // The last closed-stream error: when the deadline is exhausted, the
        // dial ends with it — byte-identical to the single-attempt error —
        // so an agent that never listens still reports ConnectionReset
        // naming the port, not the deadline. Connect errors are not kept:
        // an exhausted deadline is reported as the deadline.
        let mut last_closed: Option<std::io::Error> = None;
        loop {
            if std::time::Instant::now() >= d {
                return Err(last_closed.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "vsock dial deadline")
                }));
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

    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
            ..identity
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
        assert!(!config.to_string().contains("firecracker.socket"));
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
    fn guest_boot_args_are_per_architecture_and_shared() {
        let arm = guest_boot_args("aarch64").unwrap();
        let x86 = guest_boot_args("x86_64").unwrap();
        assert!(arm.contains("console=ttyAMA0"), "{arm}");
        assert!(x86.contains("console=ttyS0"), "{x86}");
        assert!(!arm.contains("ttyS0"), "{arm}");
        for args in [arm, x86] {
            assert!(args.contains("reboot=k panic=1 pci=off"), "{args}");
            assert!(args.contains("i8042.noaux quiet"), "{args}");
            assert!(args.contains("init=/vmagent --vsock-listen"), "{args}");
            assert!(!args.contains("--vsock "), "{args}");
        }
        assert_eq!(
            guest_boot_args("riscv64"),
            Err("firecracker_unsupported_guest_architecture")
        );
    }

    /// K2: the VMM identity verdict is a pure table over the peer
    /// credentials, the /proc start token and the jail-root identity:
    /// only a peer with the jail identity whose start token reads AND
    /// whose root directory id equals the jail root's is the VMM. Every
    /// other combination fails closed with a static reason (the typed
    /// error is `firecracker-vmm-identity-unknown: <reason>`).
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
            Some(0x0000_01ff_ffff_ffff)
        );
        assert_eq!(parse_cap_eff("Name:\tvmicro\nUid:\t1000\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
    }

    /// F2: the privilege decision is typed, fails closed on an absent
    /// mask, and names every missing capability. Root passes with no mask
    /// at all; an unprivileged caller needs the whole set, and `CAP_CHOWN`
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
            mode: 0o20_777,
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
            mode: 0o00_666,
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
            vec![attempt_dir],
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
    /// different device or a different inode proves elsewhere, `NotFound`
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
    /// lab situation classifies `InJail`.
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
    /// elsewhere, `NotFound` proves it is gone, and every other read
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
        assert_eq!(canonical_jail_root(Ok(canonical.clone())), Ok(canonical));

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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn access_as_matches_access_semantics() {
        let (uid, group, file_uid, file_group, mode) = (1000, 1000, 1000, 1000, 0o640);
        // Owner class of an rw-r----- file: read and write.
        assert!(access_as(
            uid,
            group,
            file_uid,
            file_group,
            mode,
            AccessCheck::Read
        ));
        assert!(access_as(
            uid,
            group,
            file_uid,
            file_group,
            mode,
            AccessCheck::Write
        ));
        // Group class of the same file for a non-owner in the same group:
        // read-only.
        assert!(access_as(
            1001,
            1000,
            file_uid,
            file_group,
            mode,
            AccessCheck::Read
        ));
        assert!(!access_as(
            1001,
            1000,
            file_uid,
            file_group,
            mode,
            AccessCheck::Write
        ));
        // Other class is denied entirely.
        assert!(!access_as(
            1002,
            1002,
            file_uid,
            file_group,
            mode,
            AccessCheck::Read
        ));
        // An r-------- owner file denies the owner's write.
        assert!(!access_as(
            uid,
            group,
            file_uid,
            file_group,
            0o400,
            AccessCheck::Write
        ));
        // The root bypass and directory traversal.
        assert!(access_as(
            0,
            0,
            file_uid,
            file_group,
            0o400,
            AccessCheck::Write
        ));
        assert!(access_as(
            uid,
            group,
            file_uid,
            file_group,
            0o750,
            AccessCheck::Execute
        ));
        assert!(!access_as(
            uid,
            group,
            file_uid,
            file_group,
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
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
            exec_dir,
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
    fn run_isolated_api_socket_probe(marker: &str) -> std::io::Result<std::process::Output> {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "firecracker::tests::api_socket_probe_distinguishes_listening_silent_and_not_a_socket",
                "--test-threads=1",
            ])
            .env(marker, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if child.try_wait()?.is_some() {
                return child.wait_with_output();
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "isolated API socket fixture did not exit",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn api_socket_probe_distinguishes_listening_silent_and_not_a_socket() {
        use std::os::unix::net::UnixListener;

        // Own the listener in a single-test process. Concurrent fixture
        // subprocess creation can inherit a close-on-exec descriptor until
        // exec, so dropping the parent listener need not immediately close
        // the last descriptor. No retry or looser probe semantics.
        const ISOLATED: &str = "VELTILE_TEST_ISOLATED_API_SOCKET_PROBE";
        if std::env::var_os(ISOLATED).is_none() {
            let output = run_isolated_api_socket_probe(ISOLATED).unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            // The isolated child intentionally filters all other harness
            // tests; require its one exact successful name and clean result.
            let successful = stdout
                .lines()
                .filter(|line| *line == "test firecracker::tests::api_socket_probe_distinguishes_listening_silent_and_not_a_socket ... ok")
                .count();
            let clean_result = stdout.lines().any(|line| {
                line.strip_prefix("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ")
                    .and_then(|tail| tail.split_once(" filtered out; "))
                    .and_then(|(filtered, _)| filtered.parse::<usize>().ok())
                    .is_some_and(|filtered| filtered > 0)
            });
            assert!(
                output.status.success() && successful == 1 && clean_result,
                "isolated fixture stdout={stdout:?}; stderr={:?}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        assert_eq!(std::env::var(ISOLATED).as_deref(), Ok("1"));
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vmicro-fc-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("firecracker.socket");
        let listener = UnixListener::bind(&path).unwrap();
        assert_eq!(probe_api_socket(&path), ApiProbe::Answering);
        drop(listener);
        assert_eq!(probe_api_socket(&path), ApiProbe::Silent);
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

    #[cfg(unix)]
    #[test]
    fn api_socket_probe_refuses_non_socket_and_aliased_entries_without_dial() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vmicro-fc-foreign-probe-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let plain = root.join("plain");
        std::fs::write(&plain, b"not a socket").unwrap();
        let alias = root.join("alias");
        let dangling = root.join("dangling");
        symlink(&plain, &alias).unwrap();
        symlink(root.join("missing"), &dangling).unwrap();
        let subdir = root.join("directory");
        std::fs::create_dir(&subdir).unwrap();
        let parent_alias = root.join("parent-alias");
        symlink(&subdir, &parent_alias).unwrap();
        let calls = Cell::new(0);
        for path in [
            plain,
            alias,
            dangling,
            subdir,
            parent_alias.join("missing"),
            root.join("missing-parent/socket"),
        ] {
            let result = proc_identity::probe_api_socket_with(&path, || {
                calls.set(calls.get() + 1);
                Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
            });
            assert!(
                matches!(result, ApiProbe::Unknown(_)),
                "{path:?}: {result:?}"
            );
        }
        assert_eq!(calls.get(), 0, "foreign entries must not be dialed");
        assert_eq!(probe_api_socket(&root.join("missing")), ApiProbe::Silent);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn api_socket_probe_refuses_disappearance_or_replacement_during_dial() {
        use std::os::unix::net::UnixListener;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vmicro-fc-race-probe-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let gone = proc_identity::probe_api_socket_with(&path, || {
            std::fs::remove_file(&path)?;
            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
        });
        assert!(matches!(gone, ApiProbe::Unknown(_)));
        drop(listener);
        let listener = UnixListener::bind(&path).unwrap();
        let replacement = proc_identity::probe_api_socket_with(&path, || {
            std::fs::remove_file(&path)?;
            std::fs::write(&path, b"foreign")?;
            Ok(())
        });
        assert!(matches!(replacement, ApiProbe::Unknown(_)));
        assert_eq!(std::fs::read(&path).unwrap(), b"foreign");
        drop(listener);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Real Linux socket-type inode with no listener; the injected connect
    /// result lets us exercise metadata races without a live VM or socket
    /// creation capability in restricted build runners.
    #[cfg(target_os = "linux")]
    #[test]
    fn api_socket_probe_linux_inode_refusal_and_race_without_listener() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::FileTypeExt as _;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vmicro-fc-inode-probe-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("socket");
        let make_inode = |leaf: &Path, kind: libc::mode_t| {
            let name = CString::new(leaf.as_os_str().as_bytes()).unwrap();
            // SAFETY: name is a NUL-terminated path in this disposable test
            // directory. S_IFSOCK/S_IFIFO are not device nodes; dev=0.
            assert_eq!(unsafe { libc::mknod(name.as_ptr(), kind | 0o600, 0) }, 0);
        };
        make_inode(&path, libc::S_IFSOCK);
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_socket()
        );
        let refused = || Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED));
        assert_eq!(
            proc_identity::probe_api_socket_with(&path, refused),
            ApiProbe::Silent
        );
        let wrong = proc_identity::probe_api_socket_with(&path, || {
            std::fs::remove_file(&path)?;
            make_inode(&path, libc::S_IFIFO);
            refused()
        });
        assert!(matches!(wrong, ApiProbe::Unknown(_)));
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_fifo()
        );
        let fifo = proc_identity::probe_api_socket_with(&path, || Ok(()));
        assert!(matches!(fifo, ApiProbe::Unknown(_)));
        std::fs::remove_file(&path).unwrap();
        make_inode(&path, libc::S_IFSOCK);
        let disappeared = proc_identity::probe_api_socket_with(&path, || {
            std::fs::remove_file(&path)?;
            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
        });
        assert!(matches!(disappeared, ApiProbe::Unknown(_)));
        std::fs::remove_dir_all(root).unwrap();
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
        let socket = api_socket_path(Path::new("/state"), "firecracker", jail_id).unwrap();
        assert_eq!(
            socket,
            Path::new("/state/firecracker/0123456789abcdef/root/run/api.sock")
        );
        assert!(api_socket_path(Path::new("/state"), "firecracker", "short").is_err());
    }

    /// G5/F6: the provider manifest parses fail closed — exactly the
    /// three fields, a NON-EMPTY list of safe jails under <state> without
    /// duplicates, and the instance's own generation-suffixed workspace;
    /// everything else is an error.
    // Structural debt (r11-s3 inventory): complex test driver; restructuring deferred to a dedicated brief.
    #[allow(clippy::cognitive_complexity)]
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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
                manifest("[7]", "workspace-demo-ab12cd34ef56.ext4", "firecracker").as_bytes(),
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

    /// G5: a resume's manifest names every jail that may hold a live VMM
    /// at any moment — BEFORE the verification rewrite it lists the
    /// previous entries ahead of this attempt's jail (a stale manifest
    /// that no longer parses is dropped; the new jail is never listed
    /// twice); AFTER the verification it lists this attempt's jail plus
    /// only the previous jails whose retirement did not complete.
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn resume_manifest_entries_before_and_after_verification() {
        let parse = |jails: &[&str]| ProviderArtifacts {
            jails: jails.iter().copied().map(str::to_string).collect(),
            workspace: "workspace-demo-g1.ext4".into(),
        };
        // Before verification: the previous entries stay ahead of the new
        // jail — a crash between the two writes leaves both jails named.
        assert_eq!(
            resume_manifest_entries(
                Some(&parse(&["firecracker/aaaaaaaaaaaaaaaa"])),
                "firecracker",
                "bbbbbbbbbbbbbbbb",
            ),
            vec![
                "firecracker/aaaaaaaaaaaaaaaa".to_string(),
                "firecracker/bbbbbbbbbbbbbbbb".to_string(),
            ]
        );
        // No previous manifest: the pre-jailer form is the new jail alone.
        assert_eq!(
            resume_manifest_entries(None, "firecracker", "bbbbbbbbbbbbbbbb"),
            vec!["firecracker/bbbbbbbbbbbbbbbb".to_string()]
        );
        // An entry equal to the new jail is never duplicated.
        assert_eq!(
            resume_manifest_entries(
                Some(&parse(&[
                    "firecracker/aaaaaaaaaaaaaaaa",
                    "firecracker/bbbbbbbbbbbbbbbb",
                ])),
                "firecracker",
                "bbbbbbbbbbbbbbbb",
            ),
            vec![
                "firecracker/aaaaaaaaaaaaaaaa".to_string(),
                "firecracker/bbbbbbbbbbbbbbbb".to_string(),
            ]
        );

        // After verification: only the new jail, plus every previous jail
        // whose retirement did not complete — a leftover stays named, so
        // a later purge still sees it.
        assert_eq!(
            retired_manifest_entries("firecracker/bbbbbbbbbbbbbbbb".to_string(), vec![]),
            vec!["firecracker/bbbbbbbbbbbbbbbb".to_string()]
        );
        assert_eq!(
            retired_manifest_entries(
                "firecracker/bbbbbbbbbbbbbbbb".to_string(),
                vec!["firecracker/aaaaaaaaaaaaaaaa".to_string()],
            ),
            vec![
                "firecracker/bbbbbbbbbbbbbbbb".to_string(),
                "firecracker/aaaaaaaaaaaaaaaa".to_string(),
            ]
        );
        // And the written form parses back with those directories.
        let state = Path::new("/state");
        let final_manifest = ProviderArtifacts {
            jails: retired_manifest_entries(
                "firecracker/bbbbbbbbbbbbbbbb".to_string(),
                vec!["firecracker/aaaaaaaaaaaaaaaa".to_string()],
            ),
            workspace: "workspace-demo-g1.ext4".into(),
        };
        assert_eq!(
            final_manifest.jail_dirs(state),
            vec![
                PathBuf::from("/state/firecracker/bbbbbbbbbbbbbbbb"),
                PathBuf::from("/state/firecracker/aaaaaaaaaaaaaaaa"),
            ]
        );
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

    // A fake VMM peer: accepts one connection, reads the ONE request line
    // byte-by-byte up to its newline, then hands the line and the stream to
    // `serve` (raw bytes from here on).
    // Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    #[cfg(unix)]
    fn fake_vsock_peer(
        path: &Path,
        serve: impl FnOnce(Vec<u8>, &mut std::os::unix::net::UnixStream) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        use std::io::Read;
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = s.read(&mut byte).unwrap();
                assert!(n > 0);
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            serve(line, &mut s);
        })
    }

    // A fake VMM peer that takes EXACTLY `count` connections, one after
    // another, handing each (0-based connection index, request line, stream)
    // to `serve`. Every accepted connection increments `accepted`; after the
    // last served connection any further queued connection is drained into
    // the counter too, so a test can assert how many connections the dialer
    // really made.
    // Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    #[cfg(unix)]
    fn fake_vsock_peer_seq(
        path: &Path,
        accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        count: usize,
        serve: impl Fn(usize, Vec<u8>, &mut std::os::unix::net::UnixStream) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        use std::io::Read;
        use std::sync::atomic::Ordering;
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for i in 0..count {
                let (mut s, _) = listener.accept().unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    let n = s.read(&mut byte).unwrap();
                    assert!(n > 0);
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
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
    // The modulus keeps every value below 256, so the cast never truncates.
    #[allow(clippy::cast_possible_truncation)]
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
        use micro_rpc::ByteStream;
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
        use micro_rpc::ByteStream;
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
        use micro_rpc::ByteStream;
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
        use micro_rpc::ByteStream;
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
    pub(super) struct ExpectedAttempt(String);

    impl ExpectedAttempt {
        pub(crate) fn parse(value: &str) -> Option<Self> {
            (value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| Self(value.to_owned()))
        }
    }

    /// A separately-typed observed attempt. An invalid raw value can NEVER
    /// become `VerifiedMissing`: it passes through as invalid evidence. The
    /// typed cross-comparison against the expected attempt is the exact,
    /// case-sensitive seam the reducer uses.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct ObservedAttempt(String);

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
    pub(super) enum Evidence<T> {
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
            matches!(self, Self::InvalidOrUnreadable)
        }
        fn is_present(&self) -> bool {
            matches!(self, Self::Present(_))
        }
        fn is_verified_missing(&self) -> bool {
            matches!(self, Self::VerifiedMissing)
        }
    }

    /// The stored binding is a PAIR of (pid, birth).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct StoredPidBinding {
        pub(crate) pid: u32,
        pub(crate) birth: u64,
    }

    impl StoredPidBinding {
        /// Positively confirmed: the record holds no binding at all.
        pub(crate) fn verified_missing() -> Evidence<Self> {
            Evidence::VerifiedMissing
        }
        /// Decoded-record constructor: an successfully decoded record
        /// WITHOUT a pair maps positively to `VerifiedMissing`; a decoded
        /// half pair or zeros maps to `InvalidOrUnreadable`. An unknown or
        /// failed read is a DIFFERENT state ([`Evidence::Unobserved`]) and is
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
    pub(super) struct CandidatePidBinding {
        pub(crate) pid: u32,
        pub(crate) birth: u64,
    }

    impl CandidatePidBinding {
        pub(crate) fn verified_missing() -> Evidence<Self> {
            Evidence::VerifiedMissing
        }
        /// Raw PID-file halves: an EMPTY EXISTING file (None, None) is
        /// corrupt evidence (`InvalidOrUnreadable`), NOT a confirmed absence —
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
    pub(super) enum ScopeEvidence {
        VerifiedEmptyFirecracker,
        DurableStartingFirecracker,
        ExplicitOtherProvider,
        UnverifiedOrConflicting,
    }

    /// The whole evidence set for one Starting attempt.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct StartingEvidence {
        pub(crate) scope: ScopeEvidence,
        pub(crate) stored: Evidence<StoredPidBinding>,
        pub(crate) candidate: Evidence<CandidatePidBinding>,
        pub(crate) api_peer_pid: Evidence<u32>,
        pub(crate) reported_attempt: Evidence<ObservedAttempt>,
        pub(crate) observed_birth: Evidence<u64>,
    }

    /// The Starting-identity verdict. Exact carries the attempt ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum StartingIdentity {
        /// `VerifiedEmptyFirecracker` with ALL five evidence slots positively
        /// `VerifiedMissing`. Not a CLI-absent claim; authorizes nothing.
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

    /// The pure Starting reducer. Order: any `InvalidOrUnreadable` evidence,
    /// an invalid observed attempt, or an `UnverifiedOrConflicting` scope is
    /// Unknown FIRST; the expected-vs-observed attempt mismatch is a known
    /// negation checked before the scope verdicts; then per-scope rules.
    // Structural debt (r11-s3 inventory): complex test driver; restructuring deferred to a dedicated brief.
    #[allow(clippy::cognitive_complexity)]
    // Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    pub(super) fn attribute_starting(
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
    const BIRTH: u64 = 18_446_744_073_709_551;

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

    /// Identical `VerifiedMissing` ×5 evidence: `VerifiedEmpty` gives Fresh,
    /// `DurableStarting` gives Unknown (candidate always required),
    /// `UnverifiedOrConflicting` and `ExplicitOther` give their scope verdicts.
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

    /// Fresh requires ALL five `VerifiedMissing`: changing ANY single slot to
    /// Invalid, Unobserved, or Present means Fresh is never returned.
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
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

    /// Pair constructors: a half pair or zeros map to `InvalidOrUnreadable`
    /// for BOTH stored and candidate; nothing recorded maps to
    /// `VerifiedMissing`; a full valid pair maps to Present.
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
    /// it can never become `VerifiedMissing`; valid raw values present as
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

    /// `ExplicitOtherProvider`: a MATCHING observed attempt and an observed
    /// birth EACH conflict independently; Unobserved leftovers leave the
    /// scope unresolved; all `VerifiedMissing` resolves `NotFirecracker`.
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

    /// `DurableStarting`: a valid candidate with present conflicting stored /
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
    const BIRTH: u64 = 18_446_744_073_709_551;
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
    /// [`Evidence::Present`] was constructed directly around the constructors.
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
    /// without a pair is positively `VerifiedMissing`; an unknown or failed
    /// read is separately Unobserved; a half pair is
    /// `InvalidOrUnreadable`. Both halves are covered.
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
