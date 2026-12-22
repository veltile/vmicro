//! Firecracker's on-disk jail layout and artifact manifest.
//!
//! Both Unix purge paths can read these records. The Linux-only provider
//! owns process inspection, launch and socket operations.

use std::path::{Path, PathBuf};

#[derive(Debug, Eq, PartialEq)]
pub struct FirecrackerLayout {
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
    /// Host-side path of `/run/api.sock`: what vmicro dials and probes.
    pub api_socket: PathBuf,
    /// Host-side path of `/run/vsock.sock`: the dialer's endpoint.
    pub vsock_socket: PathBuf,
}

/// A single path component: no separator, never a relative traversal.
pub(super) fn valid_exec_file_name(name: &str) -> Result<&str, &'static str> {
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
pub fn firecracker_layout(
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

/// The provider footprint of one Firecracker instance, self-describing in
/// `<state>/<name>/provider.json`: EVERY jail directory that may hold a
/// live VMM for the instance (normally one; a resume between its
/// pre-jailer write and its verified rewrite lists the previous jails
/// ahead of the new one), plus the workspace (disk file) — exactly what
/// a `purge` — and a verified `resume` retiring its previous attempts —
/// must remove beyond the generic instance files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderArtifacts {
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
pub(super) fn parse_jail_entry(entry: &str, state: &Path) -> Result<PathBuf, String> {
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
    pub fn jail_dirs(&self, state: &Path) -> Vec<PathBuf> {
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
    pub fn parse(bytes: &[u8], state: &Path, name: &str) -> Result<ProviderArtifacts, String> {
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
        Ok(ProviderArtifacts {
            jails,
            workspace: workspace.to_owned(),
        })
    }
}
