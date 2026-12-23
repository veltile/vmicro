//! `COPY_IN` and `EXPORT_DIFF`: bulk file transfer under the guest workspace
//! root (`/workspace` in the image; `--workspace` for host tests).
//!
//! Path policy mirrors `safe_guest_path` in `guest/agent-linux-x86_64/
//! serial_relay.py` (the reference peer): paths must be relative UTF-8 with
//! no empty/`.`/`..` components, `.git/hooks` is refused, and every symlink
//! component (including the leaf) is refused. One fail-closed delta: the
//! `COPY_IN` request carries no allow-hidden flag byte, so hidden path
//! components (leading-dot entries) are refused outright by the agent.
//!
//! `EXPORT_DIFF` walks the workspace tree skipping symlinked directories and
//! refusing symlink files (`symlink in workspace`), reads regular files up
//! to the 6 MiB blob cap, and answers with a full-tree snapshot whose
//! complete reply payload is capped at `MAX_FRAME_BYTES - 13` — an
//! oversized snapshot refuses with `diff too large; narrow the workspace`
//! rather than returning silently truncated bytes.

use crate::{OUTPUT_CAP_BYTES, Rejection};
use micro_rpc::framing::{self, MAX_TRANSFER_BLOB_BYTES, OP_COPY_IN, TransferEntry};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn refuse(message: impl Into<String>) -> Rejection {
    Rejection::Refused(message.into())
}

fn internal<E: std::fmt::Display>(error: E) -> Rejection {
    Rejection::Refused(format!("agent internal error: {error}"))
}

/// `COPY_IN`: write every entry under `root`.
///
/// Parent directories are created and `mode & 0o777` is applied
/// (write-then-chmod, mirroring the relay); the ack is the single opcode
/// byte. Refused entries abort mid-batch exactly like the relay: entries
/// written before the refusal stay written.
///
/// # Errors
///
/// Returns a `Rejection::Refused` for any path-policy refusal or I/O
/// failure while writing the entries.
pub fn copy_in(root: &Path, entries: &[TransferEntry]) -> Result<Vec<u8>, Rejection> {
    fs::create_dir_all(root).map_err(internal)?;
    for entry in entries {
        let target = safe_guest_path(root, &entry.path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(internal)?;
        }
        fs::write(&target, &entry.data).map_err(internal)?;
        let permissions = fs::Permissions::from_mode(entry.mode & 0o777);
        fs::set_permissions(&target, permissions).map_err(internal)?;
    }
    Ok(vec![OP_COPY_IN])
}

/// `EXPORT_DIFF`: a full-tree `/workspace` snapshot (v1 semantics; true
/// change-based diffing is deferred), encoded with the L1 wire helpers and
/// capped at `MAX_FRAME_BYTES - 13`.
///
/// # Errors
///
/// Returns a `Rejection::Refused` when the workspace tree cannot be read,
/// contains a symlink file or an unsupported entry, or when the snapshot
/// exceeds the reply cap (`diff too large; narrow the workspace`).
pub fn export_diff(root: &Path) -> Result<Vec<u8>, Rejection> {
    let mut entries = Vec::new();
    collect_regular_files(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    // Snapshot reply size before encoding: opcode + count + per entry
    // (u32 path_len + path + kind + u32 mode + u64 data_len + data). The
    // cap verdict must come first — an oversized snapshot refuses with the
    // protocol message, never an encoder overflow.
    let encoded_size = 5usize
        + entries
            .iter()
            .map(|entry| 17 + entry.path.len() + entry.data.len())
            .sum::<usize>();
    if encoded_size > OUTPUT_CAP_BYTES {
        return Err(refuse("diff too large; narrow the workspace"));
    }
    // Blob caps were enforced during the walk; encoding cannot fail here.
    let payload = framing::build_export_diff(&entries).map_err(internal)?;
    debug_assert_eq!(payload.len(), encoded_size);
    Ok(payload)
}

fn collect_regular_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<TransferEntry>,
) -> Result<(), Rejection> {
    let children = match fs::read_dir(dir) {
        Ok(children) => children,
        // A missing workspace root simply snapshots to zero entries (the
        // relay's os.walk on a missing root behaves the same).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir == root => return Ok(()),
        Err(e) => return Err(internal(e)),
    };
    let mut children = children.collect::<Result<Vec<_>, _>>().map_err(internal)?;
    children.sort_by_key(|child| child.file_name());
    for child in children {
        let path = child.path();
        let meta = fs::symlink_metadata(&path).map_err(internal)?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            // Symlinked directories are skipped (never followed); symlink
            // files (and dangling links) are a refusal, mirroring the relay.
            let target_is_dir = fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
            if target_is_dir {
                continue;
            }
            return Err(refuse("symlink in workspace"));
        }
        if file_type.is_dir() {
            collect_regular_files(root, &path, out)?;
            continue;
        }
        if !file_type.is_file() {
            // Fifos/devices would block or leak state on read; refuse.
            return Err(refuse("unsupported workspace entry"));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(internal)?
            .as_os_str()
            .as_encoded_bytes()
            .to_vec();
        let data = fs::read(&path).map_err(internal)?;
        if data.len() > MAX_TRANSFER_BLOB_BYTES {
            return Err(refuse("diff too large; narrow the workspace"));
        }
        let mode = meta.permissions().mode() & 0o777;
        out.push(TransferEntry {
            path: rel,
            mode,
            data,
        });
    }
    Ok(())
}

/// Resolve one transfer entry path under `root`, refusing anything outside
/// a plain relative path, `.git/hooks`, hidden components, or symlink
/// components (including the leaf).
///
/// # Errors
///
/// Returns a `Rejection::Refused` describing the policy violation: a path
/// that is not UTF-8, absolute, or with empty/`.`/`..` components, a
/// `.git/hooks` shape, a hidden component, or a symlink component.
pub fn safe_guest_path(root: &Path, raw: &[u8]) -> Result<PathBuf, Rejection> {
    let path = std::str::from_utf8(raw).map_err(|_| refuse("transfer path is not UTF-8"))?;
    let parts: Vec<&str> = path.split('/').collect();
    if path.is_empty()
        || path.starts_with('/')
        || parts
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(refuse("unsafe transfer path"));
    }
    // Mirror the relay's any-.git-and-any-hooks shape (positions apart).
    if parts.contains(&".git") && parts.contains(&"hooks") {
        return Err(refuse(".git/hooks is not allowed"));
    }
    // The COPY_IN request carries no allow-hidden flag byte, so hidden
    // entries cannot be permitted by this agent (fail-closed policy).
    if parts.iter().any(|part| part.starts_with('.')) {
        return Err(refuse(
            "hidden transfer paths are refused by agent v2.0 (COPY_IN carries no allow-hidden flag byte)",
        ));
    }
    for depth in 1..=parts.len() {
        let mut prefix = root.to_path_buf();
        for part in &parts[..depth] {
            prefix.push(part);
        }
        if prefix.is_symlink() {
            return Err(refuse("symlink path component"));
        }
    }
    let mut leaf = root.to_path_buf();
    for part in &parts {
        leaf.push(part);
    }
    Ok(leaf)
}
