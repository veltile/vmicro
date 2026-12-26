//! Capture real held filesystem objects; no signals or provider interaction.
use super::{InventoryEntry, JailInventory, JailPath};
use crate::Sha256State;
use crate::firecracker_retirement::transaction::paths::{self, Identity, Properties, invalid};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::{Duration, Instant};

const MAX_PROVIDER_LOG: u64 = 32 * 1024 * 1024;
const MAX_AUDIT: u64 = 1024;

/// Exact terminal shape written by the original direct worker after its
/// bounded stderr drain. A partial audit can never grant retirement.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TerminalAudit {
    schema: String,
    bytes_seen: u64,
    bytes_written: u64,
    truncated: bool,
    write_failed: bool,
    drained_to_eof: bool,
}
fn terminal_audit(raw: &[u8], log_size: u64) -> io::Result<()> {
    if raw.is_empty() || raw.len() as u64 > MAX_AUDIT || log_size > MAX_PROVIDER_LOG {
        return Err(invalid("terminal audit size differs"));
    }
    let audit: TerminalAudit = serde_json::from_slice(raw).map_err(invalid)?;
    if serde_json::to_vec(&audit).map_err(invalid)? != raw
        || audit.schema != "veltile.dev/firecracker-stderr-audit/v1"
        || audit.write_failed
        || !audit.drained_to_eof
        || audit.truncated != (audit.bytes_seen > MAX_PROVIDER_LOG)
        || audit.bytes_written != audit.bytes_seen.min(MAX_PROVIDER_LOG)
        || audit.bytes_written != log_size
    {
        return Err(invalid(
            "terminal stderr audit differs from retained bounded log",
        ));
    }
    Ok(())
}

struct Capture<'a> {
    workspace: &'a File,
    uid: u32,
    gid: u32,
    mount: Identity,
    entries: Vec<(InventoryEntry, File)>,
    deadline: Instant,
}

/// Opaque in-process capture. The serialized record on its own is not
/// ownership evidence; caller still binds the held attempt to actual launch.
pub(crate) struct HeldJailInventory {
    attempt: File,
    workspace: File,
    uid: u32,
    gid: u32,
    held_entries: Vec<(InventoryEntry, File)>,
    record: JailInventory,
}

impl HeldJailInventory {
    pub(crate) const fn record(&self) -> &JailInventory {
        &self.record
    }

    /// Re-observe the same exact live launch inventory before handoff.
    /// Not suitable for historical Resume/Purge comparison: shared links
    /// and mutable runtime metadata can legitimately change across boots.
    /// Does not establish the caller's named attempt binding.
    pub(crate) fn verify_current(&self) -> io::Result<()> {
        let current =
            capture_bounded_inventory(&self.attempt, self.uid, self.gid, &self.workspace)?;
        if self.record != current.record
            || self
                .held_entries
                .iter()
                .any(|(entry, file)| paths::properties(file).ok() != Some(entry.properties))
        {
            return Err(invalid("held jail inventory changed"));
        }
        Ok(())
    }
}

/// Read the explicit allowlist under a caller-held, authenticated jail
/// attempt descriptor. No pathname to the jail is accepted here.
/// The launch authority, not this function, must prove caller ownership.
pub(crate) fn capture_jail_inventory(
    attempt: &File,
    uid: u32,
    gid: u32,
    workspace: &File,
) -> io::Result<HeldJailInventory> {
    let inventory = capture_bounded_inventory(attempt, uid, gid, workspace)?;
    inventory.record.validate()?;
    Ok(inventory)
}

pub(in crate::firecracker_retirement::transaction) fn capture_bounded_inventory(
    attempt: &File,
    uid: u32,
    gid: u32,
    workspace: &File,
) -> io::Result<HeldJailInventory> {
    let root = paths::properties(attempt)?;
    let mut capture = Capture {
        workspace,
        uid,
        gid,
        mount: root.identity,
        entries: Vec::new(),
        deadline: Instant::now() + Duration::from_secs(4),
    };
    capture.visit(JailPath::Attempt, attempt.try_clone()?)?;
    capture.entries.sort_by_key(|(entry, _)| entry.path);
    verify_terminal_outputs(&capture.entries)?;
    let record = JailInventory::new(
        capture
            .entries
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect(),
    )?;
    Ok(HeldJailInventory {
        attempt: attempt.try_clone()?,
        workspace: workspace.try_clone()?,
        uid,
        gid,
        held_entries: capture.entries,
        record,
    })
}

fn verify_terminal_outputs(entries: &[(InventoryEntry, File)]) -> io::Result<()> {
    let Some((audit, audit_file)) = entries
        .iter()
        .find(|(entry, _)| entry.path == JailPath::JailerLogAudit)
    else {
        // Old fixture/legacy generic paths remain unchanged; first catalog
        // private Purge additionally requires a mandatory original v2 pair.
        return Ok(());
    };
    let (log, log_file) = entries
        .iter()
        .find(|(entry, _)| entry.path == JailPath::JailerLog)
        .ok_or_else(|| invalid("terminal audit lacks retained stderr"))?;
    if audit.properties.user != 0
        || audit.properties.mode & 0o7777 != 0o400
        || audit.links != 1
        || log.properties.user != 0
        || log.properties.mode & 0o7777 != 0o600
        || log.links != 1
        || paths::properties(audit_file)? != audit.properties
        || paths::properties(log_file)? != log.properties
        || log_file.metadata()?.len() != log.size
    {
        return Err(invalid("terminal outputs lost held root custody"));
    }
    let raw = paths::bounded_bytes(audit_file, 1024)?;
    if audit.content_sha256.as_deref() != Some(crate::sha256_hex(&raw).as_str()) {
        return Err(invalid("terminal audit changed after inventory"));
    }
    terminal_audit(&raw, log.size)
}

impl Capture<'_> {
    fn visit(&mut self, path: JailPath, node: File) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(invalid("jail inventory capture deadline exceeded"));
        }
        if self.entries.len() >= 160 {
            return Err(invalid("jail inventory too large"));
        }
        let prop = paths::properties(&node)?;
        let metadata = node.metadata()?;
        if !prop.identity.same_mount(self.mount)
            || !path.valid_shape(&prop, metadata.rdev())
            || !self.owner(prop)
        {
            return Err(invalid("unsupported jail entry or mount"));
        }
        // O_PATH metadata inspection above precedes every open. Only regular
        // files and directories may acquire read handles; sockets/devices do
        // not get opened for data or control.
        let mut held = if path.regular() || path.directory() {
            open_readable(&node, path.directory())?
        } else {
            node
        };
        if paths::properties(&held)? != prop {
            return Err(invalid("jail entry replaced while opening"));
        }
        require_acl_absent(&held, path.directory())?;
        self.validate_special(path, &held)?;
        let content_sha256 = if path.has_content_hash() {
            Some(content_hash(&mut held, path, self.deadline)?)
        } else {
            None
        };

        if path.directory() {
            self.visit_children(path, &held)?;
        }
        if paths::properties(&held)? != prop {
            return Err(invalid("jail entry changed"));
        }
        let entry = InventoryEntry {
            path,
            properties: prop,
            rdev: metadata.rdev(),
            links: metadata.nlink(),
            size: metadata.size(),
            content_sha256,
        };
        self.entries.push((entry, held));
        Ok(())
    }

    fn visit_children(&mut self, path: JailPath, held: &File) -> io::Result<()> {
        let before = paths::names(held, 32)?;
        for name in &before {
            let child = path
                .child(name)
                .ok_or_else(|| invalid("unknown jail entry"))?;
            let leaf = CString::new(name.as_slice()).map_err(invalid)?;
            let child_file = paths::open_at(held, &leaf, libc::O_PATH)?;
            let original = paths::properties(&child_file)?;
            self.visit(child, child_file)?;
            if paths::properties(&paths::open_at(held, &leaf, libc::O_PATH)?)? != original {
                return Err(invalid("jail child changed during inventory"));
            }
        }
        if paths::names(held, 32)? != before {
            return Err(invalid("jail directory changed during inventory"));
        }
        Ok(())
    }

    fn owner(&self, prop: Properties) -> bool {
        // SAFETY: neither call accesses process memory.
        let operator = unsafe { (libc::geteuid(), libc::getegid()) };
        (prop.user, prop.group) == operator || (prop.user, prop.group) == (self.uid, self.gid)
    }
    fn validate_special(&self, path: JailPath, file: &File) -> io::Result<()> {
        let metadata = file.metadata()?;
        if path == JailPath::Workspace {
            if paths::properties(file)?.identity != paths::properties(self.workspace)?.identity
                || metadata.nlink() < 2
            {
                return Err(invalid("workspace is not the held generation link"));
            }
        } else if path == JailPath::Kvm {
            let table = fs::read_to_string("/proc/misc")?;
            let minor: u32 = table
                .lines()
                .find_map(|line| {
                    let (minor, name) = line.trim().split_once(char::is_whitespace)?;
                    (name.trim() == "kvm").then(|| minor.parse().ok()).flatten()
                })
                .ok_or_else(|| invalid("KVM minor unproven"))?;
            if metadata.rdev() != libc::makedev(10, minor) {
                return Err(invalid("KVM device identity differs"));
            }
        } else if !path.directory()
            && !matches!(path, JailPath::Kernel | JailPath::Rootfs)
            && metadata.nlink() != 1
        {
            return Err(invalid("unknown jail hardlink"));
        }
        Ok(())
    }
}

fn open_readable(file: &File, directory: bool) -> io::Result<File> {
    // Reopening the held O_PATH descriptor does not resolve the original name.
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let flags = libc::O_CLOEXEC | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 };
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

pub(in crate::firecracker_retirement::transaction) fn require_acl_absent(
    file: &File,
    directory: bool,
) -> io::Result<()> {
    // Query metadata through the held proc descriptor, including O_PATH
    // sockets and device nodes. No data open of a special object.
    let name = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(invalid)?;
    for acl in [
        Some(c"system.posix_acl_access"),
        directory.then_some(c"system.posix_acl_default"),
    ]
    .into_iter()
    .flatten()
    {
        // SAFETY: both names are NUL-terminated and the null buffer is a
        // documented size-only query, not an open or a device read.
        let result =
            unsafe { libc::getxattr(name.as_ptr(), acl.as_ptr(), std::ptr::null_mut(), 0) };
        if result >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(invalid("jail ACL absent not proven"));
        }
    }
    Ok(())
}

fn content_hash(file: &mut File, path: JailPath, deadline: Instant) -> io::Result<String> {
    const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    const MAX_METADATA_BYTES: u64 = 1024 * 1024;
    let before = file.metadata()?;
    let cap = match path {
        JailPath::Kernel | JailPath::Rootfs | JailPath::Executable => MAX_ASSET_BYTES,
        JailPath::JailerLog => MAX_PROVIDER_LOG,
        JailPath::JailerLogAudit => MAX_AUDIT,
        _ => MAX_METADATA_BYTES,
    };
    if before.len() > cap {
        return Err(invalid("jail content exceeds inventory cap"));
    }
    let mut hash = Sha256State::new();
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0_u64;
    loop {
        if Instant::now() >= deadline {
            return Err(invalid("jail inventory hash deadline exceeded"));
        }
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > before.len() {
            return Err(invalid("jail content grew"));
        }
        hash.update(&buffer[..n]);
    }
    let after = file.metadata()?;
    if total != before.len()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(invalid("jail content changed"));
    }
    Ok(hash.finish_hex())
}

#[cfg(test)]
mod output_tests {
    use super::{MAX_PROVIDER_LOG, terminal_audit};
    fn encoded(seen: u64, written: u64, truncated: bool, failed: bool, eof: bool) -> Vec<u8> {
        serde_json::to_vec(&super::TerminalAudit {
            schema: "veltile.dev/firecracker-stderr-audit/v1".into(),
            bytes_seen: seen,
            bytes_written: written,
            truncated,
            write_failed: failed,
            drained_to_eof: eof,
        })
        .unwrap()
    }
    #[test]
    fn terminal_stderr_audit_requires_exact_bounded_written_bytes_and_complete_drain() {
        assert!(terminal_audit(&encoded(5, 5, false, false, true), 5).is_ok());
        assert!(
            terminal_audit(
                &encoded(MAX_PROVIDER_LOG + 1, MAX_PROVIDER_LOG, true, false, true),
                MAX_PROVIDER_LOG
            )
            .is_ok()
        );
        for raw in [
            encoded(5, 5, false, true, true),
            encoded(5, 5, false, false, false),
            encoded(5, 4, false, false, true),
            encoded(5, 5, true, false, true),
        ] {
            assert!(terminal_audit(&raw, 5).is_err());
        }
        assert!(terminal_audit(&encoded(5, 5, false, false, true), 4).is_err());
        assert!(
            terminal_audit(
                &encoded(
                    MAX_PROVIDER_LOG + 1,
                    MAX_PROVIDER_LOG + 1,
                    false,
                    false,
                    true
                ),
                MAX_PROVIDER_LOG + 1
            )
            .is_err()
        );
        let mut raw = encoded(5, 5, false, false, true);
        raw.push(b' ');
        assert!(terminal_audit(&raw, 5).is_err());
    }
}
