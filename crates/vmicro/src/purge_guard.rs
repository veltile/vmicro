//! Purge's last read-only checkpoint. This does not turn a stop receipt into
//! permission to create, and it does not delete anything.

//! Bin-crate note: this module's items are consumed across the crate-root
//! boundary (`main.rs`, and the integration-test `#[path]` includes) in a
//! tree where no module is exportable, so cross-module items keep
//! `pub(super)`/`pub(crate)` visibility. `clippy::redundant_pub_crate` cannot
//! model that consumption and is allowed at this module boundary, once, with
//! this justification; item-level visibility stays as narrow as it can be.
#![allow(clippy::redundant_pub_crate)]

use crate::{ResumeReceiptRef, decode_receipt, is_valid_attempt_id, validate_name};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) struct PurgeTarget<'a> {
    pub(crate) name: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) attempt: Option<&'a str>,
    pub(crate) owner: Option<&'a str>,
    pub(crate) disk_id: Option<&'a str>,
    pub(crate) flushed: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgeStopSnapshot {
    root: Identity,
    receipts: Identity,
    scope: Option<Identity>,
    slot: Option<Identity>,
    reservation: Option<Record>,
    pointer: Option<Record>,
    stop: Record,
    disk: Option<Record>,
}

// The purge journal persists records containing these identities, and the
// byte-exact round-trip check (`bounded_json`) requires serde on them. A
// deserialized identity is only a claim: every consumer re-probes the live
// filesystem (ownership, dev/ino) through `recheck_owned_purge_stop` before
// acting, so deserialization never bypasses the unsafe euid check for
// authorization.
#[allow(clippy::unsafe_derive_deserialize)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct Identity(u64, u64);

impl Identity {
    fn new(metadata: &Metadata) -> io::Result<Self> {
        if metadata.ino() == 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(invalid("purge evidence has no owned filesystem identity"));
        }
        Ok(Self(metadata.dev(), metadata.ino()))
    }
}

#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    identity: Identity,
    bytes: Vec<u8>,
}

/// Only legacy path retains the old lock setup. For an existing macOS
/// scoped receipt, creating or substituting a lock is never allowed.
#[cfg(not(target_os = "linux"))]
pub(super) enum PurgeLifecycleLock {
    #[cfg(target_os = "macos")]
    Modern(crate::purge_history::ExistingExclusiveLifecycleGuard),
    Legacy(File),
}

#[cfg(not(target_os = "linux"))]
impl PurgeLifecycleLock {
    pub(crate) fn acquire(
        state_dir: &Path,
        name: &str,
        before: &PurgeStopSnapshot,
    ) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        if before.scope.is_some() {
            return crate::purge_history::ExistingExclusiveLifecycleGuard::acquire(state_dir, name)
                .map(Self::Modern);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = before;
        crate::lock_instance_lifecycle(state_dir, name).map(Self::Legacy)
    }

    pub(crate) fn require_current(
        &self,
        state_dir: &Path,
        target: &PurgeTarget<'_>,
        before: &PurgeStopSnapshot,
    ) -> io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Modern(guard) => {
                let scoped = crate::purge_history::HistoryScope::borrow_live_guard(
                    state_dir,
                    target.name,
                    guard,
                )?;
                let id = |identity: Identity| crate::purge_history::DirectoryIdentity {
                    device: identity.0,
                    inode: identity.1,
                };
                if !scoped.matches_directories(
                    id(before.root),
                    id(before.receipts),
                    id(before
                        .scope
                        .ok_or_else(|| invalid("modern purge scope is missing"))?),
                ) {
                    return Err(invalid(
                        "typed lifecycle lock no longer binds the original receipt scope",
                    ));
                }
                require_current_purge_stop(state_dir, target, before, scoped.lock_file())
            }
            Self::Legacy(lock) => require_current_purge_stop(state_dir, target, before, lock),
        }
    }
}

/// Historical proof is checked again after the caller takes the same lock
/// used by stop and provider lifecycle operations. The snapshot includes the
/// exact file identities, so replacing a file with the same bytes also fails.
fn require_current_purge_stop(
    state_dir: &Path,
    target: &PurgeTarget<'_>,
    before: &PurgeStopSnapshot,
    held_lock: &File,
) -> io::Result<()> {
    let after = read_snapshot(state_dir, target, Some(held_lock))?;
    if &after != before {
        return Err(invalid(
            "stop evidence or slot changed before purge acquired its lock",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn verified_scoped_slot(
    state_dir: &Path,
    binding: &crate::purge_history::PurgeBinding,
    before: &PurgeStopSnapshot,
    held_lock: &File,
    flushed: bool,
) -> io::Result<crate::purge_history::DirectoryIdentity> {
    let target = PurgeTarget {
        name: &binding.name,
        generation: &binding.generation,
        attempt: Some(&binding.attempt_id),
        owner: Some(&binding.owner_run_id),
        disk_id: Some(&binding.disk_id),
        // The helper below compares this requirement to an independently
        // read, exact receipt. A caller bool cannot supply flush evidence.
        flushed,
    };
    require_current_purge_stop(state_dir, &target, before, held_lock)?;
    if before.scope.is_none() || before.pointer.is_none() || before.disk.is_none() {
        return Err(invalid(
            "transactional purge requires modern scoped stop and disk evidence",
        ));
    }
    let identity = before.slot.ok_or_else(|| invalid("purge slot is absent"))?;
    Ok(crate::purge_history::DirectoryIdentity {
        device: identity.0,
        inode: identity.1,
    })
}

#[cfg(target_os = "macos")]
pub(super) fn snapshot_matches_stamp(
    before: &PurgeStopSnapshot,
    stamp: &crate::purge_history::PurgeStamp,
) -> bool {
    before.root.0 == stamp.state_root.device
        && before.root.1 == stamp.state_root.inode
        && before
            .slot
            .is_some_and(|slot| slot.0 == stamp.directory.device && slot.1 == stamp.directory.inode)
        && before.scope.is_some()
        && before.pointer.is_some()
        && before.disk.is_some()
        && before.reservation.is_none()
}

#[cfg(target_os = "macos")]
pub(super) fn verify_completed_slot(
    state_dir: &Path,
    stamp: &crate::purge_history::PurgeStamp,
    held_lock: &File,
    flushed: bool,
) -> io::Result<()> {
    verify_recreation_slot(state_dir, stamp, held_lock, flushed, false)
}

#[cfg(target_os = "macos")]
pub(super) fn verify_recreation_slot(
    state_dir: &Path,
    stamp: &crate::purge_history::PurgeStamp,
    held_lock: &File,
    flushed: bool,
    allow_staged_registry: bool,
) -> io::Result<()> {
    let binding = &stamp.binding;
    let target = PurgeTarget {
        name: &binding.name,
        generation: &binding.generation,
        attempt: Some(&binding.attempt_id),
        owner: Some(&binding.owner_run_id),
        disk_id: Some(&binding.disk_id),
        flushed,
    };
    let current = read_snapshot_with(state_dir, &target, Some(held_lock), true, |locks| {
        crate::purge_history::require_no_pending_in_locks(locks, &binding.name)
    })?;
    if current.root.0 != stamp.state_root.device
        || current.root.1 != stamp.state_root.inode
        || current.scope.is_none()
        || current.pointer.is_none()
        || current.disk.is_some()
        || current.reservation.is_some()
    {
        return Err(invalid("completed purge slot is not proved absent"));
    }
    if let Some(slot) = current.slot {
        if !allow_staged_registry
            || (slot.0, slot.1) == (stamp.directory.device, stamp.directory.inode)
        {
            return Err(invalid("retired purge slot is still present"));
        }
        let path = state_dir.join(&binding.name);
        for entry in std::fs::read_dir(&path)? {
            let entry = entry?;
            if entry.file_name() != "instance.conf" || !entry.file_type()?.is_file() {
                return Err(invalid(
                    "new project staging slot contains an unrecognized artifact",
                ));
            }
            let metadata = entry.metadata()?;
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o777 != 0o600
                || metadata.nlink() != 1
                || metadata.dev() != slot.0
            {
                return Err(invalid(
                    "new project staging registry is not private and owned",
                ));
            }
        }
        let recheck = std::fs::symlink_metadata(&path)?;
        if !recheck.is_dir()
            || recheck.dev() != slot.0
            || recheck.ino() != slot.1
            || recheck.uid() != unsafe { libc::geteuid() }
            || recheck.mode() & 0o777 != 0o700
        {
            return Err(invalid("new project staging slot identity changed"));
        }
    }
    Ok(())
}

pub(super) fn snapshot_purge_stop(
    state_dir: &Path,
    target: &PurgeTarget<'_>,
) -> io::Result<PurgeStopSnapshot> {
    read_snapshot(state_dir, target, None)
}

fn read_snapshot(
    state_dir: &Path,
    target: &PurgeTarget<'_>,
    held_lock: Option<&File>,
) -> io::Result<PurgeStopSnapshot> {
    read_snapshot_with(state_dir, target, held_lock, false, |locks| {
        crate::purge_history::require_no_pending_in_locks(locks, target.name)
    })
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ExpectedPurgeSlot {
    Present,
    Empty,
    Absent,
}

// Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[cfg(target_os = "macos")]
pub(super) fn recheck_owned_purge_stop(
    state_dir: &Path,
    binding: &crate::purge_history::PurgeBinding,
    before: &PurgeStopSnapshot,
    held_lock: &File,
    expected_slot: ExpectedPurgeSlot,
    flushed: bool,
    require_exact_owned_pending: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let target = PurgeTarget {
        name: &binding.name,
        generation: &binding.generation,
        attempt: Some(&binding.attempt_id),
        owner: Some(&binding.owner_run_id),
        disk_id: Some(&binding.disk_id),
        flushed,
    };
    let current = read_snapshot_with(
        state_dir,
        &target,
        Some(held_lock),
        expected_slot != ExpectedPurgeSlot::Present,
        require_exact_owned_pending,
    )?;
    let exact = match expected_slot {
        ExpectedPurgeSlot::Present => &current == before,
        ExpectedPurgeSlot::Empty => current.slot == before.slot && current.disk.is_none(),
        ExpectedPurgeSlot::Absent => current.slot.is_none() && current.disk.is_none(),
    };
    if !exact
        || before.scope.is_none()
        || current.root != before.root
        || current.receipts != before.receipts
        || current.scope != before.scope
        || current.pointer != before.pointer
        || current.stop != before.stop
        || current.reservation.is_some()
    {
        return Err(invalid(
            "current scoped stop or purge slot changed during transaction",
        ));
    }
    Ok(())
}

// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn read_snapshot_with(
    state_dir: &Path,
    target: &PurgeTarget<'_>,
    held_lock: Option<&File>,
    allow_scoped_absent: bool,
    check_pending: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<PurgeStopSnapshot> {
    validate_name(target.name).map_err(invalid)?;
    let name = component(target.name)?;
    let record_name = component(&format!("{}.json", target.name))?;
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(state_dir)?;
    let root_id = check_directory(&root)?;
    if let Some(held) = held_lock {
        let locks = required(
            open_directory(&root, c"locks", root_id)?,
            "missing lifecycle locks",
        )?;
        let leaf = component(&format!("{}.lifecycle", target.name))?;
        let named = open_at(&locks, &leaf, libc::O_RDONLY)?;
        if regular_identity(&named, root_id)? != regular_identity(held, root_id)? {
            return Err(invalid("lifecycle lock no longer names the held inode"));
        }
        check_pending(&locks)?;
    }

    let slot = open_directory(&root, &name, root_id)?;
    let slot_id = slot.as_ref().map(check_directory).transpose()?;
    if let Some(slot) = &slot {
        require_absent(
            slot,
            c"instance.json",
            "runtime marker is present after stop",
        )?;
    }

    let receipts = required(
        open_directory(&root, c"receipts", root_id)?,
        "stop receipt directory is missing",
    )?;
    let receipts_id = check_directory(&receipts)?;
    let scope = open_directory(&receipts, &name, root_id)?;
    let reservation = open_directory(&root, c"reservations", root_id)?
        .as_ref()
        .map(|dir| read_record(dir, &record_name, root_id))
        .transpose()?
        .flatten();

    let (scope_id, pointer, stop, disk) = if let Some(scope) = scope {
        if reservation.is_some() {
            return Err(invalid(
                "pending or unknown spawn reservation after scoped stop",
            ));
        }
        let attempt = target
            .attempt
            .filter(|value| is_valid_attempt_id(value))
            .ok_or_else(|| invalid("scoped stop history requires an exact attempt"))?;
        let pointer = required(
            read_record(&scope, c"resume.json", root_id)?,
            "latest stop reference is missing",
        )?;
        let reference: ResumeReceiptRef =
            serde_json::from_slice(&pointer.bytes).map_err(invalid)?;
        if reference.attempt_id != attempt {
            return Err(invalid(
                "latest stop reference no longer names the requested attempt",
            ));
        }
        let stop = required(
            read_record(&scope, &component(&format!("{attempt}.json"))?, root_id)?,
            "exact scoped stop receipt is missing",
        )?;
        let receipt = decode_receipt(&stop.bytes).map_err(invalid)?;
        if receipt.name != target.name
            || receipt.generation.as_deref() != Some(target.generation)
            || receipt.attempt_id.as_deref() != Some(attempt)
            || target
                .owner
                .is_some_and(|owner| receipt.owner_run_id.as_deref() != Some(owner))
            || target
                .disk_id
                .is_some_and(|disk| receipt.disk_id.as_deref() != Some(disk))
            || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
            || target.flushed && receipt.flush != "confirmed"
        {
            return Err(invalid("scoped stop receipt binding is not current"));
        }

        let disk = slot
            .as_ref()
            .map(|dir| read_record(dir, c"disk.json", root_id))
            .transpose()?
            .flatten();
        if let Some(disk) = &disk {
            let metadata: serde_json::Value =
                serde_json::from_slice(&disk.bytes).map_err(invalid)?;
            let observed = metadata["disk_id"]
                .as_str()
                .filter(|value| is_valid_attempt_id(value));
            if observed.is_none() || observed != receipt.disk_id.as_deref() {
                return Err(invalid("disk does not match scoped stop receipt"));
            }
        } else if !allow_scoped_absent {
            return Err(invalid(if slot.is_none() {
                "scoped purge slot is absent; durable completion is not proved"
            } else {
                "disk proof is missing"
            }));
        }
        (Some(check_directory(&scope)?), Some(pointer), stop, disk)
    } else {
        // Legacy flat receipts can retain the generation-only reservation
        // until cleanup, as before. Versioned claims never qualify.
        if let Some(reservation) = &reservation {
            let value: serde_json::Value =
                serde_json::from_slice(&reservation.bytes).map_err(invalid)?;
            if value.get("schema").is_some()
                || value["generation"].as_str() != Some(target.generation)
                || value
                    .get("name")
                    .is_some_and(|name| name.as_str() != Some(target.name))
            {
                return Err(invalid(
                    "legacy reservation does not match the stopped generation",
                ));
            }
        }
        let stop = required(
            read_record(&receipts, &record_name, root_id)?,
            "legacy stop receipt is missing",
        )?;
        let disk = slot
            .as_ref()
            .map(|dir| read_record(dir, c"disk.json", root_id))
            .transpose()?
            .flatten();
        if let Some(expected) = target.disk_id
            && slot.is_some()
        {
            let disk = disk
                .as_ref()
                .ok_or_else(|| invalid("legacy disk proof is missing"))?;
            let metadata: serde_json::Value =
                serde_json::from_slice(&disk.bytes).map_err(invalid)?;
            if metadata["disk_id"].as_str() != Some(expected) {
                return Err(invalid("legacy disk does not match the requested binding"));
            }
        }
        // The existing purge path validates legacy stop semantics; this
        // exact snapshot prevents replacing its already-validated proof.
        (None, None, stop, disk)
    };

    Ok(PurgeStopSnapshot {
        root: root_id,
        receipts: receipts_id,
        scope: scope_id,
        slot: slot_id,
        reservation,
        pointer,
        stop,
        disk,
    })
}

fn check_directory(directory: &File) -> io::Result<Identity> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
        return Err(invalid(
            "purge namespace is not an owner-controlled directory",
        ));
    }
    Identity::new(&metadata)
}

fn regular_identity(file: &File, root: Identity) -> io::Result<Identity> {
    let metadata = file.metadata()?;
    let identity = Identity::new(&metadata)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
        || identity.0 != root.0
    {
        return Err(invalid("purge evidence is not an owned single-link file"));
    }
    Ok(identity)
}

fn open_directory(parent: &File, leaf: &CStr, root: Identity) -> io::Result<Option<File>> {
    match open_at(parent, leaf, libc::O_RDONLY | libc::O_DIRECTORY) {
        Ok(file) if check_directory(&file)?.0 == root.0 => Ok(Some(file)),
        Ok(_) => Err(invalid("purge namespace changed filesystems")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_record(parent: &File, leaf: &CStr, root: Identity) -> io::Result<Option<Record>> {
    const MAX_BYTES: u64 = 4096;
    match open_at(parent, leaf, libc::O_RDONLY) {
        Ok(mut file) => {
            let identity = regular_identity(&file, root)?;
            let mut bytes = Vec::new();
            (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(invalid("purge evidence exceeded its byte limit"));
            }
            Ok(Some(Record { identity, bytes }))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn require_absent(parent: &File, name: &CStr, message: &str) -> io::Result<()> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Err(invalid(message));
    }
    let error = io::Error::last_os_error();
    if error.kind() == ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

fn open_at(parent: &File, leaf: &CStr, flags: libc::c_int) -> io::Result<File> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn component(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(io::Error::other)
}

fn required<T>(value: Option<T>, reason: &str) -> io::Result<T> {
    value.ok_or_else(|| invalid(reason))
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests;
