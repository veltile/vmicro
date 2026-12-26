//! Recognize generation-keyed retirement evidence without granting authority.
//! The binary only uses this to explain an existing create refusal.

//! Bin-crate note: this module's items are consumed across the crate-root
//! boundary (`main.rs`, and the integration-test `#[path]` includes) in a
//! tree where no module is exportable, so cross-module items keep
//! `pub(super)`/`pub(crate)` visibility. `clippy::redundant_pub_crate` cannot
//! model that consumption and is allowed at this module boundary, once, with
//! this justification; item-level visibility stays as narrow as it can be.
#![allow(clippy::redundant_pub_crate)]

use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::File;
#[cfg(any(not(target_os = "linux"), test))]
use std::fs::OpenOptions;
use std::io;
#[cfg(any(target_os = "macos", test))]
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
#[cfg(any(not(target_os = "linux"), test))]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(any(not(target_os = "linux"), test))]
use std::path::Path;

#[cfg(any(target_os = "macos", test))]
pub(super) const SCHEMA: u8 = 2;
#[cfg(any(target_os = "macos", test))]
const MAX_JOURNAL_BYTES: u64 = 4096;

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgeBinding {
    pub(crate) name: String,
    pub(crate) owner_run_id: String,
    pub(crate) generation: String,
    pub(crate) attempt_id: String,
    pub(crate) disk_id: String,
}

#[cfg(any(target_os = "macos", test))]
impl PurgeBinding {
    pub(crate) fn validate(&self, name: &str, generation: &str) -> io::Result<()> {
        if self.name != name
            || self.generation != generation
            || !canonical_hex(generation, 1, 64)
            || crate::validate_name(&self.owner_run_id).is_err()
            || !canonical_hex(&self.attempt_id, 32, 32)
            || !canonical_hex(&self.disk_id, 32, 32)
        {
            return Err(invalid_journal("invalid purge binding"));
        }
        Ok(())
    }
}

#[cfg(any(target_os = "macos", test))]
fn canonical_hex(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DirectoryIdentity {
    pub(crate) device: u64,
    pub(crate) inode: u64,
}

impl DirectoryIdentity {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn from_handle(directory: &File) -> io::Result<Self> {
        let metadata = directory.metadata()?;
        if !metadata.is_dir() {
            return Err(invalid_journal("directory identity unavailable"));
        }
        Self::from_metadata(&metadata)
    }

    fn from_metadata(metadata: &std::fs::Metadata) -> io::Result<Self> {
        if metadata.ino() == 0 {
            return Err(invalid_journal("file identity unavailable"));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalScope {
    pub(crate) root: DirectoryIdentity,
    pub(crate) locks: DirectoryIdentity,
    pub(crate) guard: DirectoryIdentity,
    pub(crate) receipts: DirectoryIdentity,
    pub(crate) machine: DirectoryIdentity,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgeStamp {
    pub(crate) binding: PurgeBinding,
    pub(crate) state_root: DirectoryIdentity,
    pub(crate) directory: DirectoryIdentity,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PurgePhase {
    Prepared,
    Completed,
}

#[cfg(any(target_os = "macos", test))]
impl PurgePhase {
    pub(crate) fn file_name(self, generation: &str) -> io::Result<CString> {
        if !canonical_hex(generation, 1, 64) {
            return Err(invalid_journal("generation is not canonical lowercase hex"));
        }
        let phase = match self {
            Self::Prepared => "prepared",
            Self::Completed => "completed",
        };
        CString::new(format!("purge.{generation}.{phase}.json")).map_err(io::Error::other)
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalRecord {
    pub(crate) schema: u8,
    pub(crate) phase: PurgePhase,
    pub(crate) context: JournalScope,
    pub(crate) stamp: PurgeStamp,
}

#[cfg(any(target_os = "macos", test))]
pub(super) struct OpenCheckpoint {
    pub(crate) file: File,
    pub(crate) record: JournalRecord,
}

#[cfg(any(target_os = "macos", test))]
pub(super) struct HistoryScope {
    // The held lifecycle lock file is re-verified on the macOS purge paths;
    // Linux consumes the scope without reading it back.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) held_lock: File,
    pub(crate) name: CString,
    pub(crate) state_root: File,
    pub(crate) receipts: File,
    #[cfg(target_os = "macos")]
    pub(crate) locks: File,
    pub(crate) scope: File,
    pub(crate) context: JournalScope,
}

/// A held kernel lock for an existing macOS lifecycle slot. Private
/// fields prevent creating this authority from an arbitrary descriptor.
#[cfg(target_os = "macos")]
pub(super) struct ExistingExclusiveLifecycleGuard {
    machine: CString,
    lock_name: CString,
    root: File,
    locks: File,
    guard: File,
}

#[cfg(target_os = "macos")]
impl ExistingExclusiveLifecycleGuard {
    pub(crate) fn acquire(state_root: &Path, name: &str) -> io::Result<Self> {
        crate::validate_name(&name.to_ascii_lowercase()).map_err(invalid_journal)?;
        let machine = CString::new(name).map_err(io::Error::other)?;
        let lock_name = CString::new(format!("{name}.lifecycle")).map_err(io::Error::other)?;
        let root = open_state_root(state_root)?;
        let root_id = private_directory(&root)?;
        let locks = open_directory_at(&root, c"locks")?;
        let locks_id = owned_lock_directory(&locks)?;
        let guard = open_at(&locks, &lock_name, libc::O_RDWR, 0)?;
        let guard_id = private_file(&guard)?;
        if locks_id.device != root_id.device || guard_id.device != root_id.device {
            return Err(invalid_journal(
                "lifecycle lock is not on the state filesystem",
            ));
        }
        // Exactly one flock, and never O_CREAT for the modern path.
        if unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let held = Self {
            machine,
            lock_name,
            root,
            locks,
            guard,
        };
        held.verify_named(state_root)?;
        Ok(held)
    }

    /// Read-only admission of the exact named managed guest slot while the
    /// existing lifecycle lock remains held. No reservation or purge may be
    /// pending, including a symlink or unreadable marker.
    pub(crate) fn open_guest_slot(&self, state_root: &Path, name: &str) -> io::Result<File> {
        if self.machine.to_bytes() != name.as_bytes() {
            return Err(invalid_journal(
                "lifecycle lock does not bind the requested guest",
            ));
        }
        let (root, _, _) = self.verify_named(state_root)?;
        require_no_pending_in_locks(&self.locks, name)?;
        let reservations = open_directory_at(&self.root, c"reservations")?;
        let reservations_id = owned_lock_directory(&reservations)?;
        if reservations_id.device != root.device {
            return Err(invalid_journal(
                "reservation directory crosses state filesystem",
            ));
        }
        let leaf = CString::new(format!("{name}.json")).map_err(io::Error::other)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fixed held directory, NUL-terminated leaf and writable stat.
        if unsafe {
            libc::fstatat(
                reservations.as_raw_fd(),
                leaf.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Err(invalid_journal("guest reservation handoff is incomplete"));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
        let named_reservations = open_directory_at(&self.root, c"reservations")?;
        if owned_lock_directory(&named_reservations)? != reservations_id {
            return Err(invalid_journal("reservation directory changed"));
        }
        let slot = open_directory_at(&self.root, &self.machine)?;
        if owned_lock_directory(&slot)?.device != root.device {
            return Err(invalid_journal("guest directory crosses state filesystem"));
        }
        self.verify_named(state_root)?;
        Ok(slot)
    }

    fn verify_named(
        &self,
        state_root: &Path,
    ) -> io::Result<(DirectoryIdentity, DirectoryIdentity, DirectoryIdentity)> {
        let root_id = private_directory(&self.root)?;
        let locks_id = owned_lock_directory(&self.locks)?;
        let guard_id = private_file(&self.guard)?;
        let current_root = open_state_root(state_root)?;
        let current_locks = open_directory_at(&current_root, c"locks")?;
        let current_guard = open_at(&current_locks, &self.lock_name, libc::O_RDONLY, 0)?;
        if private_directory(&current_root)? != root_id
            || owned_lock_directory(&current_locks)? != locks_id
            || private_file(&current_guard)? != guard_id
            || locks_id.device != root_id.device
            || guard_id.device != root_id.device
        {
            return Err(invalid_journal("named lifecycle lock or namespace changed"));
        }
        Ok((root_id, locks_id, guard_id))
    }
}

/// A read-only view anchored to a typed, still-held existing lifecycle lock.
#[cfg(target_os = "macos")]
pub(super) struct BorrowedHistoryScope<'guard> {
    guard: &'guard ExistingExclusiveLifecycleGuard,
    _receipts: File,
    _scope: File,
    context: JournalScope,
}

#[cfg(target_os = "macos")]
impl BorrowedHistoryScope<'_> {
    pub(crate) fn matches_directories(
        &self,
        root: DirectoryIdentity,
        receipts: DirectoryIdentity,
        scope: DirectoryIdentity,
    ) -> bool {
        self.context.root == root
            && self.context.receipts == receipts
            && self.context.machine == scope
    }

    // Only the existing verifier uses this borrowed descriptor for the
    // named-lock recheck. Constructing this view itself requires the typed
    // kernel-backed authority, not a caller-supplied File.
    pub(crate) const fn lock_file(&self) -> &File {
        &self.guard.guard
    }
}

#[cfg(target_os = "macos")]
fn open_state_root(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(any(target_os = "macos", test))]
impl HistoryScope {
    #[cfg(target_os = "macos")]
    pub(crate) fn borrow_live_guard<'guard>(
        state_root: &Path,
        expected_name: &str,
        guard: &'guard ExistingExclusiveLifecycleGuard,
    ) -> io::Result<BorrowedHistoryScope<'guard>> {
        if guard.machine.to_bytes() != expected_name.as_bytes() {
            return Err(invalid_journal(
                "lifecycle lock does not bind the requested slot",
            ));
        }
        let (root, locks, lock) = guard.verify_named(state_root)?;
        let receipts = open_directory_at(&guard.root, c"receipts")?;
        let scope = open_directory_at(&receipts, &guard.machine)?;
        let context = JournalScope {
            root,
            locks,
            guard: lock,
            receipts: private_directory(&receipts)?,
            machine: private_directory(&scope)?,
        };
        if context.receipts.device != root.device || context.machine.device != root.device {
            return Err(invalid_journal(
                "receipt scope is not on the state filesystem",
            ));
        }
        Ok(BorrowedHistoryScope {
            guard,
            _receipts: receipts,
            _scope: scope,
            context,
        })
    }

    /// Open the existing permanent lock only. The reader takes a shared lock
    /// and never creates a lock inode, receipt namespace or journal.
    pub(crate) fn open(state_root: &Path, name: &str, mode: libc::c_int) -> io::Result<Self> {
        let lower_name = name.to_ascii_lowercase();
        crate::validate_name(&lower_name).map_err(invalid_journal)?;
        let machine = CString::new(name).map_err(io::Error::other)?;
        let lock_name = CString::new(format!("{name}.lifecycle")).map_err(io::Error::other)?;
        let state_root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(state_root)?;
        let root_id = private_directory(&state_root)?;
        let locks = open_directory_at(&state_root, c"locks")?;
        let locks_id = owned_lock_directory(&locks)?;
        if locks_id.device != root_id.device {
            return Err(invalid_journal(
                "lock directory is not on the state filesystem",
            ));
        }
        let guard = open_at(&locks, &lock_name, libc::O_RDONLY, 0)?;
        let guard_id = private_file(&guard)?;
        if guard_id.device != root_id.device {
            return Err(invalid_journal("lock file is not on the state filesystem"));
        }
        if unsafe { libc::flock(guard.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let receipts = open_directory_at(&state_root, c"receipts")?;
        let receipts_id = private_directory(&receipts)?;
        if receipts_id.device != root_id.device {
            return Err(invalid_journal("receipts are not on the state filesystem"));
        }
        let scope = open_directory_at(&receipts, &machine)?;
        let context = JournalScope {
            root: root_id,
            locks: locks_id,
            guard: guard_id,
            receipts: receipts_id,
            machine: private_directory(&scope)?,
        };
        if context.machine.device != context.root.device {
            return Err(invalid_journal(
                "purge scope is not on the state filesystem",
            ));
        }
        Ok(Self {
            held_lock: guard,
            name: machine,
            state_root,
            receipts,
            #[cfg(target_os = "macos")]
            locks,
            scope,
            context,
        })
    }

    pub(crate) fn read_checkpoint(
        &self,
        phase: PurgePhase,
        name: &str,
        generation: &str,
    ) -> io::Result<Option<OpenCheckpoint>> {
        let path = phase.file_name(generation)?;
        let mut file = match open_at(&self.scope, &path, libc::O_RDONLY, 0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let identity = private_file(&file)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(invalid_journal("purge checkpoint is too large"));
        }
        let record: JournalRecord = serde_json::from_slice(&bytes).map_err(invalid_journal)?;
        if record.schema != SCHEMA
            || record.phase != phase
            || record.context != self.context
            || identity.device != self.context.root.device
            || record.stamp.state_root != self.context.root
            || record.stamp.directory.inode == 0
            || record.stamp.directory.device != self.context.root.device
            || record.stamp.directory == self.context.root
        {
            return Err(invalid_journal("purge checkpoint schema or scope mismatch"));
        }
        record.stamp.binding.validate(name, generation)?;
        Ok(Some(OpenCheckpoint { file, record }))
    }

    pub(crate) fn require_no_singleton(&self) -> io::Result<()> {
        for leaf in [c"purge.prepared.json", c"purge.completed.json"] {
            match open_at(&self.scope, leaf, libc::O_RDONLY, 0) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(invalid_journal("unversioned purge history is retained")),
            }
        }
        Ok(())
    }
}

/// A descriptive snapshot, not evidence that the slot can be reused or that
/// either record has survived a crash. False/Err are deliberately equivalent
/// for the already-refused caller.
#[cfg(any(target_os = "macos", test))]
pub(super) fn has_retained_retirement(
    state_root: &Path,
    name: &str,
    generation: &str,
) -> io::Result<bool> {
    let scope = HistoryScope::open(state_root, name, libc::LOCK_SH)?;
    scope.require_no_singleton()?;
    let prepared = scope.read_checkpoint(PurgePhase::Prepared, name, generation)?;
    let completed = scope.read_checkpoint(PurgePhase::Completed, name, generation)?;
    match (prepared, completed) {
        (None, None) => Ok(false),
        (Some(_), None) => Ok(true),
        (Some(prepared), Some(completed)) if prepared.record.stamp == completed.record.stamp => {
            Ok(true)
        }
        _ => Err(invalid_journal("completion without the exact preparation")),
    }
}

/// Read-only preflight before spawn or purge effects. Callers must
/// recheck the final marker under the lifecycle lock before committing.
/// This snapshot is not authority to launch or clean up.
#[cfg(any(not(target_os = "linux"), test))]
pub(super) fn require_no_pending_purge(
    state_root: &Path,
    name: &str,
    allow_missing_locks: bool,
) -> io::Result<()> {
    crate::validate_name(&name.to_ascii_lowercase()).map_err(invalid_journal)?;
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(state_root)?;
    let root_identity = private_directory(&root)?;
    let locks = match open_directory_at(&root, c"locks") {
        Ok(locks) => locks,
        // Cold create and legacy purge can predate the lock namespace.
        // Both must recheck after their existing lock setup.
        Err(error) if allow_missing_locks && error.kind() == io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if owned_lock_directory(&locks)?.device != root_identity.device {
        return Err(invalid_journal(
            "purge marker namespace is not on the state filesystem",
        ));
    }
    require_no_pending_in_locks(&locks, name)
}

/// Inspect the exact leaf using the caller's verified locks-directory
/// descriptor. No second lock is acquired and the marker is never opened.
pub(super) fn require_no_pending_in_locks(locks: &File, name: &str) -> io::Result<()> {
    crate::validate_name(&name.to_ascii_lowercase()).map_err(invalid_journal)?;
    let marker = CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        libc::fstatat(
            locks.as_raw_fd(),
            marker.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Err(invalid_journal(
            "pending_purge: lifecycle marker is retained",
        ));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod pending_tests;

pub(super) fn private_directory(file: &File) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(invalid_journal("purge directory must be private and owned"));
    }
    DirectoryIdentity::from_metadata(&metadata)
}

// Legacy lock-directory creation uses create_dir_all and may produce 0755
// under an otherwise private, held state root. It must still be owned and
// only its owner may mutate the namespace.
pub(super) fn owned_lock_directory(file: &File) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid_journal(
            "lifecycle lock directory is not owner-controlled",
        ));
    }
    DirectoryIdentity::from_metadata(&metadata)
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn private_file(file: &File) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(invalid_journal(
            "purge file must be private, owned and single-link",
        ));
    }
    DirectoryIdentity::from_metadata(&metadata)
}

pub(super) fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
}

pub(super) fn open_at(
    parent: &File,
    component: &CStr,
    flags: libc::c_int,
    mode: libc::c_int,
) -> io::Result<File> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn invalid_journal(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}
