//! Completion of a held purge preparation, including retained leaf identity.
use super::{
    DirectoryIdentity, JournalRecord, NEXT_STAGE, PendingFence, PreparedPurge, PurgePhase, SCHEMA,
    VzCustody, bounded_json, invalid_journal, new_file, open_at, open_directory_at, verify_named,
    verify_namespace_paths,
};
use crate::purge_guard::ExpectedPurgeSlot;
use crate::{purge_guard, purge_history};
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::Ordering;

const DISK: &CStr = c"disk.json";
const OVERLAY: &CStr = c"overlay.img";
const REGISTRY: &CStr = c"instance.conf";

struct Leaf {
    name: &'static CStr,
    file: File,
    identity: DirectoryIdentity,
    size: u64,
    modified: (i64, i64),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LeafSnapshot {
    name: String,
    identity: DirectoryIdentity,
    size: u64,
    modified: (i64, i64),
}

impl Leaf {
    fn snapshot(&self) -> LeafSnapshot {
        LeafSnapshot {
            name: self.name.to_string_lossy().into_owned(),
            identity: self.identity,
            size: self.size,
            modified: self.modified,
        }
    }
    fn open(slot: &File, name: &'static CStr, device: u64) -> io::Result<Self> {
        let file = open_at(slot, name, libc::O_RDONLY, 0)?;
        let identity = leaf_id(&file)?;
        let metadata = file.metadata()?;
        if identity.device != device || metadata.size() == 0 {
            return Err(invalid_journal(
                "purge leaf is not a nonempty private file on the slot filesystem",
            ));
        }
        Ok(Self {
            name,
            file,
            identity,
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
        })
    }

    fn verify(&self, slot: &File) -> io::Result<()> {
        let named = open_at(slot, self.name, libc::O_RDONLY, 0)?;
        let metadata = named.metadata()?;
        if leaf_id(&self.file)? != self.identity
            || leaf_id(&named)? != self.identity
            || metadata.size() != self.size
            || (metadata.mtime(), metadata.mtime_nsec()) != self.modified
        {
            return Err(invalid_journal("purge leaf changed"));
        }
        Ok(())
    }
}

fn leaf_id(file: &File) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.ino() == 0
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(invalid_journal(
            "purge leaf is not owned, single-link and owner-writable only",
        ));
    }
    Ok(DirectoryIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

pub(super) struct OwnedLeaves(Vec<Leaf>);

impl OwnedLeaves {
    pub(super) fn snapshots(&self) -> Vec<LeafSnapshot> {
        self.0.iter().map(Leaf::snapshot).collect()
    }

    fn expected_names(
        device: u64,
        planned: &[LeafSnapshot],
    ) -> io::Result<&'static [&'static CStr]> {
        let expected = if planned.len() == 3 {
            &[REGISTRY, OVERLAY, DISK][..]
        } else {
            &[OVERLAY, DISK][..]
        };
        if planned.len() != expected.len()
            || !planned.iter().zip(expected).all(|(leaf, name)| {
                leaf.name.as_bytes() == name.to_bytes()
                    && leaf.identity.device == device
                    && leaf.identity.inode != 0
                    && leaf.size > 0
            })
            || planned.iter().enumerate().any(|(index, leaf)| {
                planned[..index]
                    .iter()
                    .any(|prior| prior.identity == leaf.identity)
            })
        {
            return Err(invalid_journal("invalid retained purge inventory"));
        }
        Ok(expected)
    }

    pub(super) fn validate_plan(device: u64, planned: &[LeafSnapshot]) -> io::Result<()> {
        Self::expected_names(device, planned).map(|_| ())
    }

    pub(super) fn reopen_remaining(
        slot: &File,
        device: u64,
        planned: &[LeafSnapshot],
    ) -> io::Result<Self> {
        let names = read_names(slot)?;
        let expected = Self::expected_names(device, planned)?;
        if names.len() > planned.len() {
            return Err(invalid_journal("retained purge inventory changed"));
        }
        let remaining = &planned[planned.len() - names.len()..];
        let expected_remaining = &expected[expected.len() - names.len()..];
        let mut files = Vec::new();
        for (snapshot, name) in remaining.iter().zip(expected_remaining) {
            if !names.contains(name) {
                return Err(invalid_journal("retained purge inventory changed"));
            }
            let leaf = Leaf::open(slot, name, device)?;
            if leaf.snapshot() != *snapshot {
                return Err(invalid_journal("retained purge leaf identity changed"));
            }
            files.push(leaf);
        }
        Ok(Self(files))
    }

    pub(super) const fn empty() -> Self {
        Self(Vec::new())
    }

    pub(super) const fn len(&self) -> usize {
        self.0.len()
    }
    // Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    pub(super) fn inspect(slot: &File, device: u64) -> io::Result<Self> {
        let names = read_names(slot)?;
        if !names.contains(&OVERLAY) || !names.contains(&DISK) {
            return Err(invalid_journal(
                "purge requires an owned overlay and disk record",
            ));
        }
        let mut files = Vec::new();
        // Keep disk last; any optional registry file precedes it.
        for name in [REGISTRY, OVERLAY, DISK] {
            if names.contains(&name) {
                let leaf = Leaf::open(slot, name, device)?;
                if files
                    .iter()
                    .any(|existing: &Leaf| existing.identity == leaf.identity)
                {
                    return Err(invalid_journal("purge leaves alias one another"));
                }
                files.push(leaf);
            }
        }
        Ok(Self(files))
    }
}

pub(super) fn dirent_name_extent(name_len: usize, record_len: usize) -> io::Result<usize> {
    const NAME_OFFSET: usize = std::mem::offset_of!(libc::dirent, d_name);
    // Includes room for the single terminator in Darwin's 1024-byte field.
    if !(1..=1023).contains(&name_len) || record_len < NAME_OFFSET + name_len + 1 {
        return Err(invalid_journal(
            "invalid packed Darwin directory record length",
        ));
    }
    Ok(name_len + 1)
}

fn read_names(slot: &File) -> io::Result<Vec<&'static CStr>> {
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let fd = open_directory_at(slot, c".")?.into_raw_fd();
    let raw = unsafe { libc::fdopendir(fd) };
    if raw.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let stream = Stream(raw);
    let mut names = Vec::new();
    loop {
        unsafe { *libc::__error() = 0 };
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let code = unsafe { *libc::__error() };
            return if code == 0 {
                Ok(names)
            } else {
                Err(io::Error::from_raw_os_error(code))
            };
        }
        // Darwin packs variable-sized dirents in its stream buffer. Do not
        // form a reference to the nominal full d_name array or full dirent.
        let name = unsafe {
            let name_len = std::ptr::addr_of!((*entry).d_namlen).read_unaligned();
            let record_len = std::ptr::addr_of!((*entry).d_reclen).read_unaligned();
            let extent = dirent_name_extent(usize::from(name_len), usize::from(record_len))?;
            let name = std::ptr::addr_of!((*entry).d_name).cast::<u8>();
            std::slice::from_raw_parts(name, extent)
        };
        let name = CStr::from_bytes_with_nul(name).map_err(invalid_journal)?;
        let allowed = match name.to_bytes() {
            b"." | b".." => continue,
            b"overlay.img" => OVERLAY,
            b"disk.json" => DISK,
            b"instance.conf" => REGISTRY,
            _ => return Err(invalid_journal("purge found an unfamiliar slot entry")),
        };
        if names.contains(&allowed) {
            return Err(invalid_journal("purge found a duplicate slot entry"));
        }
        names.push(allowed);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CompletionSync {
    SlotBeforeDisk,
    SlotAfterDisk,
    RemovedParent,
    CompletedPayload,
    ReceiptScope,
    ReceiptNamespace,
    StateRoot,
}

impl PreparedPurge<'_> {
    pub(super) fn complete_bound(self, state_dir: &Path, custody: VzCustody<'_>) -> io::Result<()> {
        self.complete_with_custody(state_dir, custody, |file, _| file.sync_all())
    }

    #[cfg(test)]
    pub(super) fn complete(self, state_dir: &Path) -> io::Result<()> {
        self.complete_bound(state_dir, VzCustody::SyntheticFixture)
    }

    #[cfg(test)]
    pub(super) fn complete_with(
        self,
        state_dir: &Path,
        sync: impl FnMut(&File, CompletionSync) -> io::Result<()>,
    ) -> io::Result<()> {
        self.complete_with_custody(state_dir, VzCustody::SyntheticFixture, sync)
    }

    // Structural debt (r11-s3 inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    // Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    pub(super) fn complete_with_custody(
        self,
        state_dir: &Path,
        custody: VzCustody<'_>,
        mut sync: impl FnMut(&File, CompletionSync) -> io::Result<()>,
    ) -> io::Result<()> {
        let scope = &self.journal.0;
        let name = scope.name.to_str().map_err(io::Error::other)?;
        let pending_name =
            CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
        let prepared_name = PurgePhase::Prepared.file_name(&self.stamp.binding.generation)?;
        let completed_name = PurgePhase::Completed.file_name(&self.stamp.binding.generation)?;
        let pending_bytes = bounded_json(&PendingFence {
            schema: 2,
            kind: "pending_purge".into(),
            context: scope.context,
            stamp: self.stamp.clone(),
            before: self.before.clone(),
            leaves: self.leaf_snapshots.clone(),
            flushed: self.flushed,
        })?;
        let prepared_bytes = bounded_json(&JournalRecord {
            schema: SCHEMA,
            phase: PurgePhase::Prepared,
            context: scope.context,
            stamp: self.stamp.clone(),
        })?;
        let completed_bytes = bounded_json(&JournalRecord {
            schema: SCHEMA,
            phase: PurgePhase::Completed,
            context: scope.context,
            stamp: self.stamp.clone(),
        })?;
        let current = |absent| {
            custody.recheck(scope, &self.stamp.binding, self.stamp.directory)?;
            verify_namespace_paths(state_dir, scope)?;
            verify_named(
                &scope.scope,
                &prepared_name,
                &self.prepared,
                &prepared_bytes,
            )?;
            purge_guard::recheck_owned_purge_stop(
                state_dir,
                &self.stamp.binding,
                &self.before,
                &scope.held_lock,
                absent,
                self.flushed,
                |locks| verify_named(locks, &pending_name, &self.pending, &pending_bytes),
            )
        };
        if scope
            .read_checkpoint(PurgePhase::Completed, name, &self.stamp.binding.generation)?
            .is_some()
        {
            return Err(invalid_journal("prior Completed checkpoint exists"));
        }
        if let Some(slot) = &self.slot {
            let named_slot = || {
                let named = open_directory_at(&scope.state_root, &scope.name)?;
                if purge_history::private_directory(&named)? != self.stamp.directory
                    || purge_history::private_directory(slot)? != self.stamp.directory
                {
                    return Err(invalid_journal("purge slot identity changed"));
                }
                Ok(())
            };
            let files = &self.owned_leaves.0;
            for (index, leaf) in files.iter().enumerate() {
                current(ExpectedPurgeSlot::Present)?;
                named_slot()?;
                let names = read_names(slot)?;
                let remaining = &files[index..];
                if names.len() != remaining.len()
                    || !remaining.iter().all(|file| names.contains(&file.name))
                {
                    return Err(invalid_journal("purge slot inventory changed"));
                }
                for file in remaining {
                    file.verify(slot)?;
                }
                if leaf.name == DISK {
                    sync(slot, CompletionSync::SlotBeforeDisk)?;
                    current(ExpectedPurgeSlot::Present)?;
                    named_slot()?;
                    if read_names(slot)? != [DISK] {
                        return Err(invalid_journal(
                            "purge slot is not ready to remove disk record",
                        ));
                    }
                    leaf.verify(slot)?;
                }
                custody.recheck(scope, &self.stamp.binding, self.stamp.directory)?;
                if unsafe { libc::unlinkat(slot.as_raw_fd(), leaf.name.as_ptr(), 0) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            sync(slot, CompletionSync::SlotAfterDisk)?;
            current(ExpectedPurgeSlot::Empty)?;
            named_slot()?;
            if !read_names(slot)?.is_empty() {
                return Err(invalid_journal("purge slot is not empty"));
            }
            custody.recheck(scope, &self.stamp.binding, self.stamp.directory)?;
            if unsafe {
                libc::unlinkat(
                    scope.state_root.as_raw_fd(),
                    scope.name.as_ptr(),
                    libc::AT_REMOVEDIR,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        sync(&scope.state_root, CompletionSync::RemovedParent)?;
        current(ExpectedPurgeSlot::Absent)?;

        let stage_name = CString::new(format!(
            ".purge-stage-{}-{}",
            std::process::id(),
            NEXT_STAGE.fetch_add(1, Ordering::Relaxed),
        ))
        .map_err(io::Error::other)?;
        let mut completed = new_file(&scope.scope, &stage_name)?;
        completed.write_all(&completed_bytes)?;
        sync(&completed, CompletionSync::CompletedPayload)?;
        current(ExpectedPurgeSlot::Absent)?;
        verify_named(&scope.scope, &stage_name, &completed, &completed_bytes)?;
        let parent = scope.scope.as_raw_fd();
        if unsafe {
            libc::renameatx_np(
                parent,
                stage_name.as_ptr(),
                parent,
                completed_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        verify_named(&scope.scope, &completed_name, &completed, &completed_bytes)?;
        sync(&scope.scope, CompletionSync::ReceiptScope)?;
        sync(&scope.receipts, CompletionSync::ReceiptNamespace)?;
        sync(&scope.state_root, CompletionSync::StateRoot)?;
        current(ExpectedPurgeSlot::Absent)?;
        verify_named(&scope.scope, &completed_name, &completed, &completed_bytes)
    }
}
