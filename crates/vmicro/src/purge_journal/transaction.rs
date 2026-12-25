//! Transactional preparation and cleanup under the existing lifecycle lock.

use super::{
    DirectoryIdentity, HistoryScope, JournalRecord, LockedPurgeJournal, NEXT_STAGE, PurgeBinding,
    PurgePhase, PurgeStamp, SCHEMA, invalid_journal, open_at, open_directory_at,
};
use crate::{purge_guard, purge_history};
use std::ffi::CString;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;

const MAX_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StageSync {
    PendingPayload,
    Locks,
    PendingRoot,
    PreparedPayload,
    ReceiptScope,
    ReceiptNamespace,
    PreparedRoot,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingFence {
    schema: u8,
    kind: String,
    context: purge_history::JournalScope,
    stamp: PurgeStamp,
    before: purge_guard::PurgeStopSnapshot,
    leaves: Vec<cleanup::LeafSnapshot>,
    flushed: bool,
}

struct PreparedPurge<'guard> {
    journal: &'guard LockedPurgeJournal,
    slot: Option<File>,
    pending: File,
    prepared: File,
    before: purge_guard::PurgeStopSnapshot,
    owned_leaves: cleanup::OwnedLeaves,
    stamp: PurgeStamp,
    leaf_snapshots: Vec<cleanup::LeafSnapshot>,
    flushed: bool,
}

impl LockedPurgeJournal {
    #[cfg(test)]
    fn prepare_transaction<'guard>(
        &'guard self,
        state_dir: &Path,
        binding: &PurgeBinding,
        before: &'guard purge_guard::PurgeStopSnapshot,
    ) -> io::Result<PreparedPurge<'guard>> {
        self.prepare_transaction_with(state_dir, binding, before, |file, _| file.sync_all())
    }

    #[cfg(test)]
    fn prepare_transaction_with<'guard>(
        &'guard self,
        state_dir: &Path,
        binding: &PurgeBinding,
        before: &'guard purge_guard::PurgeStopSnapshot,
        sync: impl FnMut(&File, StageSync) -> io::Result<()>,
    ) -> io::Result<PreparedPurge<'guard>> {
        self.prepare_transaction_with_flush(state_dir, binding, before, true, sync)
    }

    // Structural debt (r11-s3 inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
    #[allow(clippy::too_many_arguments)]
    // Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    fn prepare_transaction_with_flush<'guard>(
        &'guard self,
        state_dir: &Path,
        binding: &PurgeBinding,
        before: &purge_guard::PurgeStopSnapshot,
        flushed: bool,
        mut sync: impl FnMut(&File, StageSync) -> io::Result<()>,
    ) -> io::Result<PreparedPurge<'guard>> {
        let scope = &self.0;
        let name = scope.name.to_str().map_err(io::Error::other)?;
        binding.validate(name, &binding.generation)?;
        let slot_id = purge_guard::verified_scoped_slot(
            state_dir,
            binding,
            before,
            &scope.held_lock,
            flushed,
        )?;
        let slot = open_directory_at(&scope.state_root, &scope.name)?;
        let context = scope.context;
        if purge_history::private_directory(&slot)? != slot_id
            || slot_id.device != context.root.device
            || [
                context.root,
                context.receipts,
                context.machine,
                context.locks,
                context.guard,
            ]
            .contains(&slot_id)
        {
            return Err(invalid_journal(
                "purge slot identity is not exact and distinct",
            ));
        }
        verify_namespace_paths(state_dir, scope)?;
        let owned_leaves = cleanup::OwnedLeaves::inspect(&slot, slot_id.device)?;
        let leaf_snapshots = owned_leaves.snapshots();
        scope.require_no_singleton()?;
        for phase in [PurgePhase::Prepared, PurgePhase::Completed] {
            if scope
                .read_checkpoint(phase, name, &binding.generation)?
                .is_some()
            {
                return Err(invalid_journal(
                    "prior purge checkpoint already exists; preserve evidence",
                ));
            }
        }

        let stamp = PurgeStamp {
            binding: binding.clone(),
            state_root: context.root,
            directory: slot_id,
        };
        let pending_bytes = bounded_json(&PendingFence {
            schema: 2,
            kind: "pending_purge".into(),
            context,
            stamp: stamp.clone(),
            before: before.clone(),
            leaves: leaf_snapshots.clone(),
            flushed,
        })?;
        let prepared_bytes = bounded_json(&JournalRecord {
            schema: SCHEMA,
            phase: PurgePhase::Prepared,
            context,
            stamp: stamp.clone(),
        })?;
        let pending_name =
            CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
        let prepared_name = PurgePhase::Prepared.file_name(&binding.generation)?;

        // Publish the blocking name first. After O_EXCL success the name is
        // never removed, even if a later write or sync fails.
        let mut pending = new_file(&scope.locks, &pending_name)?;
        pending.write_all(&pending_bytes)?;
        sync(&pending, StageSync::PendingPayload)?;
        verify_named(&scope.locks, &pending_name, &pending, &pending_bytes)?;
        sync(&scope.locks, StageSync::Locks)?;
        sync(&scope.state_root, StageSync::PendingRoot)?;

        let prepared = publish_prepared(scope, &prepared_name, &prepared_bytes, &mut sync)?;
        verify_named(&scope.locks, &pending_name, &pending, &pending_bytes)?;
        verify_named(&scope.scope, &prepared_name, &prepared, &prepared_bytes)?;

        verify_namespace_paths(state_dir, scope)?;
        if purge_history::private_directory(&open_directory_at(&scope.state_root, &scope.name)?)?
            != slot_id
        {
            return Err(invalid_journal(
                "purge slot identity changed during preparation",
            ));
        }

        Ok(PreparedPurge {
            journal: self,
            slot: Some(slot),
            pending,
            prepared,
            before: before.clone(),
            owned_leaves,
            stamp,
            leaf_snapshots,
            flushed,
        })
    }

    fn read_pending(
        &self,
        state_dir: &Path,
        binding: &PurgeBinding,
    ) -> io::Result<(File, PendingFence, Vec<u8>)> {
        let scope = &self.0;
        verify_namespace_paths(state_dir, scope)?;
        scope.require_no_singleton()?;
        let name = scope.name.to_str().map_err(io::Error::other)?;
        binding.validate(name, &binding.generation)?;
        let leaf = CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
        let file = open_at(&scope.locks, &leaf, libc::O_RDONLY, 0)?;
        purge_history::private_file(&file)?;
        let mut bytes = Vec::new();
        (&file)
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid_journal("pending purge record exceeds byte limit"));
        }
        let fence: PendingFence = serde_json::from_slice(&bytes).map_err(invalid_journal)?;
        if fence.schema != 2
            || fence.kind != "pending_purge"
            || fence.context != scope.context
            || &fence.stamp.binding != binding
            || fence.stamp.state_root != scope.context.root
            || !purge_guard::snapshot_matches_stamp(&fence.before, &fence.stamp)
            || bounded_json(&fence)? != bytes
        {
            return Err(invalid_journal("pending purge scope or binding mismatch"));
        }
        cleanup::OwnedLeaves::validate_plan(fence.stamp.directory.device, &fence.leaves)?;
        verify_named(&scope.locks, &leaf, &file, &bytes)?;
        Ok((file, fence, bytes))
    }

    // Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    fn continue_pending(
        &self,
        state_dir: &Path,
        binding: &PurgeBinding,
        flushed: bool,
        custody: VzCustody<'_>,
    ) -> io::Result<()> {
        let scope = &self.0;
        let (pending, fence, pending_bytes) = self.read_pending(state_dir, binding)?;
        custody.recheck(scope, binding, fence.stamp.directory)?;
        if flushed && !fence.flushed {
            return Err(invalid_journal(
                "purge retry cannot change its flush requirement",
            ));
        }
        let name = scope.name.to_str().map_err(io::Error::other)?;
        let pending_name =
            CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
        let prepared_name = PurgePhase::Prepared.file_name(&binding.generation)?;
        let prepared_bytes = bounded_json(&JournalRecord {
            schema: SCHEMA,
            phase: PurgePhase::Prepared,
            context: scope.context,
            stamp: fence.stamp.clone(),
        })?;
        let prepared = scope.read_checkpoint(PurgePhase::Prepared, name, &binding.generation)?;
        let completed = scope.read_checkpoint(PurgePhase::Completed, name, &binding.generation)?;
        if completed.is_some() {
            return self.release_completed(state_dir, binding, custody);
        }
        let slot = match open_directory_at(&scope.state_root, &scope.name) {
            Ok(slot) => {
                if purge_history::private_directory(&slot)? != fence.stamp.directory {
                    return Err(invalid_journal("retained purge slot identity changed"));
                }
                Some(slot)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let owned_leaves = match &slot {
            Some(slot) => cleanup::OwnedLeaves::reopen_remaining(
                slot,
                fence.stamp.directory.device,
                &fence.leaves,
            )?,
            None => cleanup::OwnedLeaves::empty(),
        };
        let expected_slot = if slot.is_none() {
            purge_guard::ExpectedPurgeSlot::Absent
        } else if owned_leaves.len() == 0 {
            purge_guard::ExpectedPurgeSlot::Empty
        } else {
            purge_guard::ExpectedPurgeSlot::Present
        };
        purge_guard::recheck_owned_purge_stop(
            state_dir,
            binding,
            &fence.before,
            &scope.held_lock,
            expected_slot,
            fence.flushed,
            |locks| verify_named(locks, &pending_name, &pending, &pending_bytes),
        )?;
        pending.sync_all()?;
        scope.locks.sync_all()?;
        scope.state_root.sync_all()?;
        let prepared = match prepared {
            Some(prepared) if prepared.record.stamp == fence.stamp => {
                verify_named(
                    &scope.scope,
                    &prepared_name,
                    &prepared.file,
                    &prepared_bytes,
                )?;
                prepared.file.sync_all()?;
                scope.scope.sync_all()?;
                scope.receipts.sync_all()?;
                scope.state_root.sync_all()?;
                prepared.file
            }
            Some(_) => return Err(invalid_journal("prepared purge differs from pending fence")),
            None if owned_leaves.len() == fence.leaves.len() && slot.is_some() => {
                publish_prepared(scope, &prepared_name, &prepared_bytes, &mut |file, _| {
                    file.sync_all()
                })?
            }
            None => {
                return Err(invalid_journal(
                    "purge payload changed before durable preparation",
                ));
            }
        };
        let proof = PreparedPurge {
            journal: self,
            slot,
            pending,
            prepared,
            before: fence.before,
            owned_leaves,
            stamp: fence.stamp,
            leaf_snapshots: fence.leaves,
            flushed: fence.flushed,
        };
        proof.complete_bound(state_dir, custody)?;
        self.release_completed(state_dir, binding, custody)
    }

    fn release_completed(
        &self,
        state_dir: &Path,
        binding: &PurgeBinding,
        custody: VzCustody<'_>,
    ) -> io::Result<()> {
        let scope = &self.0;
        let (pending, fence, pending_bytes) = self.read_pending(state_dir, binding)?;
        let name = scope.name.to_str().map_err(io::Error::other)?;
        let pending_name =
            CString::new(format!("{name}.purge-pending")).map_err(io::Error::other)?;
        for phase in [PurgePhase::Prepared, PurgePhase::Completed] {
            let checkpoint = scope
                .read_checkpoint(phase, name, &binding.generation)?
                .ok_or_else(|| invalid_journal("durable purge checkpoint missing"))?;
            if checkpoint.record.stamp != fence.stamp {
                return Err(invalid_journal("purge completion binding mismatch"));
            }
            checkpoint.file.sync_all()?;
        }
        scope.scope.sync_all()?;
        scope.receipts.sync_all()?;
        scope.state_root.sync_all()?;
        verify_namespace_paths(state_dir, scope)?;
        purge_guard::recheck_owned_purge_stop(
            state_dir,
            binding,
            &fence.before,
            &scope.held_lock,
            purge_guard::ExpectedPurgeSlot::Absent,
            fence.flushed,
            |locks| verify_named(locks, &pending_name, &pending, &pending_bytes),
        )?;
        custody.recheck(scope, binding, fence.stamp.directory)?;
        if unsafe { libc::unlinkat(scope.locks.as_raw_fd(), pending_name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        scope.locks.sync_all()?;
        scope.state_root.sync_all()
    }
}

/// Production has exactly one constructor. Legacy injected interruption tests
/// alone may exercise storage mechanics without fabricating a guest receipt.
#[derive(Clone, Copy)]
enum VzCustody<'a> {
    Confirmed(&'a super::vz_completion::Evidence),
    #[cfg(test)]
    SyntheticFixture,
}

impl VzCustody<'_> {
    fn recheck(
        self,
        scope: &HistoryScope,
        binding: &PurgeBinding,
        slot: DirectoryIdentity,
    ) -> io::Result<()> {
        match self {
            Self::Confirmed(evidence) => evidence.recheck(scope, binding, slot),
            #[cfg(test)]
            Self::SyntheticFixture => Ok(()),
        }
    }
}

#[derive(Clone, Copy)]
enum VzProgress {
    Fresh(DirectoryIdentity),
    Pending(DirectoryIdentity),
    Completed(DirectoryIdentity),
}

impl VzProgress {
    const fn directory(self) -> DirectoryIdentity {
        match self {
            Self::Fresh(id) | Self::Pending(id) | Self::Completed(id) => id,
        }
    }
}

impl LockedPurgeJournal {
    fn vz_progress(&self, state_dir: &Path, binding: &PurgeBinding) -> io::Result<VzProgress> {
        let scope = &self.0;
        verify_namespace_paths(state_dir, scope)?;
        scope.require_no_singleton()?;
        let pending_name =
            CString::new(format!("{}.purge-pending", binding.name)).map_err(invalid_journal)?;
        match open_at(&scope.locks, &pending_name, libc::O_RDONLY, 0) {
            Ok(_) => {
                let (_, fence, _) = self.read_pending(state_dir, binding)?;
                if !fence.flushed {
                    return Err(invalid_journal("old purge fence has no confirmed flush"));
                }
                return Ok(VzProgress::Pending(fence.stamp.directory));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let prepared =
            scope.read_checkpoint(PurgePhase::Prepared, &binding.name, &binding.generation)?;
        let completed =
            scope.read_checkpoint(PurgePhase::Completed, &binding.name, &binding.generation)?;
        match (prepared, completed) {
            (None, None) => {
                let slot = open_directory_at(&scope.state_root, &scope.name)?;
                Ok(VzProgress::Fresh(purge_history::private_directory(&slot)?))
            }
            (Some(prepared), Some(completed))
                if prepared.record.stamp == completed.record.stamp
                    && &completed.record.stamp.binding == binding =>
            {
                Ok(VzProgress::Completed(completed.record.stamp.directory))
            }
            _ => Err(invalid_journal(
                "partial or mismatched VZ purge history without its fence",
            )),
        }
    }

    fn confirm_vz_ctl_absent(
        &self,
        directory: DirectoryIdentity,
        progress: VzProgress,
    ) -> io::Result<()> {
        let scope = &self.0;
        let slot = match open_directory_at(&scope.state_root, &scope.name) {
            Ok(slot) => slot,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && !matches!(progress, VzProgress::Fresh(_)) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if purge_history::private_directory(&slot)? != directory
            || matches!(progress, VzProgress::Completed(_))
        {
            return Err(invalid_journal(
                "managed VZ purge slot identity or absence changed",
            ));
        }
        match open_at(&slot, c"ctl", libc::O_RDONLY, 0) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(invalid_journal(
                "VZ control scope remains; preserve managed slot",
            )),
        }
    }

    fn finish_vz_completion(
        &self,
        state_dir: &Path,
        binding: &PurgeBinding,
        directory: DirectoryIdentity,
        evidence: &super::vz_completion::Evidence,
    ) -> io::Result<String> {
        use super::vz_completion::Completion;
        let scope = &self.0;
        verify_namespace_paths(state_dir, scope)?;
        scope.require_no_singleton()?;
        let prepared = scope
            .read_checkpoint(PurgePhase::Prepared, &binding.name, &binding.generation)?
            .ok_or_else(|| invalid_journal("durable prepared record missing"))?;
        let completed = scope
            .read_checkpoint(PurgePhase::Completed, &binding.name, &binding.generation)?
            .ok_or_else(|| invalid_journal("durable completed record missing"))?;
        let stamp = &completed.record.stamp;
        if prepared.record.stamp != *stamp
            || &stamp.binding != binding
            || stamp.directory != directory
        {
            return Err(invalid_journal(
                "completion does not bind the exact retired VZ slot",
            ));
        }
        purge_guard::verify_completed_slot(state_dir, stamp, &scope.held_lock, true)?;
        let prepared_sha256 = raw_checkpoint_hash(
            scope,
            PurgePhase::Prepared,
            &binding.generation,
            &prepared.file,
        )?;
        let completed_sha256 = raw_checkpoint_hash(
            scope,
            PurgePhase::Completed,
            &binding.generation,
            &completed.file,
        )?;
        sync_released_scope(scope)?;
        verify_namespace_paths(state_dir, scope)?;
        purge_guard::verify_completed_slot(state_dir, stamp, &scope.held_lock, true)?;
        evidence.recheck(scope, binding, directory)?;
        stable_checkpoint_hash(
            scope,
            PurgePhase::Prepared,
            &binding.generation,
            &prepared.file,
            &prepared_sha256,
        )?;
        stable_checkpoint_hash(
            scope,
            PurgePhase::Completed,
            &binding.generation,
            &completed.file,
            &completed_sha256,
        )?;
        serde_json::to_string(&Completion {
            schema: "veltile.dev/vz-purge-completion/v1",
            binding,
            prepared_sha256,
            completed_sha256,
            hashes: evidence.hashes(),
        })
        .map_err(invalid_journal)
    }
}

fn sync_released_scope(scope: &HistoryScope) -> io::Result<()> {
    scope.scope.sync_all()?;
    scope.receipts.sync_all()?;
    scope.locks.sync_all()?;
    scope.state_root.sync_all()
}

fn stable_checkpoint_hash(
    scope: &HistoryScope,
    phase: PurgePhase,
    generation: &str,
    file: &File,
    expected: &str,
) -> io::Result<()> {
    if raw_checkpoint_hash(scope, phase, generation, file)? != expected {
        return Err(invalid_journal(
            "purge checkpoint bytes changed before completion",
        ));
    }
    Ok(())
}

fn raw_checkpoint_hash(
    scope: &HistoryScope,
    phase: PurgePhase,
    generation: &str,
    file: &File,
) -> io::Result<String> {
    use std::io::{Seek, SeekFrom};
    (&*file).seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err(invalid_journal("purge checkpoint size is unconfirmed"));
    }
    file.sync_all()?;
    verify_named(&scope.scope, &phase.file_name(generation)?, file, &bytes)?;
    Ok(crate::sha256_hex(&bytes))
}

/// Read-only first half of managed Resume admission. The Swift helper
/// independently repeats the exact linked proof under its lifecycle lock
/// before it can reserve a new attempt. The returned predecessor is pinned
/// in the internal spawn spec; a newer pointer cannot be silently adopted.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn managed_vz_resume_preflight(
    state_dir: &Path,
    next: &PurgeBinding,
) -> io::Result<String> {
    next.validate(&next.name, &next.generation)?;
    let journal = LockedPurgeJournal::lock(state_dir, &next.name)?;
    let scope = &journal.0;
    verify_namespace_paths(state_dir, scope)?;
    let (prior, pointer, bytes) = managed_resume_predecessor(scope, next)?;
    require_fresh_vz_resume_attempt(scope, next)?;
    let target = purge_guard::PurgeTarget {
        name: &prior.name,
        generation: &prior.generation,
        attempt: Some(&prior.attempt_id),
        owner: Some(&prior.owner_run_id),
        disk_id: Some(&prior.disk_id),
        flushed: true,
    };
    let before = purge_guard::snapshot_purge_stop(state_dir, &target)?;
    let directory =
        purge_guard::verified_scoped_slot(state_dir, &prior, &before, &scope.held_lock, true)?;
    journal.confirm_vz_ctl_absent(directory, VzProgress::Fresh(directory))?;
    let slot = open_directory_at(&scope.state_root, &scope.name)?;
    if purge_history::private_directory(&slot)? != directory {
        return Err(invalid_journal("managed VZ Resume slot changed"));
    }
    let overlay = open_at(&slot, c"overlay.img", libc::O_RDONLY, 0)?;
    let overlay_id = managed_resume_overlay_identity(&overlay, directory.device)?;
    let evidence = super::vz_completion::Evidence::open(scope, &prior, directory)?;
    evidence.recheck(scope, &prior, directory)?;
    verify_namespace_paths(state_dir, scope)?;
    verify_named(&scope.scope, c"resume.json", &pointer, &bytes)?;
    if purge_guard::verified_scoped_slot(state_dir, &prior, &before, &scope.held_lock, true)?
        != directory
    {
        return Err(invalid_journal("managed VZ Resume slot changed"));
    }
    journal.confirm_vz_ctl_absent(directory, VzProgress::Fresh(directory))?;
    let named_slot = open_directory_at(&scope.state_root, &scope.name)?;
    let named_overlay = open_at(&named_slot, c"overlay.img", libc::O_RDONLY, 0)?;
    if purge_history::private_directory(&named_slot)? != directory
        || managed_resume_overlay_identity(&overlay, directory.device)? != overlay_id
        || managed_resume_overlay_identity(&named_overlay, directory.device)? != overlay_id
    {
        return Err(invalid_journal("managed VZ Resume overlay changed"));
    }
    require_fresh_vz_resume_attempt(scope, next)?;
    Ok(prior.attempt_id)
}

fn managed_resume_predecessor(
    scope: &HistoryScope,
    next: &PurgeBinding,
) -> io::Result<(PurgeBinding, File, Vec<u8>)> {
    scope.require_no_singleton()?;
    purge_history::require_no_pending_in_locks(&scope.locks, &next.name)?;
    for phase in [PurgePhase::Prepared, PurgePhase::Completed] {
        if scope
            .read_checkpoint(phase, &next.name, &next.generation)?
            .is_some()
        {
            return Err(invalid_journal(
                "managed VZ Resume cannot reuse a purging or retired generation",
            ));
        }
    }
    let pointer = open_at(&scope.scope, c"resume.json", libc::O_RDONLY, 0)?;
    purge_history::private_file(&pointer)?;
    let mut bytes = Vec::new();
    (&pointer).take(4097).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(invalid_journal("managed VZ Resume pointer size is invalid"));
    }
    let reference: crate::ResumeReceiptRef =
        serde_json::from_slice(&bytes).map_err(invalid_journal)?;
    if reference.attempt_id == next.attempt_id {
        return Err(invalid_journal(
            "managed VZ Resume requires a fresh attempt",
        ));
    }
    let prior = PurgeBinding {
        attempt_id: reference.attempt_id,
        ..next.clone()
    };
    prior.validate(&prior.name, &prior.generation)?;
    Ok((prior, pointer, bytes))
}

fn managed_resume_overlay_identity(file: &File, device: u64) -> io::Result<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file.metadata()?;
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.dev() != device
        || meta.ino() == 0
        || meta.nlink() != 1
        || meta.size() == 0
        || meta.mode() & 0o022 != 0
    {
        return Err(invalid_journal(
            "managed VZ Resume overlay is not an owned nonempty regular file",
        ));
    }
    Ok(DirectoryIdentity {
        device,
        inode: meta.ino(),
    })
}

fn require_fresh_vz_resume_attempt(scope: &HistoryScope, next: &PurgeBinding) -> io::Result<()> {
    let absent = |parent: &File, leaf: &str| -> io::Result<()> {
        let leaf = CString::new(leaf).map_err(invalid_journal)?;
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent is held, leaf is NUL-terminated, output is writable.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Err(invalid_journal(
                "managed VZ Resume attempt already has evidence",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
        Ok(())
    };
    let leaf = format!("{}.json", next.attempt_id);
    absent(&scope.scope, &leaf)?;
    // Managed Resume never adopts coexisting generation-only/flat history.
    absent(&scope.receipts, &format!("{}.json", next.name))?;
    for (namespace, suffixes) in [
        (c"terminals", &[".json"][..]),
        (c"vz-stop", &[".intent.json", ".flush.json"][..]),
    ] {
        let namespace = open_directory_at(&scope.state_root, namespace)?;
        absent(&namespace, &format!("{}.json", next.name))?;
        let dir = open_directory_at(&namespace, &scope.name)?;
        for candidate in [&namespace, &dir] {
            if purge_history::private_directory(candidate)?.device != scope.context.root.device {
                return Err(invalid_journal(
                    "managed VZ Resume evidence crossed filesystem",
                ));
            }
        }
        for suffix in suffixes {
            absent(&dir, &format!("{}{suffix}", next.attempt_id))?;
        }
    }
    Ok(())
}

/// The only managed VZ purge command. It never invokes Stop or a provider.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn managed_vz_purge(
    state_dir: &Path,
    binding: &PurgeBinding,
    flushed: bool,
) -> io::Result<String> {
    if !flushed {
        return Err(invalid_journal(
            "managed VZ purge requires --flush-guest and exact confirmed evidence",
        ));
    }
    binding.validate(&binding.name, &binding.generation)?;
    let journal = LockedPurgeJournal::lock(state_dir, &binding.name)?;
    let progress = journal.vz_progress(state_dir, binding)?;
    let directory = progress.directory();
    journal.confirm_vz_ctl_absent(directory, progress)?;
    let evidence = super::vz_completion::Evidence::open(&journal.0, binding, directory)?;
    evidence.recheck(&journal.0, binding, directory)?;
    let custody = VzCustody::Confirmed(&evidence);
    match progress {
        VzProgress::Fresh(_) => {
            let target = purge_guard::PurgeTarget {
                name: &binding.name,
                generation: &binding.generation,
                attempt: Some(&binding.attempt_id),
                owner: Some(&binding.owner_run_id),
                disk_id: Some(&binding.disk_id),
                flushed: true,
            };
            let before = purge_guard::snapshot_purge_stop(state_dir, &target)?;
            journal
                .prepare_transaction_with_flush(state_dir, binding, &before, true, |file, _| {
                    file.sync_all()
                })?
                .complete_bound(state_dir, custody)?;
            journal.release_completed(state_dir, binding, custody)?;
        }
        VzProgress::Pending(_) => journal.continue_pending(state_dir, binding, true, custody)?,
        VzProgress::Completed(_) => {}
    }
    journal.finish_vz_completion(state_dir, binding, directory, &evidence)
}

#[cfg(test)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn execute(
    state_dir: &Path,
    binding: &PurgeBinding,
    before: &purge_guard::PurgeStopSnapshot,
    flushed: bool,
) -> io::Result<()> {
    let journal = LockedPurgeJournal::lock(state_dir, &binding.name)?;
    let custody = VzCustody::SyntheticFixture;
    journal
        .prepare_transaction_with_flush(state_dir, binding, before, flushed, |file, _| {
            file.sync_all()
        })?
        .complete_bound(state_dir, custody)?;
    journal.release_completed(state_dir, binding, custody)
}

// Re-exported by `purge_journal` toward the crate root; `pub(crate)` is the
// narrowest visibility that spans that chain.
#[allow(clippy::redundant_pub_crate)]
#[cfg(test)]
pub(crate) fn retry(state_dir: &Path, binding: &PurgeBinding, flushed: bool) -> io::Result<()> {
    LockedPurgeJournal::lock(state_dir, &binding.name)?.continue_pending(
        state_dir,
        binding,
        flushed,
        VzCustody::SyntheticFixture,
    )
}

// Re-exported by `purge_journal` toward the crate root; `pub(crate)` is the
// narrowest visibility that spans that chain.
#[allow(clippy::redundant_pub_crate)]
#[cfg(test)]
pub(crate) fn acknowledge_completed(
    state_dir: &Path,
    binding: &PurgeBinding,
    flushed: bool,
) -> io::Result<bool> {
    let journal = LockedPurgeJournal::lock(state_dir, &binding.name)?;
    let scope = &journal.0;
    verify_namespace_paths(state_dir, scope)?;
    scope.require_no_singleton()?;
    let Some(completed) =
        scope.read_checkpoint(PurgePhase::Completed, &binding.name, &binding.generation)?
    else {
        return Ok(false);
    };
    let prepared = scope
        .read_checkpoint(PurgePhase::Prepared, &binding.name, &binding.generation)?
        .ok_or_else(|| invalid_journal("completed purge has no preparation"))?;
    if &completed.record.stamp.binding != binding || completed.record.stamp != prepared.record.stamp
    {
        return Err(invalid_journal(
            "completed purge differs from requested binding",
        ));
    }
    purge_guard::verify_completed_slot(
        state_dir,
        &completed.record.stamp,
        &scope.held_lock,
        flushed,
    )?;
    prepared.file.sync_all()?;
    completed.file.sync_all()?;
    scope.scope.sync_all()?;
    scope.receipts.sync_all()?;
    scope.state_root.sync_all()?;
    Ok(true)
}

// Re-exported by `purge_journal` toward the crate root; `pub(crate)` is the
// narrowest visibility that spans that chain.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn recreation_evidence(
    state_dir: &Path,
    name: &str,
    new_binding: Option<(&str, &str, &str)>,
) -> io::Result<PurgeBinding> {
    let scope = HistoryScope::open(state_dir, name, libc::LOCK_SH)?;
    let (binding, completed) = retained_pointer_chain(state_dir, &scope, name)?;
    if let Some((owner, generation, attempt)) = new_binding
        && (owner != binding.owner_run_id
            || generation == binding.generation
            || attempt.eq_ignore_ascii_case(&binding.attempt_id)
            || scope
                .read_checkpoint(PurgePhase::Prepared, name, generation)?
                .is_some()
            || scope
                .read_checkpoint(PurgePhase::Completed, name, generation)?
                .is_some())
    {
        return Err(invalid_journal(
            "new create binding conflicts with retained retirement",
        ));
    }
    purge_guard::verify_recreation_slot(
        state_dir,
        &completed,
        &scope.held_lock,
        false,
        new_binding.is_some(),
    )?;
    verify_namespace_paths(state_dir, &scope)?;
    Ok(binding)
}

/// The same retirement proof for the stop checkpoint writer, which passes
/// the descriptor it already holds the name's lifecycle lock on (the same
/// permanent lock inode every journal reader and writer must take, so no
/// concurrent journal transition can be in flight). The precondition is
/// enforced here, not by the name: `held` must open exactly the lock file
/// verified below AND itself carry the exclusive flock — flock binds to
/// the open file description, so locking the real holder's descriptor
/// again is a no-op while a fresh, unlocked open of the same lock file
/// refuses. (A fresh descriptor could never take a second flock — that is
/// why the scope is still opened here with the same identity checks and NO
/// additional lock.) Unlike the create-admission query above, this asks
/// only whether the pointer's chain is journaled as completed, not whether
/// the (necessarily live, currently stopping) instance slot may be
/// reused. Read-only: nothing is created, modified, or removed.
// Re-exported by `purge_journal` toward the crate root; `pub(crate)` is the
// narrowest visibility that spans that chain.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn retirement_record_under_held_lifecycle_lock(
    state_dir: &Path,
    name: &str,
    held: &File,
) -> io::Result<PurgeBinding> {
    let lower_name = name.to_ascii_lowercase();
    crate::validate_name(&lower_name).map_err(invalid_journal)?;
    let machine = CString::new(name).map_err(io::Error::other)?;
    let lock_name = CString::new(format!("{name}.lifecycle")).map_err(io::Error::other)?;
    let state_root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(state_dir)?;
    let root_id = purge_history::private_directory(&state_root)?;
    let locks = open_directory_at(&state_root, c"locks")?;
    let locks_id = purge_history::owned_lock_directory(&locks)?;
    if locks_id.device != root_id.device {
        return Err(invalid_journal(
            "lock directory is not on the state filesystem",
        ));
    }
    let guard = open_at(&locks, &lock_name, libc::O_RDONLY, 0)?;
    let guard_id = purge_history::private_file(&guard)?;
    if guard_id.device != root_id.device {
        return Err(invalid_journal("lock file is not on the state filesystem"));
    }
    if purge_history::private_file(held)? != guard_id {
        return Err(invalid_journal(
            "the passed descriptor does not open the lifecycle lock",
        ));
    }
    // SAFETY: flock on an open descriptor.
    if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(invalid_journal(
            "lifecycle lock is not held exclusively by the passed descriptor",
        ));
    }
    let receipts = open_directory_at(&state_root, c"receipts")?;
    let receipts_id = purge_history::private_directory(&receipts)?;
    if receipts_id.device != root_id.device {
        return Err(invalid_journal("receipts are not on the state filesystem"));
    }
    let scope = open_directory_at(&receipts, &machine)?;
    let context = purge_history::JournalScope {
        root: root_id,
        locks: locks_id,
        guard: guard_id,
        receipts: receipts_id,
        machine: purge_history::private_directory(&scope)?,
    };
    if context.machine.device != context.root.device {
        return Err(invalid_journal(
            "purge scope is not on the state filesystem",
        ));
    }
    let scope = HistoryScope {
        held_lock: guard,
        name: machine,
        state_root,
        receipts,
        locks,
        scope,
        context,
    };
    let (binding, _completed) = retained_pointer_chain(state_dir, &scope, name)?;
    Ok(binding)
}

/// The proof both retirement queries share: the resume receipt pointer and
/// the exact receipt it names must identify a completed attempt for which
/// prepared AND completed journal checkpoints exist with the same stamp and
/// the same binding. Read-only under the already-open scope; no slot
/// verdict and no new-binding comparison.
fn retained_pointer_chain(
    state_dir: &Path,
    scope: &HistoryScope,
    name: &str,
) -> io::Result<(PurgeBinding, PurgeStamp)> {
    verify_namespace_paths(state_dir, scope)?;
    scope.require_no_singleton()?;
    let read_proof = |leaf: &std::ffi::CStr| -> io::Result<Vec<u8>> {
        let file = open_at(&scope.scope, leaf, libc::O_RDONLY, 0)?;
        let id = purge_history::private_file(&file)?;
        if id.device != scope.context.root.device {
            return Err(invalid_journal(
                "retained receipt is not on the state filesystem",
            ));
        }
        let mut bytes = Vec::new();
        (&file).take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err(invalid_journal("retained receipt exceeds byte limit"));
        }
        verify_named(&scope.scope, leaf, &file, &bytes)?;
        Ok(bytes)
    };
    let index: crate::ResumeReceiptRef =
        serde_json::from_slice(&read_proof(c"resume.json")?).map_err(invalid_journal)?;
    if !crate::is_valid_attempt_id(&index.attempt_id) {
        return Err(invalid_journal("retirement attempt is malformed"));
    }
    let leaf = CString::new(format!("{}.json", index.attempt_id)).map_err(io::Error::other)?;
    let receipt = crate::decode_receipt(&read_proof(&leaf)?).map_err(invalid_journal)?;
    if receipt.name != name
        || receipt.attempt_id.as_deref() != Some(index.attempt_id.as_str())
        || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
    {
        return Err(invalid_journal(
            "retained stop receipt does not identify a completed attempt",
        ));
    }
    let binding = PurgeBinding {
        name: name.into(),
        owner_run_id: receipt
            .owner_run_id
            .ok_or_else(|| invalid_journal("retained retirement owner missing"))?,
        generation: receipt
            .generation
            .ok_or_else(|| invalid_journal("retained retirement generation missing"))?,
        attempt_id: index.attempt_id,
        disk_id: receipt
            .disk_id
            .ok_or_else(|| invalid_journal("retained retirement disk missing"))?,
    };
    binding.validate(name, &binding.generation)?;
    let prepared = scope
        .read_checkpoint(PurgePhase::Prepared, name, &binding.generation)?
        .ok_or_else(|| invalid_journal("retained purge preparation missing"))?;
    let completed = scope
        .read_checkpoint(PurgePhase::Completed, name, &binding.generation)?
        .ok_or_else(|| invalid_journal("retained purge completion missing"))?;
    if prepared.record.stamp != completed.record.stamp || completed.record.stamp.binding != binding
    {
        return Err(invalid_journal(
            "retained purge proof differs from last stop",
        ));
    }
    Ok((binding, completed.record.stamp))
}

fn publish_prepared(
    scope: &HistoryScope,
    prepared_name: &std::ffi::CStr,
    prepared_bytes: &[u8],
    sync: &mut impl FnMut(&File, StageSync) -> io::Result<()>,
) -> io::Result<File> {
    let stage_name = CString::new(format!(
        ".purge-stage-{}-{}",
        std::process::id(),
        NEXT_STAGE.fetch_add(1, Ordering::Relaxed),
    ))
    .map_err(io::Error::other)?;
    let mut prepared = new_file(&scope.scope, &stage_name)?;
    prepared.write_all(prepared_bytes)?;
    sync(&prepared, StageSync::PreparedPayload)?;
    verify_named(&scope.scope, &stage_name, &prepared, prepared_bytes)?;
    let parent = scope.scope.as_raw_fd();
    if unsafe {
        libc::renameatx_np(
            parent,
            stage_name.as_ptr(),
            parent,
            prepared_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    verify_named(&scope.scope, prepared_name, &prepared, prepared_bytes)?;
    sync(&scope.scope, StageSync::ReceiptScope)?;
    sync(&scope.receipts, StageSync::ReceiptNamespace)?;
    sync(&scope.state_root, StageSync::PreparedRoot)?;
    Ok(prepared)
}

fn verify_namespace_paths(state_dir: &Path, scope: &HistoryScope) -> io::Result<()> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(state_dir)?;
    let locks = open_directory_at(&root, c"locks")?;
    let receipts = open_directory_at(&root, c"receipts")?;
    let machine = open_directory_at(&receipts, &scope.name)?;
    let lock = CString::new(format!(
        "{}.lifecycle",
        scope.name.to_str().map_err(io::Error::other)?
    ))
    .map_err(io::Error::other)?;
    let lock = open_at(&locks, &lock, libc::O_RDONLY, 0)?;
    let expected = scope.context;
    if purge_history::private_directory(&root)? != expected.root
        || purge_history::owned_lock_directory(&locks)? != expected.locks
        || purge_history::private_directory(&receipts)? != expected.receipts
        || purge_history::private_directory(&machine)? != expected.machine
        || purge_history::private_file(&lock)? != expected.guard
    {
        return Err(invalid_journal("purge namespace or lifecycle lock changed"));
    }
    Ok(())
}

fn bounded_json(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(invalid_journal)?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid_journal("purge journal record exceeds byte limit"));
    }
    Ok(bytes)
}

fn new_file(parent: &File, name: &std::ffi::CStr) -> io::Result<File> {
    open_at(
        parent,
        name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )
}

fn verify_named(
    parent: &File,
    name: &std::ffi::CStr,
    expected: &File,
    bytes: &[u8],
) -> io::Result<()> {
    let observed = open_at(parent, name, libc::O_RDONLY, 0)?;
    let identity = purge_history::private_file(expected)?;
    if purge_history::private_file(&observed)? != identity
        || DirectoryIdentity::from_handle(parent)?.device != identity.device
    {
        return Err(invalid_journal(
            "published purge evidence changed filesystem identity",
        ));
    }
    let mut actual = Vec::new();
    observed
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut actual)?;
    if actual != bytes {
        return Err(invalid_journal("published purge evidence bytes differ"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

mod cleanup;
