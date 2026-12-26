//! Durable purge preparation, exact cleanup and completion evidence.

use crate::purge_history::{
    DirectoryIdentity, HistoryScope, JournalRecord, PurgeBinding, PurgePhase, PurgeStamp, SCHEMA,
    invalid_journal, open_at, open_directory_at,
};
#[cfg(test)]
use std::cell::Cell;
#[cfg(test)]
use std::ffi::CString;
#[cfg(test)]
use std::fs::File;
use std::io;
#[cfg(test)]
use std::io::Write;
#[cfg(test)]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Duration;

static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);

/// The warm-up/retry budget for the journal scope's non-blocking flock: one
/// initial acquisition plus two retries with a short backoff, the same shape
/// as the helper-probe warm-up allowance. Under parallel load the release of
/// the previous holder can be observed once as a raw EAGAIN
/// (`io::ErrorKind::WouldBlock`) on the `LOCK_NB` flock — the recorded r28-b
/// and r28-i2b gate flakes — so a contended acquisition gets a bounded
/// second chance. Worst case is 2 x 200 ms backoffs = 400 ms of added wall
/// time before the fail-closed refusal, and every other error still
/// propagates immediately.
const SCOPE_FLOCK_ATTEMPTS: u32 = 3;
const SCOPE_FLOCK_RETRY_BACKOFF: Duration = Duration::from_millis(200);

#[cfg(test)]
thread_local! {
    /// Test-only: how many scope-flock attempts the current thread has
    /// entered, so `tests.rs` can pin the exhaustion path without widening
    /// the production signature or sharing state between parallel tests.
    static SCOPE_FLOCK_ATTEMPTS_ENTERED: Cell<u64> = const { Cell::new(0) };
}

/// The current thread's entered-attempt count for the flock-budget tests.
#[cfg(test)]
fn scope_flock_attempts_entered() -> u64 {
    SCOPE_FLOCK_ATTEMPTS_ENTERED.with(Cell::get)
}

/// Forget the current thread's entered-attempt count: the budget tests
/// measure exactly one acquisition.
#[cfg(test)]
fn reset_scope_flock_attempts() {
    SCOPE_FLOCK_ATTEMPTS_ENTERED.with(|seen| seen.set(0));
}

/// Open the journal scope, retrying ONLY the transient contention indication
/// of its non-blocking flock within the bounded budget. Every attempt
/// performs the identical open and identity-check sequence and never blocks
/// on the lock, so no attempt widens what may be locked and the
/// intention/ownership discipline is unchanged; the final attempt's error —
/// contention included — propagates exactly as a single attempt did. The
/// retry is keyed on `io::ErrorKind::WouldBlock` alone, and the open calls
/// are not plain (`open_at` adds `O_NONBLOCK` to every open), so an
/// open-side `WouldBlock` would be retried too. Only the `LOCK_NB` flock
/// produces one in practice: an `O_NONBLOCK` open of the regular files and
/// directories opened here cannot fail with `EAGAIN`, and anything else an
/// open can surface (a planted FIFO, for instance) is rejected by the
/// identity checks as a real refusal. Any other error is a real refusal and
/// is never retried.
fn open_scope_within_flock_budget(
    state_root: &Path,
    name: &str,
    mode: libc::c_int,
) -> io::Result<HistoryScope> {
    for _ in 1..SCOPE_FLOCK_ATTEMPTS {
        #[cfg(test)]
        SCOPE_FLOCK_ATTEMPTS_ENTERED.with(|seen| seen.set(seen.get() + 1));
        match HistoryScope::open(state_root, name, mode) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(SCOPE_FLOCK_RETRY_BACKOFF);
            }
            result => return result,
        }
    }
    #[cfg(test)]
    SCOPE_FLOCK_ATTEMPTS_ENTERED.with(|seen| seen.set(seen.get() + 1));
    HistoryScope::open(state_root, name, mode)
}

#[cfg(test)]
enum JournalState<'a> {
    NoCheckpoint,
    Prepared(&'a PurgeStamp),
    Completed(&'a PurgeStamp),
}

#[derive(Clone, Copy)]
#[cfg(test)]
enum DirectoryObservation {
    Present(DirectoryIdentity),
    Absent,
}

#[derive(Clone, Copy)]
#[cfg(test)]
enum DiskObservation<'a> {
    Recorded(&'a str),
    Missing,
    Unknown,
}

/// Must be gathered independently after locking, never from the request or
/// the journal. A current stop means the exact latest, confirmed stop receipt
/// (including any required flush), no marker and no pending spawn. Any
/// unverified input leaves `current_stop` as None.
#[cfg(test)]
struct PurgeObservation<'a> {
    pub(crate) current_stop: Option<&'a PurgeBinding>,
    pub(crate) disk: DiskObservation<'a>,
}

#[derive(Debug, Eq, PartialEq)]
#[cfg(test)]
enum PurgeRefusal {
    StopNotProved,
    BindingMismatch,
    RootChanged,
    DirectoryChanged,
    DirectoryMissing,
    DiskNotProved,
    DiskMismatch,
    SlotReappeared,
}

#[derive(Debug, Eq, PartialEq)]
#[cfg(test)]
enum CheckpointStep {
    WritePrepared(PurgeStamp),
    RetainPrepared,
    WriteCompleted,
    RetainCompleted,
}

#[cfg(test)]
fn next_checkpoint(
    expected: &PurgeBinding,
    observation: &PurgeObservation<'_>,
    state_root: DirectoryIdentity,
    directory: DirectoryObservation,
    journal: &JournalState<'_>,
) -> Result<CheckpointStep, PurgeRefusal> {
    match observation.current_stop {
        None => return Err(PurgeRefusal::StopNotProved),
        Some(current) if current != expected => return Err(PurgeRefusal::BindingMismatch),
        Some(_) => {}
    }
    let saved = match journal {
        JournalState::NoCheckpoint => None,
        JournalState::Prepared(stamp) | JournalState::Completed(stamp) => Some(stamp),
    };
    if let Some(stamp) = saved {
        if &stamp.binding != expected {
            return Err(PurgeRefusal::BindingMismatch);
        }
        if stamp.state_root != state_root {
            return Err(PurgeRefusal::RootChanged);
        }
    }
    match directory {
        DirectoryObservation::Present(directory) => {
            if matches!(journal, JournalState::Completed(_)) {
                return Err(PurgeRefusal::SlotReappeared);
            }
            if directory.device != state_root.device
                || saved.is_some_and(|stamp| stamp.directory != directory)
            {
                return Err(PurgeRefusal::DirectoryChanged);
            }
            match observation.disk {
                DiskObservation::Recorded(observed) if observed == expected.disk_id => {}
                DiskObservation::Recorded(_) => return Err(PurgeRefusal::DiskMismatch),
                DiskObservation::Missing if saved.is_some() => {}
                DiskObservation::Unknown | DiskObservation::Missing => {
                    return Err(PurgeRefusal::DiskNotProved);
                }
            }
            if saved.is_some() {
                // This does not skip the future per-file identity/allowlist checks.
                return Ok(CheckpointStep::RetainPrepared);
            }
            Ok(CheckpointStep::WritePrepared(PurgeStamp {
                binding: expected.clone(),
                state_root,
                directory,
            }))
        }
        DirectoryObservation::Absent => {
            if !matches!(observation.disk, DiskObservation::Missing) {
                return Err(PurgeRefusal::DiskNotProved);
            }
            match journal {
                JournalState::NoCheckpoint => Err(PurgeRefusal::DirectoryMissing),
                JournalState::Prepared(_) => Ok(CheckpointStep::WriteCompleted),
                JournalState::Completed(_) => Ok(CheckpointStep::RetainCompleted),
            }
        }
    }
}

#[derive(Debug)]
#[cfg(test)]
enum PurgeJournalError {
    Refused(PurgeRefusal),
    Storage(io::Error),
}

#[cfg(test)]
impl From<io::Error> for PurgeJournalError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(test)]
enum SyncPoint {
    Payload(PurgePhase),
    ReceiptScope,
    ReceiptNamespace,
    StateRoot,
    AbsentSlotParent,
}

/// The scope uses the same permanent lock inode as Rust and Swift lifecycle
/// operations; it is not a second mutex. The journal cannot outlive that guard.
/// A modern stop must already have created `receipts/<name>`; no legacy
/// fallback.
struct LockedPurgeJournal(HistoryScope);

impl LockedPurgeJournal {
    /// Take the exclusive journal scope. A transient flock contention
    /// indication (EAGAIN on the `LOCK_NB` acquisition, observed under
    /// parallel gate load) is retried within the bounded scope-flock budget;
    /// every other refusal propagates immediately.
    pub(crate) fn lock(state_root: &Path, name: &str) -> io::Result<Self> {
        open_scope_within_flock_budget(state_root, name, libc::LOCK_EX).map(Self)
    }

    #[cfg(test)]
    pub(crate) fn checkpoint(
        &self,
        expected: &PurgeBinding,
        observation: &PurgeObservation<'_>,
    ) -> Result<PurgePhase, PurgeJournalError> {
        self.checkpoint_with(expected, observation, |file, _| file.sync_all())
    }

    #[cfg(test)]
    fn checkpoint_with(
        &self,
        expected: &PurgeBinding,
        observation: &PurgeObservation<'_>,
        mut sync: impl FnMut(&File, SyncPoint) -> io::Result<()>,
    ) -> Result<PurgePhase, PurgeJournalError> {
        let name = self.0.name.to_str().map_err(io::Error::other)?;
        expected.validate(name, &expected.generation)?;
        self.0.require_no_singleton()?;
        let prepared = self
            .0
            .read_checkpoint(PurgePhase::Prepared, name, &expected.generation)?;
        let completed =
            self.0
                .read_checkpoint(PurgePhase::Completed, name, &expected.generation)?;
        let state = match (&prepared, &completed) {
            (None, None) => JournalState::NoCheckpoint,
            (Some(prepared), None) => JournalState::Prepared(&prepared.record.stamp),
            (Some(prepared), Some(completed))
                if prepared.record.stamp == completed.record.stamp =>
            {
                JournalState::Completed(&completed.record.stamp)
            }
            _ => return Err(invalid_journal("completion without the exact preparation").into()),
        };
        let directory = match open_directory_at(&self.0.state_root, &self.0.name) {
            Ok(directory) => {
                DirectoryObservation::Present(DirectoryIdentity::from_handle(&directory)?)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => DirectoryObservation::Absent,
            Err(error) => return Err(error.into()),
        };
        let step = next_checkpoint(
            expected,
            observation,
            DirectoryIdentity::from_handle(&self.0.state_root)?,
            directory,
            &state,
        )
        .map_err(PurgeJournalError::Refused)?;
        if let CheckpointStep::WritePrepared(stamp) = step {
            self.publish(PurgePhase::Prepared, &stamp, &mut sync)?;
            return Ok(PurgePhase::Prepared);
        }
        let prepared = prepared.ok_or_else(|| invalid_journal("preparation disappeared"))?;
        // An earlier write can be visible before the containing directories
        // have synced. Re-prove durability from the already decoded handle.
        sync(&prepared.file, SyncPoint::Payload(PurgePhase::Prepared))?;
        self.sync_parents(&mut sync)?;
        match step {
            CheckpointStep::RetainPrepared => Ok(PurgePhase::Prepared),
            CheckpointStep::WriteCompleted => {
                sync(&self.0.state_root, SyncPoint::AbsentSlotParent)?;
                self.publish(PurgePhase::Completed, &prepared.record.stamp, &mut sync)?;
                Ok(PurgePhase::Completed)
            }
            CheckpointStep::RetainCompleted => {
                let completed =
                    completed.ok_or_else(|| invalid_journal("completion disappeared"))?;
                sync(&completed.file, SyncPoint::Payload(PurgePhase::Completed))?;
                self.sync_parents(&mut sync)?;
                Ok(PurgePhase::Completed)
            }
            CheckpointStep::WritePrepared(_) => unreachable!("returned above"),
        }
    }

    #[cfg(test)]
    fn publish(
        &self,
        phase: PurgePhase,
        stamp: &PurgeStamp,
        sync: &mut impl FnMut(&File, SyncPoint) -> io::Result<()>,
    ) -> io::Result<()> {
        let destination = phase.file_name(&stamp.binding.generation)?;
        let bytes = serde_json::to_vec(&JournalRecord {
            schema: SCHEMA,
            phase,
            context: self.0.context,
            stamp: stamp.clone(),
        })
        .map_err(invalid_journal)?;
        // The counter also separates retry staging files for the same PID; an
        // abandoned stage is never read or swept as lifecycle evidence.
        let (stage, mut file) = (0..8)
            .find_map(|_| {
                let serial = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
                let stage = CString::new(format!(".purge-stage-{}-{serial}", std::process::id()))
                    .expect("ASCII staging name");
                match open_at(
                    &self.0.scope,
                    &stage,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    0o600,
                ) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                    result => Some(result.map(|file| (stage, file))),
                }
            })
            .ok_or_else(|| invalid_journal("no purge staging name available"))??;
        let fd = self.0.scope.as_raw_fd();
        let published = (|| {
            file.write_all(&bytes)?;
            sync(&file, SyncPoint::Payload(phase))?;
            // Same-directory link never replaces a visible checkpoint.
            if unsafe { libc::linkat(fd, stage.as_ptr(), fd, destination.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        // The only unlink in the journal is its own exclusive temporary file.
        let unlinked = unsafe { libc::unlinkat(fd, stage.as_ptr(), 0) };
        let unlink_error = (unlinked != 0).then(io::Error::last_os_error);
        published?;
        if let Some(error) = unlink_error {
            return Err(error);
        }
        self.sync_parents(sync)
    }

    #[cfg(test)]
    fn sync_parents(
        &self,
        sync: &mut impl FnMut(&File, SyncPoint) -> io::Result<()>,
    ) -> io::Result<()> {
        sync(&self.0.scope, SyncPoint::ReceiptScope)?;
        sync(&self.0.receipts, SyncPoint::ReceiptNamespace)?;
        sync(&self.0.state_root, SyncPoint::StateRoot)
    }
}

#[cfg(test)]
mod tests;

#[cfg(target_os = "macos")]
mod transaction;

#[cfg(target_os = "macos")]
// Re-exported for `main.rs` from a non-exportable bin-crate module tree;
// `clippy::redundant_pub_crate` cannot model that use.
#[allow(clippy::redundant_pub_crate)]
pub(super) use transaction::{
    acknowledge_completed, execute, recreation_evidence,
    retirement_record_under_held_lifecycle_lock, retry,
};
