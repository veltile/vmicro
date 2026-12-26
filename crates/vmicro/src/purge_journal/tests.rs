//! Test-only module: the fixtures drive deliberately failing inputs, and
//! the fail-fast unwrap/panic keeps a broken fixture loud instead of
//! silently passing. Scoped test allowance sanctioned by the r11-s3 brief.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const NAME: &str = "purge-fixture";
const DISK: &str = "dddddddddddddddddddddddddddddddd";

fn binding() -> PurgeBinding {
    PurgeBinding {
        name: NAME.into(),
        owner_run_id: "owner".into(),
        generation: "a1".into(),
        attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        disk_id: DISK.into(),
    }
}

fn stopped<'a>(binding: &'a PurgeBinding, disk: DiskObservation<'a>) -> PurgeObservation<'a> {
    PurgeObservation {
        current_stop: Some(binding),
        disk,
    }
}

struct Fixture {
    root: PathBuf,
    binding: PurgeBinding,
}

impl Fixture {
    fn new() -> Self {
        static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
        let number = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "vmicro-purge-journal-{}-{number}",
            std::process::id()
        ));
        for path in ["", "locks", "receipts", "receipts/purge-fixture", NAME] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(path))
                .unwrap();
        }
        // A legitimate modern stop starts with its existing permanent lock.
        drop(crate::lock_instance_lifecycle(&root, NAME).unwrap());
        Self {
            root,
            binding: binding(),
        }
    }

    fn open(&self) -> LockedPurgeJournal {
        LockedPurgeJournal::lock(&self.root, NAME).unwrap()
    }

    fn file(&self, phase: PurgePhase) -> PathBuf {
        self.root.join("receipts").join(NAME).join(
            phase
                .file_name(&self.binding.generation)
                .unwrap()
                .to_str()
                .unwrap(),
        )
    }

    fn remove_empty_slot(&self) {
        fs::remove_dir(self.root.join(NAME)).unwrap();
    }

    fn checkpoint(&self, disk: DiskObservation<'_>) -> Result<PurgePhase, PurgeJournalError> {
        self.open()
            .checkpoint(&self.binding, &stopped(&self.binding, disk))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for phase in [PurgePhase::Completed, PurgePhase::Prepared] {
            let _ = fs::remove_file(self.file(phase));
        }
        let _ = fs::remove_file(self.root.join("locks/purge-fixture.lifecycle"));
        for path in [NAME, "receipts/purge-fixture", "receipts", "locks", ""] {
            let _ = fs::remove_dir(self.root.join(path));
        }
    }
}

#[test]
fn prepared_retries_after_empty_slot_removal_under_the_same_lock() {
    let fixture = Fixture::new();
    let prepared = fixture.file(PurgePhase::Prepared);
    let completed = fixture.file(PurgePhase::Completed);
    assert_eq!(
        fixture.checkpoint(DiskObservation::Recorded(DISK)).unwrap(),
        PurgePhase::Prepared
    );
    let prepared_bytes = fs::read(prepared.as_path()).unwrap();
    let mut journal = fixture.open();
    assert!(matches!(
        crate::lock_instance_lifecycle(&fixture.root, NAME),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    drop(journal);

    // The fixture owner removes only its own empty directory; the journal
    // itself never removes an instance artifact.
    fixture.remove_empty_slot();
    let mut synced_absence = false;
    journal = fixture.open();
    let phase = journal
        .checkpoint_with(
            &fixture.binding,
            &stopped(&fixture.binding, DiskObservation::Missing),
            |file, point| {
                if point == SyncPoint::AbsentSlotParent {
                    synced_absence = true;
                }
                if point == SyncPoint::Payload(PurgePhase::Completed) {
                    assert!(synced_absence);
                    assert!(!completed.exists());
                }
                file.sync_all()
            },
        )
        .unwrap();
    drop(journal);
    assert_eq!(phase, PurgePhase::Completed);
    assert_eq!(fs::read(prepared).unwrap(), prepared_bytes);
    let inode = fs::metadata(completed.as_path()).unwrap().ino();
    assert_eq!(
        fixture.checkpoint(DiskObservation::Missing).unwrap(),
        PurgePhase::Completed
    );
    assert_eq!(fs::metadata(completed).unwrap().ino(), inode);
    fs::create_dir(fixture.root.join(NAME)).unwrap();
    assert!(matches!(
        fixture.checkpoint(DiskObservation::Recorded(DISK)),
        Err(PurgeJournalError::Refused(PurgeRefusal::SlotReappeared))
    ));
}

#[test]
fn absent_slot_or_unrecognized_ordinary_evidence_is_not_completion() {
    let fixture = Fixture::new();
    fixture.remove_empty_slot();
    let prepared = fixture.file(PurgePhase::Prepared);
    let completed = fixture.file(PurgePhase::Completed);
    assert!(matches!(
        fixture.checkpoint(DiskObservation::Missing),
        Err(PurgeJournalError::Refused(PurgeRefusal::DirectoryMissing))
    ));
    assert!(!completed.exists());
    fs::write(&completed, b"incomplete ordinary test record\n").unwrap();
    assert!(matches!(fixture.checkpoint(DiskObservation::Missing),
        Err(PurgeJournalError::Storage(error)) if error.kind() == io::ErrorKind::InvalidData));
    assert_eq!(
        fs::read(completed).unwrap(),
        b"incomplete ordinary test record\n"
    );
    assert!(!prepared.exists());
}

#[test]
fn injected_sync_refusal_does_not_acknowledge_and_retry_never_rewrites() {
    let fixture = Fixture::new();
    let prepared = fixture.file(PurgePhase::Prepared);
    let completed = fixture.file(PurgePhase::Completed);
    let mut journal = fixture.open();
    for (failed_at, was_visible) in [
        (SyncPoint::Payload(PurgePhase::Prepared), false),
        (SyncPoint::ReceiptNamespace, true),
    ] {
        let observed = stopped(&fixture.binding, DiskObservation::Recorded(DISK));
        let outcome = journal.checkpoint_with(&fixture.binding, &observed, |file, point| {
            if point == failed_at {
                Err(io::Error::other("fake sync refusal"))
            } else {
                file.sync_all()
            }
        });
        assert!(
            matches!(outcome, Err(PurgeJournalError::Storage(error)) if error.to_string() == "fake sync refusal")
        );
        assert_eq!(prepared.exists(), was_visible);
    }
    let inode = fs::metadata(&prepared).unwrap().ino();
    drop(journal);
    // Existing preparation still matches while the fake disk metadata is
    // missing; the later cleanup implementation must re-check its file set.
    assert_eq!(
        fixture.checkpoint(DiskObservation::Missing).unwrap(),
        PurgePhase::Prepared
    );
    assert_eq!(fs::metadata(&prepared).unwrap().ino(), inode);

    fixture.remove_empty_slot();
    journal = fixture.open();
    for (failed_at, was_visible) in [
        (SyncPoint::AbsentSlotParent, false),
        (SyncPoint::StateRoot, true),
    ] {
        let observed = stopped(&fixture.binding, DiskObservation::Missing);
        let outcome = journal.checkpoint_with(&fixture.binding, &observed, |file, point| {
            if point == failed_at && (!was_visible || completed.exists()) {
                Err(io::Error::other("fake sync refusal"))
            } else {
                file.sync_all()
            }
        });
        assert!(
            matches!(outcome, Err(PurgeJournalError::Storage(error)) if error.to_string() == "fake sync refusal")
        );
        assert_eq!(completed.exists(), was_visible);
    }
    let inode = fs::metadata(&completed).unwrap().ino();
    drop(journal);
    assert_eq!(
        fixture.checkpoint(DiskObservation::Missing).unwrap(),
        PurgePhase::Completed
    );
    assert_eq!(fs::metadata(&completed).unwrap().ino(), inode);
}

#[test]
fn immutable_publication_refuses_duplicate_and_orphan_completion() {
    let fixture = Fixture::new();
    let journal = fixture.open();
    let root = DirectoryIdentity::from_handle(&journal.0.state_root).unwrap();
    let dir = open_directory_at(&journal.0.state_root, &journal.0.name).unwrap();
    let stamp = PurgeStamp {
        binding: fixture.binding.clone(),
        state_root: root,
        directory: DirectoryIdentity::from_handle(&dir).unwrap(),
    };
    let publish_completed = || {
        journal.publish(PurgePhase::Completed, &stamp, &mut |file, _| {
            file.sync_all()
        })
    };
    assert!(publish_completed().is_ok());
    let completed = fixture.file(PurgePhase::Completed);
    let inode = fs::metadata(&completed).unwrap().ino();
    assert_eq!(
        publish_completed().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(matches!(
        journal.checkpoint(&fixture.binding, &stopped(&fixture.binding, DiskObservation::Recorded(DISK))),
        Err(PurgeJournalError::Storage(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
    assert_eq!(fs::metadata(completed).unwrap().ino(), inode);
    assert!(!fixture.file(PurgePhase::Prepared).exists());
}

// Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
#[allow(clippy::too_many_lines)]
#[test]
fn reducer_refuses_unverified_stop_foreign_binding_and_changed_identity() {
    let binding = binding();
    let root = DirectoryIdentity {
        device: 3,
        inode: 4,
    };
    let dir = DirectoryIdentity {
        device: 3,
        inode: 5,
    };
    let stamp = PurgeStamp {
        binding: binding.clone(),
        state_root: root,
        directory: dir,
    };
    let prepared = || JournalState::Prepared(&stamp);
    let present = DirectoryObservation::Present(dir);
    let absent = DirectoryObservation::Absent;
    for (observed, root, slot, state, refusal) in [
        (
            PurgeObservation {
                current_stop: None,
                disk: DiskObservation::Missing,
            },
            root,
            absent,
            prepared(),
            PurgeRefusal::StopNotProved,
        ),
        (
            stopped(&binding, DiskObservation::Missing),
            DirectoryIdentity { inode: 9, ..root },
            absent,
            prepared(),
            PurgeRefusal::RootChanged,
        ),
        (
            stopped(&binding, DiskObservation::Recorded(DISK)),
            root,
            DirectoryObservation::Present(DirectoryIdentity { inode: 9, ..dir }),
            prepared(),
            PurgeRefusal::DirectoryChanged,
        ),
        (
            stopped(&binding, DiskObservation::Recorded(DISK)),
            root,
            DirectoryObservation::Present(DirectoryIdentity { device: 9, ..dir }),
            JournalState::NoCheckpoint,
            PurgeRefusal::DirectoryChanged,
        ),
        (
            stopped(&binding, DiskObservation::Unknown),
            root,
            present,
            prepared(),
            PurgeRefusal::DiskNotProved,
        ),
        (
            stopped(&binding, DiskObservation::Recorded("other")),
            root,
            present,
            prepared(),
            PurgeRefusal::DiskMismatch,
        ),
        (
            stopped(&binding, DiskObservation::Missing),
            root,
            present,
            JournalState::NoCheckpoint,
            PurgeRefusal::DiskNotProved,
        ),
    ] {
        assert_eq!(
            next_checkpoint(&binding, &observed, root, slot, &state),
            Err(refusal)
        );
    }
    for other in [
        PurgeBinding {
            owner_run_id: "other".into(),
            ..binding.clone()
        },
        PurgeBinding {
            generation: "b1".into(),
            ..binding.clone()
        },
        PurgeBinding {
            attempt_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            ..binding.clone()
        },
        PurgeBinding {
            disk_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
            ..binding.clone()
        },
    ] {
        let observed = || stopped(&other, DiskObservation::Missing);
        for expected in [&binding, &other] {
            assert_eq!(
                next_checkpoint(expected, &observed(), root, absent, &prepared()),
                Err(PurgeRefusal::BindingMismatch)
            );
        }
    }
}

// Structural debt (r11-s3 inventory): complex test driver; restructuring deferred to a dedicated brief.
#[allow(clippy::cognitive_complexity)]
// Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
#[allow(clippy::too_many_lines)]
#[test]
fn retained_generations_are_immutable_and_not_aliasable() {
    use crate::purge_history::has_retained_retirement;

    let fixture = Fixture::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Match the existing lock namespace geometry without requiring a
        // new lock-mode migration.
        fs::set_permissions(
            fixture.root.join("locks"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    assert_eq!(
        fixture.checkpoint(DiskObservation::Recorded(DISK)).unwrap(),
        PurgePhase::Prepared
    );
    let prepared = fixture.file(PurgePhase::Prepared);
    let original = fs::read(&prepared).unwrap();
    let inode = fs::metadata(&prepared).unwrap().ino();
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").unwrap());
    assert!(!has_retained_retirement(&fixture.root, NAME, "a2").unwrap());
    assert!(has_retained_retirement(&fixture.root, NAME, "A1").is_err());
    assert!(has_retained_retirement(&fixture.root, NAME, "../a1").is_err());
    assert!(matches!(
        has_retained_retirement(&fixture.root, NAME, "a1"),
        Ok(true)
    ));
    let journal = fixture.open();
    assert_eq!(
        has_retained_retirement(&fixture.root, NAME, "a1")
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(journal);

    fixture.remove_empty_slot();
    assert_eq!(
        fixture.checkpoint(DiskObservation::Missing).unwrap(),
        PurgePhase::Completed
    );
    fs::create_dir(fixture.root.join(NAME)).unwrap();
    let next = PurgeBinding {
        generation: "a2".into(),
        attempt_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        disk_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
        ..fixture.binding.clone()
    };
    let next_checkpoint = |disk| fixture.open().checkpoint(&next, &stopped(&next, disk));
    assert_eq!(
        next_checkpoint(DiskObservation::Recorded(&next.disk_id)).unwrap(),
        PurgePhase::Prepared
    );
    fixture.remove_empty_slot();
    assert_eq!(
        next_checkpoint(DiskObservation::Missing).unwrap(),
        PurgePhase::Completed
    );
    // The completed checkpoint has dropped the fixture's exclusive guard.
    // Check both receipts with a short allowance for transient lock
    // contention under the parallel harness. This does not change the
    // deliberate, immediate WouldBlock assertion above while the lock is held.
    let deadline = Instant::now() + Duration::from_millis(250);
    for generation in ["a1", "a2"] {
        loop {
            match has_retained_retirement(&fixture.root, NAME, generation) {
                Ok(retained) => {
                    assert!(retained, "missing retained retirement for {generation}");
                    break;
                }
                Err(error)
                    if error.raw_os_error() == Some(libc::EWOULDBLOCK)
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        Duration::from_millis(2)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
                Err(error) => panic!("cannot read retained retirement for {generation}: {error}"),
            }
        }
    }
    assert_eq!(fs::read(&prepared).unwrap(), original);
    assert_eq!(fs::metadata(&prepared).unwrap().ino(), inode);
    for phase in [PurgePhase::Prepared, PurgePhase::Completed] {
        let leaf = phase.file_name("a2").unwrap();
        fs::remove_file(
            fixture
                .root
                .join("receipts")
                .join(NAME)
                .join(leaf.to_str().unwrap()),
        )
        .unwrap();
    }
}

#[test]
fn malformed_legacy_or_linked_records_are_not_promoted() {
    use crate::purge_history::has_retained_retirement;

    let fixture = Fixture::new();
    let receipts = fixture.root.join("receipts").join(NAME);
    let old = receipts.join("purge.prepared.json");
    fs::write(&old, b"legacy evidence").unwrap();
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").is_err());
    assert!(fixture.checkpoint(DiskObservation::Recorded(DISK)).is_err());
    assert_eq!(fs::read(&old).unwrap(), b"legacy evidence");
    fs::remove_file(old).unwrap();
    assert_eq!(
        fixture.checkpoint(DiskObservation::Recorded(DISK)).unwrap(),
        PurgePhase::Prepared
    );
    let record = fixture.file(PurgePhase::Prepared);
    let original = fs::read(&record).unwrap();
    let alias = receipts.join("test-hardlink");
    fs::hard_link(&record, &alias).unwrap();
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").is_err());
    assert!(fixture.checkpoint(DiskObservation::Recorded(DISK)).is_err());
    assert_eq!(fs::read(&alias).unwrap(), original);
    fs::remove_file(alias).unwrap();
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").unwrap());

    // Restore the same lock inode after checking that an unrelated inode
    // cannot recognize the prior checkpoint, even in the same pathname.
    let lock = fixture.root.join("locks").join(format!("{NAME}.lifecycle"));
    let old_lock = lock.with_extension("test-old");
    fs::rename(&lock, &old_lock).unwrap();
    drop(crate::lock_instance_lifecycle(&fixture.root, NAME).unwrap());
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").is_err());
    fs::remove_file(&lock).unwrap();
    fs::rename(old_lock, lock).unwrap();
    assert!(has_retained_retirement(&fixture.root, NAME, "a1").unwrap());
}

/// The production scope-flock retry budget stays bounded and small, the same
/// shape as the probe warm-up allowance: three attempts with two 200 ms
/// backoffs — 400 ms of added worst-case wall time, never an unbounded
/// retry loop.
#[test]
fn scope_flock_retry_budget_stays_bounded() {
    assert_eq!(SCOPE_FLOCK_ATTEMPTS, 3);
    assert_eq!(SCOPE_FLOCK_RETRY_BACKOFF, Duration::from_millis(200));
    let worst_case = SCOPE_FLOCK_RETRY_BACKOFF * (SCOPE_FLOCK_ATTEMPTS - 1);
    assert_eq!(worst_case, Duration::from_millis(400));
    assert!(
        worst_case < Duration::from_secs(1),
        "the flock retry budget must stay sub-second"
    );
}

/// The recorded r28-b and r28-i2b gate flakes, injected deterministically: a
/// second holder keeps the exclusive lifecycle flock while the journal scope
/// opens. The handshake lets the release wait for the acquisition thread to
/// enter, and the holder is kept past one backoff but released before the
/// last attempt, so a single-attempt acquisition could not have succeeded —
/// only the bounded retry reaches the lock.
#[test]
fn a_contended_scope_open_retries_within_the_budget_then_acquires() {
    let fixture = Fixture::new();
    let holder = crate::lock_instance_lifecycle(&fixture.root, NAME).unwrap();
    let hold = SCOPE_FLOCK_RETRY_BACKOFF + Duration::from_millis(100);
    let root = fixture.root.clone();
    let (entered, entered_ack) = std::sync::mpsc::channel::<()>();
    let acquisition = std::thread::spawn(move || {
        entered.send(()).unwrap();
        let started = Instant::now();
        let journal =
            LockedPurgeJournal::lock(&root, NAME).map(|journal| (journal, started.elapsed()));
        // A fresh thread observes exactly this acquisition's attempt count.
        let attempts = scope_flock_attempts_entered();
        (journal, attempts)
    });
    entered_ack
        .recv()
        .expect("the contended acquisition thread must enter");
    std::thread::sleep(hold);
    drop(holder);
    let (journal, attempts) = acquisition.join().expect("join");
    let (journal, elapsed) = journal.expect("acquire");
    drop(journal);
    // Success is only reachable on a retried attempt: every attempt before
    // the release failed, and the holder outlived at least one backoff.
    assert!(
        elapsed >= hold,
        "acquired after {elapsed:?}; the holder was kept for {hold:?}"
    );
    // The elapsed lower bound alone could be met by a late-scheduled single
    // attempt, so pin the retry itself: the acquisition must have entered at
    // least two attempts.
    assert!(
        attempts >= 2,
        "only {attempts} attempt(s) entered; the retry was not observed"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "the bounded budget must stay sub-second-paced, took {elapsed:?}"
    );
}

/// A holder that never releases must consume the whole bounded budget: every
/// attempt makes its `LOCK_NB` flock call, each failed attempt sleeps one
/// backoff, and only then does the holder's own `WouldBlock` propagate — the
/// budget is actually spent before the fail-closed refusal, never skipped.
#[test]
fn a_holder_that_never_releases_exhausts_the_budget() {
    let fixture = Fixture::new();
    let holder = crate::lock_instance_lifecycle(&fixture.root, NAME).unwrap();
    let worst_case = SCOPE_FLOCK_RETRY_BACKOFF * (SCOPE_FLOCK_ATTEMPTS - 1);
    reset_scope_flock_attempts();
    let started = Instant::now();
    let error = match LockedPurgeJournal::lock(&fixture.root, NAME) {
        Ok(_) => panic!("a holder that never releases must not be acquired"),
        Err(error) => error,
    };
    let elapsed = started.elapsed();
    drop(holder);
    assert_eq!(
        error.kind(),
        io::ErrorKind::WouldBlock,
        "an exhausted budget must propagate the holder's own WouldBlock"
    );
    assert_eq!(
        scope_flock_attempts_entered(),
        u64::from(SCOPE_FLOCK_ATTEMPTS),
        "exhaustion must enter every attempt, not leave the budget unspent"
    );
    assert!(
        elapsed >= worst_case,
        "refused after {elapsed:?}; the budget ({worst_case:?}) was not consumed"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "the bounded budget must stay sub-second-paced, took {elapsed:?}"
    );
}

/// A definitive refusal through the same acquisition — here the permanent
/// lock file is missing entirely — still fails immediately with its own
/// error: the bounded budget retries only the transient contention
/// indication, never a real refusal.
#[test]
fn a_non_eagain_refusal_still_fails_immediately() {
    let fixture = Fixture::new();
    let lock = fixture.root.join("locks").join(format!("{NAME}.lifecycle"));
    fs::remove_file(&lock).unwrap();
    let started = Instant::now();
    assert!(
        matches!(
            LockedPurgeJournal::lock(&fixture.root, NAME),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ),
        "a missing permanent lock file must refuse with its own error"
    );
    assert!(
        started.elapsed() < SCOPE_FLOCK_RETRY_BACKOFF,
        "a definitive refusal must not consume the retry budget (took {:?})",
        started.elapsed()
    );
}
