use super::*;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const ATTEMPT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DISK: &str = "dddddddddddddddddddddddddddddddd";
const TARGET: PurgeTarget<'_> = PurgeTarget {
    name: "target",
    generation: "a1",
    attempt: Some(ATTEMPT),
    owner: Some("owner"),
    disk_id: Some(DISK),
    flushed: false,
};

struct Fixture(PathBuf);

impl Fixture {
    fn new(scoped: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let tag = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("vmicro-pguard-{}-{tag}", std::process::id()));
        for leaf in ["", "locks", "receipts", "reservations", "target"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(leaf))
                .unwrap();
        }
        let receipt = format!(
            r#"{{"schema":1,"name":"target","owner_run_id":"owner","generation":"a1","attempt_id":"{ATTEMPT}","disk_id":"{DISK}","flush":"skipped","stopped_unix":1}}"#
        );
        if scoped {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join("receipts/target"))
                .unwrap();
            fs::write(
                root.join(format!("receipts/target/{ATTEMPT}.json")),
                receipt,
            )
            .unwrap();
            fs::write(
                root.join("receipts/target/resume.json"),
                format!(r#"{{"attempt_id":"{ATTEMPT}"}}"#),
            )
            .unwrap();
        } else {
            fs::write(root.join("receipts/target.json"), receipt).unwrap();
            fs::write(
                root.join("reservations/target.json"),
                br#"{"name":"target","generation":"a1","created_unix":1}"#,
            )
            .unwrap();
        }
        fs::write(
            root.join("target/disk.json"),
            format!(r#"{{"disk_id":"{DISK}"}}"#),
        )
        .unwrap();
        fs::write(root.join("target/overlay.img"), b"keep synthetic overlay").unwrap();
        Self(root)
    }

    fn snapshot(&self) -> PurgeStopSnapshot {
        snapshot_purge_stop(&self.0, &TARGET).unwrap()
    }

    fn lock(&self) -> File {
        crate::lock_instance_lifecycle(&self.0, TARGET.name).unwrap()
    }

    fn still_has_disk(&self) {
        assert_eq!(
            fs::read(self.0.join("target/overlay.img")).unwrap(),
            b"keep synthetic overlay"
        );
        assert_eq!(
            fs::read_to_string(self.0.join("target/disk.json")).unwrap(),
            format!(r#"{{"disk_id":"{DISK}"}}"#)
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for leaf in [
            "locks/target.lifecycle",
            "locks/target.purge-pending",
            "locks/target.test-old",
            "receipts/target.json",
            "receipts/target/resume.json",
            "receipts/target/resume.test-old",
            "reservations/target.json",
            "target/instance.json",
            "target/disk.json",
            "target/overlay.img",
        ] {
            let _ = fs::remove_file(self.0.join(leaf));
        }
        let _ = fs::remove_file(self.0.join(format!("receipts/target/{ATTEMPT}.json")));
        for leaf in [
            "receipts/target",
            "receipts",
            "reservations",
            "target",
            "locks",
            "",
        ] {
            let _ = fs::remove_dir(self.0.join(leaf));
        }
    }
}

#[test]
fn scoped_purge_rechecks_the_current_pointer_under_the_same_lock() {
    let lab = Fixture::new(true);
    let observed = lab.snapshot();
    let pointer = lab.0.join("receipts/target/resume.json");
    let held = lab.lock();
    assert!(require_current_purge_stop(&lab.0, &TARGET, &observed, &held).is_ok());
    fs::write(
        &pointer,
        format!(r#"{{"attempt_id":"{}"}}"#, "b".repeat(32)),
    )
    .unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(result.to_string().contains("latest stop reference"));
    lab.still_has_disk();
}

#[test]
fn replacing_a_pointer_or_lock_inode_does_not_authorize_cleanup() {
    let lab = Fixture::new(true);
    let observed = lab.snapshot();
    let held = lab.lock();
    let pointer = lab.0.join("receipts/target/resume.json");
    let rotated_pointer = pointer.with_extension("test-old");
    fs::rename(&pointer, &rotated_pointer).unwrap();
    fs::write(&pointer, fs::read(&rotated_pointer).unwrap()).unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(result.to_string().contains("stop evidence or slot changed"));

    let lock = lab.0.join("locks/target.lifecycle");
    let rotated_lock = lock.with_extension("test-old");
    fs::rename(&lock, &rotated_lock).unwrap();
    drop(lab.lock());
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(
        result
            .to_string()
            .contains("no longer names the held inode")
    );
    lab.still_has_disk();
}

#[test]
fn reappeared_marker_or_pending_claim_does_not_authorize_cleanup() {
    use std::os::unix::fs::symlink;

    let lab = Fixture::new(true);
    let observed = lab.snapshot();
    let held = lab.lock();
    let marker = lab.0.join("target/instance.json");
    symlink("target-not-present", &marker).unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(result.to_string().contains("runtime marker is present"));
    assert!(
        fs::symlink_metadata(&marker)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(marker).unwrap();

    let claim = lab.0.join("reservations/target.json");
    let claim_bytes = br#"{"schema":2,"name":"target","generation":"a1"}"#;
    fs::write(&claim, claim_bytes).unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(
        result
            .to_string()
            .contains("pending or unknown spawn reservation")
    );
    assert_eq!(fs::read(claim).unwrap(), claim_bytes);
    lab.still_has_disk();
}

#[test]
fn legacy_exact_generation_reservation_is_distinct_from_a_versioned_claim() {
    let lab = Fixture::new(false);
    let observed = lab.snapshot();
    let held = lab.lock();
    assert!(require_current_purge_stop(&lab.0, &TARGET, &observed, &held).is_ok());
    let claim = lab.0.join("reservations/target.json");
    let claim_bytes = br#"{"schema":2,"name":"target","generation":"a1"}"#;
    fs::write(&claim, claim_bytes).unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(
        result
            .to_string()
            .contains("legacy reservation does not match")
    );
    assert_eq!(fs::read(claim).unwrap(), claim_bytes);
    lab.still_has_disk();
}

#[test]
fn scoped_cleanup_requires_disk_coherence_even_without_an_optional_disk_argument() {
    let lab = Fixture::new(true);
    let target_without_disk = PurgeTarget {
        disk_id: None,
        ..TARGET
    };
    let observed = snapshot_purge_stop(&lab.0, &target_without_disk).unwrap();
    let held = lab.lock();
    let disk = lab.0.join("target/disk.json");
    let foreign = format!(r#"{{"disk_id":"{}"}}"#, "e".repeat(32));
    fs::write(&disk, foreign.as_bytes()).unwrap();
    let result =
        require_current_purge_stop(&lab.0, &target_without_disk, &observed, &held).unwrap_err();
    assert!(result.to_string().contains("disk does not match"));
    assert_eq!(fs::read_to_string(disk).unwrap(), foreign);
    assert_eq!(
        fs::read(lab.0.join("target/overlay.img")).unwrap(),
        b"keep synthetic overlay"
    );
}

#[test]
fn pending_purge_inserted_after_snapshot_refuses_under_held_lock() {
    let lab = Fixture::new(true);
    let observed = lab.snapshot();
    let held = lab.lock();
    let pending = lab.0.join("locks/target.purge-pending");
    fs::write(&pending, b"opaque prior journal marker").unwrap();
    let result = require_current_purge_stop(&lab.0, &TARGET, &observed, &held).unwrap_err();
    assert!(result.to_string().contains("pending_purge"));
    assert_eq!(fs::read(&pending).unwrap(), b"opaque prior journal marker");
    lab.still_has_disk();
}

#[test]
fn absent_scoped_slot_is_not_a_completed_purge_but_legacy_remains_compatible() {
    for scoped in [true, false] {
        let lab = Fixture::new(scoped);
        for name in ["disk.json", "overlay.img"] {
            fs::remove_file(lab.0.join("target").join(name)).unwrap();
        }
        fs::remove_dir(lab.0.join("target")).unwrap();
        if scoped {
            let receipt = lab.0.join(format!("receipts/target/{ATTEMPT}.json"));
            let bytes = fs::read(&receipt).unwrap();
            let result = snapshot_purge_stop(&lab.0, &TARGET).unwrap_err();
            assert!(
                result
                    .to_string()
                    .contains("durable completion is not proved")
            );
            assert_eq!(fs::read(&receipt).unwrap(), bytes);
        } else {
            let observed = lab.snapshot();
            let held = lab.lock();
            assert!(require_current_purge_stop(&lab.0, &TARGET, &observed, &held).is_ok());
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn existing_typed_guard_never_creates_lock_and_refuses_competing_acquisition() {
    let lab = Fixture::new(true);
    let observed = lab.snapshot();
    let leaf = lab.0.join("locks/target.lifecycle");
    assert!(matches!(
        PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &observed),
        Err(error) if error.kind() == ErrorKind::NotFound
    ));
    assert!(!leaf.exists());
    let competing = lab.lock(); // fixture creates and acquires the permanent lock.
    assert!(matches!(
        PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &observed),
        Err(error) if error.kind() == ErrorKind::WouldBlock
    ));
    drop(competing);

    let held = PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &observed).unwrap();
    assert!(matches!(held, PurgeLifecycleLock::Modern(_)));
    assert!(held.require_current(&lab.0, &TARGET, &observed).is_ok());
    assert_eq!(
        crate::lock_instance_lifecycle(&lab.0, TARGET.name)
            .unwrap_err()
            .kind(),
        ErrorKind::WouldBlock
    );
    lab.still_has_disk();
}

#[cfg(target_os = "macos")]
#[test]
fn typed_guard_refuses_a_replaced_or_aliased_named_lock() {
    use std::os::unix::fs::symlink;

    let lab = Fixture::new(true);
    let before = lab.snapshot();
    drop(lab.lock());
    let held = PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &before).unwrap();
    let leaf = lab.0.join("locks/target.lifecycle");
    let previous = leaf.with_extension("test-old");
    fs::rename(&leaf, &previous).unwrap();
    drop(lab.lock());
    assert!(held.require_current(&lab.0, &TARGET, &before).is_err());
    fs::remove_file(&leaf).unwrap();
    symlink(previous.file_name().unwrap(), &leaf).unwrap();
    assert!(held.require_current(&lab.0, &TARGET, &before).is_err());
    assert!(PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &before).is_err());
    assert!(fs::symlink_metadata(leaf).unwrap().file_type().is_symlink());
    lab.still_has_disk();
}

#[cfg(target_os = "macos")]
#[test]
fn legacy_lock_setup_remains_separate_from_existing_modern_namespace() {
    let lab = Fixture::new(false);
    let before = lab.snapshot();
    let leaf = lab.0.join("locks/target.lifecycle");
    assert!(!leaf.exists());
    let held = PurgeLifecycleLock::acquire(&lab.0, TARGET.name, &before).unwrap();
    assert!(matches!(held, PurgeLifecycleLock::Legacy(_)));
    assert!(leaf.exists() && held.require_current(&lab.0, &TARGET, &before).is_ok());
    lab.still_has_disk();
}
