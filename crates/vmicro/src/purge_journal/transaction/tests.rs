use super::*;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

const ATTEMPT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DISK: &str = "dddddddddddddddddddddddddddddddd";

struct Lab {
    root: PathBuf,
    binding: PurgeBinding,
}

impl Lab {
    fn new(flush: &str) -> Self {
        let n = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("vmicro-prepared-{}-{n}", std::process::id()));
        for path in ["", "locks", "receipts", "receipts/demo", "demo"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(path))
                .unwrap();
        }
        let binding = PurgeBinding {
            name: "demo".into(),
            owner_run_id: "owner".into(),
            generation: "a1".into(),
            attempt_id: ATTEMPT.into(),
            disk_id: DISK.into(),
        };
        fs::write(root.join("demo/overlay.img"), b"keep existing disk bytes").unwrap();
        fs::write(
            root.join("demo/disk.json"),
            format!(r#"{{"disk_id":"{DISK}"}}"#),
        )
        .unwrap();
        fs::write(
            root.join("receipts/demo/resume.json"),
            format!(r#"{{"attempt_id":"{ATTEMPT}"}}"#),
        )
        .unwrap();
        fs::write(root.join(format!("receipts/demo/{ATTEMPT}.json")), format!(
            r#"{{"schema":1,"name":"demo","owner_run_id":"owner","generation":"a1","attempt_id":"{ATTEMPT}","disk_id":"{DISK}","flush":"{flush}","stopped_unix":1}}"#
        )).unwrap();
        drop(crate::lock_instance_lifecycle(&root, "demo").unwrap());
        Self { root, binding }
    }

    fn snapshot(&self) -> purge_guard::PurgeStopSnapshot {
        purge_guard::snapshot_purge_stop(
            &self.root,
            &purge_guard::PurgeTarget {
                name: "demo",
                generation: "a1",
                attempt: Some(ATTEMPT),
                owner: Some("owner"),
                disk_id: Some(DISK),
                flushed: false,
            },
        )
        .unwrap()
    }

    fn journal(&self) -> LockedPurgeJournal {
        LockedPurgeJournal::lock(&self.root, "demo").unwrap()
    }

    fn pending(&self) -> PathBuf {
        self.root.join("locks/demo.purge-pending")
    }
    fn prepared(&self) -> PathBuf {
        self.root.join("receipts/demo/purge.a1.prepared.json")
    }

    fn unchanged_slot(&self) {
        assert_eq!(
            fs::read(self.root.join("demo/overlay.img")).unwrap(),
            b"keep existing disk bytes"
        );
        assert!(
            !self
                .root
                .join("receipts/demo/purge.a1.completed.json")
                .exists()
        );
    }
}

#[test]
fn pending_payload_and_ancestors_sync_before_prepared() {
    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let mut order = Vec::new();
    let proof = journal
        .prepare_transaction_with(&lab.root, &lab.binding, &before, |file, point| {
            order.push(point);
            if point == StageSync::PreparedPayload {
                assert!(lab.pending().is_file() && !lab.prepared().exists());
            }
            file.sync_all()
        })
        .unwrap();
    assert_eq!(
        order,
        [
            StageSync::PendingPayload,
            StageSync::Locks,
            StageSync::PendingRoot,
            StageSync::PreparedPayload,
            StageSync::ReceiptScope,
            StageSync::ReceiptNamespace,
            StageSync::PreparedRoot
        ]
    );
    let pending: serde_json::Value =
        serde_json::from_slice(&fs::read(lab.pending()).unwrap()).unwrap();
    let prepared: serde_json::Value =
        serde_json::from_slice(&fs::read(lab.prepared()).unwrap()).unwrap();
    assert_eq!(pending["kind"], "pending_purge");
    assert_eq!(pending["stamp"], prepared["stamp"]);
    assert_eq!(proof.stamp.binding, lab.binding);
    assert_eq!(
        crate::lock_instance_lifecycle(&lab.root, "demo")
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    lab.unchanged_slot();
}

#[test]
fn exact_retry_finishes_all_durable_interruption_boundaries() {
    for point in [
        StageSync::PendingPayload,
        StageSync::PreparedPayload,
        StageSync::ReceiptScope,
    ] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        assert!(
            journal
                .prepare_transaction_with(&lab.root, &lab.binding, &before, |file, stage| {
                    if stage == point {
                        return Err(io::Error::other("injected interruption"));
                    }
                    file.sync_all()
                })
                .is_err()
        );
        drop(journal);
        retry(&lab.root, &lab.binding, true).unwrap();
        assert!(!lab.pending().exists());
        assert!(!lab.root.join("demo").exists());
        assert!(acknowledge_completed(&lab.root, &lab.binding, true).unwrap());
    }
    for point in [
        cleanup::CompletionSync::SlotBeforeDisk,
        cleanup::CompletionSync::SlotAfterDisk,
        cleanup::CompletionSync::RemovedParent,
        cleanup::CompletionSync::CompletedPayload,
        cleanup::CompletionSync::ReceiptScope,
    ] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        let proof = journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .unwrap();
        assert!(
            proof
                .complete_with(&lab.root, |file, stage| {
                    if stage == point {
                        return Err(io::Error::other("injected interruption"));
                    }
                    file.sync_all()
                })
                .is_err()
        );
        drop(journal);
        retry(&lab.root, &lab.binding, true).unwrap();
        assert!(!lab.pending().exists());
        assert!(!lab.root.join("demo").exists());
        assert!(acknowledge_completed(&lab.root, &lab.binding, true).unwrap());
    }
}

#[test]
fn retry_preserves_replaced_or_unexpected_payload() {
    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let proof = journal
        .prepare_transaction(&lab.root, &lab.binding, &before)
        .unwrap();
    assert!(
        proof
            .complete_with(&lab.root, |file, stage| {
                if stage == cleanup::CompletionSync::SlotBeforeDisk {
                    return Err(io::Error::other("injected interruption"));
                }
                file.sync_all()
            })
            .is_err()
    );
    drop(journal);
    let retained = lab.root.join("demo/disk.json");
    let bytes = fs::read(&retained).unwrap();
    let added = lab.root.join("demo/overlay.img");
    fs::write(&added, b"foreign data after interruption").unwrap();
    assert!(retry(&lab.root, &lab.binding, true).is_err());
    assert_eq!(
        fs::read(&added).unwrap(),
        b"foreign data after interruption"
    );
    assert_eq!(fs::read(retained).unwrap(), bytes);
    assert!(lab.pending().exists());
}

#[test]
fn sync_failure_retains_the_fence_and_never_acks_prepared() {
    for point in [
        StageSync::PendingPayload,
        StageSync::Locks,
        StageSync::PendingRoot,
        StageSync::PreparedPayload,
        StageSync::ReceiptScope,
        StageSync::ReceiptNamespace,
        StageSync::PreparedRoot,
    ] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        let result =
            journal.prepare_transaction_with(&lab.root, &lab.binding, &before, |file, current| {
                if current == point {
                    Err(io::Error::other("synthetic sync failure"))
                } else {
                    file.sync_all()
                }
            });
        assert!(matches!(result, Err(error) if error.to_string() == "synthetic sync failure"));
        let original = fs::read(lab.pending()).unwrap();
        assert!(
            journal
                .prepare_transaction(&lab.root, &lab.binding, &before)
                .is_err()
        );
        assert_eq!(fs::read(lab.pending()).unwrap(), original);
        let published = matches!(
            point,
            StageSync::ReceiptScope | StageSync::ReceiptNamespace | StageSync::PreparedRoot
        );
        assert_eq!(lab.prepared().exists(), published);
        lab.unchanged_slot();
    }
}

#[test]
fn skipped_flush_foreign_identity_and_preexisting_marker_refuse() {
    let lab = Lab::new("skipped");
    assert!(
        lab.journal()
            .prepare_transaction(&lab.root, &lab.binding, &lab.snapshot())
            .is_err()
    );
    assert!(!lab.pending().exists() && !lab.prepared().exists());

    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let mut foreign = lab.binding.clone();
    foreign.owner_run_id = "foreign".into();
    assert!(
        journal
            .prepare_transaction(&lab.root, &foreign, &before)
            .is_err()
    );
    assert!(!lab.pending().exists());
    fs::write(lab.pending(), b"foreign pending fence").unwrap();
    assert!(
        journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .is_err()
    );
    assert_eq!(fs::read(lab.pending()).unwrap(), b"foreign pending fence");
    assert!(!lab.prepared().exists());
    lab.unchanged_slot();
}

#[test]
fn prior_prepared_or_slot_removal_do_not_start_a_transaction() {
    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    fs::write(lab.prepared(), b"foreign checkpoint").unwrap();
    assert!(
        journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .is_err()
    );
    assert_eq!(fs::read(lab.prepared()).unwrap(), b"foreign checkpoint");
    assert!(!lab.pending().exists());
    lab.unchanged_slot();
    let absent = lab.root.join("demo-retired-fixture");
    fs::rename(lab.root.join("demo"), &absent).unwrap();
    assert!(
        journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .is_err()
    );
    assert!(!lab.pending().exists());
    assert_eq!(
        fs::read(absent.join("overlay.img")).unwrap(),
        b"keep existing disk bytes"
    );
}

#[test]
fn no_replacement_when_destination_exists_at_publication() {
    use std::os::unix::fs::MetadataExt;

    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let foreign = b"existing synthetic preparation";
    let mut existing_inode = None;
    let result =
        journal.prepare_transaction_with(&lab.root, &lab.binding, &before, |file, point| {
            if point == StageSync::PreparedPayload {
                let path = lab.prepared();
                let mut existing = OpenOptions::new().create_new(true).write(true).open(path)?;
                existing.write_all(foreign)?;
                existing_inode = Some(existing.metadata()?.ino());
            }
            file.sync_all()
        });
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::AlreadyExists));
    assert_eq!(fs::read(lab.prepared()).unwrap(), foreign);
    assert_eq!(
        Some(fs::metadata(lab.prepared()).unwrap().ino()),
        existing_inode
    );
    assert!(lab.pending().exists());
    lab.unchanged_slot();
}

#[test]
fn acknowledgment_refuses_namespace_replacement_and_keeps_staged_evidence() {
    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let retained = lab.root.join("receipts/demo-retained-fixture");
    let result =
        journal.prepare_transaction_with(&lab.root, &lab.binding, &before, |file, point| {
            if point == StageSync::PreparedRoot {
                fs::rename(lab.root.join("receipts/demo"), &retained)?;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(lab.root.join("receipts/demo"))?;
            }
            file.sync_all()
        });
    assert!(matches!(result, Err(error) if error.to_string().contains("purge namespace")));
    assert!(retained.join("purge.a1.prepared.json").exists());
    assert!(lab.pending().exists() && !lab.prepared().exists());
    lab.unchanged_slot();
}

#[test]
fn completes_exact_held_slot_disk_last_after_sync_and_keeps_fence() {
    use super::cleanup::CompletionSync;
    let lab = Lab::new("confirmed");
    fs::write(lab.root.join("demo/instance.conf"), b"synthetic registry").unwrap();
    let before = lab.snapshot();
    let journal = lab.journal();
    let proof = journal
        .prepare_transaction(&lab.root, &lab.binding, &before)
        .unwrap();
    let initial_fence = fs::read(lab.pending()).unwrap();
    let initial_prepared = fs::read(lab.prepared()).unwrap();
    let mut order = Vec::new();
    proof
        .complete_with(&lab.root, |file, point| {
            order.push(point);
            if point == CompletionSync::SlotBeforeDisk {
                assert!(lab.root.join("demo/disk.json").exists());
                assert!(!lab.root.join("demo/overlay.img").exists());
                assert!(!lab.root.join("demo/instance.conf").exists());
            } else if point == CompletionSync::CompletedPayload {
                assert!(!lab.root.join("demo").exists());
                assert_eq!(
                    order[..3],
                    [
                        CompletionSync::SlotBeforeDisk,
                        CompletionSync::SlotAfterDisk,
                        CompletionSync::RemovedParent
                    ]
                );
            }
            file.sync_all()
        })
        .unwrap();
    let completed = fs::read(lab.root.join("receipts/demo/purge.a1.completed.json")).unwrap();
    let prepared: serde_json::Value = serde_json::from_slice(&initial_prepared).unwrap();
    let completed: serde_json::Value = serde_json::from_slice(&completed).unwrap();
    assert_eq!(completed["stamp"], prepared["stamp"]);
    assert_eq!(completed["phase"], "completed");
    assert_eq!(fs::read(lab.pending()).unwrap(), initial_fence);
    assert_eq!(fs::read(lab.prepared()).unwrap(), initial_prepared);
}

#[test]
fn unfamiliar_or_substituted_leaves_refuse_without_removing_any_payload() {
    for case in ["unknown", "symlink", "hardlink", "replacement", "pointer"] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        let proof = journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .unwrap();
        let disk = lab.root.join("demo/disk.json");
        let overlay = lab.root.join("demo/overlay.img");
        let unknown = lab.root.join("demo/unfamiliar");
        match case {
            "unknown" => fs::write(&unknown, b"preserve").unwrap(),
            "symlink" => std::os::unix::fs::symlink(&overlay, &unknown).unwrap(),
            "hardlink" => fs::hard_link(&overlay, &unknown).unwrap(),
            "replacement" => {
                fs::rename(&overlay, lab.root.join("old-overlay")).unwrap();
                fs::write(&overlay, b"preserve").unwrap();
            }
            "pointer" => fs::write(
                lab.root.join("receipts/demo/resume.json"),
                br#"{"attempt_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
            )
            .unwrap(),
            _ => unreachable!(),
        }
        assert!(proof.complete(&lab.root).is_err(), "{case}");
        assert!(
            disk.exists() && overlay.exists() && lab.pending().exists(),
            "{case}"
        );
        assert!(
            !lab.root
                .join("receipts/demo/purge.a1.completed.json")
                .exists(),
            "{case}"
        );
    }
}

#[test]
fn a_pre_disk_sync_error_retains_disk_proof_and_fence() {
    use super::cleanup::CompletionSync;
    let lab = Lab::new("confirmed");
    let before = lab.snapshot();
    let journal = lab.journal();
    let proof = journal
        .prepare_transaction(&lab.root, &lab.binding, &before)
        .unwrap();
    let result = proof.complete_with(&lab.root, |file, point| {
        if point == CompletionSync::SlotBeforeDisk {
            Err(io::Error::other("synthetic slot sync error"))
        } else {
            file.sync_all()
        }
    });
    assert!(matches!(result, Err(error) if error.to_string() == "synthetic slot sync error"));
    assert!(lab.root.join("demo/disk.json").exists() && lab.pending().exists());
    assert!(
        !lab.root
            .join("receipts/demo/purge.a1.completed.json")
            .exists()
    );
}

#[test]
fn completion_sync_faults_never_acknowledge_and_leave_fence() {
    use super::cleanup::CompletionSync;
    for failed in [
        CompletionSync::SlotAfterDisk,
        CompletionSync::RemovedParent,
        CompletionSync::CompletedPayload,
        CompletionSync::ReceiptScope,
        CompletionSync::ReceiptNamespace,
        CompletionSync::StateRoot,
    ] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        let proof = journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .unwrap();
        let fence = fs::read(lab.pending()).unwrap();
        let prepared = fs::read(lab.prepared()).unwrap();
        let result = proof.complete_with(&lab.root, |file, point| {
            if point == failed {
                Err(io::Error::other("synthetic completion sync refusal"))
            } else {
                file.sync_all()
            }
        });
        assert!(
            matches!(result, Err(error) if error.to_string() == "synthetic completion sync refusal")
        );
        assert_eq!(fs::read(lab.pending()).unwrap(), fence);
        assert_eq!(fs::read(lab.prepared()).unwrap(), prepared);
        let visible = matches!(
            failed,
            CompletionSync::ReceiptScope
                | CompletionSync::ReceiptNamespace
                | CompletionSync::StateRoot
        );
        assert_eq!(
            lab.root
                .join("receipts/demo/purge.a1.completed.json")
                .exists(),
            visible
        );
    }
}

// Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[test]
fn exact_absence_and_receipt_pointer_are_rechecked_before_publication() {
    use super::cleanup::CompletionSync;
    for substitute_slot in [true, false] {
        let lab = Lab::new("confirmed");
        let before = lab.snapshot();
        let journal = lab.journal();
        let proof = journal
            .prepare_transaction(&lab.root, &lab.binding, &before)
            .unwrap();
        let result = proof.complete_with(&lab.root, |file, point| {
            if point == CompletionSync::RemovedParent {
                if substitute_slot {
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(lab.root.join("demo"))?;
                    fs::write(lab.root.join("demo/unrelated"), b"keep")?;
                } else {
                    fs::write(
                        lab.root.join("receipts/demo/resume.json"),
                        br#"{"attempt_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
                    )?;
                }
            }
            file.sync_all()
        });
        assert!(result.is_err());
        assert!(lab.pending().exists() && lab.prepared().exists());
        assert!(
            !lab.root
                .join("receipts/demo/purge.a1.completed.json")
                .exists()
        );
        if substitute_slot {
            assert_eq!(fs::read(lab.root.join("demo/unrelated")).unwrap(), b"keep");
        }
    }
}

#[test]
fn darwin_dirent_name_must_fit_the_actual_packed_record_and_include_one_nul() {
    use super::cleanup::dirent_name_extent;

    let offset = std::mem::offset_of!(libc::dirent, d_name);
    assert_eq!(dirent_name_extent(1, offset + 2).unwrap(), 2);
    assert_eq!(dirent_name_extent(1023, offset + 1024).unwrap(), 1024);
    for (name_len, record_len) in [
        (0, offset + 1),
        (1, 0),
        (1, offset + 1),
        (1023, offset + 1023),
        (1024, offset + 1025),
        (usize::MAX, usize::MAX),
    ] {
        assert!(dirent_name_extent(name_len, record_len).is_err());
    }
    let extent = dirent_name_extent(3, offset + 4).unwrap();
    assert!(std::ffi::CStr::from_bytes_with_nul(&b"abc\0"[..extent]).is_ok());
    assert!(std::ffi::CStr::from_bytes_with_nul(&b"abcd"[..extent]).is_err());
    assert!(std::ffi::CStr::from_bytes_with_nul(&b"a\0c\0"[..extent]).is_err());
}
