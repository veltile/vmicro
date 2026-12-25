//! Test-only module: the fixtures drive deliberately failing inputs, and
//! the fail-fast unwrap/panic keeps a broken fixture loud instead of
//! silently passing. Scoped test allowance sanctioned by the r11-s3 brief.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const BINDING: Binding<'static> = Binding {
    name: "lab-vz",
    owner: "owner-vz",
    generation: "0123456789ab",
    attempt: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    disk: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    claim: "cccccccccccccccccccccccccccccccc",
    pid: 1_000_000_000,
    proc_start: 2717,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir();
        let root = loop {
            let nonce = SERIAL.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("vztproof-{}-{nonce}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create private fixture: {error}"),
            }
        };
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("terminals"))
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("terminals").join(BINDING.name))
            .unwrap();
        Self(root)
    }

    fn terminal(&self) -> PathBuf {
        self.0
            .join("terminals")
            .join(BINDING.name)
            .join(format!("{}.json", BINDING.attempt))
    }

    fn exact(
        &self,
        sync: impl FnMut(&File, SyncStage) -> io::Result<()>,
    ) -> io::Result<EligibleTerminal<'static>> {
        prove_stop(
            &self.0,
            &BINDING,
            &ProcessObservation::ExactDeath(BINDING),
            &RunnerFlush::Confirmed(BINDING),
            sync,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sealed_fixture(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

fn terminal() -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "name": BINDING.name,
        "generation": BINDING.generation,
        "attempt_id": BINDING.attempt,
        "monotonic_ns": 12,
        "stop_reason": "requested",
        "provider_state": "stopped", "stop_control_claim_id": BINDING.claim,
        "spawn_claim_id": BINDING.claim,
        "flush_outcome": "unknown"
    })
}

fn real_sync(file: &File, _: SyncStage) -> io::Result<()> {
    file.sync_all()
}
fn unexpected_sync(_: &File, _: SyncStage) -> io::Result<()> {
    panic!("invalid proof must not reach sync")
}

#[test]
fn exact_terminal_and_independent_inputs_sync_the_chain_in_order() {
    let f = Fixture::new();
    let bytes = serde_json::to_vec(&terminal()).unwrap();
    sealed_fixture(&f.terminal(), &bytes);
    let mut steps = Vec::new();
    let proof = f
        .exact(|file, stage| {
            steps.push(stage);
            real_sync(file, stage)
        })
        .unwrap();
    assert_eq!(
        steps,
        [
            SyncStage::Payload,
            SyncStage::InstanceScope,
            SyncStage::Terminals,
            SyncStage::StateRoot
        ]
    );
    assert_eq!(
        proof,
        EligibleTerminal {
            binding: BINDING,
            terminal_sha256: crate::sha256_hex(&bytes)
        }
    );
    assert_eq!(fs::read(f.terminal()).unwrap(), bytes);
    assert!(!f.0.join("receipts").exists());
}

#[test]
fn unrelated_death_or_unconfirmed_runner_flush_never_passes() {
    let f = Fixture::new();
    sealed_fixture(&f.terminal(), &serde_json::to_vec(&terminal()).unwrap());
    for (death, flush) in [
        (
            ProcessObservation::Unconfirmed,
            RunnerFlush::Confirmed(BINDING),
        ),
        (
            ProcessObservation::ExactDeath(Binding {
                proc_start: 9,
                ..BINDING
            }),
            RunnerFlush::Confirmed(BINDING),
        ),
        (
            ProcessObservation::ExactDeath(BINDING),
            RunnerFlush::Unconfirmed,
        ),
        (
            ProcessObservation::ExactDeath(BINDING),
            RunnerFlush::Confirmed(Binding {
                disk: "dddddddddddddddddddddddddddddddd",
                ..BINDING
            }),
        ),
    ] {
        assert_eq!(
            prove_stop(&f.0, &BINDING, &death, &flush, unexpected_sync)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn preview_signal_terminals_and_wrong_control_claims_never_authorize_retirement() {
    for invalid in [None, Some("99999999999999999999999999999999")] {
        let fixture = Fixture::new();
        let mut event = terminal();
        if let Some(claim) = invalid {
            event["stop_control_claim_id"] = serde_json::json!(claim);
        } else {
            event
                .as_object_mut()
                .unwrap()
                .remove("stop_control_claim_id");
        }
        sealed_fixture(&fixture.terminal(), &serde_json::to_vec(&event).unwrap());
        assert!(fixture.exact(real_sync).is_err());
    }
}

#[test]
// MAX_EVENT_BYTES is a small protocol constant, far below usize range.
#[allow(clippy::cast_possible_truncation)]
fn missing_legacy_and_invalid_exact_terminal_are_not_proof() {
    let f = Fixture::new();
    let legacy = f.0.join("terminals").join(format!("{}.json", BINDING.name));
    sealed_fixture(&legacy, &serde_json::to_vec(&terminal()).unwrap());
    assert_eq!(
        f.exact(unexpected_sync).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    for (key, wrong) in [
        ("schema", serde_json::json!(2)),
        ("name", serde_json::json!("other")),
        ("generation", serde_json::json!("2")),
        ("attempt_id", serde_json::json!("other")),
        ("spawn_claim_id", serde_json::json!("other")),
        ("monotonic_ns", serde_json::json!(0)),
        ("stop_reason", serde_json::json!("helper_exit")),
        ("provider_state", serde_json::json!("running")),
        ("flush_outcome", serde_json::json!("confirmed")),
    ] {
        let mut bytes = terminal();
        bytes[key] = wrong;
        sealed_fixture(&f.terminal(), &serde_json::to_vec(&bytes).unwrap());
        assert_eq!(
            f.exact(unexpected_sync).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{key}"
        );
        fs::remove_file(f.terminal()).unwrap();
    }
    sealed_fixture(&f.terminal(), &[b' '; (MAX_EVENT_BYTES + 1) as usize]);
    assert_eq!(
        f.exact(unexpected_sync).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn aliases_and_writable_evidence_are_refused_before_sync() {
    let f = Fixture::new();
    let leaf = f.terminal();
    let other = f.0.join("terminal-copy");
    sealed_fixture(&other, &serde_json::to_vec(&terminal()).unwrap());
    symlink(&other, &leaf).unwrap();
    assert!(f.exact(unexpected_sync).is_err());
    fs::remove_file(&leaf).unwrap();
    fs::hard_link(&other, &leaf).unwrap();
    assert!(f.exact(unexpected_sync).is_err());
    fs::remove_file(&leaf).unwrap();
    fs::rename(&other, &leaf).unwrap();
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(f.exact(unexpected_sync).is_err());
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o600)).unwrap();
    let namespace = f.0.join("terminals");
    let offset = f.0.join("held-namespace");
    fs::rename(&namespace, &offset).unwrap();
    symlink(&offset, &namespace).unwrap();
    assert!(f.exact(unexpected_sync).is_err());
}

#[test]
fn every_sync_failure_denies_even_valid_bytes() {
    let f = Fixture::new();
    let bytes = serde_json::to_vec(&terminal()).unwrap();
    sealed_fixture(&f.terminal(), &bytes);
    for (fail_at, stage) in [
        SyncStage::Payload,
        SyncStage::InstanceScope,
        SyncStage::Terminals,
        SyncStage::StateRoot,
    ]
    .into_iter()
    .enumerate()
    {
        let mut actual = Vec::new();
        let error = f
            .exact(|_, step| {
                actual.push(step);
                if step == stage {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "injected sync failure");
        assert_eq!(actual.len(), fail_at + 1);
        assert_eq!(fs::read(f.terminal()).unwrap(), bytes);
    }
}

// Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[test]
fn replacement_or_changed_bytes_after_sync_refuse() {
    for replace in [true, false] {
        let f = Fixture::new();
        let bytes = serde_json::to_vec(&terminal()).unwrap();
        let path = f.terminal();
        sealed_fixture(&path, &bytes);
        let result = f.exact(|file, step| {
            real_sync(file, step)?;
            if step == SyncStage::StateRoot {
                if replace {
                    fs::rename(&path, f.0.join("old-terminal"))?;
                    sealed_fixture(&path, &bytes);
                } else {
                    let mut changed = terminal();
                    changed["monotonic_ns"] = serde_json::json!(13);
                    fs::write(&path, serde_json::to_vec(&changed).unwrap())?;
                }
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}

const fn ordinary_receipt() -> crate::StopReceiptWrite<'static> {
    crate::StopReceiptWrite {
        name: BINDING.name,
        generation: Some(BINDING.generation),
        disk_id: Some(BINDING.disk),
        attempt_id: BINDING.attempt,
        owner_run_id: Some(BINDING.owner),
        stopped_unix: 19,
        flush: "confirmed",
        schema: 1,
        vz_retirement_proof: None,
    }
}

#[test]
fn ordinary_confirmed_flush_serializes_without_retirement_proof() {
    let old = serde_json::to_value(ordinary_receipt()).unwrap();
    assert_eq!(old["flush"], "confirmed");
    assert!(old.get("vz_retirement_proof").is_none());
    let read = crate::decode_receipt(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(read.attempt_id.as_deref(), Some(BINDING.attempt));
}

#[test]
fn optional_payload_is_bound_and_remains_readable_as_an_ordinary_receipt() {
    let f = Fixture::new();
    let bytes = serde_json::to_vec(&terminal()).unwrap();
    sealed_fixture(&f.terminal(), &bytes);
    let proof = link_control_cleanup(f.exact(real_sync).unwrap(), b"exact intent", b"exact flush");
    let candidate =
        with_retirement_proof(ordinary_receipt(), &proof, ReceiptSlot::NewScoped).unwrap();
    let wire = serde_json::to_value(candidate).unwrap();
    assert_eq!(
        wire["vz_retirement_proof"],
        serde_json::json!({
            "schema": 1,
            "spawn_claim_id": BINDING.claim,
            "terminal_sha256": crate::sha256_hex(&bytes),
            "stop_intent_sha256": crate::sha256_hex(b"exact intent"),
            "flush_witness_sha256": crate::sha256_hex(b"exact flush"),
            "helper_pid": BINDING.pid,
            "helper_proc_start": BINDING.proc_start,
        })
    );
    let expected = serde_json::to_vec(&wire).unwrap();
    // Existing persistence machinery is compatible with the payload. This
    // is an isolated vacant fixture, not a proof of exclusivity on a live path.
    let namespace = f.0.join("receipts");
    let dir = namespace.join(BINDING.name);
    let path = dir.join(format!("{}.json", BINDING.attempt));
    assert!(!path.exists());
    let store = crate::receipt_storage::ReceiptStore::open(&f.0, &namespace, &dir).unwrap();
    let artifact = crate::receipt_storage::ReceiptArtifact::Stop;
    store.publish(artifact, &path, &expected).unwrap();
    store.sync_existing(artifact, &path).unwrap();
    let observed = fs::read(&path).unwrap();
    assert_eq!(observed, expected);
    let old_view = crate::decode_receipt(&observed).unwrap();
    assert_eq!(old_view.flush, "confirmed");
    assert_eq!(old_view.generation.as_deref(), Some(BINDING.generation));
    assert_eq!(old_view.disk_id.as_deref(), Some(BINDING.disk));
}

#[test]
fn existing_legacy_or_mismatched_receipt_is_never_backfilled() {
    let f = Fixture::new();
    sealed_fixture(&f.terminal(), &serde_json::to_vec(&terminal()).unwrap());
    let proof = link_control_cleanup(f.exact(real_sync).unwrap(), b"exact intent", b"exact flush");
    for (receipt, slot) in [
        (ordinary_receipt(), ReceiptSlot::Existing),
        (ordinary_receipt(), ReceiptSlot::LegacyOrUnknown),
        (
            crate::StopReceiptWrite {
                flush: "skipped",
                ..ordinary_receipt()
            },
            ReceiptSlot::NewScoped,
        ),
        (
            crate::StopReceiptWrite {
                owner_run_id: Some("foreign"),
                ..ordinary_receipt()
            },
            ReceiptSlot::NewScoped,
        ),
        (
            crate::StopReceiptWrite {
                attempt_id: "wrong",
                ..ordinary_receipt()
            },
            ReceiptSlot::NewScoped,
        ),
        (
            crate::StopReceiptWrite {
                generation: None,
                ..ordinary_receipt()
            },
            ReceiptSlot::NewScoped,
        ),
        (
            crate::StopReceiptWrite {
                disk_id: None,
                ..ordinary_receipt()
            },
            ReceiptSlot::NewScoped,
        ),
    ] {
        assert!(with_retirement_proof(receipt, &proof, slot).is_err());
    }
    let encoded =
        with_retirement_proof(ordinary_receipt(), &proof, ReceiptSlot::NewScoped).unwrap();
    assert!(with_retirement_proof(encoded, &proof, ReceiptSlot::NewScoped).is_err());
    assert!(!f.0.join("receipts").exists());
}
