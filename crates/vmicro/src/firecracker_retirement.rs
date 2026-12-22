//! Completion evidence for Firecracker's external workspace. A stop alone
//! never authorizes reuse. Only a completed purge can publish this record.
use super::{
    ReceiptArtifact, ReceiptStore, ResolvedPaths, StopReceipt, evidence_bytes, evidence_path,
    read_resume_receipt_ref, receipt_scope, sha256_hex,
};
use std::{fs, path::PathBuf};

pub(super) struct NewRun<'a> {
    pub name: &'a str,
    pub owner: &'a str,
    pub generation: &'a str,
    pub attempt: &'a str,
    pub disk: &'a str,
}

/// The caller holds the lifecycle lock across admission and spawn.
pub(super) fn admit_create(
    NewRun {
        name,
        owner,
        generation,
        attempt,
        disk,
    }: NewRun<'_>,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    if receipt_scope(name, paths)?.is_none() {
        return Ok(());
    }
    let retired = Proof::verified(name, paths)?.receipt;
    if retired.owner_run_id.as_deref() != Some(owner)
        || retired.generation.as_deref() == Some(generation)
        || retired.attempt_id.as_deref() == Some(attempt)
        || retired.disk_id.as_deref() == Some(disk)
    {
        return Err("retired owner mismatch or reused run identity".into());
    }
    Ok(())
}

pub(super) struct Proof {
    pub receipt: StopReceipt,
    directory: PathBuf,
    bytes: Vec<u8>,
}

impl Proof {
    pub fn current(name: &str, paths: &ResolvedPaths) -> Result<Self, String> {
        let directory = receipt_scope(name, paths)?.ok_or("missing receipt scope")?;
        let receipt =
            read_resume_receipt_ref(name, &directory, paths)?.ok_or("missing resume reference")?;
        let attempt = receipt.attempt_id.as_deref().ok_or("missing attempt")?;
        let generation = receipt.generation.as_deref().ok_or("missing generation")?;
        if !super::is_valid_attempt_id(attempt)
            || !super::is_valid_generation(generation)
            || !receipt
                .disk_id
                .as_deref()
                .is_some_and(super::is_valid_attempt_id)
            || receipt.owner_run_id.as_deref().is_none_or(str::is_empty)
            || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
        {
            return Err("incomplete retirement binding".into());
        }
        let path = evidence_path(&paths.state_dir, "receipts", name, Some(attempt))?;
        let raw = evidence_bytes(&path)?.ok_or("missing scoped receipt")?;
        let exact = super::decode_receipt(&raw)?;
        if exact.name != receipt.name
            || exact.attempt_id != receipt.attempt_id
            || exact.owner_run_id != receipt.owner_run_id
            || exact.disk_id != receipt.disk_id
            || exact.generation != receipt.generation
            || exact.flush != receipt.flush
            || exact.stopped_unix != receipt.stopped_unix
            || exact.firecracker_stop_mode != receipt.firecracker_stop_mode
        {
            return Err("stop receipt changed during retirement".into());
        }
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema":"veltile.dev/firecracker-retirement/v1","name":name,
            "generation":generation,"attempt_id":attempt,"disk_id":receipt.disk_id,
            "owner_run_id":receipt.owner_run_id,"receipt_sha256":sha256_hex(&raw)
        }))
        .map_err(|e| e.to_string())?;
        Ok(Self {
            receipt,
            directory,
            bytes,
        })
    }

    fn marker(&self) -> PathBuf {
        self.directory.join("firecracker-retired.json")
    }

    fn workspace(&self) -> String {
        format!(
            "workspace-{}-{}.ext4",
            self.receipt.name,
            self.receipt.generation.as_deref().unwrap()
        )
    }

    pub fn matches(&self, target: &super::purge_guard::PurgeTarget<'_>) -> bool {
        self.receipt.name == target.name
            && self.receipt.generation.as_deref() == Some(target.generation)
            && self.receipt.attempt_id.as_deref() == target.attempt
            && self.receipt.owner_run_id.as_deref() == target.owner
            && self.receipt.disk_id.as_deref() == target.disk_id
    }

    #[cfg(test)]
    pub fn prepare(
        target: &super::purge_guard::PurgeTarget<'_>,
        paths: &ResolvedPaths,
    ) -> Result<Option<Self>, String> {
        if target.owner.is_none()
            || target.attempt.is_none()
            || target.disk_id.is_none()
            || receipt_scope(target.name, paths)?.is_none()
        {
            return Ok(None);
        }
        let manifest = paths.state_dir.join(target.name).join("provider.json");
        let Some(raw) = evidence_bytes(&manifest)? else {
            return Ok(None);
        };
        let artifacts = super::firecracker_artifacts::ProviderArtifacts::parse(
            &raw,
            &paths.state_dir,
            target.name,
        )?;
        let proof = Self::current(target.name, paths)?;
        if !proof.matches(target) || artifacts.workspace != proof.workspace() {
            return Err("provider workspace or stop binding mismatch".into());
        }
        Ok(Some(proof))
    }

    fn workspace_gone(&self, paths: &ResolvedPaths) -> bool {
        matches!(fs::symlink_metadata(paths.state_dir.join(self.workspace())),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    }

    pub fn publish(&self, paths: &ResolvedPaths) -> Result<(), String> {
        if !self.workspace_gone(paths)
            || !matches!(fs::symlink_metadata(paths.state_dir.join(&self.receipt.name)),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
            || Self::current(&self.receipt.name, paths)?.bytes != self.bytes
        {
            return Err("purge did not retire the exact instance".into());
        }
        let store = ReceiptStore::open(
            &paths.state_dir,
            &paths.state_dir.join("receipts"),
            &self.directory,
        )
        .map_err(|e| e.to_string())?;
        store
            .publish(ReceiptArtifact::Stop, &self.marker(), &self.bytes)
            .map_err(|e| e.to_string())
    }

    pub fn verified(name: &str, paths: &ResolvedPaths) -> Result<Self, String> {
        let proof = Self::current(name, paths)?;
        if !proof.workspace_gone(paths)
            || evidence_bytes(&proof.marker())?.as_ref() != Some(&proof.bytes)
        {
            return Err("no matching Firecracker purge completion".into());
        }
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_requires_exact_receipt_and_completed_cleanup() {
        let state = PathBuf::from("/tmp").join(format!(
            "fc-retire-{}-{}",
            std::process::id(),
            super::super::fresh_generation()
        ));
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let paths = ResolvedPaths {
            state_dir: state.clone(),
            config_path: state.join("config.toml"),
            config: crate::Config::default(),
        };
        let dir = state.join("receipts/demo");
        fs::create_dir_all(&dir).unwrap();
        let attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let receipt = dir.join(format!("{attempt}.json"));
        #[allow(unused_mut)]
        // Linux exercises strict CLI admission and replaces only its synthetic input.
        let mut body = serde_json::json!({"schema":1,"name":"demo","attempt_id":attempt,"generation":"acbd","owner_run_id":"owner","disk_id":disk,"flush":"confirmed","stopped_unix":1});
        fs::write(&receipt, body.to_string()).unwrap();
        fs::write(
            dir.join("resume.json"),
            serde_json::json!({"attempt_id":attempt}).to_string(),
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        let resolved = || ResolvedPaths {
            state_dir: state.clone(),
            config_path: state.join("config.toml"),
            config: crate::Config::default(),
        };
        let mut target = crate::purge_guard::PurgeTarget {
            name: "demo",
            generation: "acbd",
            owner: Some("owner"),
            attempt: Some(attempt),
            disk_id: Some(disk),
            flushed: true,
        };
        let slot = state.join("demo");
        fs::create_dir(&slot).unwrap();
        let manifest = |generation: &str| {
            serde_json::json!({"provider":"firecracker","jails":[format!("firecracker/{}",crate::jail_short_id(attempt))],"workspace":format!("workspace-demo-{generation}.ext4")}).to_string()
        };
        fs::write(slot.join("provider.json"), manifest("aaaa")).unwrap();
        assert!(Proof::prepare(&target, &paths).is_err());
        fs::write(slot.join("provider.json"), manifest("acbd")).unwrap();
        target.owner = Some("foreign");
        assert!(Proof::prepare(&target, &paths).is_err());
        target.owner = Some("owner");
        let proof = Proof::prepare(&target, &paths).unwrap().unwrap();
        assert!(Proof::verified("demo", &paths).is_err());
        assert!(proof.publish(&paths).is_err());
        let workspace = state.join(proof.workspace());
        fs::write(&workspace, b"disk").unwrap();
        #[cfg(target_os = "linux")]
        {
            fs::write(
                slot.join("disk.json"),
                serde_json::json!({"disk_id":disk}).to_string(),
            )
            .unwrap();
            for d in [state.join("receipts"), dir.clone(), slot.clone()] {
                fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
                for f in fs::read_dir(d).unwrap().flatten() {
                    if f.path().is_file() {
                        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o600)).unwrap();
                    }
                }
            }
            // CLI dispatch takes the absent-attempt path; legacy evidence may
            // support retirement, but must not acknowledge a flushed Stop.
            assert_eq!(
                crate::run_resolved(
                    crate::Command::Stop {
                        name: "demo".into(),
                        generation: Some("acbd".into()),
                        attempt: Some(attempt.into()),
                        owner: Some("owner".into()),
                        flush_guest: true,
                    },
                    resolved()
                ),
                1
            );
            let checked_purge = || crate::Command::Purge {
                name: "demo".into(),
                generation: "acbd".into(),
                attempt: Some(attempt.into()),
                owner: Some("owner".into()),
                disk_id: Some(disk.into()),
                flush_guest: false,
            };
            assert_eq!(crate::run_resolved(checked_purge(), resolved()), 1);
            assert_eq!(fs::read(&workspace).unwrap(), b"disk");
            body["firecracker_stop_mode"] =
                serde_json::json!("guest_shutdown_accepted_and_terminal_observed");
            fs::write(&receipt, body.to_string()).unwrap();
            let legacy = manifest("acbd").into_bytes();
            assert_eq!(crate::run_resolved(checked_purge(), resolved()), 1);
            assert_eq!(fs::read(slot.join("provider.json")).unwrap(), legacy);
            assert_eq!(fs::read(&workspace).unwrap(), b"disk");

            // Put a real benign live child behind an exact synthetic v2
            // terminal receipt. Even that binding cannot retire a live
            // process or mutate its objects.
            use std::process::{Command, Stdio};
            let mut child = Command::new("sh")
                .args(["-c", "read -r line; exit 0"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let birth = crate::process_start_token(pid).unwrap();
            let input = body.to_string();
            let old_proof = Proof::current("demo", &paths).unwrap();
            fs::remove_file(slot.join("provider.json")).unwrap();
            let v2 = crate::firecracker_history::publish_test_footprint(
                &paths,
                &crate::firecracker_artifacts::footprint::MachineBinding {
                    name: "demo".into(),
                    owner_run_id: "owner".into(),
                    generation: "acbd".into(),
                    disk_id: disk.into(),
                },
                attempt,
                (pid, birth),
                Some(input.as_bytes()),
            );
            assert_eq!(crate::run_resolved(checked_purge(), resolved()), 1);
            assert!(child.try_wait().unwrap().is_none());
            assert_eq!(fs::read(slot.join("provider.json")).unwrap(), v2);
            assert_eq!(fs::read(&receipt).unwrap(), input.as_bytes());
            assert_eq!(fs::read(&workspace).unwrap(), b"disk");
            assert!(Proof::verified("demo", &paths).is_err());
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());

            // Exercise the receipt store's own publication gate separately.
            // Real V2 stage/dispose and recovery have dedicated transaction
            // tests; no root-wide visibility is assumed in this unit test.
            fs::remove_dir_all(&slot).unwrap();
            assert!(old_proof.publish(&paths).is_err());
            fs::remove_file(&workspace).unwrap();
            old_proof.publish(&paths).unwrap();
            assert_eq!(crate::status("demo", &paths), 129);
        }
        #[cfg(not(target_os = "linux"))]
        {
            fs::remove_dir_all(&slot).unwrap();
            assert!(proof.publish(&paths).is_err());
            fs::remove_file(&workspace).unwrap();
            proof.publish(&paths).unwrap();
        }
        assert!(Proof::verified("demo", &paths).unwrap().matches(&target));
        let next = "cccccccccccccccccccccccccccccccc";
        assert!(
            admit_create(
                NewRun {
                    name: "demo",
                    owner: "owner",
                    generation: "abcd",
                    attempt: next,
                    disk: next
                },
                &paths
            )
            .is_ok()
        );
        assert!(
            admit_create(
                NewRun {
                    name: "demo",
                    owner: "other",
                    generation: "abcd",
                    attempt: next,
                    disk: next
                },
                &paths
            )
            .is_err()
        );
        assert!(
            admit_create(
                NewRun {
                    name: "demo",
                    owner: "owner",
                    generation: "acbd",
                    attempt: next,
                    disk: next
                },
                &paths
            )
            .is_err()
        );
        assert!(
            admit_create(
                NewRun {
                    name: "demo",
                    owner: "owner",
                    generation: "abcd",
                    attempt,
                    disk: next
                },
                &paths
            )
            .is_err()
        );
        assert!(
            admit_create(
                NewRun {
                    name: "demo",
                    owner: "owner",
                    generation: "abcd",
                    attempt: next,
                    disk
                },
                &paths
            )
            .is_err()
        );
        fs::write(&workspace, b"unexpected").unwrap();
        assert!(Proof::verified("demo", &paths).is_err());
        fs::remove_file(&workspace).unwrap();
        fs::write(&receipt, format!("{body} ")).unwrap();
        assert!(Proof::verified("demo", &paths).is_err());
        fs::write(&receipt, body.to_string()).unwrap();
        fs::write(dir.join("resume.json"), b"{}").unwrap();
        assert!(Proof::verified("demo", &paths).is_err());
        #[cfg(target_os = "linux")]
        {
            fs::write(
                dir.join("resume.json"),
                serde_json::json!({"attempt_id":attempt}).to_string(),
            )
            .unwrap();
            let lock = crate::lock_instance_lifecycle(&state, "demo").unwrap();
            let instance = crate::Instance {
                pid: 1,
                socket_path: state.join("socket"),
                image: "fixture".into(),
                created_unix: 1,
                generation: Some("abcd".into()),
                attempt_id: Some(next.into()),
                disk_id: Some(next.into()),
                spawn_claim_id: None,
                service_id: None,
                hyperv_vmid: None,
                owner_run_id: Some("owner".into()),
                proc_start: Some(1),
                transport: None,
                vsock_cid: None,
                forwards: Vec::new(),
            };
            fs::create_dir(&slot).unwrap();
            fs::write(
                slot.join("disk.json"),
                serde_json::json!({"disk_id":next}).to_string(),
            )
            .unwrap();
            crate::write_stop_receipt(
                "demo",
                &instance,
                true,
                &paths,
                crate::StopReceiptContext {
                    held: Some(&lock),
                    firecracker_stop_mode: Some(
                        crate::lifecycle::FirecrackerStopMode::GuestShutdownAcceptedAndTerminalObserved,
                    ),
                },
            )
            .unwrap();
            // No VM is present; the same CLI path can replay exact typed proof.
            assert_eq!(
                crate::run_resolved(
                    crate::Command::Stop {
                        name: "demo".into(),
                        generation: Some("abcd".into()),
                        attempt: Some(next.into()),
                        owner: Some("owner".into()),
                        flush_guest: true,
                    },
                    resolved()
                ),
                0
            );
            assert_eq!(
                crate::read_resume_receipt("demo", &paths)
                    .unwrap()
                    .unwrap()
                    .attempt_id
                    .as_deref(),
                Some(next)
            );
            assert!(Proof::verified("demo", &paths).is_err());
            assert_eq!(fs::read_to_string(&receipt).unwrap(), body.to_string());
        }
        fs::remove_dir_all(state).unwrap();
    }
}
