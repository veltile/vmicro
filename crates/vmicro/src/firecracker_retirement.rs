//! Completion evidence for Firecracker's external workspace. A stop alone
//! never authorizes reuse. Only a completed purge can publish this record.
#[cfg(test)]
use super::{
    ReceiptArtifact, ReceiptStore, ResolvedPaths, StopReceipt, evidence_bytes, evidence_path,
    read_resume_receipt_ref, receipt_scope, sha256_hex,
};
#[cfg(test)]
use std::{fs, path::PathBuf};

#[cfg(target_os = "linux")]
mod transaction;
#[cfg(all(target_os = "linux", test))]
#[allow(
    clippy::redundant_pub_crate,
    reason = "private integration fixture accessed by launch journal tests"
)]
pub(crate) use transaction::exercise_fixture;
#[cfg(target_os = "linux")]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private Linux retirement preflight consumed by the CLI"
)]
pub(super) use transaction::{
    purge_generation, purge_generation_bound, read_completed, sibling_purge_binding_shape,
};

/// Original pre-release file incarnation from the independently verified v2
/// provider pending record. This value is not authority by itself.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only cross-module proof type; public visibility violates unreachable_pub"
)]
pub(crate) struct RetirementOutputSeal {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
    pub birth_seconds: i64,
    pub birth_nanos: u32,
}

/// First-catalog private Purge must bind both exact original output leaves.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only cross-module proof type; public visibility violates unreachable_pub"
)]
pub(crate) struct RetirementLogWitness {
    pub log: RetirementOutputSeal,
    pub audit: RetirementOutputSeal,
}

/// The caller holds the lifecycle lock across admission and spawn. An
/// owner-less create can never bind to a completed retirement, so a scoped
/// history refuses it fail-closed: the retirement lockout must not be
/// bypassable by omitting the owner, and the retained disk is reachable
/// only through `resume`. A scope-free name bootstraps either way.
// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
// Structural debt (r11-s3 inventory): the helper signature mirrors the scenario table; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
#[cfg(test)]
pub(super) fn admit_create(
    name: &str,
    owner: Option<&str>,
    generation: &str,
    attempt: &str,
    disk: &str,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    if receipt_scope(name, paths)?.is_none() {
        return Ok(());
    }
    let Some(owner) = owner else {
        return Err(format!(
            "owner-less create on scoped history for {name}; recover via resume"
        ));
    };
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

// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
#[allow(clippy::redundant_pub_crate)]
#[cfg(test)]
pub(super) struct Proof {
    pub receipt: StopReceipt,
    directory: PathBuf,
    bytes: Vec<u8>,
}

#[cfg(test)]
impl Proof {
    pub(super) fn current(name: &str, paths: &ResolvedPaths) -> Result<Self, String> {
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
        // Invariant: `Proof::current` admits only receipts carrying a valid
        // generation, so this projection can never see a `None` there.
        #[allow(clippy::unwrap_used)]
        let generation = self.receipt.generation.as_deref().unwrap();
        format!("workspace-{}-{generation}.ext4", self.receipt.name)
    }

    pub(super) fn matches(&self, target: &super::purge_guard::PurgeTarget<'_>) -> bool {
        self.receipt.name == target.name
            && self.receipt.generation.as_deref() == Some(target.generation)
            && self.receipt.attempt_id.as_deref() == target.attempt
            && self.receipt.owner_run_id.as_deref() == target.owner
            && self.receipt.disk_id.as_deref() == target.disk_id
    }

    pub(super) fn prepare(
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
        let artifacts =
            super::firecracker::ProviderArtifacts::parse(&raw, &paths.state_dir, target.name)?;
        let proof = Self::current(target.name, paths)?;
        if !proof.matches(target) || artifacts.workspace != proof.workspace() {
            return Err("provider workspace or stop binding mismatch".into());
        }
        Ok(Some(proof))
    }

    fn workspace_gone(&self, paths: &ResolvedPaths) -> bool {
        matches!(fs::symlink_metadata(paths.state_dir.join(self.workspace())),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    }

    pub(super) fn publish(&self, paths: &ResolvedPaths) -> Result<(), String> {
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

    pub(super) fn verified(name: &str, paths: &ResolvedPaths) -> Result<Self, String> {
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
    fn unowned_create_refuses_scoped_history_and_bootstraps_a_fresh_scope() {
        use std::os::unix::fs::PermissionsExt;
        let state = PathBuf::from("/tmp").join(format!(
            "fc-unowned-{}-{}",
            std::process::id(),
            super::super::fresh_generation()
        ));
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let paths = ResolvedPaths {
            state_dir: state.clone(),
            #[cfg(not(target_os = "linux"))]
            config_path: state.join("config.toml"),
            config: crate::Config::default(),
        };
        assert!(admit_create("demo", None, "abcd", "cccc", "dddd", &paths).is_ok());
        let dir = state.join("receipts/demo");
        fs::create_dir_all(&dir).unwrap();
        let attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        fs::write(
            dir.join(format!("{attempt}.json")),
            serde_json::json!({"schema":1,"name":"demo","attempt_id":attempt,"generation":"acbd","owner_run_id":"owner","disk_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","flush":"confirmed","stopped_unix":1}).to_string(),
        )
        .unwrap();
        fs::write(
            dir.join("resume.json"),
            serde_json::json!({"attempt_id":attempt}).to_string(),
        )
        .unwrap();
        let refusal = admit_create("demo", None, "abcd", "cccc", "dddd", &paths).unwrap_err();
        assert!(
            refusal.contains("owner-less create")
                && refusal.contains("demo")
                && refusal.contains("resume"),
            "{refusal}"
        );
        // The owned path keeps refusing a scope whose retirement is not
        // completed: the owner-less refusal never masks an owned admission.
        assert!(admit_create("demo", Some("owner"), "abcd", "cccc", "dddd", &paths).is_err());
        fs::remove_dir_all(state).unwrap();
    }
    /// Restricts a fixture directory's files to owner-only modes, mirroring
    /// the sealed state directories the provider produces in the live runs.
    #[cfg(target_os = "linux")]
    fn restrict_fixture_files(dir: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        for entry in fs::read_dir(dir).unwrap().flatten() {
            if entry.path().is_file() {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }
    // Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
    // Structural debt (r18-p1b inventory): the scenario walks the whole admission→proof→purge chain in one flow; splitting it would separate the case table from its assertions.
    #[allow(clippy::too_many_lines)]
    #[allow(clippy::cognitive_complexity)]
    #[test]
    fn retirement_requires_exact_receipt_and_completed_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let state = PathBuf::from("/tmp").join(format!(
            "fc-retire-{}-{}",
            std::process::id(),
            super::super::fresh_generation()
        ));
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let paths = ResolvedPaths {
            state_dir: state.clone(),
            #[cfg(not(target_os = "linux"))]
            config_path: state.join("config.toml"),
            config: crate::Config::default(),
        };
        let dir = state.join("receipts/demo");
        fs::create_dir_all(&dir).unwrap();
        let attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let disk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let receipt = dir.join(format!("{attempt}.json"));
        let body = serde_json::json!({"schema":1,"name":"demo","attempt_id":attempt,"generation":"acbd","owner_run_id":"owner","disk_id":disk,"flush":"confirmed","stopped_unix":1});
        fs::write(&receipt, body.to_string()).unwrap();
        fs::write(
            dir.join("resume.json"),
            serde_json::json!({"attempt_id":attempt}).to_string(),
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        let resolved = || ResolvedPaths {
            state_dir: state.clone(),
            #[cfg(not(target_os = "linux"))]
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
                restrict_fixture_files(&d);
            }
            // Old pathname-shaped records cannot authorize the new Linux
            // retirement route, even when the request asks for a flush.
            for flush_guest in [false, true] {
                let cmd = crate::Command::Purge {
                    name: "demo".into(),
                    generation: "acbd".into(),
                    attempt: Some(attempt.into()),
                    owner: Some("owner".into()),
                    disk_id: Some(disk.into()),
                    flush_guest,
                };
                assert_ne!(crate::run_resolved(cmd, &resolved()), 0);
                assert_eq!(fs::read(&workspace).unwrap(), b"disk");
                assert_eq!(
                    fs::read_to_string(slot.join("provider.json")).unwrap(),
                    manifest("acbd")
                );
                assert_eq!(fs::read_to_string(&receipt).unwrap(), body.to_string());
                assert!(Proof::verified("demo", &paths).is_err());
            }
        }
        // Pure legacy-proof fixture: simulate pre-existing cleanup to exercise
        // the historical receipt parser without calling a provider/Purge.
        fs::remove_dir_all(&slot).unwrap();
        assert!(proof.publish(&paths).is_err());
        fs::remove_file(&workspace).unwrap();
        proof.publish(&paths).unwrap();
        assert!(Proof::verified("demo", &paths).unwrap().matches(&target));
        let next = "cccccccccccccccccccccccccccccccc";
        assert!(admit_create("demo", Some("owner"), "abcd", next, next, &paths).is_ok());
        assert!(admit_create("demo", Some("other"), "abcd", next, next, &paths).is_err());
        assert!(admit_create("demo", Some("owner"), "acbd", next, next, &paths).is_err());
        assert!(admit_create("demo", Some("owner"), "abcd", attempt, next, &paths).is_err());
        assert!(admit_create("demo", Some("owner"), "abcd", next, disk, &paths).is_err());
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
            crate::write_stop_receipt("demo", &instance, true, &paths, Some(&lock)).unwrap();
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
