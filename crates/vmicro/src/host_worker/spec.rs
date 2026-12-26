//! Canonical root worker input, constructed from an independently anchored target.

use crate::firecracker_launch_journal::Binding;
use crate::{SpawnInput, decode_firecracker_spawn_spec};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ROOT: &str = "/var/lib/veltile/scopes";
const RUNTIME_ROOT: &str = "/var/lib/veltile/r";
const WORKSPACE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateTarget {
    pub(super) root_scope_key: String,
    pub(super) runtime_id: String,
    pub(super) name: String,
    pub(super) generation: String,
    pub(super) attempt: String,
    pub(super) disk: String,
    pub(super) owner: String,
    pub(super) image_sha256: String,
    pub(super) cpu: u32,
    pub(super) guest_memory_mib: u64,
    pub(super) charged_memory_mib: u64,
    pub(super) provider_memory_max_bytes: u64,
    pub(super) workspace_bytes: u64,
    pub(super) charged_disk_bytes: u64,
    pub(super) kernel_bytes: u64,
    pub(super) rootfs_bytes: u64,
    pub(super) firecracker_bytes: u64,
    pub(super) engine_spawn_sha256: String,
}

pub(super) fn disk_charge(
    workspace: u64,
    kernel: u64,
    rootfs: u64,
    firecracker: u64,
) -> Option<u64> {
    if workspace != WORKSPACE_BYTES
        || !(1..=128 << 20).contains(&kernel)
        || !(1..=4 << 30).contains(&rootfs)
        || !(1..=128 << 20).contains(&firecracker)
    {
        return None;
    }
    kernel
        .checked_add(rootfs)?
        .checked_mul(3)?
        .checked_add(workspace)?
        .checked_add(firecracker)?
        .checked_add(64 << 20)
}
pub(super) fn memory_charge(guest_mib: u64, max_bytes: u64) -> Option<u64> {
    let guest = guest_mib.checked_mul(1 << 20)?;
    if guest == 0 || max_bytes < guest {
        return None;
    }
    max_bytes
        .checked_add((1 << 20) - 1)
        .map(|bytes| bytes / (1 << 20))
}

fn exact_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|byte| byte != b'0')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug)]
pub(super) struct CanonicalWorkerSpec {
    scope: PathBuf,
    engine: PathBuf,
    input: Vec<u8>,
    binding: Binding,
}

impl CanonicalWorkerSpec {
    // This is a pure derivation, not authority. The caller must prove the
    // independently read anchored Create target before constructing a worker.
    pub(super) fn derive(target: &CreateTarget) -> Result<Self, String> {
        if !exact_hex(&target.root_scope_key, 64)
            || !exact_hex(&target.runtime_id, 20)
            || !exact_hex(&target.image_sha256, 64)
            || !exact_hex(&target.engine_spawn_sha256, 64)
            || target.attempt != target.disk
            || disk_charge(
                target.workspace_bytes,
                target.kernel_bytes,
                target.rootfs_bytes,
                target.firecracker_bytes,
            ) != Some(target.charged_disk_bytes)
            || memory_charge(target.guest_memory_mib, target.provider_memory_max_bytes)
                != Some(target.charged_memory_mib)
            || target.cpu == 0
        {
            return Err("HOLD: worker target is not an exact supported Create".into());
        }
        let memory_mb =
            u32::try_from(target.guest_memory_mib).map_err(|_| "HOLD: worker memory range")?;
        let scope = Path::new(ROOT).join(&target.root_scope_key);
        let engine = Path::new(RUNTIME_ROOT).join(&target.runtime_id);
        let slot = engine.join(&target.name);
        // Derive rather than interpreting caller image, overlay or socket paths.
        // Engine spec is a separate commitment from the caller's manifest.
        let input = serde_json::to_vec(&serde_json::json!({
            "attempt_id":target.attempt,
            "cpu":target.cpu,
            "disk_id":target.disk,
            "generation":target.generation,
            "image":scope,
            "image_digest":format!("sha256:{}",target.image_sha256),
            "intent":"create",
            "memory_mb":memory_mb,
            "name":target.name,
            "overlay":slot.join("overlay.img"),
            "owner_run_id":target.owner,
            "vsock_port_id":1024,
            "vsock_socket":slot.join("rpc.sock")
        }))
        .map_err(|error| error.to_string())?;
        let spec = decode_firecracker_spawn_spec(&input)?;
        let binding = Binding::from_spec(&spec, &input)?;
        if binding.spec_sha256 != target.engine_spawn_sha256 {
            return Err("HOLD: independently committed worker spec differs".into());
        }
        Ok(Self {
            scope,
            engine,
            input,
            binding,
        })
    }

    pub(super) fn check_layout(&self) -> Result<(), String> {
        // The independently enrolled short runtime id is not a truncated
        // scope key or alias. Still check the real sockaddr_un layout.
        crate::firecracker::firecracker_layout(
            &self.engine,
            "firecracker",
            &crate::jail_short_id(&self.binding.attempt),
        )
        .map(drop)
    }

    pub(super) const fn binding(&self) -> &Binding {
        &self.binding
    }
    pub(super) fn scope(&self) -> &Path {
        &self.scope
    }
    pub(super) fn engine(&self) -> &Path {
        &self.engine
    }
    pub(super) fn input(&self) -> &[u8] {
        &self.input
    }

    pub(super) fn launch_spec(&self) -> Result<SpawnInput, String> {
        let spec = decode_firecracker_spawn_spec(&self.input)?;
        if Binding::from_spec(&spec, &self.input)? != self.binding {
            return Err("HOLD: immutable worker binding changed".into());
        }
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::{CanonicalWorkerSpec, CreateTarget, ROOT, RUNTIME_ROOT, WORKSPACE_BYTES};
    use std::path::Path;

    fn target() -> CreateTarget {
        let scope_key = "2".repeat(64);
        let scope = Path::new(ROOT).join(&scope_key);
        let runtime_id = "7".repeat(20);
        let slot = Path::new(RUNTIME_ROOT).join(&runtime_id).join("alpha");
        let attempt = "3".repeat(32);
        let input = serde_json::to_vec(&serde_json::json!({
            "attempt_id":attempt,"cpu":2,"disk_id":attempt,"generation":"4".repeat(32),
            "image":scope,"image_digest":format!("sha256:{}","5".repeat(64)),
            "intent":"create","memory_mb":512,"name":"alpha",
            "overlay":slot.join("overlay.img"),"owner_run_id":format!("p{}","6".repeat(64)),
            "vsock_port_id":1024,"vsock_socket":slot.join("rpc.sock")
        }))
        .unwrap();
        CreateTarget {
            root_scope_key: scope_key,
            runtime_id,
            name: "alpha".into(),
            generation: "4".repeat(32),
            attempt: attempt.clone(),
            disk: attempt,
            owner: format!("p{}", "6".repeat(64)),
            image_sha256: "5".repeat(64),
            cpu: 2,
            guest_memory_mib: 512,
            charged_memory_mib: 512,
            provider_memory_max_bytes: 512 << 20,
            workspace_bytes: WORKSPACE_BYTES,
            charged_disk_bytes: super::disk_charge(WORKSPACE_BYTES, 32, 64, 48).unwrap(),
            kernel_bytes: 32,
            rootfs_bytes: 64,
            firecracker_bytes: 48,
            engine_spawn_sha256: crate::sha256_hex(&input),
        }
    }

    #[test]
    fn worker_spec_uses_independently_short_runtime_and_full_root_scope() {
        let target = target();
        let spec = CanonicalWorkerSpec::derive(&target).unwrap();
        assert_eq!(spec.binding().spec_sha256, target.engine_spawn_sha256);
        assert_eq!(
            spec.engine(),
            Path::new(RUNTIME_ROOT).join(&target.runtime_id)
        );
        assert_ne!(spec.engine(), spec.scope());
        assert_eq!(
            spec.launch_spec().unwrap().image.as_deref(),
            Some(spec.scope())
        );
        assert!(spec.check_layout().is_ok());
    }

    #[test]
    fn worker_spec_refuses_substituted_scope_spec_and_resume_disk() {
        let mut bad = target();
        bad.root_scope_key = "../outside".into();
        assert!(CanonicalWorkerSpec::derive(&bad).is_err());
        let mut bad = target();
        bad.runtime_id = "2".repeat(64);
        assert!(CanonicalWorkerSpec::derive(&bad).is_err());
        let mut bad = target();
        bad.engine_spawn_sha256 = "a".repeat(64);
        assert!(CanonicalWorkerSpec::derive(&bad).is_err());
        let mut bad = target();
        bad.disk = "a".repeat(32);
        assert!(CanonicalWorkerSpec::derive(&bad).is_err());
        let mut bad = target();
        bad.charged_disk_bytes -= 1;
        assert!(CanonicalWorkerSpec::derive(&bad).is_err());
    }
    #[test]
    fn exact_worker_charge_accounts_for_actual_provider_memory_and_storage() {
        let mut target = target();
        target.provider_memory_max_bytes += 1;
        assert!(CanonicalWorkerSpec::derive(&target).is_err());
        target.charged_memory_mib += 1;
        assert!(CanonicalWorkerSpec::derive(&target).is_ok());
        target.rootfs_bytes = 4_u64 << 30 | 1;
        assert!(CanonicalWorkerSpec::derive(&target).is_err());
        assert!(super::disk_charge(WORKSPACE_BYTES, u64::MAX, 64, 48).is_none());
    }
}
