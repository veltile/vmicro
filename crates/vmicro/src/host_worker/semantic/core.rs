//! Exact shared generation field order and quota arithmetic.
use super::{Decision, Refusal};
use serde::{Deserialize, Serialize};
pub(in crate::host_worker) type Digest = [u8; 32];
/// A finite logical quota, not physical free host capacity.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Budget {
    pub vcpu: u32,
    pub memory_mib: u64,
    pub disk_bytes: u64,
}
impl Budget {
    pub(super) const fn valid(self) -> bool {
        self.vcpu > 0 && self.memory_mib > 0 && self.disk_bytes > 0
    }
    pub(super) fn add(self, other: Self) -> Decision<Self> {
        Ok(Self {
            vcpu: self.vcpu.checked_add(other.vcpu).ok_or(Refusal::Capacity)?,
            memory_mib: self
                .memory_mib
                .checked_add(other.memory_mib)
                .ok_or(Refusal::Capacity)?,
            disk_bytes: self
                .disk_bytes
                .checked_add(other.disk_bytes)
                .ok_or(Refusal::Capacity)?,
        })
    }
    pub(super) fn available(self, used: Self) -> Option<Self> {
        Some(Self {
            vcpu: self.vcpu.checked_sub(used.vcpu)?,
            memory_mib: self.memory_mib.checked_sub(used.memory_mib)?,
            disk_bytes: self.disk_bytes.checked_sub(used.disk_bytes)?,
        })
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::host_worker) enum Provider {
    MacVz,
    LinuxFirecracker,
}

/// Hashes/identities supplied by a future native held-descriptor adapter.
/// In these fixtures they are just model values, not qualified OS evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct ScopeSeal {
    pub installation: [u8; 16],
    pub uid: u32,
    pub coordinator_sha256: Digest,
    pub engine_sha256: Digest,
    pub provider: Provider,
    pub canonical_state_path_sha256: Digest,
    pub state_device: u64,
    pub state_inode: u64,
    pub state_mount_id: u64,
    pub state_birth_identity: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct LeaseKey {
    pub uid: u32,
    pub owner: String,
    pub machine: String,
    pub generation: String,
}

/// All immutable facts must match a durable generation lease. An attempt
/// never acquires a second lease just because its state path has changed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Binding {
    pub key: LeaseKey,
    pub scope: ScopeSeal,
    pub disk_id: String,
    pub manifest_sha256: Digest,
    pub image_sha256: Digest,
    pub compute: Budget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::host_worker) struct Summary {
    pub charged: Budget,
    pub remaining_quota: Budget,
    pub active_leases: usize,
    pub stopped_leases: usize,
}
