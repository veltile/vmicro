//! Fresh immutable v3 generation identity and ordered lifecycle evidence.

use super::core::{Binding, Budget, Digest, Provider};
use super::{Decision, Refusal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) const SCHEMA: &str = "veltile.dev/host-generation-lease/v3-catalog";
pub(super) const WORKSPACE_BYTES: u64 = 2 << 30;
pub(super) const MAX_KERNEL_BYTES: u64 = 128 << 20;
pub(super) const MAX_ROOTFS_BYTES: u64 = 4 << 30;
pub(super) const MAX_FIRECRACKER_BYTES: u64 = 128 << 20;
const DISK_HEADROOM_BYTES: u64 = 64 << 20;

/// Logical upper-bound charge counts source catalog, full engine cache and
/// logical jail copy even when the current provider uses hard links.
pub(super) fn disk_charge(
    workspace: u64,
    kernel: u64,
    rootfs: u64,
    firecracker: u64,
) -> Decision<u64> {
    if workspace != WORKSPACE_BYTES
        || kernel == 0
        || kernel > MAX_KERNEL_BYTES
        || rootfs == 0
        || rootfs > MAX_ROOTFS_BYTES
        || firecracker == 0
        || firecracker > MAX_FIRECRACKER_BYTES
    {
        return Err(Refusal::Capacity);
    }
    kernel
        .checked_add(rootfs)
        .and_then(|bytes| bytes.checked_mul(3))
        .and_then(|bytes| bytes.checked_add(workspace))
        .and_then(|bytes| bytes.checked_add(firecracker))
        .and_then(|bytes| bytes.checked_add(DISK_HEADROOM_BYTES))
        .ok_or(Refusal::Capacity)
}

/// Charge the actual finite provider cgroup memory.max, not just guest RAM.
pub(super) fn memory_charge(guest_mib: u64, maximum_bytes: u64) -> Decision<u64> {
    let guest = guest_mib.checked_mul(1 << 20).ok_or(Refusal::Capacity)?;
    if guest == 0 || maximum_bytes < guest {
        return Err(Refusal::Capacity);
    }
    maximum_bytes
        .checked_add((1 << 20) - 1)
        .map(|bytes| bytes >> 20)
        .ok_or(Refusal::Capacity)
}

pub(super) const ATTEMPT_LIMIT: usize = 32;
pub(super) const LEASE_LIMIT: usize = 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Policy {
    pub installation: [u8; 16],
    pub schema: String,
    pub host_arch: String,
    pub certified_fresh: bool,
    pub enabled: bool,
    pub authorized_uids: Vec<u32>,
    pub coordinator_sha256: Digest,
    pub engine_sha256: Digest,
    pub broker_sha256: Digest,
    pub catalog_sha256: Digest,
    pub provider: Provider,
    pub limit: Budget,
}

impl Policy {
    pub(in crate::host_worker) fn valid(&self) -> bool {
        self.schema == SCHEMA
            && self.host_arch == "aarch64"
            && self.provider == Provider::LinuxFirecracker
            && self.installation != [0; 16]
            && self.certified_fresh
            && self.enabled
            && !self.authorized_uids.is_empty()
            && self.authorized_uids.len() <= 128
            && self.authorized_uids.iter().all(|uid| *uid > 0)
            && self
                .authorized_uids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && unique_hashes([
                self.coordinator_sha256,
                self.engine_sha256,
                self.broker_sha256,
            ])
            && valid_digest(self.catalog_sha256)
            && self.limit.valid()
            && self.limit.vcpu <= 4096
            && self.limit.memory_mib <= 16_777_216
            && self.limit.disk_bytes <= 1_u64 << 50
    }
}

pub(super) fn valid_digest(value: Digest) -> bool {
    value != [0; 32]
}

pub(super) fn unique_hashes<const N: usize>(hashes: [Digest; N]) -> bool {
    hashes.iter().copied().all(valid_digest)
        && hashes.iter().copied().collect::<BTreeSet<_>>().len() == N
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn managed_name(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !value.is_empty()
        && value.len() <= 40
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && ![
            "locks",
            "receipts",
            "images",
            "reservations",
            "terminals",
            "vz-stop",
            "firecracker",
            "vmicro.log",
            "logs",
        ]
        .contains(&lower.as_str())
        && !lower.starts_with("workspace-")
}

fn boot_identity(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, b)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && value.bytes().any(|b| b != b'0' && b != b'-')
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Target {
    pub binding: Binding,
    pub attempt: String,
    pub spec_sha256: Digest,
    pub boot_id: String,
    pub workspace_bytes: u64,
    pub kernel_bytes: u64,
    pub rootfs_bytes: u64,
    pub firecracker_bytes: u64,
    pub guest_memory_mib: u64,
    pub provider_memory_max_bytes: u64,
}

impl Target {
    pub(in crate::host_worker) fn valid(&self, policy: &Policy) -> bool {
        let binding = &self.binding;
        let key = &binding.key;
        let scope = &binding.scope;
        key.uid == scope.uid
            && policy.authorized_uids.binary_search(&key.uid).is_ok()
            && key
                .owner
                .strip_prefix('p')
                .is_some_and(|id| lower_hex(id, 64))
            && managed_name(&key.machine)
            && lower_hex(&key.generation, 32)
            && lower_hex(&self.attempt, 32)
            && lower_hex(&binding.disk_id, 32)
            && valid_digest(self.spec_sha256)
            && boot_identity(&self.boot_id)
            && scope.installation == policy.installation
            && scope.coordinator_sha256 == policy.coordinator_sha256
            && scope.engine_sha256 == policy.engine_sha256
            && scope.provider == policy.provider
            && valid_digest(scope.canonical_state_path_sha256)
            && valid_digest(scope.state_birth_identity)
            && scope.state_device > 0
            && scope.state_inode > 0
            && scope.state_mount_id > 0
            && valid_digest(binding.manifest_sha256)
            && valid_digest(binding.image_sha256)
            && binding.compute.valid()
            && memory_charge(self.guest_memory_mib, self.provider_memory_max_bytes).ok()
                == Some(binding.compute.memory_mib)
            && disk_charge(
                self.workspace_bytes,
                self.kernel_bytes,
                self.rootfs_bytes,
                self.firecracker_bytes,
            )
            .ok()
                == Some(binding.compute.disk_bytes)
    }

    pub(in crate::host_worker) fn valid_create(&self, policy: &Policy) -> bool {
        self.valid(policy) && self.binding.disk_id == self.attempt
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageIdentity {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
}

impl StorageIdentity {
    const fn valid(self) -> bool {
        self.device > 0 && self.inode > 0 && self.mount > 0
    }
}

/// Commitments to the exact engine launch record and backing. These Hashes
/// are not OS evidence until separately verified by a trusted held adapter.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommitProof {
    pub launch_intent_sha256: Digest,
    pub launch_commit_sha256: Digest,
    pub spec_sha256: Digest,
    pub boot_id: String,
    pub backing: StorageIdentity,
    pub jail: StorageIdentity,
    pub pid: u32,
    pub process_birth: u64,
    pub pidfs_device: u64,
    pub pidfs_inode: u64,
    pub cid: u32,
}

impl CommitProof {
    pub(super) fn valid(&self, target: &Target) -> bool {
        self.spec_sha256 == target.spec_sha256
            && self.boot_id == target.boot_id
            && unique_hashes([
                self.launch_intent_sha256,
                self.launch_commit_sha256,
                self.spec_sha256,
            ])
            && self.backing.valid()
            && self.jail.valid()
            && self.jail != self.backing
            && self.pid >= 2
            && self.process_birth > 0
            && self.pidfs_device > 0
            && self.pidfs_inode > 0
            && self.cid >= 3
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TerminalProof {
    pub commit: CommitProof,
    pub terminal_v3_sha256: Digest,
    pub terminal_v2_sha256: Digest,
    pub stop_intent_sha256: Digest,
    pub guest_ack_sha256: Digest,
    pub child_wait_sha256: Digest,
    pub guest_flush_confirmed: bool,
    pub child_wait_exited: bool,
    pub child_exit_status: u32,
}

impl TerminalProof {
    pub(super) fn valid(&self, target: &Target, commit: &CommitProof) -> bool {
        self.commit == *commit
            && commit.valid(target)
            && self.guest_flush_confirmed
            && self.child_wait_exited
            && self.child_exit_status == 0
            && unique_hashes([
                self.terminal_v3_sha256,
                self.terminal_v2_sha256,
                self.stop_intent_sha256,
                self.guest_ack_sha256,
                self.child_wait_sha256,
            ])
    }
    pub(super) const fn raw_hashes(&self) -> [Digest; 5] {
        [
            self.terminal_v3_sha256,
            self.terminal_v2_sha256,
            self.stop_intent_sha256,
            self.guest_ack_sha256,
            self.child_wait_sha256,
        ]
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetiredAttempt {
    pub attempt: String,
    pub terminal_v3_sha256: Digest,
    pub launch_commit_sha256: Digest,
    pub spec_sha256: Digest,
    pub backing: StorageIdentity,
    pub cid: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CidRelease {
    pub attempt: String,
    pub cid: u32,
    pub launch_intent_sha256: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgeProof {
    pub retired: Vec<RetiredAttempt>,
    pub released_cids: Vec<CidRelease>,
    pub last_terminal_v3_sha256: Digest,
    pub plan_sha256: Digest,
    pub ledger_tip_sha256: Digest,
    pub completion_sha256: Digest,
    pub cid_release_sha256: Digest,
    // Exact native cache/retained staging retirement witness required before
    // closing a generation charge. Hash commitment alone is not OS proof.
    pub cache_retirement_sha256: Digest,
}

impl PurgeProof {
    pub(super) const fn raw_hashes(&self) -> [Digest; 5] {
        [
            self.plan_sha256,
            self.ledger_tip_sha256,
            self.completion_sha256,
            self.cid_release_sha256,
            self.cache_retirement_sha256,
        ]
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Event {
    ReserveAndDispatch(Target),
    Commit {
        target: Target,
        proof: CommitProof,
    },
    Stop {
        target: Target,
        proof: TerminalProof,
    },
    ResumeAndDispatch {
        previous: Target,
        prior: TerminalProof,
        next: Box<Target>,
    },
    Purge {
        target: Target,
        proof: PurgeProof,
    },
}
