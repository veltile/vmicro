//! Exact A2 dispatch record shape. Parsing and prefix checks are not a permit.

use super::anchor;
use super::spec::{CanonicalWorkerSpec, CreateTarget};
use crate::Sha256State;
use crate::firecracker::{CgroupEnrollment, CgroupSeal, ProviderBudget, ProviderLimits};
use serde::{Deserialize, Serialize};
use std::io;

#[cfg(test)]
use super::semantic::{Binding, Budget, LeaseKey as Key, ScopeSeal as Scope};
use super::semantic::{Digest, Provider, Target};
const SCHEMA: &str = "veltile.dev/private-worker-dispatch/v2";
const TOOL_PATHS: [&str; 3] = [
    "/usr/libexec/veltile/firecracker",
    "/usr/libexec/veltile/jailer",
    "/usr/libexec/veltile/mkfs.ext4",
];

fn refused() -> io::Error {
    io::Error::other("HOLD: exact worker dispatch record differs")
}

pub(super) fn hash(bytes: &[u8]) -> Digest {
    let mut state = Sha256State::new();
    state.update(bytes);
    state.finish_bytes()
}

fn canonical<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let value = serde_json::to_value(value).map_err(io::Error::other)?;
    serde_json::to_vec(&value).map_err(io::Error::other)
}
pub(super) fn hex(bytes: Digest) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSeal {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
    pub(super) birth_seconds: i64,
    pub(super) birth_nanos: u32,
}
impl FileSeal {
    pub(super) const fn valid(self) -> bool {
        self.device != 0
            && self.inode != 0
            && self.mount != 0
            && self.birth_seconds > 0
            && self.birth_nanos < 1_000_000_000
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProcessSeal {
    pid: u32,
    birth: u64,
    pidfd_device: u64,
    pidfd_inode: u64,
}
impl ProcessSeal {
    const fn valid(self) -> bool {
        self.pid >= 2 && self.birth > 0 && self.pidfd_device > 0 && self.pidfd_inode > 0
    }
}
impl From<crate::firecracker::ProviderLifetime> for ProcessSeal {
    fn from(value: crate::firecracker::ProviderLifetime) -> Self {
        Self {
            pid: value.pid,
            birth: value.birth,
            pidfd_device: value.pidfs_device,
            pidfd_inode: value.pidfs_inode,
        }
    }
}

/// The broker challenge is only a claim until the independently enrolled
/// root executable and both actual process lifetimes have been checked.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Handshake {
    schema: String,
    stage: String,
    pub(super) installation: [u8; 16],
    pub(super) boot_id: String,
    pub(super) broker_incarnation: Digest,
    pub(super) session_nonce: Digest,
    pub(super) dispatch_id: Digest,
    pub(super) challenge: Digest,
    pub(super) deadline_ms: u64,
    broker: ProcessSeal,
    worker: ProcessSeal,
    pub(super) broker_sha256: Digest,
    pub(super) worker_sha256: Digest,
    pub(super) enrollment_sha256: Digest,
}
impl Handshake {
    pub(super) fn parse_challenge(raw: &[u8], now: u64) -> io::Result<Self> {
        let value: Self = serde_json::from_slice(raw).map_err(io::Error::other)?;
        if canonical(&value)? != raw
            || value.schema != "veltile.dev/private-worker-handshake/v1"
            || value.stage != "challenge"
            || value.installation == [0; 16]
            || value.deadline_ms <= now
            || value.deadline_ms - now > 20_000
            || !value.broker.valid()
            || !value.worker.valid()
            || value.broker.pid == value.worker.pid
            || [
                value.broker_incarnation,
                value.session_nonce,
                value.dispatch_id,
                value.challenge,
                value.broker_sha256,
                value.worker_sha256,
                value.enrollment_sha256,
            ]
            .contains(&[0; 32])
        {
            return Err(refused());
        }
        Ok(value)
    }
    pub(super) fn require_root(
        &self,
        admin: &super::authority::admin::Admin,
        boot: &str,
        parent: crate::firecracker::ProviderLifetime,
        worker: crate::firecracker::ProviderLifetime,
    ) -> io::Result<()> {
        if self.installation != admin.document.policy.installation
            || self.boot_id != boot
            || self.broker != ProcessSeal::from(parent)
            || self.worker != ProcessSeal::from(worker)
            || self.broker_sha256 != admin.document.policy.broker_sha256
            || self.worker_sha256 != admin.document.worker_sha256
            || self.enrollment_sha256 != admin.policy_sha256
        {
            return Err(refused());
        }
        Ok(())
    }
    pub(super) fn boot(&self) -> &str {
        &self.boot_id
    }
    pub(super) fn hello(&self) -> io::Result<Vec<u8>> {
        let mut hello = self.clone();
        hello.stage = "hello".into();
        canonical(&hello)
    }
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    ReserveAndDispatch(Target),
}
#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: u32,
    prior: Digest,
    event: Event,
}
#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    frame: Frame,
    checksum: Digest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    schema: String,
    stage: String,
    pub(super) installation: [u8; 16],
    pub(super) boot_id: String,
    broker_incarnation: Digest,
    session_nonce: Digest,
    dispatch_id: Digest,
    event_sha256: Digest,
    journal_index: u32,
    ledger_tip_sha256: Digest,
    journal_sha256: Digest,
    anchor_sha256: Digest,
    v3_target_sha256: Digest,
    declaration_sha256: Digest,
    engine_spawn_sha256: Digest,
    worker_target: CreateTarget,
    worker_target_sha256: Digest,
    worker_sha256: Digest,
    tool_paths: [String; 3],
    tool_sha256: [Digest; 3],
    tool_seals: [FileSeal; 3],
    broker_sha256: Digest,
    enrollment_sha256: Digest,
    catalog_sha256: Digest,
    allocation_cgroup_rel: String,
    allocation_cgroup_seal: CgroupSeal,
    management_cgroup_rel: String,
    management_cgroup_seal: CgroupSeal,
    provider_cgroup_rel: String,
    provider_cgroup_seal: CgroupSeal,
    provider_limits: ProviderLimits,
    resource_scope_sha256: Digest,
    pub(super) kernel_sha256: Digest,
    pub(super) rootfs_sha256: Digest,
    root_scope_key: String,
    runtime_id: String,
    pub(super) runtime_parent_seal: FileSeal,
    pub(super) seals: [FileSeal; 7],
    pub(super) engine_seal: FileSeal,
    pub(super) dispatch_dir_seal: FileSeal,
    broker: ProcessSeal,
    worker: ProcessSeal,
    challenge: Digest,
    pub(super) deadline_ms: u64,
    target: Target,
}
#[derive(Serialize)]
struct ProviderPending<'a> {
    schema: &'static str,
    stage: &'static str,
    installation: [u8; 16],
    boot_id: &'a str,
    broker_incarnation: Digest,
    session_nonce: Digest,
    dispatch_id: Digest,
    event_sha256: Digest,
    challenge: Digest,
    dispatch_record_sha256: Digest,
    consumed_sha256: Digest,
    ledger_tip_sha256: Digest,
    root_scope_key: &'a str,
    runtime_id: &'a str,
    binding: &'a crate::firecracker_launch_journal::Binding,
    cid: u32,
    intent_sha256: &'a str,
    child: crate::firecracker::PendingChildSeal,
    provider_cgroup_seal: CgroupSeal,
    provider_limits: &'a ProviderLimits,
    resource_scope_sha256: Digest,
    catalog_sha256: Digest,
    tool_sha256: [Digest; 3],
    tool_seals: [FileSeal; 3],
    jailer_log_seal: FileSeal,
    jailer_log_audit_seal: FileSeal,
}

#[derive(Clone, Copy)]
pub(super) struct PendingProviderInput<'a> {
    pub binding: &'a crate::firecracker_launch_journal::Binding,
    pub boot: &'a str,
    pub cid: u32,
    pub intent_sha256: &'a str,
    pub child: crate::firecracker::PendingChildSeal,
    pub cgroup: CgroupSeal,
    pub logs: [FileSeal; 2],
}

impl Record {
    pub(super) fn parse(bytes: &[u8], now_ms: u64) -> io::Result<Self> {
        let record = Self::parse_original(bytes)?;
        record.validate_envelope(Some(now_ms))?;
        Ok(record)
    }

    pub(super) fn pending_provider(
        &self,
        input: PendingProviderInput<'_>,
        dispatch_record_sha256: Digest,
        consumed_sha256: Digest,
    ) -> io::Result<Vec<u8>> {
        let canonical_spec = self.worker_spec()?;
        self.validate_output_seals(input.logs)?;
        if input.binding != canonical_spec.binding()
            || input.boot != self.boot_id
            || input.cid < 3
            || input.child.pid < 2
            || input.child.birth == 0
            || input.child.pidfs_device == 0
            || input.child.pidfs_inode == 0
            || input.cgroup != self.provider_cgroup_seal
            || input.cgroup.device == 0
            || input.cgroup.inode == 0
            || input.cgroup.mount == 0
            || input.intent_sha256.len() != 64
            || input.intent_sha256.bytes().all(|byte| byte == b'0')
            || !input
                .intent_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || dispatch_record_sha256 == [0; 32]
            || consumed_sha256 == [0; 32]
        {
            return Err(refused());
        }
        canonical(&ProviderPending {
            schema: "veltile.dev/private-worker-provider-pending/v2",
            stage: "provider_pending",
            installation: self.installation,
            boot_id: &self.boot_id,
            broker_incarnation: self.broker_incarnation,
            session_nonce: self.session_nonce,
            dispatch_id: self.dispatch_id,
            event_sha256: self.event_sha256,
            challenge: self.challenge,
            dispatch_record_sha256,
            consumed_sha256,
            ledger_tip_sha256: self.ledger_tip_sha256,
            root_scope_key: &self.root_scope_key,
            runtime_id: &self.runtime_id,
            binding: input.binding,
            cid: input.cid,
            intent_sha256: input.intent_sha256,
            child: input.child,
            provider_cgroup_seal: input.cgroup,
            provider_limits: &self.provider_limits,
            resource_scope_sha256: self.resource_scope_sha256,
            catalog_sha256: self.catalog_sha256,
            tool_sha256: self.tool_sha256,
            tool_seals: self.tool_seals,
            jailer_log_seal: input.logs[0],
            jailer_log_audit_seal: input.logs[1],
        })
    }

    fn validate_output_seals(&self, pair: [FileSeal; 2]) -> io::Result<()> {
        let original = [
            self.engine_seal,
            self.runtime_parent_seal,
            self.dispatch_dir_seal,
        ];
        if pair[0] == pair[1]
            || pair.iter().any(|seal| {
                !seal.valid()
                    || seal.device != self.engine_seal.device
                    || seal.mount != self.engine_seal.mount
                    || original.contains(seal)
                    || self.seals.contains(seal)
                    || self.tool_seals.contains(seal)
            })
        {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) fn require_handshake(&self, hello: &Handshake) -> io::Result<()> {
        if self.installation != hello.installation
            || self.boot_id != hello.boot_id
            || self.broker_incarnation != hello.broker_incarnation
            || self.session_nonce != hello.session_nonce
            || self.dispatch_id != hello.dispatch_id
            || self.challenge != hello.challenge
            || self.deadline_ms != hello.deadline_ms
            || self.broker != hello.broker
            || self.worker != hello.worker
            || self.broker_sha256 != hello.broker_sha256
            || self.worker_sha256 != hello.worker_sha256
            || self.enrollment_sha256 != hello.enrollment_sha256
        {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) fn require_admin(&self, admin: &super::authority::admin::Admin) -> io::Result<()> {
        let catalog = &admin.catalog;
        let expected_scope_key = &catalog.scope_key;
        let policy = &admin.document.policy;
        let key = &self.target.binding.key;
        let scope = &self.target.binding.scope;
        let budget = &self.target.binding.compute;
        if self.installation != policy.installation
            || scope.coordinator_sha256 != policy.coordinator_sha256
            || scope.engine_sha256 != policy.engine_sha256
            || self.worker_sha256 != admin.document.worker_sha256
            || self.broker_sha256 != policy.broker_sha256
            || self.enrollment_sha256 != admin.policy_sha256
            || self.catalog_sha256 != admin.catalog_sha256
            || self.tool_sha256 != admin.document.tool_sha256
            || self.tool_seals != admin.tool_seals()
        {
            return Err(refused());
        }
        if key.uid != catalog.uid
            || key.owner != catalog.owner
            || key.machine != catalog.machine
            || &self.root_scope_key != expected_scope_key
            || self.runtime_id != catalog.runtime_id
            || self.target.binding.manifest_sha256 != catalog.manifest_sha256
            || self.target.binding.image_sha256 != catalog.image_sha256
            || self.kernel_sha256 != catalog.kernel_sha256
            || self.rootfs_sha256 != catalog.rootfs_sha256
            || self.asset_sizes()
                != (
                    catalog.kernel_bytes,
                    catalog.rootfs_bytes,
                    catalog.firecracker_bytes,
                )
            || budget.vcpu != catalog.cpu
            || self.target.guest_memory_mib != catalog.memory_mib
            || self.declaration_sha256 != catalog.declaration()
        {
            return Err(refused());
        }
        if self.seals[0] != catalog.scope
            || self.runtime_parent_seal != catalog.runtime_parent
            || self.engine_seal != catalog.engine
            || self.dispatch_dir_seal != catalog.dispatch
            || self.seals[4] != catalog.store
            || self.resource_scope_sha256 != catalog.resource_scope_sha256
            || self.allocation_cgroup_rel != catalog.allocation_cgroup_rel
            || self.management_cgroup_rel != catalog.management_cgroup_rel
            || self.provider_cgroup_rel != catalog.provider_cgroup_rel
            || self.allocation_cgroup_seal != catalog.allocation_cgroup_seal
            || self.management_cgroup_seal != catalog.management_cgroup_seal
            || self.provider_cgroup_seal != catalog.provider_cgroup_seal
            || self.provider_limits != catalog.provider_limits
        {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) fn consume_bytes(&self, record_sha256: Digest) -> io::Result<Vec<u8>> {
        if record_sha256 == [0; 32] {
            return Err(refused());
        }
        canonical(&serde_json::json!({
            "schema":"veltile.dev/private-worker-consumed/v1","stage":"consumed",
            "installation":self.installation,"boot_id":self.boot_id,"broker_incarnation":self.broker_incarnation,
            "session_nonce":self.session_nonce,"dispatch_id":self.dispatch_id,"event_sha256":self.event_sha256,
            "dispatch_record_sha256":record_sha256,"ledger_tip_sha256":self.ledger_tip_sha256,
            "worker":self.worker,"challenge":self.challenge,"worker_sha256":self.worker_sha256,
            "provider_cgroup_seal":self.provider_cgroup_seal,"catalog_sha256":self.catalog_sha256,"worker_target_sha256":self.worker_target_sha256
        }))
    }
    pub(super) fn native_target_bytes(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&self.target).map_err(io::Error::other)
    }
    pub(super) const fn event_digest(&self) -> Digest {
        self.event_sha256
    }
    pub(super) const fn ledger_digest(&self) -> Digest {
        self.ledger_tip_sha256
    }
    pub(super) const fn journal_index(&self) -> u32 {
        self.journal_index
    }

    /// Historical original Create dispatch for a fresh broker operation.
    /// Expired Create TTL is not a reusable grant: the operation must
    /// authenticate its distinct current deadline, replay and consume.
    pub(super) fn parse_original(raw: &[u8]) -> io::Result<Self> {
        if raw.is_empty() || raw.len() > 64 * 1024 {
            return Err(refused());
        }
        let record: Self = serde_json::from_slice(raw).map_err(io::Error::other)?;
        if canonical(&record)? != raw || record.deadline_ms == 0 {
            return Err(refused());
        }
        record.validate_shape(None)?;
        Ok(record)
    }
    fn validate_shape(&self, now_ms: Option<u64>) -> io::Result<()> {
        self.validate_envelope(now_ms)?;
        self.validate_seals()?;
        self.validate_cgroup()?;
        self.validate_target()
    }

    fn validate_envelope(&self, now_ms: Option<u64>) -> io::Result<()> {
        let target = &self.target;
        let binding = &target.binding;
        let scope = &binding.scope;
        if self.schema != SCHEMA
            || self.stage != "dispatch_reserved"
            || self.installation == [0; 16]
            || self.installation != scope.installation
            || self.boot_id != target.boot_id
            || self.deadline_ms == 0
            || now_ms.is_some_and(|now| self.deadline_ms <= now || self.deadline_ms - now > 20_000)
            || binding.key.uid == 0
            || binding.key.uid != scope.uid
            || scope.provider != Provider::LinuxFirecracker
            || self.worker_sha256 != scope.engine_sha256
            || self.journal_index == 0
            || self.tool_paths.iter().map(String::as_str).ne(TOOL_PATHS)
            || !self.broker.valid()
            || !self.worker.valid()
            || self.broker.pid == self.worker.pid
            || [
                self.broker_incarnation,
                self.session_nonce,
                self.dispatch_id,
                self.event_sha256,
                self.ledger_tip_sha256,
                self.journal_sha256,
                self.anchor_sha256,
                self.v3_target_sha256,
                self.declaration_sha256,
                self.engine_spawn_sha256,
                self.worker_target_sha256,
                self.worker_sha256,
                self.broker_sha256,
                self.enrollment_sha256,
                self.catalog_sha256,
                self.resource_scope_sha256,
                self.kernel_sha256,
                self.rootfs_sha256,
                binding.manifest_sha256,
                binding.image_sha256,
                self.challenge,
            ]
            .contains(&[0; 32])
            || self.tool_sha256.contains(&[0; 32])
            || self.tool_seals.iter().any(|s| !s.valid())
            || self.seals.iter().any(|s| !s.valid())
            || !self.runtime_parent_seal.valid()
            || !self.engine_seal.valid()
            || !self.dispatch_dir_seal.valid()
        {
            return Err(refused());
        }
        Ok(())
    }

    fn validate_seals(&self) -> io::Result<()> {
        let mut seals = self.seals.to_vec();
        seals.extend(self.tool_seals);
        seals.extend([
            self.runtime_parent_seal,
            self.engine_seal,
            self.dispatch_dir_seal,
        ]);
        if seals.iter().enumerate().any(|(i, seal)| {
            seals[..i]
                .iter()
                .any(|prior| (prior.device, prior.inode) == (seal.device, seal.inode))
        }) {
            return Err(refused());
        }
        Ok(())
    }

    fn validate_cgroup(&self) -> io::Result<()> {
        let seals = [
            self.allocation_cgroup_seal,
            self.management_cgroup_seal,
            self.provider_cgroup_seal,
        ];
        if self.allocation_cgroup_rel != "veltile/provider"
            || self.management_cgroup_rel != "veltile/management"
            || self.provider_cgroup_rel != "veltile/provider/catalog"
            || seals.iter().any(|s| {
                s.device == 0
                    || s.inode == 0
                    || s.mount == 0
                    || s.mount != self.allocation_cgroup_seal.mount
                    || s.device != self.allocation_cgroup_seal.device
            })
            || seals
                .iter()
                .enumerate()
                .any(|(i, s)| seals[..i].contains(s))
            || self.provider_limits.memory_max_bytes != self.target.provider_memory_max_bytes
        {
            return Err(refused());
        }
        self.provider_limits.validate_budget(self.provider_budget())
    }

    const fn provider_budget(&self) -> ProviderBudget {
        ProviderBudget {
            guest_vcpu: self.target.binding.compute.vcpu,
            charged_vcpu: self.target.binding.compute.vcpu,
            guest_memory_mib: self.target.guest_memory_mib,
            charged_memory_mib: self.target.binding.compute.memory_mib,
        }
    }

    /// Still only a projection. The root authorization adapter must
    /// independently match it to the enrolled catalog before opening.
    pub(super) fn cgroup_enrollment(&self) -> CgroupEnrollment {
        CgroupEnrollment {
            generation: self.target.binding.key.generation.clone(),
            boot_id: self.boot_id.clone(),
            allocation_cgroup_rel: self.allocation_cgroup_rel.clone(),
            allocation_cgroup_seal: self.allocation_cgroup_seal,
            management_cgroup_rel: self.management_cgroup_rel.clone(),
            management_cgroup_seal: self.management_cgroup_seal,
            provider_cgroup_rel: self.provider_cgroup_rel.clone(),
            provider_cgroup_seal: self.provider_cgroup_seal,
            resource_scope_sha256: self.resource_scope_sha256,
            limits: self.provider_limits.clone(),
            budget: self.provider_budget(),
        }
    }
    pub(super) const fn asset_sizes(&self) -> (u64, u64, u64) {
        (
            self.target.kernel_bytes,
            self.target.rootfs_bytes,
            self.target.firecracker_bytes,
        )
    }

    fn validate_target(&self) -> io::Result<()> {
        let target = &self.target;
        let scope = &target.binding.scope;
        let projected = self.projected_target();
        let spec = self.worker_spec()?;
        if self.engine_spawn_sha256 != target.spec_sha256
            || self.worker_target != projected
            || hash(&canonical(&projected)?) != self.worker_target_sha256
            || hash(&serde_json::to_vec(target).map_err(io::Error::other)?) != self.v3_target_sha256
            || hash(
                &serde_json::to_vec(&Event::ReserveAndDispatch(target.clone()))
                    .map_err(io::Error::other)?,
            ) != self.event_sha256
            || scope.state_device != self.engine_seal.device
            || scope.state_inode != self.engine_seal.inode
            || scope.state_mount_id != self.engine_seal.mount
            || scope.state_birth_identity != hash(&canonical(&self.engine_seal)?)
            || scope.canonical_state_path_sha256
                != hash(spec.engine().as_os_str().as_encoded_bytes())
        {
            return Err(refused());
        }
        spec.check_layout().map_err(io::Error::other)
    }

    pub(super) fn matches_tool_enrollment(
        &self,
        pins: [&str; 3],
        seals: &[crate::firecracker::EnrolledToolSeal; 3],
    ) -> bool {
        self.tool_sha256
            .map(hex)
            .iter()
            .map(String::as_str)
            .eq(pins)
            && self.tool_seals.iter().zip(seals).all(|(record, enrolled)| {
                (
                    record.device,
                    record.inode,
                    record.mount,
                    record.birth_seconds,
                    record.birth_nanos,
                ) == (
                    enrolled.device,
                    enrolled.inode,
                    enrolled.mount,
                    enrolled.birth_seconds,
                    enrolled.birth_nanos,
                )
            })
    }

    pub(super) const fn manifest_sha256(&self) -> Digest {
        self.target.binding.manifest_sha256
    }
    pub(super) const fn ready_identity(&self) -> (Digest, Digest, Digest) {
        (self.dispatch_id, self.event_sha256, self.challenge)
    }

    fn projected_target(&self) -> CreateTarget {
        let key = &self.target.binding.key;
        let binding = &self.target.binding;
        CreateTarget {
            root_scope_key: self.root_scope_key.clone(),
            runtime_id: self.runtime_id.clone(),
            name: key.machine.clone(),
            generation: key.generation.clone(),
            attempt: self.target.attempt.clone(),
            disk: binding.disk_id.clone(),
            owner: key.owner.clone(),
            image_sha256: hex(binding.image_sha256),
            cpu: binding.compute.vcpu,
            guest_memory_mib: self.target.guest_memory_mib,
            charged_memory_mib: binding.compute.memory_mib,
            provider_memory_max_bytes: self.target.provider_memory_max_bytes,
            workspace_bytes: self.target.workspace_bytes,
            charged_disk_bytes: binding.compute.disk_bytes,
            kernel_bytes: self.target.kernel_bytes,
            rootfs_bytes: self.target.rootfs_bytes,
            firecracker_bytes: self.target.firecracker_bytes,
            engine_spawn_sha256: hex(self.target.spec_sha256),
        }
    }

    pub(super) fn worker_spec(&self) -> io::Result<CanonicalWorkerSpec> {
        CanonicalWorkerSpec::derive(&self.projected_target()).map_err(io::Error::other)
    }

    pub(super) fn verify_anchored_last_event(
        &self,
        journal: &[u8],
        tip: &anchor::Tip,
    ) -> io::Result<()> {
        if tip.index != self.journal_index {
            return Err(refused());
        }
        if [tip.journal_sha256, tip.frame_sha256, tip.anchor_sha256]
            != [
                self.journal_sha256,
                self.ledger_tip_sha256,
                self.anchor_sha256,
            ]
        {
            return Err(refused());
        }
        let body = journal.strip_suffix(b"\n").ok_or_else(refused)?;
        let mut lines = body.rsplit(|byte| *byte == b'\n');
        let last = lines.next().ok_or_else(refused)?;
        let prior = lines.next().ok_or_else(refused)?;
        let checked: Checked = serde_json::from_slice(last).map_err(io::Error::other)?;
        if serde_json::to_vec(&checked).map_err(io::Error::other)? != last
            || checked.frame.prior != hash(prior)
            || checked.frame.index != self.journal_index
            || checked.frame.event != Event::ReserveAndDispatch(self.target.clone())
        {
            return Err(refused());
        }
        let mut checksum = Sha256State::new();
        checksum.update(b"veltile-host-generation-frame-v3-catalog\0");
        checksum.update(&serde_json::to_vec(&checked.frame).map_err(io::Error::other)?);
        if checksum.finish_bytes() != checked.checksum {
            return Err(refused());
        }
        Ok(())
    }
}

/// Positive dispatch envelope is distinct from the old HOLD observation.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    schema: String,
    stage: String,
    dispatch_id: Digest,
    event_sha256: Digest,
    record_sha256: Digest,
    worker_target_sha256: Digest,
    session_nonce: Digest,
    challenge: Digest,
    deadline_ms: u64,
}

impl Envelope {
    pub(super) fn parse(bytes: &[u8], now_ms: u64) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(refused());
        }
        let envelope: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if canonical(&envelope)? != bytes
            || envelope.schema != "veltile.dev/private-worker-dispatch-envelope/v2"
            || envelope.stage != "dispatch_reserved"
            || envelope.deadline_ms <= now_ms
            || envelope.deadline_ms - now_ms > 20_000
            || [
                envelope.dispatch_id,
                envelope.event_sha256,
                envelope.record_sha256,
                envelope.worker_target_sha256,
                envelope.session_nonce,
                envelope.challenge,
            ]
            .contains(&[0; 32])
        {
            return Err(refused());
        }
        Ok(envelope)
    }

    /// Compare to the independently opened sealed record, never reconstruct
    /// an expected digest from the wire or treat this comparison as authority.
    pub(super) fn verify_record(&self, raw: &[u8], record: &Record, now_ms: u64) -> io::Result<()> {
        if now_ms >= self.deadline_ms
            || self.deadline_ms != record.deadline_ms
            || self.dispatch_id != record.dispatch_id
            || self.event_sha256 != record.event_sha256
            || self.record_sha256 != hash(raw)
            || self.worker_target_sha256 != record.worker_target_sha256
            || self.session_nonce != record.session_nonce
            || self.challenge != record.challenge
        {
            return Err(refused());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Binding, Budget, Checked, Event, FileSeal, Frame, Key, ProcessSeal, Provider, Record,
        SCHEMA, Scope, TOOL_PATHS, Target, canonical, hash,
    };
    use crate::Sha256State;

    fn seal(inode: u64) -> FileSeal {
        FileSeal {
            device: 1,
            inode,
            mount: 3,
            birth_seconds: 10,
            birth_nanos: 0,
        }
    }
    fn fixture_target() -> Target {
        let scope_key = "2".repeat(64);
        let runtime_id = "7".repeat(20);
        let state = format!("/var/lib/veltile/r/{runtime_id}");
        let bundle = format!("/var/lib/veltile/scopes/{scope_key}");
        let owner = format!("p{}", "6".repeat(64));
        let attempt = "3".repeat(32);
        let generation = "4".repeat(32);
        let spec = serde_json::to_vec(&serde_json::json!({
            "attempt_id":attempt,"cpu":2,"disk_id":attempt,"generation":generation,
            "image":bundle,"image_digest":format!("sha256:{}","05".repeat(32)),
            "intent":"create","memory_mb":512,"name":"alpha",
            "overlay":format!("{state}/alpha/overlay.img"),"owner_run_id":owner,
            "vsock_port_id":1024,"vsock_socket":format!("{state}/alpha/rpc.sock")
        }))
        .unwrap();
        let engine = seal(30);
        Target {
            binding: Binding {
                key: Key {
                    uid: 1001,
                    owner,
                    machine: "alpha".into(),
                    generation,
                },
                scope: Scope {
                    installation: [1; 16],
                    uid: 1001,
                    coordinator_sha256: [2; 32],
                    engine_sha256: [3; 32],
                    provider: Provider::LinuxFirecracker,
                    canonical_state_path_sha256: hash(state.as_bytes()),
                    state_device: engine.device,
                    state_inode: engine.inode,
                    state_mount_id: engine.mount,
                    state_birth_identity: hash(&canonical(&engine).unwrap()),
                },
                disk_id: attempt.clone(),
                manifest_sha256: [4; 32],
                image_sha256: [5; 32],
                compute: Budget {
                    vcpu: 2,
                    memory_mib: 512,
                    disk_bytes: super::super::spec::disk_charge(2 << 30, 32, 64, 48).unwrap(),
                },
            },
            attempt,
            spec_sha256: hash(&spec),
            boot_id: "12345678-1234-1234-1234-123456789abc".into(),
            workspace_bytes: 2 << 30,
            kernel_bytes: 32,
            rootfs_bytes: 64,
            firecracker_bytes: 48,
            guest_memory_mib: 512,
            provider_memory_max_bytes: 512 << 20,
        }
    }

    fn fixture_history(target: &Target) -> (Vec<u8>, Vec<u8>, [u8; 32], [u8; 32]) {
        let event = Event::ReserveAndDispatch(target.clone());
        let event_sha256 = hash(&serde_json::to_vec(&event).unwrap());
        // Pure fixture tests last-event/frame-chain reconstruction only; it
        // is intentionally not a real v3 genesis or semantic replay.
        let header = b"fixture-genesis";
        let frame = Frame {
            index: 1,
            prior: hash(header),
            event,
        };
        let mut checksum = Sha256State::new();
        checksum.update(b"veltile-host-generation-frame-v3-catalog\0");
        checksum.update(&serde_json::to_vec(&frame).unwrap());
        let row = serde_json::to_vec(&Checked {
            frame,
            checksum: checksum.finish_bytes(),
        })
        .unwrap();
        let journal = [header.as_slice(), b"\n", &row, b"\n"].concat();
        let mut anchor = [b"VHTIPC03".as_slice(), &[1; 16]].concat();
        let mut prior = hash(&anchor);
        let mut len = 0;
        for (index, line) in (0_u32..).zip([header.as_slice(), row.as_slice()]) {
            len += line.len() + 1;
            let item = [
                index.to_be_bytes().as_slice(),
                &(len as u64).to_be_bytes(),
                &hash(line),
                &hash(&journal[..len]),
                &prior,
            ]
            .concat();
            prior = hash(&item);
            anchor.extend(item);
        }
        (journal, anchor, event_sha256, hash(&row))
    }

    fn fixture_projection(target: &Target) -> super::CreateTarget {
        super::CreateTarget {
            root_scope_key: "2".repeat(64),
            runtime_id: "7".repeat(20),
            name: target.binding.key.machine.clone(),
            generation: target.binding.key.generation.clone(),
            attempt: target.attempt.clone(),
            disk: target.binding.disk_id.clone(),
            owner: target.binding.key.owner.clone(),
            image_sha256: super::hex(target.binding.image_sha256),
            cpu: target.binding.compute.vcpu,
            guest_memory_mib: target.guest_memory_mib,
            charged_memory_mib: target.binding.compute.memory_mib,
            provider_memory_max_bytes: target.provider_memory_max_bytes,
            workspace_bytes: target.workspace_bytes,
            charged_disk_bytes: target.binding.compute.disk_bytes,
            kernel_bytes: target.kernel_bytes,
            rootfs_bytes: target.rootfs_bytes,
            firecracker_bytes: target.firecracker_bytes,
            engine_spawn_sha256: super::hex(target.spec_sha256),
        }
    }

    const fn fixture_cgroup(inode: u64) -> super::CgroupSeal {
        super::CgroupSeal {
            device: 50,
            inode,
            mount: 60,
        }
    }
    fn fixture_limits() -> super::ProviderLimits {
        super::ProviderLimits {
            cpu_quota_micros: 200_000,
            cpu_period_micros: 100_000,
            memory_max_bytes: 512 << 20,
            memory_high_bytes: 512 << 20,
            memory_swap_max_bytes: 0,
            pids_max: 256,
            cpuset_cpus_effective: "0-1".into(),
        }
    }
    const fn fixture_process(pid: u32, birth: u64, pidfd_inode: u64) -> ProcessSeal {
        ProcessSeal {
            pid,
            birth,
            pidfd_device: 1,
            pidfd_inode,
        }
    }

    pub(super) fn fixture() -> (Record, Vec<u8>, Vec<u8>) {
        let target = fixture_target();
        let (journal, anchor, event_sha256, tip) = fixture_history(&target);
        let mut record = Record {
            schema: SCHEMA.into(),
            stage: "dispatch_reserved".into(),
            installation: [1; 16],
            boot_id: target.boot_id.clone(),
            broker_incarnation: [7; 32],
            session_nonce: [8; 32],
            dispatch_id: [9; 32],
            event_sha256,
            journal_index: 1,
            ledger_tip_sha256: tip,
            journal_sha256: hash(&journal),
            anchor_sha256: hash(&anchor),
            v3_target_sha256: hash(&serde_json::to_vec(&target).unwrap()),
            declaration_sha256: [10; 32],
            engine_spawn_sha256: target.spec_sha256,
            worker_target: fixture_projection(&target),
            worker_target_sha256: [0; 32],
            worker_sha256: [3; 32],
            tool_paths: TOOL_PATHS.map(str::to_string),
            tool_sha256: [[11; 32], [12; 32], [13; 32]],
            tool_seals: [seal(11), seal(12), seal(13)],
            broker_sha256: [14; 32],
            enrollment_sha256: [15; 32],
            catalog_sha256: [19; 32],
            allocation_cgroup_rel: "veltile/provider".into(),
            allocation_cgroup_seal: fixture_cgroup(51),
            management_cgroup_rel: "veltile/management".into(),
            management_cgroup_seal: fixture_cgroup(52),
            provider_cgroup_rel: "veltile/provider/catalog".into(),
            provider_cgroup_seal: fixture_cgroup(53),
            provider_limits: fixture_limits(),
            resource_scope_sha256: [20; 32],
            kernel_sha256: [16; 32],
            rootfs_sha256: [17; 32],
            root_scope_key: "2".repeat(64),
            runtime_id: "7".repeat(20),
            runtime_parent_seal: seal(29),
            seals: std::array::from_fn(|i| seal(i as u64 + 2)),
            engine_seal: seal(30),
            dispatch_dir_seal: seal(31),
            broker: fixture_process(100, 1, 40),
            worker: fixture_process(101, 2, 41),
            challenge: [18; 32],
            deadline_ms: 1000,
            target,
        };
        record.worker_target_sha256 = hash(&canonical(&record.worker_target).unwrap());
        (record, journal, anchor)
    }

    #[test]
    fn provider_pending_v2_binds_distinct_original_log_and_audit_incarnations() {
        let (record, _, _) = fixture();
        let spec = record.worker_spec().unwrap();
        let child = crate::firecracker::PendingChildSeal {
            pid: 102,
            birth: 3,
            pidfs_device: 1,
            pidfs_inode: 42,
        };
        let sha = "a".repeat(64);
        let outputs = [seal(65), seal(66)];
        let encode = |logs| {
            record.pending_provider(
                super::PendingProviderInput {
                    binding: spec.binding(),
                    boot: &record.boot_id,
                    cid: 3,
                    intent_sha256: &sha,
                    child,
                    cgroup: record.provider_cgroup_seal,
                    logs,
                },
                [1; 32],
                [2; 32],
            )
        };
        let raw = encode(outputs).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            value["schema"],
            "veltile.dev/private-worker-provider-pending/v2"
        );
        assert_eq!(
            value["jailer_log_seal"],
            serde_json::to_value(outputs[0]).unwrap()
        );
        assert_eq!(
            value["jailer_log_audit_seal"],
            serde_json::to_value(outputs[1]).unwrap()
        );
        assert!(encode([outputs[0], outputs[0]]).is_err());
        assert!(encode([record.engine_seal, outputs[1]]).is_err());
        let mut foreign = outputs[1];
        foreign.mount += 1;
        assert!(encode([outputs[0], foreign]).is_err());
        let mut substitute = outputs[1];
        substitute.birth_nanos += 1;
        assert_ne!(encode([outputs[0], substitute]).unwrap(), raw);
    }

    #[test]
    fn a2_record_exact_create_spec_and_independently_anchored_event_match() {
        let (record, journal, anchor) = fixture();
        let raw = canonical(&record).unwrap();
        let decoded = Record::parse(&raw, 1).unwrap();
        let tip = super::anchor::verify(&journal, &anchor, record.installation).unwrap();
        decoded.verify_anchored_last_event(&journal, &tip).unwrap();
        assert_eq!(
            decoded.worker_spec().unwrap().binding().spec_sha256,
            super::hex(record.target.spec_sha256)
        );
        assert_ne!(decoded.declaration_sha256, record.target.spec_sha256);
    }

    #[test]
    fn a2_record_refuses_substitutions_aliases_trailing_or_unanchored_event() {
        for mutate in [
            "event",
            "runtime",
            "tool",
            "alias",
            "target",
            "deadline",
            "projection",
            "engine",
            "cgroup",
            "memory",
            "disk",
        ] {
            let (mut record, _, _) = fixture();
            match mutate {
                "event" => record.event_sha256[0] ^= 1,
                "runtime" => record.runtime_id = "8".repeat(20),
                "tool" => record.tool_paths[0] = "/tmp/firecracker".into(),
                "alias" => record.seals[2] = record.seals[1],
                "target" => record.target.binding.key.machine = "other".into(),
                "projection" => record.worker_target.name = "other".into(),
                "engine" => record.engine_spawn_sha256[0] ^= 1,
                "cgroup" => record.provider_cgroup_rel = "veltile/provider/foreign".into(),
                "memory" => record.provider_limits.memory_max_bytes += 1,
                "disk" => record.target.rootfs_bytes += 1,
                _ => record.deadline_ms = 1,
            }
            assert!(
                Record::parse(&canonical(&record).unwrap(), 1).is_err(),
                "{mutate}"
            );
        }
        let (record, mut journal, anchor) = fixture();
        let mut raw = canonical(&record).unwrap();
        raw.push(b'\n');
        assert!(Record::parse(&raw, 1).is_err());
        let tip = super::anchor::verify(&journal, &anchor, record.installation).unwrap();
        journal.pop();
        assert!(record.verify_anchored_last_event(&journal, &tip).is_err());
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::{Envelope, Record, canonical, hash};

    #[test]
    fn dispatch_envelope_binds_independent_record_not_legacy_observation() {
        let (record, _, _) = super::tests::fixture();
        let raw = canonical(&record).unwrap();
        let mut envelope = Envelope {
            schema: "veltile.dev/private-worker-dispatch-envelope/v2".into(),
            stage: "dispatch_reserved".into(),
            dispatch_id: record.dispatch_id,
            event_sha256: record.event_sha256,
            record_sha256: hash(&raw),
            worker_target_sha256: record.worker_target_sha256,
            session_nonce: record.session_nonce,
            challenge: record.challenge,
            deadline_ms: record.deadline_ms,
        };
        let decoded = Envelope::parse(&canonical(&envelope).unwrap(), 1).unwrap();
        let independent = Record::parse(&raw, 1).unwrap();
        decoded.verify_record(&raw, &independent, 1).unwrap();
        envelope.session_nonce[0] ^= 1;
        assert!(envelope.verify_record(&raw, &independent, 1).is_err());
        envelope.session_nonce = record.session_nonce;
        envelope.schema = "veltile.dev/private-worker-observation/v1".into();
        assert!(Envelope::parse(&canonical(&envelope).unwrap(), 1).is_err());
        let mut replaced = raw;
        replaced.push(b'\n');
        assert!(decoded.verify_record(&replaced, &independent, 1).is_err());
    }
}

#[cfg(test)]
mod shared_golden {
    use super::{Envelope, Event, Record, canonical, hash};

    #[test]
    fn broker_worker_shared_golden_record_projection_spawn_event_and_envelope() {
        let raw = include_bytes!("golden/dispatch-record.json");
        let expected_target = include_bytes!("golden/v3-target.json");
        let expected_projection = include_bytes!("golden/worker-target.json");
        let expected_spawn = include_bytes!("golden/engine-spawn.json");
        let expected_event = include_bytes!("golden/v3-event.json");
        let record = Record::parse(raw, 1).unwrap();
        assert_eq!(
            serde_json::to_vec(&record.target).unwrap().as_slice(),
            expected_target.as_slice()
        );
        assert_eq!(
            canonical(&record.worker_target).unwrap().as_slice(),
            expected_projection.as_slice()
        );
        assert_eq!(
            record.worker_spec().unwrap().input(),
            expected_spawn.as_slice()
        );
        assert_eq!(
            serde_json::to_vec(&Event::ReserveAndDispatch(record.target.clone()))
                .unwrap()
                .as_slice(),
            expected_event.as_slice()
        );
        assert_eq!(
            record.manifest_sha256(),
            hash(include_bytes!("golden/manifest.yaml"))
        );
        assert_ne!(record.declaration_sha256, record.engine_spawn_sha256);
        let journal = include_bytes!("golden/journal");
        let anchor = include_bytes!("golden/ledger-tip");
        let tip = super::anchor::verify(journal, anchor, record.installation).unwrap();
        record.verify_anchored_last_event(journal, &tip).unwrap();
        let envelope = Envelope::parse(include_bytes!("golden/dispatch-envelope.json"), 1).unwrap();
        envelope.verify_record(raw, &record, 1).unwrap();
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::Handshake;
    #[test]
    fn exact_broker_challenge_roundtrips_shared_hello_and_refuses_invalid_shape() {
        let raw = include_bytes!("golden/challenge.json");
        let challenge = Handshake::parse_challenge(raw, 1).unwrap();
        assert_eq!(
            challenge.hello().unwrap(),
            include_bytes!("golden/hello.json")
        );
        assert!(Handshake::parse_challenge(raw, 1000).is_err());
        let mut malformed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        malformed["session_nonce"] = serde_json::to_value([0_u8; 32]).unwrap();
        assert!(Handshake::parse_challenge(&serde_json::to_vec(&malformed).unwrap(), 1).is_err());
        malformed["session_nonce"] = serde_json::to_value([8_u8; 32]).unwrap();
        malformed["worker"] = malformed["broker"].clone();
        assert!(Handshake::parse_challenge(&serde_json::to_vec(&malformed).unwrap(), 1).is_err());
    }
}
