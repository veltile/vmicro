//! Independent fixed root administration inputs. The wire cannot enroll
//! a path or authorize a user-supplied YAML declaration.
use super::{MAX_RECORD, NamedHold, boottime_ms, hold};
use crate::Sha256State;
use crate::firecracker::{CgroupSeal, ProviderLimits};
use crate::host_worker::{
    semantic::Policy,
    spec::{disk_charge, memory_charge},
    wire::{self, FileSeal},
};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

type Digest = [u8; 32];
const ROOT_POLICY: &str = "/etc/veltile-compute/host-v3.json";
const ROOT_CATALOG: &str = "/etc/veltile-compute/host-v3-catalog.json";
const WORKER: &str = "/usr/libexec/veltile/vmicro";
const BROKER: &str = "/usr/libexec/veltile/host-broker";
const TOOLS: [&str; 3] = [
    "/usr/libexec/veltile/firecracker",
    "/usr/libexec/veltile/jailer",
    "/usr/libexec/veltile/mkfs.ext4",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Floor {
    pub cpu_milli: u64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Document {
    schema: String,
    pub policy: Policy,
    pub worker_sha256: Digest,
    pub tool_sha256: [Digest; 3],
    pub firecracker_version: String,
    pub jail_uid: u32,
    pub jail_gid: u32,
    pub log_limit_bytes: u64,
    pub floor: Floor,
}
impl Document {
    pub(in crate::host_worker) fn resolved_config(&self) -> crate::Config {
        crate::Config {
            fc_bin: Some(TOOLS[0].into()),
            fc_jailer: Some(TOOLS[1].into()),
            fc_uid: Some(self.jail_uid),
            fc_gid: Some(self.jail_gid),
            ..crate::Config::default()
        }
    }
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::host_worker) struct Catalog {
    schema: String,
    pub uid: u32,
    pub owner: String,
    pub machine: String,
    pub exec_allowed: bool,
    pub manifest_rel: String,
    pub image_rel: String,
    pub manifest_sha256: Digest,
    pub manifest_bytes: u64,
    pub image_sha256: Digest,
    pub kernel_sha256: Digest,
    pub rootfs_sha256: Digest,
    pub kernel_bytes: u64,
    pub rootfs_bytes: u64,
    pub firecracker_bytes: u64,
    pub cpu: u32,
    pub memory_mib: u64,
    pub scope_key: String,
    pub runtime_id: String,
    pub scope: FileSeal,
    pub runtime_parent: FileSeal,
    pub engine: FileSeal,
    pub dispatch: FileSeal,
    pub store: FileSeal,
    pub resource_scope_sha256: Digest,
    pub allocation_cgroup_rel: String,
    pub allocation_cgroup_seal: CgroupSeal,
    pub provider_cgroup_rel: String,
    pub provider_cgroup_seal: CgroupSeal,
    pub management_cgroup_rel: String,
    pub management_cgroup_seal: CgroupSeal,
    pub provider_limits: ProviderLimits,
}

fn digest(bytes: &[u8]) -> Digest {
    let mut state = Sha256State::new();
    state.update(bytes);
    state.finish_bytes()
}
fn canonical<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::to_value(value).map_err(io::Error::other)?)
        .map_err(io::Error::other)
}
fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with('/')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}
fn exact_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text.bytes().any(|byte| byte != b'0')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn declaration(
    exec_allowed: bool,
    hashes: [Digest; 2],
    paths: [&str; 3],
    cpu: u32,
    memory_mib: u64,
) -> Digest {
    let mut state = Sha256State::new();
    if exec_allowed {
        state.update(b"veltile-project-worker-spec/v1\0create\0linux\0arm64\0micro\0agent\0deny-network-transfer-tty\0exec-allow\0");
    } else {
        state.update(
            b"veltile-project-worker-spec/v1\0create\0linux\0arm64\0micro\0agent\0deny-all\0",
        );
    }
    for hash in hashes {
        state.update(&hash);
    }
    for text in paths {
        state.update(&(text.len() as u64).to_le_bytes());
        state.update(text.as_bytes());
    }
    state.update(&cpu.to_le_bytes());
    state.update(&memory_mib.to_le_bytes());
    state.update(&2_u32.to_le_bytes());
    state.finish_bytes()
}

impl Catalog {
    pub(in crate::host_worker) fn declaration(&self) -> Digest {
        declaration(
            self.exec_allowed,
            [self.manifest_sha256, self.image_sha256],
            [&self.machine, &self.manifest_rel, &self.image_rel],
            self.cpu,
            self.memory_mib,
        )
    }
    fn require_scope_key(&self, policy: &Policy) -> io::Result<()> {
        let raw = serde_json::to_vec(
            &serde_json::json!({"domain":"veltile.dev/root-project-scope/v1",
            "installation":policy.installation,"uid":self.uid,"owner":self.owner}),
        )
        .map_err(io::Error::other)?;
        if wire::hex(digest(&raw)) != self.scope_key {
            return Err(hold());
        }
        Ok(())
    }
    fn validate(&self, doc: &Document) -> io::Result<()> {
        let baseline = self
            .kernel_bytes
            .checked_add(self.rootfs_bytes)
            .and_then(|n| n.checked_add(self.manifest_bytes))
            .ok_or_else(hold)?;
        if self.schema != "veltile.dev/root-worker-catalog/v1"
            || self.uid == 0
            || doc.policy.authorized_uids.binary_search(&self.uid).is_err()
            || !self
                .owner
                .strip_prefix('p')
                .is_some_and(|owner| exact_hex(owner, 64))
            || crate::validate_name(&self.machine).is_err()
            || !relative(&self.manifest_rel)
            || !relative(&self.image_rel)
            || !(1..=super::MAX_MANIFEST).contains(&self.manifest_bytes)
            || doc.floor.disk_bytes < baseline
            || !exact_hex(&self.scope_key, 64)
            || !exact_hex(&self.runtime_id, 20)
            || self.cpu == 0
            || [
                self.manifest_sha256,
                self.image_sha256,
                self.kernel_sha256,
                self.rootfs_sha256,
                self.resource_scope_sha256,
            ]
            .contains(&[0; 32])
        {
            return Err(hold());
        }
        let identity = [
            self.scope,
            self.runtime_parent,
            self.engine,
            self.dispatch,
            self.store,
        ];
        if identity.iter().enumerate().any(|(index, seal)| {
            !seal.valid() || seal.mount != self.store.mount || identity[..index].contains(seal)
        }) {
            return Err(hold());
        }
        self.require_scope_key(&doc.policy)?;
        self.validate_quotas(doc)
    }
    fn validate_quotas(&self, doc: &Document) -> io::Result<()> {
        let charged_memory = memory_charge(self.memory_mib, self.provider_limits.memory_max_bytes)
            .ok_or_else(hold)?;
        let charged_disk = disk_charge(
            2 << 30,
            self.kernel_bytes,
            self.rootfs_bytes,
            self.firecracker_bytes,
        )
        .ok_or_else(hold)?;
        if self.cpu > doc.policy.limit.vcpu
            || charged_memory > doc.policy.limit.memory_mib
            || charged_disk > doc.policy.limit.disk_bytes
        {
            return Err(hold());
        }
        self.provider_limits
            .validate_budget(crate::firecracker::ProviderBudget {
                guest_vcpu: self.cpu,
                guest_memory_mib: self.memory_mib,
                charged_vcpu: self.cpu,
                charged_memory_mib: charged_memory,
            })
    }
}

fn parse_documents(
    policy_bytes: &[u8],
    catalog_bytes: &[u8],
) -> io::Result<(Document, Catalog, Digest, Digest)> {
    if policy_bytes.is_empty()
        || catalog_bytes.is_empty()
        || policy_bytes.len() as u64 > MAX_RECORD
        || catalog_bytes.len() as u64 > MAX_RECORD
    {
        return Err(hold());
    }
    let document: Document = serde_json::from_slice(policy_bytes).map_err(io::Error::other)?;
    let catalog: Catalog = serde_json::from_slice(catalog_bytes).map_err(io::Error::other)?;
    let policy_sha256 = digest(policy_bytes);
    let catalog_sha256 = digest(catalog_bytes);
    if canonical(&document)? != policy_bytes
        || canonical(&catalog)? != catalog_bytes
        || document.schema != "veltile.dev/root-worker-enrollment/v3-catalog"
        || !document.policy.valid()
        || document.policy.catalog_sha256 != catalog_sha256
        || document.worker_sha256 != document.policy.engine_sha256
        || document.firecracker_version != "1.19.0"
        || document.jail_uid == 0
        || document.jail_gid == 0
        || document.log_limit_bytes != 32 << 20
        || document
            .policy
            .authorized_uids
            .binary_search(&document.jail_uid)
            .is_ok()
        || document.floor.cpu_milli == 0
        || document.floor.memory_bytes == 0
        || document.floor.disk_bytes == 0
    {
        return Err(hold());
    }
    let [fc, jailer, mkfs] = document.tool_sha256;
    let hashes = [
        document.policy.coordinator_sha256,
        document.worker_sha256,
        document.policy.broker_sha256,
        fc,
        jailer,
        mkfs,
    ];
    if hashes
        .iter()
        .enumerate()
        .any(|(i, h)| *h == [0; 32] || hashes[..i].contains(h))
    {
        return Err(hold());
    }
    catalog.validate(&document)?;
    Ok((document, catalog, policy_sha256, catalog_sha256))
}

#[derive(Debug)]
pub(in crate::host_worker) struct Admin {
    policy_file: NamedHold,
    catalog_file: NamedHold,
    broker: NamedHold,
    worker: NamedHold,
    tools: [NamedHold; 3],
    pub document: Document,
    pub catalog: Catalog,
    pub policy_sha256: Digest,
    pub catalog_sha256: Digest,
}
impl Admin {
    pub(in crate::host_worker) fn open() -> io::Result<Self> {
        let policy_file = NamedHold::open_fixed(Path::new(ROOT_POLICY), 0o644, false)?;
        let catalog_file = NamedHold::open_fixed(Path::new(ROOT_CATALOG), 0o600, false)?;
        let policy_bytes = policy_file.read(MAX_RECORD)?;
        let catalog_bytes = catalog_file.read(MAX_RECORD)?;
        let (document, catalog, policy_sha256, catalog_sha256) =
            parse_documents(&policy_bytes, &catalog_bytes)?;
        let broker = NamedHold::open_fixed(Path::new(BROKER), 0o755, false)?;
        let worker = NamedHold::open_fixed(Path::new(WORKER), 0o755, false)?;
        let tools = [
            NamedHold::open_fixed(Path::new(TOOLS[0]), 0o755, false)?,
            NamedHold::open_fixed(Path::new(TOOLS[1]), 0o755, false)?,
            NamedHold::open_fixed(Path::new(TOOLS[2]), 0o755, false)?,
        ];
        let value = Self {
            policy_file,
            catalog_file,
            broker,
            worker,
            tools,
            document,
            catalog,
            policy_sha256,
            catalog_sha256,
        };
        value.verify_documents()?;
        Ok(value)
    }

    pub(in crate::host_worker) fn verify_documents(&self) -> io::Result<()> {
        if digest(&self.policy_file.read(MAX_RECORD)?) != self.policy_sha256
            || digest(&self.catalog_file.read(MAX_RECORD)?) != self.catalog_sha256
        {
            return Err(hold());
        }
        self.broker.verify()?;
        self.worker.verify()?;
        for tool in &self.tools {
            tool.verify()?;
        }
        Ok(())
    }
    pub(in crate::host_worker) fn verify_executables(
        &self,
        parent: u32,
        deadline: u64,
    ) -> io::Result<()> {
        self.verify_documents()?;
        if boottime_ms()? >= deadline {
            return Err(hold());
        }
        self.broker.require_process_executable(
            parent,
            self.document.policy.broker_sha256,
            deadline,
        )?;
        self.worker.require_process_executable(
            std::process::id(),
            self.document.worker_sha256,
            deadline,
        )?;
        for (tool, expected) in self.tools.iter().zip(self.document.tool_sha256) {
            if tool.digest(128 << 20, deadline)? != expected {
                return Err(hold());
            }
        }
        if self.tools[0].file.metadata()?.len() != self.catalog.firecracker_bytes {
            return Err(hold());
        }
        self.verify_documents()
    }
    pub(in crate::host_worker) fn tool_seals(&self) -> [FileSeal; 3] {
        self.tools.each_ref().map(NamedHold::wire_seal)
    }
}

#[cfg(test)]
mod tests {
    use super::{declaration, digest, wire};

    #[test]
    fn explicit_root_exec_entitlement_rederives_a1_digest_without_changing_deny() {
        let deny = include_bytes!("../golden/manifest.yaml");
        let declared = declaration(
            false,
            [digest(deny), [5; 32]],
            [
                "alpha",
                "projects/demo/project.yaml",
                "projects/demo/images/base",
            ],
            2,
            512,
        );
        assert_eq!(
            wire::hex(declared),
            "a51dc1d581627147a37c3eb9c82fd3d976fdb1f8497f70a95688e984dce507bf"
        );
        let allow = include_bytes!("../golden/manifest-a1-exec-allow.yaml");
        assert_eq!(
            wire::hex(digest(allow)),
            "d1c75775cd61666fd3e17a21b2b8c96a0bf83c7c2da47da383a4abc70da275c3"
        );
        let hashes = [digest(allow), [0x11; 32]];
        let paths = [
            "builder",
            "projects/demo/project.yaml",
            "projects/demo/images/base",
        ];
        assert_eq!(
            wire::hex(declaration(true, hashes, paths, 2, 512)),
            "80f89e0298f571667b418fcd7e4583df5e389edef93629e60d9b533840b3cccf"
        );
        assert_ne!(
            declaration(false, hashes, paths, 2, 512),
            declaration(true, hashes, paths, 2, 512)
        );
        assert_ne!(
            declaration(true, hashes, paths, 2, 512),
            declaration(true, [digest(deny), hashes[1]], paths, 2, 512)
        );
    }
}
