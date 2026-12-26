//! Immutable Linux Create intent and exact same-attempt launch observation.
//! Neither record is a Stop or retirement receipt.

use crate::firecracker::ProviderLifetime;
use crate::firecracker::SpawnedVmm;
use crate::purge_history::open_at;
use crate::purge_history::open_directory_at;
use crate::purge_history::owned_lock_directory;
use crate::purge_history::private_directory;
use crate::purge_history::require_no_pending_in_locks;
use crate::sha256_hex;
use serde::Deserialize;
use serde::Serialize;
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

mod cache;
mod cid_release;
mod generations;
mod history;
mod inventory;
mod retirement;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private journal data consumed by the Linux retirement planner"
)]
pub(super) use retirement::RetirementInput;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private journal snapshot consumed by the Linux retirement planner"
)]
pub(super) use retirement::{ProofSeal, RetirementAnchor, RetirementSource};
mod runtime;
mod spawn_lock;
mod uncertain;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary journal API consumed by the Linux Stop entry point"
)]
pub(super) use runtime::lock_existing;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary journal API consumed by the Linux Stop entry point"
)]
pub(super) use runtime::{ActiveLaunch, OperationBinding, StopKey};
use spawn_lock::CidGuard;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private Linux Spawn guard at the binary entry point"
)]
pub(super) use spawn_lock::LifecycleGuard;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary reaper bridge requires restricted visibility under unreachable_pub"
)]
pub(super) use uncertain::{UncertainLaunch, UncertainReason, UncommittedLaunch};

const INTENT_SCHEMA: &str = "veltile.dev/firecracker-launch-intent/v1";
const COMMIT_SCHEMA: &str = "veltile.dev/firecracker-launch-commit/v1";
const INTENT_SUFFIX: &str = ".firecracker-intent.json";
const RECORD_LIMIT: u64 = 64 * 1024;
const CID_INTENT_LIMIT: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary module type consumed by the crate-root entry point"
)]
pub(super) struct Binding {
    pub name: String,
    pub generation: String,
    pub attempt: String,
    pub owner: String,
    pub disk: String,
    pub image_digest: String,
    pub spec_sha256: String,
}

impl Binding {
    pub(super) fn from_spec(spec: &crate::SpawnInput, input: &[u8]) -> Result<Self, String> {
        let binding = Self {
            name: spec.name.clone(),
            generation: spec.generation.clone().ok_or("missing generation")?,
            attempt: spec.attempt_id.clone().ok_or("missing attempt")?,
            owner: spec.owner_run_id.clone().ok_or("missing owner")?,
            disk: spec.disk_id.clone().ok_or("missing disk")?,
            image_digest: spec.image_digest.clone().ok_or("missing image digest")?,
            spec_sha256: sha256_hex(input),
        };
        binding.validate()?;
        Ok(binding)
    }

    fn validate(&self) -> Result<(), String> {
        crate::validate_name(&self.name)?;
        if self.name.len() > 40
            || matches!(self.name.as_str(), "firecracker" | "vmicro.log")
            || self.name.starts_with("workspace-")
            || !canonical_owner(&self.owner)
            || !canonical_run_id(&self.generation)
            || !canonical_run_id(&self.attempt)
            || !canonical_run_id(&self.disk)
            || !crate::valid_digest(&self.image_digest)
            || !lower_hex(&self.spec_sha256, 64)
        {
            return Err("malformed launch binding".into());
        }
        Ok(())
    }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private canonical Linux CLI key validation"
)]
pub(super) fn canonical_run_id(value: &str) -> bool {
    lower_hex(value, 32) && value.bytes().any(|b| b != b'0')
}

fn fresh_shutdown_nonce() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let number = u128::from_be_bytes(bytes);
    if number == 0 {
        return Err(io::Error::other("HOLD: invalid guest boot nonce"));
    }
    Ok(format!("{number:032x}"))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private canonical Linux CLI owner validation"
)]
pub(super) fn canonical_owner(value: &str) -> bool {
    value
        .strip_prefix('p')
        .is_some_and(|hash| lower_hex(hash, 64) && hash.bytes().any(|byte| byte != b'0'))
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IntentRecord {
    schema: String,
    binding: Binding,
    cid: u32,
    boot: String,
    ordinal: u32,
    shutdown_nonce: String,
    previous: Option<history::PreviousAttempt>,
}

#[derive(Debug, Serialize)]
struct CommitRecord<'a> {
    schema: &'static str,
    binding: &'a Binding,
    boot: &'a str,
    cid: u32,
    provider: ProviderLifetime,
    intent_sha256: String,
    marker_sha256: String,
    manifest_sha256: String,
    backing: history::StorageIdentity,
    jail: history::StorageIdentity,
}

/// The caller holds the lifecycle lock until the final verification. The
/// scope also retains the directories from which all mutations occur.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary module type consumed by the crate-root entry point"
)]
pub(super) struct LaunchScope<'a> {
    state_path: &'a Path,
    root: File,
    locks: File,
    lifecycle_lock: &'a File,
    name: &'a str,
    lock_leaf: CString,
    held_guard: Option<&'a LifecycleGuard<'a>>,
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary module type consumed by the crate-root entry point"
)]
pub(super) struct PublishedIntent<'a> {
    scope: &'a LaunchScope<'a>,
    record: IntentRecord,
    held: File,
    bytes: Vec<u8>,
}

impl<'a> LaunchScope<'a> {
    #[cfg(test)]
    pub(super) fn open(state: &'a Path, name: &'a str, lock: &'a File) -> io::Result<Self> {
        crate::validate_name(name).map_err(io::Error::other)?;
        let root = open_root(state)?;
        let locks = open_directory_at(&root, c"locks")?;
        let scope = Self {
            state_path: state,
            root,
            locks,
            lifecycle_lock: lock,
            name,
            lock_leaf: component(&format!("{name}.lifecycle"))?,
            held_guard: None,
        };
        scope.verify_scope()?;
        Ok(scope)
    }

    pub(super) fn from_held_guard(
        state: &'a Path,
        name: &'a str,
        guard: &'a LifecycleGuard<'a>,
    ) -> io::Result<Self> {
        let (root, locks, lifecycle_lock) = guard.descriptors()?;
        let scope = Self {
            state_path: state,
            root,
            locks,
            lifecycle_lock,
            name,
            lock_leaf: component(&format!("{name}.lifecycle"))?,
            held_guard: Some(guard),
        };
        scope.verify_scope()?;
        Ok(scope)
    }

    pub(super) fn lock_cid_allocation(&self, create: bool) -> io::Result<CidGuard<'_>> {
        self.verify_scope()?;
        self.held_guard
            .ok_or_else(|| io::Error::other("HOLD: missing exact Linux namespace custody"))?
            .lock_cid(create)
    }

    fn verify_scope(&self) -> io::Result<()> {
        if let Some(guard) = self.held_guard {
            guard.verify()?;
        }
        let root = private_directory(&self.root)?;
        let locks = owned_lock_directory(&self.locks)?;
        if root.device != locks.device
            || private_directory(&open_root(self.state_path)?)? != root
            || owned_lock_directory(&open_directory_at(&self.root, c"locks")?)? != locks
            || file_identity(self.lifecycle_lock)?
                != file_identity(&open_at(&self.locks, &self.lock_leaf, libc::O_RDONLY, 0)?)?
        {
            return Err(io::Error::other("HOLD: Linux lifecycle namespace changed"));
        }
        require_no_pending_in_locks(&self.locks, self.name)
    }

    /// Read only the latest ordinal; the active checkpoint separately
    /// validates the entire predecessor chain, commit and physical backing.
    pub(super) fn latest_binding(&self) -> io::Result<Option<Binding>> {
        let records = self.intents()?;
        if let Some(last) = records.last() {
            if last.ordinal as usize != records.len() - 1 {
                return Err(io::Error::other("HOLD: ambiguous current launch ordinal"));
            }
            return Ok(Some(last.binding.clone()));
        }
        Ok(None)
    }

    pub(super) fn require_fresh(&self) -> io::Result<()> {
        self.verify_scope()?;
        require_absent(&self.root, &component(self.name)?)?;
        require_absent(
            &self.locks,
            &component(&format!("{}{INTENT_SUFFIX}", self.name))?,
        )?;
        if !self.intents()?.is_empty() {
            return Err(io::Error::other("HOLD: earlier launch attempts exist"));
        }
        match open_directory_at(&self.root, c"receipts") {
            Ok(receipts) => {
                require_absent(&receipts, &component(self.name)?)?;
                require_absent(&receipts, &component(&format!("{}.json", self.name))?)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Consumed under the host CID allocation lock. Retained intents stay
    /// charged even if a failed Spawn never published instance.json.
    fn retained_cid_intents(&self) -> io::Result<Vec<IntentRecord>> {
        self.verify_scope()?;
        let mut records = Vec::new();
        let mut used = std::collections::BTreeSet::new();
        let mut examined = 0usize;
        let directory = format!("/proc/self/fd/{}", self.locks.as_raw_fd());
        for (index, entry) in std::fs::read_dir(directory)?.enumerate() {
            if index >= 16384 {
                return Err(io::Error::other("HOLD: lock inventory bound exceeded"));
            }
            let entry = entry?;
            let leaf = entry.file_name();
            let leaf = leaf
                .to_str()
                .ok_or_else(|| io::Error::other("HOLD: noncanonical lock entry"))?;
            let Some(stem) = leaf.strip_suffix(INTENT_SUFFIX) else {
                continue;
            };
            let (name, attempt) = stem.rsplit_once('.').ok_or_else(|| {
                io::Error::other("HOLD: historical CID intent needs reconciliation")
            })?;
            examined += 1;
            if examined > CID_INTENT_LIMIT {
                return Err(io::Error::other("HOLD: too many retained CID intents"));
            }
            let file = spawn_lock::open_runtime_record(&self.locks, &component(leaf)?)?;
            let raw = read_record(&file)?;
            let record: IntentRecord = serde_json::from_slice(&raw).map_err(io::Error::other)?;
            record.binding.validate().map_err(io::Error::other)?;
            if record.schema != INTENT_SCHEMA
                || record.binding.name != name
                || record.binding.attempt != attempt
                || !canonical_run_id(&record.shutdown_nonce)
                || record.cid < 3
                || serde_json::to_vec(&record).map_err(io::Error::other)? != raw
            {
                return Err(io::Error::other("HOLD: invalid retained CID intent"));
            }
            if self.released_cid(&record, &raw)? {
                continue;
            }
            if !used.insert(record.cid) {
                return Err(io::Error::other("HOLD: duplicate retained CID reservation"));
            }
            records.push(record);
        }
        self.verify_scope()?;
        Ok(records)
    }

    #[cfg(test)]
    pub(super) fn reserved_cids(&self) -> io::Result<Vec<u32>> {
        Ok(self.retained_cid_intents()?.iter().map(|r| r.cid).collect())
    }

    pub(super) fn publish(&'a self, binding: Binding, cid: u32) -> io::Result<PublishedIntent<'a>> {
        let generation = self.next_generation(&binding)?;
        self.publish_generation(&generation)?;
        self.publish_attempt(binding, cid, None, 0)
    }

    pub(super) fn publish_resume(
        &'a self,
        binding: Binding,
        cid: u32,
    ) -> io::Result<PublishedIntent<'a>> {
        let (previous, ordinal) = self.require_resume(&binding)?;
        self.publish_attempt(binding, cid, Some(previous), ordinal)
    }

    fn publish_attempt(
        &'a self,
        binding: Binding,
        cid: u32,
        previous: Option<history::PreviousAttempt>,
        ordinal: u32,
    ) -> io::Result<PublishedIntent<'a>> {
        binding.validate().map_err(io::Error::other)?;
        if self.name != binding.name || cid < 3 {
            return Err(io::Error::other("HOLD: intent does not bind this launch"));
        }
        self.verify_scope()?;
        let record = IntentRecord {
            schema: INTENT_SCHEMA.into(),
            binding,
            cid,
            boot: boot_id()?,
            ordinal,
            shutdown_nonce: fresh_shutdown_nonce()?,
            previous,
        };
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let leaf = self.intent_leaf(&record.binding.attempt)?;
        let held = publish_record(&self.locks, &leaf, &bytes)?;
        let published = PublishedIntent {
            scope: self,
            record,
            held,
            bytes,
        };
        published.verify()?;
        Ok(published)
    }
}

impl PublishedIntent<'_> {
    fn verify(&self) -> io::Result<()> {
        self.scope.verify_scope()?;
        let named = open_at(
            &self.scope.locks,
            &self.scope.intent_leaf(&self.record.binding.attempt)?,
            libc::O_RDONLY,
            0,
        )?;
        if file_identity(&named)? != file_identity(&self.held)?
            || read_record(&named)? != self.bytes
            || boot_id()? != self.record.boot
        {
            return Err(io::Error::other("HOLD: launch intent identity changed"));
        }
        Ok(())
    }

    /// Exact durable intent evidence for the independent root-owned
    /// pending-provider dispatch receipt; no lifecycle grant is produced.
    pub(super) fn pending_dispatch_intent(&self) -> io::Result<(&Binding, &str, u32, String)> {
        self.verify()?;
        Ok((
            &self.record.binding,
            &self.record.boot,
            self.record.cid,
            sha256_hex(&self.bytes),
        ))
    }

    /// Bind guest shutdown to the attempt before delivering the boot source.
    /// The guest can read the discriminator; host trust still requires the
    /// exact provider peer and independently observed exit.
    pub(super) fn shutdown_boot_args(&self, arch: &str) -> io::Result<String> {
        self.verify()?;
        let base = crate::firecracker::guest_boot_args(arch).map_err(io::Error::other)?;
        if !canonical_run_id(&self.record.shutdown_nonce) {
            return Err(io::Error::other("HOLD: invalid guest boot nonce"));
        }
        Ok(format!(
            "{base} vmagent.shutdown_nonce={} vmagent.shutdown_attempt={}",
            self.record.shutdown_nonce, self.record.binding.attempt
        ))
    }

    /// Verify the staged alias and any preserved predecessor before the
    /// jailer can open the workspace. This also checks the pending intent.
    pub(super) fn verify_staged(&self) -> io::Result<()> {
        self.verify()?;
        let attempt = self.scope.open_attempt(&self.record.binding.attempt)?;
        let manifest = open_at(&attempt, c"provider.json", libc::O_RDONLY, 0)?;
        let backing = self
            .scope
            .retained_backing(&self.record.binding, self.record.ordinal as usize + 1)?
            .identity;
        if self
            .record
            .previous
            .as_ref()
            .is_some_and(|previous| previous.backing != backing)
        {
            return Err(io::Error::other(
                "HOLD: staged Resume does not use the retained backing",
            ));
        }
        self.scope
            .physical_jail(&self.record.binding, &read_record(&manifest)?, backing)?;
        self.verify()
    }

    pub(super) fn record_instance(&self, bytes: &[u8], provider: &SpawnedVmm) -> io::Result<()> {
        self.record_with_witness(bytes, || provider.provider_witness())
    }

    fn record_with_witness(
        &self,
        bytes: &[u8],
        witness: impl Fn() -> Result<ProviderLifetime, String>,
    ) -> io::Result<()> {
        self.verify()?;
        let slot = self.scope.open_attempt(&self.record.binding.attempt)?;
        if owned_lock_directory(&slot)?.device != private_directory(&self.scope.root)?.device {
            return Err(io::Error::other("HOLD: launch slot crossed filesystem"));
        }
        let manifest = open_at(&slot, c"provider.json", libc::O_RDONLY, 0)?;
        let manifest_bytes = read_record(&manifest)?;
        let backing = self
            .scope
            .retained_backing(&self.record.binding, self.record.ordinal as usize + 1)?
            .identity;
        let jail = self
            .scope
            .physical_jail(&self.record.binding, &manifest_bytes, backing)?;

        let provider = witness().map_err(io::Error::other)?;
        let marker = publish_record(&slot, c"instance.json", bytes)?;
        self.verify()?;
        let after_marker = witness().map_err(io::Error::other)?;
        if provider.pid != after_marker.pid
            || provider.birth != after_marker.birth
            || provider.pidfs_device != after_marker.pidfs_device
            || provider.pidfs_inode != after_marker.pidfs_inode
            || read_record(&marker)? != bytes
        {
            return Err(io::Error::other(
                "HOLD: provider changed before launch commitment",
            ));
        }
        let commit = CommitRecord {
            schema: COMMIT_SCHEMA,
            binding: &self.record.binding,
            boot: &self.record.boot,
            cid: self.record.cid,
            provider,
            intent_sha256: sha256_hex(&self.bytes),
            marker_sha256: sha256_hex(bytes),
            manifest_sha256: sha256_hex(&manifest_bytes),
            backing,
            jail,
        };
        let commit_leaf = component(&format!(
            "{}.{}.firecracker-commit.json",
            self.scope.name, self.record.binding.attempt
        ))?;
        let bytes = serde_json::to_vec(&commit).map_err(io::Error::other)?;
        publish_record(&self.scope.locks, &commit_leaf, &bytes)?;
        self.verify()?;
        self.verify_committed_files(&slot, &marker, &manifest, &commit)?;
        self.verify_committed_provider(
            &commit,
            &manifest_bytes,
            witness().map_err(io::Error::other)?,
        )
    }

    fn verify_committed_provider(
        &self,
        commit: &CommitRecord<'_>,
        manifest: &[u8],
        current: ProviderLifetime,
    ) -> io::Result<()> {
        if current != commit.provider
            || self
                .scope
                .retained_backing(&self.record.binding, self.record.ordinal as usize + 1)?
                .identity
                != commit.backing
            || self
                .scope
                .physical_jail(&self.record.binding, manifest, commit.backing)?
                != commit.jail
        {
            return Err(io::Error::other(
                "HOLD: committed provider changed during final readback",
            ));
        }
        Ok(())
    }

    fn verify_committed_files(
        &self,
        slot: &File,
        marker: &File,
        manifest: &File,
        commit: &CommitRecord<'_>,
    ) -> io::Result<()> {
        let named_slot = self.scope.open_attempt(&self.record.binding.attempt)?;
        let named_marker = open_at(&named_slot, c"instance.json", libc::O_RDONLY, 0)?;
        let named_manifest = open_at(&named_slot, c"provider.json", libc::O_RDONLY, 0)?;
        if owned_lock_directory(&named_slot)? != owned_lock_directory(slot)?
            || file_identity(&named_marker)? != file_identity(marker)?
            || file_identity(&named_manifest)? != file_identity(manifest)?
            || sha256_hex(&read_record(&named_marker)?) != commit.marker_sha256
            || sha256_hex(&read_record(&named_manifest)?) != commit.manifest_sha256
        {
            return Err(io::Error::other(
                "HOLD: committed launch failed final identity readback",
            ));
        }
        Ok(())
    }
}

fn component(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(io::Error::other)
}

impl crate::firecracker::DirectLaunchGuard for PublishedIntent<'_> {
    fn verify_provider_admission(&self) -> io::Result<()> {
        Err(io::Error::other(
            "HOLD: durable launch intent alone cannot admit a provider",
        ))
    }

    fn provider_cgroup(&self) -> io::Result<&crate::firecracker::HeldProviderCgroup> {
        Err(io::Error::other(
            "HOLD: launch intent alone has no enrolled cgroup",
        ))
    }

    fn persist_pending_provider(
        &self,
        _: crate::firecracker::PendingChildSeal,
        _: crate::firecracker::CgroupSeal,
        _: [&File; 2],
    ) -> io::Result<()> {
        Err(io::Error::other(
            "HOLD: launch intent alone cannot grant provider release",
        ))
    }

    fn verify_effect_scope(&self, state: &Path, jail_id: &str) -> io::Result<()> {
        self.verify()?;
        if state != self.scope.state_path
            || jail_id != crate::jail_short_id(&self.record.binding.attempt)
        {
            return Err(io::Error::other(
                "HOLD: provider effect differs from durable launch scope",
            ));
        }
        Ok(())
    }

    fn prepare_effect_jail(&self, state: &Path, jail_id: &str) -> io::Result<()> {
        self.verify_effect_scope(state, jail_id)?;
        let exec = spawn_lock::ensure_runtime_child(&self.scope.root, c"firecracker", 0o755)?;
        if exec.metadata()?.mode() & 0o7777 != 0o755 {
            return Err(io::Error::other(
                "HOLD: existing Firecracker namespace mode differs",
            ));
        }
        let leaf = component(jail_id)?;
        let attempt = spawn_lock::make_runtime_child(&exec, &leaf, 0o755)?;
        let root = spawn_lock::make_runtime_child(&attempt, c"root", 0o755)?;
        let run = spawn_lock::make_runtime_child(&root, c"run", 0o755)?;
        self.verify_effect_scope(state, jail_id)?;
        spawn_lock::verify_runtime_child(&self.scope.root, c"firecracker", &exec)?;
        spawn_lock::verify_runtime_child(&exec, &leaf, &attempt)?;
        spawn_lock::verify_runtime_child(&attempt, c"root", &root)?;
        spawn_lock::verify_runtime_child(&root, c"run", &run)
    }

    fn stage_effect_assets(&self) -> io::Result<()> {
        self.stage_cache_assets()
    }

    fn verify_effect_assets(&self) -> io::Result<()> {
        self.verify_cache_assets()
    }

    fn open_supervised_jailer_log(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
    ) -> io::Result<File> {
        self.open_supervised_output(state, jail_id, firecracker, c"jailer.log")
    }
    fn open_supervised_jailer_audit(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
    ) -> io::Result<File> {
        self.open_supervised_output(state, jail_id, firecracker, c"jailer.log.audit.json")
    }
    fn verify_supervised_jailer_outputs(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
        outputs: [&File; 2],
    ) -> io::Result<()> {
        let jail = self.supervised_jail(state, jail_id, firecracker)?;
        verify_supervised_output(&jail, c"jailer.log", outputs[0])?;
        verify_supervised_output(&jail, c"jailer.log.audit.json", outputs[1])?;
        self.verify_staged()
    }
}

impl PublishedIntent<'_> {
    /// Open exact staged private attempt directory, independently of any
    /// caller-supplied output path.
    fn supervised_jail(&self, state: &Path, jail_id: &str, firecracker: &Path) -> io::Result<File> {
        self.verify_staged()?;
        let exec = crate::firecracker::exec_file_name(firecracker).map_err(io::Error::other)?;
        if state != self.scope.state_path
            || jail_id != crate::jail_short_id(&self.record.binding.attempt)
        {
            return Err(io::Error::other(
                "HOLD: supervised jailer scope differs from durable launch",
            ));
        }
        let attempt = self.scope.open_attempt(&self.record.binding.attempt)?;
        let raw = read_record(&open_at(&attempt, c"provider.json", libc::O_RDONLY, 0)?)?;
        let parsed = crate::firecracker::ProviderArtifacts::parse(&raw, state, self.scope.name)
            .map_err(io::Error::other)?;
        if parsed.jails != [format!("{exec}/{jail_id}")] {
            return Err(io::Error::other(
                "HOLD: supervised executable differs from staged manifest",
            ));
        }
        let executable = open_directory_at(&self.scope.root, &component(&exec)?)?;
        open_directory_at(&executable, &component(jail_id)?)
    }

    fn open_supervised_output(
        &self,
        state: &Path,
        jail_id: &str,
        firecracker: &Path,
        leaf: &CStr,
    ) -> io::Result<File> {
        let jail = self.supervised_jail(state, jail_id, firecracker)?;
        let output = open_at(
            &jail,
            leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        output.sync_all()?;
        jail.sync_all()?;
        self.verify_staged()?;
        verify_supervised_output(&jail, leaf, &output)?;
        Ok(output)
    }
}

fn verify_supervised_output(jail: &File, leaf: &CStr, held: &File) -> io::Result<()> {
    let named = open_at(jail, leaf, libc::O_RDONLY, 0)?;
    let meta = held.metadata()?;
    // SAFETY: read only effective uid; fixtures remain nonroot.
    let owner = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != owner
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || file_identity(held)? != file_identity(&named)?
    {
        return Err(io::Error::other(
            "HOLD: supervised log or audit identity changed",
        ));
    }
    Ok(())
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Linux guest read-only existence observation"
)]
pub(super) fn never_created(state: &Path, name: &str) -> io::Result<()> {
    crate::validate_name(name).map_err(io::Error::other)?;
    spawn_lock::observe_root(state, |root| {
        require_absent(root, &component(name)?)?;
        let locks = match spawn_lock::open_private_child(root, c"locks") {
            Ok(held) => Some(held),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        spawn_lock::require_no_workspace_evidence(root, locks.as_ref(), name)?;
        if let Some(held) = &locks {
            spawn_lock::require_no_lock_evidence(held, name)?;
        }
        for area in ["receipts", "reservations", "terminals", "vz-stop"] {
            verify_no_name_evidence(root, name, area)?;
        }
        require_absent(root, &component(name)?)?;
        // Observation only: Create repeats admission and holds lifecycle custody.
        if let Some(original) = &locks {
            spawn_lock::verify_private_child(root, c"locks", original)?;
            spawn_lock::require_no_lock_evidence(original, name)?;
            spawn_lock::verify_private_child(root, c"locks", original)
        } else {
            require_absent(root, c"locks")
        }
    })
}
fn verify_no_name_evidence(root: &File, name: &str, area: &str) -> io::Result<()> {
    let directory = match spawn_lock::open_private_child(root, &component(area)?) {
        Ok(held) => held,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let prefix = format!("{name}.");
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let leaf = entry?.file_name();
        if leaf
            .to_str()
            .is_none_or(|part| part == name || part.starts_with(&prefix))
        {
            return Err(io::Error::other("HOLD: retained runtime evidence"));
        }
    }
    Ok(())
}

fn open_root(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

fn require_absent(directory: &File, leaf: &CStr) -> io::Result<()> {
    match open_at(directory, leaf, libc::O_PATH, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other(
            "HOLD: an earlier or foreign launch object exists",
        )),
    }
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Native read-only preflight binds the same kernel boot identity"
)]
pub(super) fn boot_id() -> io::Result<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim_end();
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, byte)| {
            if [8, 13, 18, 23].contains(&i) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
            }
        })
    {
        return Err(io::Error::other("Linux boot identity is malformed"));
    }
    Ok(id.into())
}

fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    // SAFETY: geteuid reads the current identity and has no arguments.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || meta.nlink() != 1
        || meta.ino() == 0
    {
        return Err(io::Error::other(
            "launch record is not an owned immutable regular file",
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

fn read_record(mut file: &File) -> io::Result<Vec<u8>> {
    use std::io::Seek;
    file_identity(file)?;
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(RECORD_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > RECORD_LIMIT {
        return Err(io::Error::other("invalid launch record length"));
    }
    Ok(bytes)
}

fn publish_record(parent: &File, leaf: &CStr, bytes: &[u8]) -> io::Result<File> {
    if bytes.is_empty() || bytes.len() as u64 > RECORD_LIMIT {
        return Err(io::Error::other("invalid launch record length"));
    }
    let mut held = open_at(
        parent,
        leaf,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    held.write_all(bytes)?;
    held.sync_all()?;
    parent.sync_all()?;
    let named = open_at(parent, leaf, libc::O_RDONLY, 0)?;
    if file_identity(&held)? != file_identity(&named)? || read_record(&named)? != bytes {
        return Err(io::Error::other(
            "HOLD: launch record failed immutable readback",
        ));
    }
    Ok(held)
}

#[cfg(test)]
mod tests;
