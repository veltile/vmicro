//! Read-only acquisition and immutable terminal records for a committed
//! launch. A missing process or socket is not terminal evidence.

#[allow(
    dead_code,
    reason = "Production qualification is closed until persistent supervisor handoff"
)]
#[path = "reaper.rs"]
mod reaper;

use super::Binding;
use super::COMMIT_SCHEMA;
use super::INTENT_SCHEMA;
use super::IntentRecord;
use super::LaunchScope;
use super::RetirementInput;
use super::boot_id;
use super::canonical_owner;
use super::canonical_run_id;
use super::component;
use super::file_identity;
use super::history::PreviousAttempt;
use super::history::StorageIdentity;
use super::publish_record;
use super::read_record;
use super::require_absent;
use crate::firecracker::ProviderLifetime;
use crate::purge_history::open_at;
use crate::purge_history::owned_lock_directory;
use crate::purge_history::private_directory;
use crate::sha256_hex;
use micro_rpc::{GuestShutdownAck, ShutdownRequest};
use serde::Deserialize;
use serde::Serialize;
use std::fs::File;
use std::io;
use std::path::Path;

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary proof binding is constructed by the command entry point"
)]
#[derive(Clone, Copy)]
pub(crate) struct StopKey<'a> {
    pub generation: &'a str,
    pub attempt: &'a str,
    pub owner: &'a str,
}

/// Exact immutable existing-generation operation target, never a Create permit.
#[derive(Debug, Eq, PartialEq)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only cross-module proof type; public visibility violates unreachable_pub"
)]
pub(crate) struct OperationBinding<'a> {
    pub target: RetirementInput<'a>,
    pub commit_sha256: &'a str,
    pub spec_sha256: &'a str,
}

impl OperationBinding<'_> {
    pub(crate) const fn key(&self) -> StopKey<'_> {
        StopKey {
            generation: self.target.generation,
            attempt: self.target.attempt,
            owner: self.target.owner,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    provider: ProviderLifetime,
    intent_sha256: String,
    marker_sha256: String,
    manifest_sha256: String,
    backing: StorageIdentity,
    jail: StorageIdentity,
}

#[derive(Debug, Eq, PartialEq)]
struct Checkpoint {
    files: [(u64, u64); 4],
    launch_commit_sha256: String,
    spec_sha256: String,
    state: Vec<u8>,
    provider: ProviderLifetime,
    disk: String,
    boot_nonce: [u8; 16],
    backing: StorageIdentity,
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary authority consumed by the Linux Stop entry point"
)]
pub(crate) struct ActiveLaunch<'a> {
    scope: &'a LaunchScope<'a>,
    key: StopKey<'a>,
    checkpoint: Checkpoint,
    instance: crate::Instance,
}

#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only cross-module proof type; public visibility violates unreachable_pub"
)]
pub(crate) struct ProviderOutputs {
    jail: File,
    pub(crate) log: File,
    pub(crate) audit: File,
}

const STOP_INTENT: &str = "veltile.dev/firecracker-stop-intent/v2";
const TERMINAL: &str = "veltile.dev/firecracker-terminal/v2";
const STOP_EVIDENCE: &str = "guest-quiesce-sync-ack-plus-held-pidfd-exit";
const GUEST_BUDGET_MS: u32 = 8_000;

fn run_bytes(text: &str) -> io::Result<[u8; 16]> {
    if !canonical_run_id(text) {
        return Err(io::Error::other("HOLD: invalid exact shutdown identifier"));
    }
    Ok(u128::from_str_radix(text, 16)
        .map_err(io::Error::other)?
        .to_be_bytes())
}

#[derive(Serialize)]
struct StopRecord<'a> {
    schema: &'static str,
    name: &'a str,
    generation: &'a str,
    attempt: &'a str,
    owner: &'a str,
    disk: &'a str,
    provider: ProviderLifetime,
    launch_commit_sha256: &'a str,
    flush: &'static str,
    request_id: [u8; 16],
    guest_budget_ms: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalFields {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    provider: ProviderLifetime,
    launch_commit_sha256: String,
    flush: String,
    request_id: [u8; 16],
    guest_budget_ms: u32,
    guest_ack_sha256: Option<String>,
    stop_intent_sha256: Option<String>,
    evidence: Option<String>,
}

fn sibling_commit_shape(raw: &[u8]) -> io::Result<bool> {
    let record: Commit = serde_json::from_slice(raw).map_err(io::Error::other)?;
    if record.schema != COMMIT_SCHEMA
        || record.binding.validate().is_err()
        || record.cid < 3
        || record.boot.is_empty()
        || record.provider.pid <= 1
        || record.provider.birth == 0
        || record.provider.pidfs_inode == 0
        || [
            &record.intent_sha256,
            &record.marker_sha256,
            &record.manifest_sha256,
        ]
        .into_iter()
        .any(|digest| !super::lower_hex(digest, 64))
        || record.backing.parts().1 == 0
        || record.jail.parts().1 == 0
    {
        return Ok(false);
    }
    let exact = super::CommitRecord {
        schema: COMMIT_SCHEMA,
        binding: &record.binding,
        boot: &record.boot,
        cid: record.cid,
        provider: record.provider,
        intent_sha256: record.intent_sha256,
        marker_sha256: record.marker_sha256,
        manifest_sha256: record.manifest_sha256,
        backing: record.backing,
        jail: record.jail,
    };
    Ok(serde_json::to_vec(&exact).map_err(io::Error::other)? == raw)
}

fn sibling_terminal_shape(raw: &[u8], schema: &'static str) -> io::Result<bool> {
    let record: TerminalFields = serde_json::from_slice(raw).map_err(io::Error::other)?;
    let flush = if schema == STOP_INTENT {
        "requested"
    } else {
        "confirmed"
    };
    if record.schema != schema
        || record.flush != flush
        || record.guest_budget_ms != GUEST_BUDGET_MS
        || record.provider.pid <= 1
        || record.provider.birth == 0
        || record.provider.pidfs_inode == 0
        || record.request_id == [0; 16]
        || !super::lower_hex(&record.launch_commit_sha256, 64)
    {
        return Ok(false);
    }
    let stop = StopRecord {
        schema,
        name: &record.name,
        generation: &record.generation,
        attempt: &record.attempt,
        owner: &record.owner,
        disk: &record.disk,
        provider: record.provider,
        launch_commit_sha256: &record.launch_commit_sha256,
        flush,
        request_id: record.request_id,
        guest_budget_ms: record.guest_budget_ms,
    };
    if schema == STOP_INTENT {
        return Ok(record.guest_ack_sha256.is_none()
            && record.stop_intent_sha256.is_none()
            && record.evidence.is_none()
            && serde_json::to_vec(&stop).map_err(io::Error::other)? == raw);
    }
    let (Some(guest_ack_sha256), Some(stop_intent_sha256)) =
        (record.guest_ack_sha256, record.stop_intent_sha256)
    else {
        return Ok(false);
    };
    let exact = Terminal {
        stop,
        stop_intent_sha256,
        evidence: STOP_EVIDENCE,
        guest_ack_sha256,
    };
    Ok(record.evidence.as_deref() == Some(STOP_EVIDENCE)
        && super::lower_hex(&exact.stop_intent_sha256, 64)
        && super::lower_hex(&exact.guest_ack_sha256, 64)
        && serde_json::to_vec(&exact).map_err(io::Error::other)? == raw)
}

/// Parse the complete existing wire records without opening any provider.
pub(super) fn sibling_record_shape(raw: &[u8], schema: &str) -> io::Result<bool> {
    match schema {
        COMMIT_SCHEMA => sibling_commit_shape(raw),
        STOP_INTENT => sibling_terminal_shape(raw, STOP_INTENT),
        TERMINAL => sibling_terminal_shape(raw, TERMINAL),
        _ => reaper::sibling_record_shape(raw, schema),
    }
}

impl TerminalFields {
    fn binds(&self, binding: &Binding, checkpoint: &Checkpoint) -> bool {
        self.name == binding.name
            && self.generation == binding.generation
            && self.attempt == binding.attempt
            && self.owner == binding.owner
            && self.disk == binding.disk
            && self.provider == checkpoint.provider
            && self.launch_commit_sha256 == checkpoint.launch_commit_sha256
    }

    fn verify_record(
        &self,
        intent: (&Self, &[u8]),
        binding: &Binding,
        checkpoint: &Checkpoint,
        request: ShutdownRequest,
    ) -> io::Result<()> {
        let (stop, stop_raw) = intent;
        if !request.valid()
            || request.budget_ms != GUEST_BUDGET_MS
            || stop.schema != STOP_INTENT
            || self.schema != TERMINAL
            || stop.stop_intent_sha256.is_some()
            || stop.evidence.is_some()
            || stop.guest_ack_sha256.is_some()
            || self.stop_intent_sha256.as_deref() != Some(sha256_hex(stop_raw).as_str())
            || self.evidence.as_deref() != Some(STOP_EVIDENCE)
            || self.guest_ack_sha256.as_deref() != Some(sha256_hex(&request.ack_bytes()).as_str())
            || stop.request_id != self.request_id
            || stop.guest_budget_ms != self.guest_budget_ms
            || !stop.binds(binding, checkpoint)
            || !self.binds(binding, checkpoint)
            || stop.flush != "requested"
            || self.flush != "confirmed"
        {
            return Err(io::Error::other(
                "HOLD: retained workspace has no exact flushed terminal proof",
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Terminal<'a> {
    #[serde(flatten)]
    stop: StopRecord<'a>,
    stop_intent_sha256: String,
    evidence: &'static str,
    guest_ack_sha256: String,
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary authority consumed by the Linux Stop entry point"
)]
pub(crate) struct PublishedStop<'a> {
    active: &'a ActiveLaunch<'a>,
    file: File,
    leaf: std::ffi::CString,
    bytes: Vec<u8>,
    request: ShutdownRequest,
}

/// Opens an existing lock only; Stop must not create state on an unknown
/// name. The held descriptor remains locked through terminal publication.
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private binary authority consumed by the Linux Stop entry point"
)]
pub(crate) fn lock_existing<'a>(
    state: &'a Path,
    name: &str,
) -> io::Result<super::LifecycleGuard<'a>> {
    super::LifecycleGuard::acquire(state, name, true)
}

impl<'a> LaunchScope<'a> {
    pub(crate) fn active(&'a self, key: StopKey<'a>) -> io::Result<ActiveLaunch<'a>> {
        let records = self.intents()?;
        let (latest, earlier) = records
            .split_last()
            .ok_or_else(|| io::Error::other("HOLD: no launch history"))?;
        if latest.binding.attempt != key.attempt
            || latest.ordinal as usize != earlier.len()
            || latest.previous != self.verify_prior_attempts(earlier, &latest.binding)?
            || (earlier.is_empty() && latest.binding.disk != latest.binding.attempt)
        {
            return Err(io::Error::other(
                "HOLD: Stop must address the exact latest retained attempt",
            ));
        }
        let checkpoint = self.read_checkpoint(&key)?;
        let instance: crate::Instance =
            serde_json::from_slice(&checkpoint.state).map_err(io::Error::other)?;
        if instance.pid != checkpoint.provider.pid
            || instance.proc_start != Some(checkpoint.provider.birth)
            || instance.generation.as_deref() != Some(key.generation)
            || instance.attempt_id.as_deref() != Some(key.attempt)
            || instance.owner_run_id.as_deref() != Some(key.owner)
            || instance.disk_id.as_deref() != Some(&checkpoint.disk)
            || instance.transport != Some(crate::Transport::Vsock)
        {
            return Err(io::Error::other("HOLD: committed runtime marker mismatch"));
        }
        Ok(ActiveLaunch {
            scope: self,
            key,
            checkpoint,
            instance,
        })
    }

    fn read_checkpoint(&self, key: &StopKey<'_>) -> io::Result<Checkpoint> {
        self.verify_scope()?;
        if !canonical_run_id(key.generation)
            || !canonical_run_id(key.attempt)
            || !canonical_owner(key.owner)
        {
            return Err(io::Error::other("invalid exact Linux Stop binding"));
        }
        let intent = open_at(
            &self.locks,
            &self.intent_leaf(key.attempt)?,
            libc::O_RDONLY,
            0,
        )?;
        let commit = open_at(
            &self.locks,
            &component(&format!(
                "{}.{}.firecracker-commit.json",
                self.name, key.attempt
            ))?,
            libc::O_RDONLY,
            0,
        )?;
        let intent_bytes = read_record(&intent)?;
        let commit_bytes = read_record(&commit)?;
        let i: IntentRecord = serde_json::from_slice(&intent_bytes).map_err(io::Error::other)?;
        let c: Commit = serde_json::from_slice(&commit_bytes).map_err(io::Error::other)?;
        i.binding.validate().map_err(io::Error::other)?;
        if i.schema != INTENT_SCHEMA
            || c.schema != COMMIT_SCHEMA
            || c.binding != i.binding
            || c.binding.name != self.name
            || c.binding.generation != key.generation
            || c.binding.attempt != key.attempt
            || c.binding.owner != key.owner
            || c.boot != i.boot
            || c.boot != boot_id()?
            || !canonical_run_id(&i.shutdown_nonce)
            || c.cid != i.cid
            || c.cid < 3
            || c.provider.pid <= 1
            || c.provider.birth == 0
            || c.provider.pidfs_inode == 0
            || c.intent_sha256 != sha256_hex(&intent_bytes)
        {
            return Err(io::Error::other(
                "HOLD: exact committed Linux launch is unavailable",
            ));
        }
        self.read_slot(
            (&intent, &commit),
            c,
            &commit_bytes,
            run_bytes(&i.shutdown_nonce)?,
        )
    }

    fn read_slot(
        &self,
        evidence: (&File, &File),
        checkpoint: Commit,
        commit_bytes: &[u8],
        boot_nonce: [u8; 16],
    ) -> io::Result<Checkpoint> {
        let slot = self.open_attempt(&checkpoint.binding.attempt)?;
        if owned_lock_directory(&slot)?.device != private_directory(&self.root)?.device {
            return Err(io::Error::other("HOLD: launch slot crossed filesystem"));
        }
        let marker = open_at(&slot, c"instance.json", libc::O_RDONLY, 0)?;
        let manifest = open_at(&slot, c"provider.json", libc::O_RDONLY, 0)?;
        let state = read_record(&marker)?;
        let instance: crate::Instance = serde_json::from_slice(&state).map_err(io::Error::other)?;
        let manifest_bytes = read_record(&manifest)?;
        if checkpoint.marker_sha256 != sha256_hex(&state)
            || checkpoint.manifest_sha256 != sha256_hex(&manifest_bytes)
            || instance.vsock_cid != Some(checkpoint.cid)
            || self.physical_jail(&checkpoint.binding, &manifest_bytes, checkpoint.backing)?
                != checkpoint.jail
        {
            return Err(io::Error::other(
                "HOLD: committed Linux launch bytes changed",
            ));
        }
        self.verify_scope()?;
        Ok(Checkpoint {
            files: [
                file_identity(evidence.0)?,
                file_identity(evidence.1)?,
                file_identity(&marker)?,
                file_identity(&manifest)?,
            ],
            launch_commit_sha256: sha256_hex(commit_bytes),
            spec_sha256: checkpoint.binding.spec_sha256,
            state,
            provider: checkpoint.provider,
            disk: checkpoint.binding.disk,
            boot_nonce,
            backing: checkpoint.backing,
        })
    }

    pub(super) fn retirement_anchor(
        &self,
        intent: &IntentRecord,
    ) -> io::Result<super::retirement::RetirementAnchor> {
        let leaf = component(&format!(
            "{}.{}.firecracker-commit.json",
            self.name, intent.binding.attempt
        ))?;
        let raw = read_record(&open_at(&self.locks, &leaf, libc::O_RDONLY, 0)?)?;
        let commit: Commit = serde_json::from_slice(&raw).map_err(io::Error::other)?;
        let raw_intent = read_record(&open_at(
            &self.locks,
            &self.intent_leaf(&intent.binding.attempt)?,
            libc::O_RDONLY,
            0,
        )?)?;
        if commit.schema != COMMIT_SCHEMA
            || commit.binding != intent.binding
            || commit.boot != boot_id()?
            || commit.boot != intent.boot
            || commit.intent_sha256 != sha256_hex(&raw_intent)
            || commit.cid != intent.cid
        {
            return Err(io::Error::other(
                "HOLD: retirement immutable commit mismatch",
            ));
        }
        Ok(super::retirement::RetirementAnchor {
            attempt: intent.binding.attempt.clone(),
            jail: commit.jail.parts(),
            backing: commit.backing.parts(),
            marker_sha256: commit.marker_sha256,
            manifest_sha256: commit.manifest_sha256,
        })
    }

    pub(super) fn verify_terminal(&self, intent: &IntentRecord) -> io::Result<PreviousAttempt> {
        let (mut observation, bytes) = self.verify_terminal_bytes(intent)?;
        observation.terminal_sha256 = self.verify_qualified_history(intent, &bytes)?;
        Ok(observation)
    }

    fn verify_terminal_bytes(
        &self,
        intent: &IntentRecord,
    ) -> io::Result<(PreviousAttempt, Vec<u8>)> {
        let binding = &intent.binding;
        let key = StopKey {
            generation: &binding.generation,
            attempt: &binding.attempt,
            owner: &binding.owner,
        };
        let checkpoint = self.read_checkpoint(&key)?;
        let leaf =
            |suffix: &str| component(&format!("{}.{}.{}", self.name, binding.attempt, suffix));
        let stop_file = open_at(
            &self.locks,
            &leaf("firecracker-stop-intent.json")?,
            libc::O_RDONLY,
            0,
        )?;
        let terminal_file = open_at(
            &self.locks,
            &leaf("firecracker-terminal.json")?,
            libc::O_RDONLY,
            0,
        )?;
        let stop_raw = read_record(&stop_file)?;
        let terminal_raw = read_record(&terminal_file)?;
        let stop: TerminalFields = serde_json::from_slice(&stop_raw).map_err(io::Error::other)?;
        let terminal: TerminalFields =
            serde_json::from_slice(&terminal_raw).map_err(io::Error::other)?;
        let request = ShutdownRequest {
            attempt: run_bytes(&binding.attempt)?,
            nonce: checkpoint.boot_nonce,
            request_id: stop.request_id,
            budget_ms: stop.guest_budget_ms,
        };
        terminal.verify_record((&stop, &stop_raw), binding, &checkpoint, request)?;
        Ok((
            PreviousAttempt {
                attempt: binding.attempt.clone(),
                commit_sha256: checkpoint.launch_commit_sha256,
                terminal_sha256: sha256_hex(&terminal_raw),
                backing: checkpoint.backing,
            },
            terminal_raw,
        ))
    }
}

impl<'a> ActiveLaunch<'a> {
    #[allow(
        dead_code,
        reason = "Scoped route controller must consume exact boot discriminator"
    )]
    pub(crate) const fn boot_discriminator(&self) -> [u8; 16] {
        self.checkpoint.boot_nonce
    }
    pub(crate) const fn instance(&self) -> &crate::Instance {
        &self.instance
    }

    pub(crate) const fn wire_provider(&self) -> ProviderLifetime {
        self.checkpoint.provider
    }

    pub(crate) fn spec_digest(&self) -> &str {
        &self.checkpoint.spec_sha256
    }

    pub(crate) fn commit_digest(&self) -> &str {
        &self.checkpoint.launch_commit_sha256
    }

    pub(crate) fn verify(&self) -> io::Result<()> {
        let key = StopKey {
            generation: self.key.generation,
            attempt: self.key.attempt,
            owner: self.key.owner,
        };
        if self.scope.read_checkpoint(&key)? != self.checkpoint {
            return Err(io::Error::other("HOLD: launch checkpoint was replaced"));
        }
        Ok(())
    }

    fn output_jail(&self, paths: &crate::ResolvedPaths) -> io::Result<File> {
        self.verify()?;
        if paths.state_dir != self.scope.state_path {
            return Err(io::Error::other("HOLD: output state scope differs"));
        }
        let exec = crate::firecracker::exec_file_name(&crate::firecracker_configured_bin(paths))
            .map_err(io::Error::other)?;
        let id = crate::jail_short_id(self.key.attempt);
        let attempt = self.scope.open_attempt(self.key.attempt)?;
        let manifest = read_record(&open_at(&attempt, c"provider.json", libc::O_RDONLY, 0)?)?;
        let parsed = crate::firecracker::ProviderArtifacts::parse(
            &manifest,
            self.scope.state_path,
            self.scope.name,
        )
        .map_err(io::Error::other)?;
        if parsed.jails != [format!("{exec}/{id}")] {
            return Err(io::Error::other("HOLD: output jail manifest differs"));
        }
        let executable =
            crate::purge_history::open_directory_at(&self.scope.root, &component(&exec)?)?;
        let jail = crate::purge_history::open_directory_at(&executable, &component(&id)?)?;
        self.verify()?;
        Ok(jail)
    }

    /// Open only the two original fixed names under this exact committed jail.
    /// File identity still has to match the independently verified v2 root
    /// pending record and the same held live provider.
    pub(crate) fn open_provider_outputs(
        &self,
        paths: &crate::ResolvedPaths,
    ) -> io::Result<ProviderOutputs> {
        let jail = self.output_jail(paths)?;
        let log = open_at(&jail, c"jailer.log", libc::O_RDONLY, 0)?;
        let audit = open_at(&jail, c"jailer.log.audit.json", libc::O_RDONLY, 0)?;
        let held = ProviderOutputs { jail, log, audit };
        self.verify_provider_outputs(paths, &held)?;
        Ok(held)
    }

    pub(crate) fn verify_provider_outputs(
        &self,
        paths: &crate::ResolvedPaths,
        held: &ProviderOutputs,
    ) -> io::Result<()> {
        let current = self.output_jail(paths)?;
        if file_identity(&current)? != file_identity(&held.jail)? {
            return Err(io::Error::other("HOLD: retained provider jail differs"));
        }
        for (leaf, file) in [
            (c"jailer.log", &held.log),
            (c"jailer.log.audit.json", &held.audit),
        ] {
            super::verify_supervised_output(&held.jail, leaf, file)?;
            super::verify_supervised_output(&current, leaf, file)?;
        }
        self.verify()
    }

    /// This check stays inside the actual held lifecycle transaction lock.
    /// Identifiers alone cannot authorize a different commit or backing.
    pub(crate) fn require_operation(&self, expected: &OperationBinding<'_>) -> io::Result<()> {
        self.verify()?;
        let actual = OperationBinding {
            target: RetirementInput {
                name: self.scope.name,
                generation: self.key.generation,
                attempt: self.key.attempt,
                owner: self.key.owner,
                disk: &self.checkpoint.disk,
            },
            commit_sha256: &self.checkpoint.launch_commit_sha256,
            spec_sha256: &self.checkpoint.spec_sha256,
        };
        if actual != *expected {
            return Err(io::Error::other(
                "HOLD: existing operation commit or generation differs",
            ));
        }
        self.verify()
    }

    fn stop_record(
        &self,
        schema: &'static str,
        flush: &'static str,
        request: ShutdownRequest,
    ) -> StopRecord<'_> {
        StopRecord {
            schema,
            name: self.scope.name,
            generation: self.key.generation,
            attempt: self.key.attempt,
            owner: self.key.owner,
            disk: &self.checkpoint.disk,
            provider: self.checkpoint.provider,
            launch_commit_sha256: &self.checkpoint.launch_commit_sha256,
            flush,
            request_id: request.request_id,
            guest_budget_ms: request.budget_ms,
        }
    }

    pub(crate) fn terminal_replay(&self) -> io::Result<Option<Vec<u8>>> {
        self.verify()?;
        match open_at(&self.scope.locks, &self.terminal_leaf()?, libc::O_RDONLY, 0) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let records = self.scope.intents()?;
        let latest = records
            .last()
            .filter(|record| record.binding.attempt == self.key.attempt)
            .ok_or_else(|| io::Error::other("HOLD: terminal is not for the current attempt"))?;
        let (_, bytes) = self.scope.verify_terminal_bytes(latest)?;
        self.verify()?;
        Ok(Some(bytes))
    }

    pub(crate) fn qualified_terminal_bytes(&self) -> io::Result<Option<Vec<u8>>> {
        let Some(diagnostic) = self.terminal_replay()? else {
            return Ok(None);
        };
        let records = self.scope.intents()?;
        let latest = records
            .last()
            .filter(|record| record.binding.attempt == self.key.attempt)
            .ok_or_else(|| io::Error::other("HOLD: terminal is not for the current attempt"))?;
        let expected = self.scope.verify_qualified_history(latest, &diagnostic)?;
        let leaf = component(&format!(
            "{}.{}.firecracker-qualified-terminal.json",
            self.scope.name, self.key.attempt
        ))?;
        let raw = read_record(&open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0)?)?;
        if sha256_hex(&raw) != expected
            || self.scope.verify_qualified_history(latest, &diagnostic)? != expected
            || read_record(&open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0)?)? != raw
        {
            return Err(io::Error::other(
                "HOLD: qualified terminal changed during read-only observation",
            ));
        }
        self.verify()?;
        Ok(Some(raw))
    }

    /// A diagnostic v2 ACK is not enough to observe a stopped guest.
    pub(crate) fn qualified_stopped(&self) -> io::Result<bool> {
        let Some(raw) = self.terminal_replay()? else {
            return Ok(false);
        };
        let records = self.scope.intents()?;
        let latest = records
            .last()
            .ok_or_else(|| io::Error::other("missing current attempt"))?;
        self.scope.verify_qualified_history(latest, &raw)?;
        self.verify()?;
        Ok(true)
    }

    pub(crate) fn require_new_stop(&self) -> io::Result<()> {
        self.verify()?;
        require_absent(&self.scope.locks, &self.stop_intent_leaf()?)?;
        require_absent(&self.scope.locks, &self.terminal_leaf()?)
    }

    fn stop_intent_leaf(&self) -> io::Result<std::ffi::CString> {
        component(&format!(
            "{}.{}.firecracker-stop-intent.json",
            self.scope.name, self.key.attempt
        ))
    }

    fn terminal_leaf(&self) -> io::Result<std::ffi::CString> {
        component(&format!(
            "{}.{}.firecracker-terminal.json",
            self.scope.name, self.key.attempt
        ))
    }

    pub(crate) fn shutdown_request(&self) -> io::Result<ShutdownRequest> {
        self.require_new_stop()?;
        Ok(ShutdownRequest {
            attempt: run_bytes(self.key.attempt)?,
            nonce: self.checkpoint.boot_nonce,
            request_id: run_bytes(&super::fresh_shutdown_nonce()?)?,
            budget_ms: GUEST_BUDGET_MS,
        })
    }

    pub(crate) fn record_stop(&'a self, request: ShutdownRequest) -> io::Result<PublishedStop<'a>> {
        self.require_new_stop()?;
        if !request.valid()
            || request.attempt != run_bytes(self.key.attempt)?
            || request.nonce != self.checkpoint.boot_nonce
            || request.budget_ms != GUEST_BUDGET_MS
        {
            return Err(io::Error::other(
                "HOLD: shutdown request does not belong to this exact boot",
            ));
        }
        let leaf = self.stop_intent_leaf()?;
        let bytes = serde_json::to_vec(&self.stop_record(STOP_INTENT, "requested", request))
            .map_err(io::Error::other)?;
        let file = publish_record(&self.scope.locks, &leaf, &bytes)?;
        Ok(PublishedStop {
            active: self,
            file,
            leaf,
            bytes,
            request,
        })
    }
}

impl PublishedStop<'_> {
    pub(crate) fn verify(&self) -> io::Result<()> {
        self.active.verify()?;
        let named = open_at(&self.active.scope.locks, &self.leaf, libc::O_RDONLY, 0)?;
        if file_identity(&self.file)? != file_identity(&named)?
            || read_record(&named)? != self.bytes
        {
            return Err(io::Error::other("HOLD: stop intent changed"));
        }
        Ok(())
    }

    // Test-only wire bytes from the actual terminal serializer. No
    // publication or provider/ACK authority is inferred by this fixture.
    #[cfg(test)]
    pub(in crate::firecracker_launch_journal) fn fixture_terminal_bytes(
        &self,
    ) -> io::Result<Vec<u8>> {
        self.verify()?;
        serde_json::to_vec(&Terminal {
            stop: self.active.stop_record(TERMINAL, "confirmed", self.request),
            stop_intent_sha256: sha256_hex(&self.bytes),
            evidence: STOP_EVIDENCE,
            guest_ack_sha256: sha256_hex(&self.request.ack_bytes()),
        })
        .map_err(io::Error::other)
    }

    pub(crate) fn record_terminal(
        &self,
        acknowledgement: GuestShutdownAck,
        exited: &crate::firecracker::ObservedProviderExit,
    ) -> io::Result<Vec<u8>> {
        self.verify()?;
        if acknowledgement.request() != self.request
            || exited.witness()? != self.active.checkpoint.provider
        {
            return Err(io::Error::other(
                "HOLD: terminal proof is for another provider",
            ));
        }
        let bytes = serde_json::to_vec(&Terminal {
            stop: self.active.stop_record(TERMINAL, "confirmed", self.request),
            stop_intent_sha256: sha256_hex(&self.bytes),
            evidence: STOP_EVIDENCE,
            guest_ack_sha256: sha256_hex(&acknowledgement.request().ack_bytes()),
        })
        .map_err(io::Error::other)?;
        let leaf = self.active.terminal_leaf()?;
        publish_record(&self.active.scope.locks, &leaf, &bytes)?;
        self.verify()?;
        if exited.witness()? != self.active.checkpoint.provider {
            return Err(io::Error::other(
                "HOLD: terminal witness failed final readback",
            ));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod operation_binding_tests {
    use super::{OperationBinding, RetirementInput};

    fn binding<'a>(disk: &'a str, commit: &'a str, spec: &'a str) -> OperationBinding<'a> {
        OperationBinding {
            target: RetirementInput {
                name: "alpha",
                generation: "generation",
                attempt: "attempt",
                owner: "owner",
                disk,
            },
            commit_sha256: commit,
            spec_sha256: spec,
        }
    }

    #[test]
    fn private_existing_operation_binding_rejects_changed_disk_commit_or_spec() {
        let exact = binding("disk", "commit", "spec");
        assert_eq!(exact, binding("disk", "commit", "spec"));
        assert_ne!(exact, binding("other", "commit", "spec"));
        assert_ne!(exact, binding("disk", "other", "spec"));
        assert_ne!(exact, binding("disk", "commit", "other"));
    }
}
