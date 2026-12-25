//! Positive, exact managed VZ stop evidence; never infer it from a caller flag.
use super::{DirectoryIdentity, PurgeBinding, invalid_journal};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopReceipt {
    schema: u8,
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    disk_id: String,
    stopped_unix: u64,
    flush: String,
    vz_retirement_proof: RetirementProof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementProof {
    schema: u8,
    spawn_claim_id: String,
    helper_pid: u32,
    helper_proc_start: u64,
    terminal_sha256: String,
    stop_intent_sha256: String,
    flush_witness_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal {
    schema: u8,
    name: String,
    generation: String,
    attempt_id: String,
    monotonic_ns: u64,
    stop_reason: String,
    spawn_claim_id: String,
    flush_outcome: String,
    provider_state: String,
    stop_control_claim_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlScope {
    instance: DirectoryIdentity,
    control: DirectoryIdentity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopWitness {
    schema: u8,
    phase: String,
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    disk_id: String,
    spawn_claim_id: String,
    helper_pid: u32,
    helper_proc_start: u64,
    guest_shutdown_request_id: String,
    control_scope: ControlScope,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub(super) struct EvidenceHashes {
    #[serde(rename = "stop_receipt_sha256")]
    receipt: String,
    #[serde(rename = "terminal_sha256")]
    terminal: String,
    #[serde(rename = "stop_intent_sha256")]
    intent: String,
    #[serde(rename = "flush_witness_sha256")]
    flush: String,
}

impl StopReceipt {
    fn matches(&self, binding: &PurgeBinding) -> bool {
        self.schema == 1
            && self.name == binding.name
            && self.owner_run_id == binding.owner_run_id
            && self.generation == binding.generation
            && self.attempt_id == binding.attempt_id
            && self.disk_id == binding.disk_id
            && self.stopped_unix > 0
            && self.flush == "confirmed"
            && self.vz_retirement_proof.schema == 1
    }
}

impl StopWitness {
    fn matches(&self, binding: &PurgeBinding, proof: &RetirementProof, phase: &str) -> bool {
        self.schema == 1
            && self.phase == phase
            && self.name == binding.name
            && self.owner_run_id == binding.owner_run_id
            && self.generation == binding.generation
            && self.attempt_id == binding.attempt_id
            && self.disk_id == binding.disk_id
            && self.spawn_claim_id == proof.spawn_claim_id
            && self.helper_pid == proof.helper_pid
            && self.helper_proc_start == proof.helper_proc_start
            && canonical_id(&self.guest_shutdown_request_id)
    }
}

fn canonical_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value.bytes().any(|b| b != b'0')
}

fn validate(
    binding: &PurgeBinding,
    expected_slot: DirectoryIdentity,
    raw: [&[u8]; 4],
) -> io::Result<EvidenceHashes> {
    let [receipt_raw, terminal_raw, intent_raw, flush_raw] = raw;
    let receipt: StopReceipt = serde_json::from_slice(receipt_raw).map_err(invalid_journal)?;
    let terminal: Terminal = serde_json::from_slice(terminal_raw).map_err(invalid_journal)?;
    let intent: StopWitness = serde_json::from_slice(intent_raw).map_err(invalid_journal)?;
    let flush: StopWitness = serde_json::from_slice(flush_raw).map_err(invalid_journal)?;
    let proof = &receipt.vz_retirement_proof;
    let hashes = EvidenceHashes {
        receipt: crate::sha256_hex(receipt_raw),
        terminal: crate::sha256_hex(terminal_raw),
        intent: crate::sha256_hex(intent_raw),
        flush: crate::sha256_hex(flush_raw),
    };
    let scope = intent.control_scope;
    if !receipt.matches(binding)
        || !canonical_id(&proof.spawn_claim_id)
        || proof.helper_pid <= 1
        || i32::try_from(proof.helper_pid).is_err()
        || proof.helper_proc_start == 0
        || proof.terminal_sha256 != hashes.terminal
        || proof.stop_intent_sha256 != hashes.intent
        || proof.flush_witness_sha256 != hashes.flush
        || terminal.schema != 1
        || terminal.name != binding.name
        || terminal.generation != binding.generation
        || terminal.attempt_id != binding.attempt_id
        || terminal.monotonic_ns == 0
        || terminal.stop_reason != "requested"
        || terminal.provider_state != "stopped"
        || terminal.flush_outcome != "unknown"
        || terminal.spawn_claim_id != proof.spawn_claim_id
        || terminal.stop_control_claim_id != proof.spawn_claim_id
        || !intent.matches(binding, proof, "intent")
        || !flush.matches(binding, proof, "confirmed")
        || intent.guest_shutdown_request_id != flush.guest_shutdown_request_id
        || scope != flush.control_scope
        || scope.instance != expected_slot
        || scope.control.device != expected_slot.device
        || scope.control.inode == 0
        || scope.control == expected_slot
    {
        return Err(invalid_journal(
            "positive exact VZ stop/flush/custody proof missing or mismatched",
        ));
    }
    Ok(hashes)
}

#[cfg(target_os = "macos")]
mod held {
    use super::{DirectoryIdentity, EvidenceHashes, PurgeBinding, invalid_journal, validate};
    use crate::purge_history::{
        HistoryScope, open_at, open_directory_at, private_directory, private_file,
    };
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::io::{self, Read};

    const MAX_EVIDENCE: u64 = 4096;

    pub(in crate::purge_journal) struct Evidence {
        files: [File; 4],
        dirs: [File; 4],
        snapshots: [Vec<u8>; 4],
        hashes: EvidenceHashes,
    }

    impl Evidence {
        pub(in crate::purge_journal) fn open(
            scope: &HistoryScope,
            binding: &PurgeBinding,
            slot: DirectoryIdentity,
        ) -> io::Result<Self> {
            let root_device = scope.context.root.device;
            let terminals = open_directory_at(&scope.state_root, c"terminals")?;
            let terminal_scope = open_directory_at(&terminals, &scope.name)?;
            let witnesses = open_directory_at(&scope.state_root, c"vz-stop")?;
            let witness_scope = open_directory_at(&witnesses, &scope.name)?;
            let dirs = [terminals, terminal_scope, witnesses, witness_scope];
            for dir in &dirs {
                require_device(private_directory(dir)?, root_device)?;
            }
            let leaf = |suffix: &str| {
                CString::new(format!("{}{suffix}", binding.attempt_id)).map_err(invalid_journal)
            };
            let exact = leaf(".json")?;
            let parents = [&scope.scope, &dirs[1], &dirs[3], &dirs[3]];
            let names = [
                exact.clone(),
                exact,
                leaf(".intent.json")?,
                leaf(".flush.json")?,
            ];
            let mut evidence = Vec::with_capacity(4);
            let mut raw = Vec::with_capacity(4);
            for (parent, name) in parents.into_iter().zip(&names) {
                let (file, bytes) = read_file(parent, name, root_device)?;
                evidence.push(file);
                raw.push(bytes);
            }
            for dir in dirs.iter().rev() {
                dir.sync_all()?;
            }
            scope.scope.sync_all()?;
            scope.receipts.sync_all()?;
            scope.state_root.sync_all()?;
            let snapshots: [Vec<u8>; 4] = raw
                .try_into()
                .map_err(|_| invalid_journal("missing proof bytes"))?;
            let files: [File; 4] = evidence
                .try_into()
                .map_err(|_| invalid_journal("missing proof files"))?;
            let hashes = validate(binding, slot, snapshots.each_ref().map(Vec::as_slice))?;
            Ok(Self {
                files,
                dirs,
                snapshots,
                hashes,
            })
        }

        pub(in crate::purge_journal) fn recheck(
            &self,
            scope: &HistoryScope,
            binding: &PurgeBinding,
            slot: DirectoryIdentity,
        ) -> io::Result<()> {
            let now = Self::open(scope, binding, slot)?;
            for (old, new) in self.dirs.iter().zip(&now.dirs) {
                require_same(private_directory(old)?, private_directory(new)?)?;
            }
            for (old, new) in self.files.iter().zip(&now.files) {
                require_same(private_file(old)?, private_file(new)?)?;
            }
            if self.snapshots != now.snapshots || self.hashes != now.hashes {
                return Err(invalid_journal("VZ proof changed"));
            }
            Ok(())
        }

        pub(in crate::purge_journal) const fn hashes(&self) -> &EvidenceHashes {
            &self.hashes
        }
    }

    fn require_device(identity: DirectoryIdentity, device: u64) -> io::Result<()> {
        if identity.device != device {
            return Err(invalid_journal("VZ proof on another volume"));
        }
        Ok(())
    }

    fn require_same(old: DirectoryIdentity, new: DirectoryIdentity) -> io::Result<()> {
        if old != new {
            return Err(invalid_journal("VZ proof filesystem identity changed"));
        }
        Ok(())
    }

    fn read_file(parent: &File, name: &CStr, device: u64) -> io::Result<(File, Vec<u8>)> {
        let file = open_at(parent, name, libc::O_RDONLY, 0)?;
        require_device(private_file(&file)?, device)?;
        let mut bytes = Vec::new();
        (&file).take(MAX_EVIDENCE + 1).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_EVIDENCE {
            return Err(invalid_journal("VZ proof artifact unreadable or oversized"));
        }
        file.sync_all()?;
        verify_file(parent, name, &file, &bytes)?;
        Ok((file, bytes))
    }

    fn verify_file(parent: &File, name: &CStr, file: &File, bytes: &[u8]) -> io::Result<()> {
        let named = open_at(parent, name, libc::O_RDONLY, 0)?;
        let mut actual = Vec::new();
        if private_file(&named)? != private_file(file)? {
            return Err(invalid_journal("VZ evidence identity changed"));
        }
        named.take(MAX_EVIDENCE + 1).read_to_end(&mut actual)?;
        if actual != bytes {
            return Err(invalid_journal("VZ evidence bytes changed"));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub(super) use held::Evidence;

#[cfg(target_os = "macos")]
#[derive(Serialize)]
pub(super) struct Completion<'a> {
    pub(super) schema: &'static str,
    #[serde(flatten)]
    pub(super) binding: &'a PurgeBinding,
    pub(super) prepared_sha256: String,
    pub(super) completed_sha256: String,
    #[serde(flatten)]
    pub(super) hashes: &'a EvidenceHashes,
}

#[cfg(test)]
mod tests;
