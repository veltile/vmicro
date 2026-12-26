//! Per-name immutable generation partition. Existing unpartitioned state is
//! HOLD. A successor is authorized by an already verified complete Purge.
use super::{
    Binding, INTENT_SCHEMA, LaunchScope, canonical_owner, canonical_run_id, component,
    publish_record, read_record, require_absent,
};
use crate::firecracker_launch_journal::RetirementInput;
use crate::purge_history::{open_at, open_directory_at};
use crate::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
const SUFFIX: &str = ".firecracker-generation.json";
const SCHEMA: &str = "veltile.dev/firecracker-generation/v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Completed {
    pub(super) name: String,
    pub(super) generation: String,
    pub(super) attempt_id: String,
    pub(super) owner_run_id: String,
    pub(super) disk_id: String,
    pub(super) completion_sha256: String,
}
impl Completed {
    pub(super) fn matches_input(&self, expected: &RetirementInput<'_>) -> bool {
        self.name == expected.name
            && self.generation == expected.generation
            && self.attempt_id.as_str() == expected.attempt
            && self.owner_run_id.as_str() == expected.owner
            && self.disk_id.as_str() == expected.disk
    }
    pub(super) fn input(&self) -> RetirementInput<'_> {
        RetirementInput {
            name: &self.name,
            generation: &self.generation,
            attempt: &self.attempt_id,
            owner: &self.owner_run_id,
            disk: &self.disk_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GenerationClaim {
    schema: String,
    name: String,
    generation: String,
    owner: String,
    disk: String,
    ordinal: u32,
    previous: Option<Completed>,
}
/// Whole wire shape only; no sibling retirement or ownership authority.
pub(super) fn sibling_generation_shape(raw: &[u8]) -> io::Result<bool> {
    let record: GenerationClaim = serde_json::from_slice(raw).map_err(io::Error::other)?;
    Ok(record.schema == SCHEMA
        && record.ordinal < 64
        && (record.ordinal == 0) == record.previous.is_none()
        && serde_json::to_vec(&record).map_err(io::Error::other)? == raw)
}

impl GenerationClaim {
    pub(super) fn generation(&self) -> &str {
        &self.generation
    }
    pub(super) fn matches_binding(&self, binding: &Binding) -> bool {
        self.name == binding.name
            && self.generation == binding.generation
            && self.owner == binding.owner
            && self.disk == binding.disk
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionRaw {
    schema: String,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    ledger_tip_sha256: String,
}
fn digest(value: &str) -> bool {
    super::lower_hex(value, 64)
}
pub(super) fn read_completion(locks: &File, name: &str, generation: &str) -> io::Result<Completed> {
    let leaf = component(&format!("{name}.{generation}.firecracker-purge"))?;
    let held = open_directory_at(locks, &leaf)?;
    let identity = crate::purge_history::private_directory(&held)?;
    if identity.device != crate::purge_history::owned_lock_directory(locks)?.device {
        return Err(io::Error::other(
            "HOLD: completion directory crossed device",
        ));
    }
    let record = open_at(&held, c"completion.json", libc::O_RDONLY, 0)?;
    let raw = read_record(&record)?;
    let named = open_at(&held, c"completion.json", libc::O_RDONLY, 0)?;
    if super::file_identity(&record)? != super::file_identity(&named)?
        || read_record(&named)? != raw
        || crate::purge_history::private_directory(&open_directory_at(locks, &leaf)?)? != identity
    {
        return Err(io::Error::other("HOLD: completion namespace replaced"));
    }
    let completion: CompletionRaw = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    if completion.schema != "veltile.dev/firecracker-purge-completion/v2"
        || completion.name != name
        || completion.generation != generation
        || !canonical_run_id(&completion.attempt_id)
        || !canonical_run_id(&completion.disk_id)
        || !canonical_owner(&completion.owner_run_id)
        || ![
            &completion.terminal_sha256,
            &completion.plan_sha256,
            &completion.ledger_tip_sha256,
        ]
        .into_iter()
        .all(|s| digest(s))
    {
        return Err(io::Error::other(
            "HOLD: malformed completed generation proof",
        ));
    }
    Ok(Completed {
        name: completion.name,
        generation: completion.generation,
        attempt_id: completion.attempt_id,
        owner_run_id: completion.owner_run_id,
        disk_id: completion.disk_id,
        completion_sha256: sha256_hex(&raw),
    })
}

impl LaunchScope<'_> {
    pub(super) fn generations(&self) -> io::Result<Vec<GenerationClaim>> {
        self.verify_scope()?;
        let prefix = format!("{}.", self.name);
        let path = format!("/proc/self/fd/{}", self.locks.as_raw_fd());
        let mut result = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let leaf = entry.file_name();
            let Some(leaf) = leaf.to_str() else { continue };
            let Some(generation) = leaf
                .strip_suffix(SUFFIX)
                .and_then(|stem| stem.strip_prefix(&prefix))
            else {
                continue;
            };
            if generation.contains('.') {
                continue;
            }
            if !canonical_run_id(generation) || result.len() >= 64 {
                return Err(io::Error::other(
                    "HOLD: malformed or oversized generation history",
                ));
            }
            let raw = read_record(&open_at(&self.locks, &component(leaf)?, libc::O_RDONLY, 0)?)?;
            let record: GenerationClaim = serde_json::from_slice(&raw).map_err(io::Error::other)?;
            if record.schema != SCHEMA
                || record.name != self.name
                || record.generation != generation
                || !canonical_owner(&record.owner)
                || !canonical_run_id(&record.disk)
                || serde_json::to_vec(&record).map_err(io::Error::other)? != raw
            {
                return Err(io::Error::other("HOLD: generation record binding changed"));
            }
            result.push(record);
        }
        result.sort_unstable_by_key(|r| r.ordinal);
        self.verify_generation_chain(&result)?;
        self.verify_scope()?;
        Ok(result)
    }
    fn verify_generation_chain(&self, records: &[GenerationClaim]) -> io::Result<()> {
        let mut previous: Option<&GenerationClaim> = None;
        for (ordinal, record) in records.iter().enumerate() {
            if record.ordinal as usize != ordinal {
                return Err(io::Error::other("HOLD: generation order ambiguous"));
            }
            match (previous, &record.previous) {
                (None, None) => {}
                (Some(earlier), Some(proof)) => self.verify_predecessor(earlier, record, proof)?,

                _ => {
                    return Err(io::Error::other(
                        "HOLD: generation chain missing exact predecessor",
                    ));
                }
            }
            previous = Some(record);
        }
        Ok(())
    }
    fn verify_predecessor(
        &self,
        earlier: &GenerationClaim,
        record: &GenerationClaim,
        proof: &Completed,
    ) -> io::Result<()> {
        if proof.name != earlier.name
            || proof.generation != earlier.generation
            || proof.owner_run_id.as_str() != earlier.owner
            || proof.disk_id.as_str() != earlier.disk
            || record.owner != earlier.owner
            || read_completion(&self.locks, &earlier.name, &earlier.generation)? != *proof
        {
            return Err(io::Error::other(
                "HOLD: generation predecessor completion differs",
            ));
        }
        Ok(())
    }
    pub(crate) fn validate_create(&self, binding: &Binding) -> io::Result<()> {
        self.next_generation(binding).map(|_| ())
    }
    pub(super) fn next_generation(&self, binding: &Binding) -> io::Result<GenerationClaim> {
        binding.validate().map_err(io::Error::other)?;
        self.verify_scope()?;
        if binding.name != self.name || binding.disk != binding.attempt {
            return Err(io::Error::other(
                "HOLD: Create binding is not a new disk attempt",
            ));
        }
        require_absent(&self.root, &component(self.name)?)?;
        let chain = self.generations()?;
        let all = self.all_intents()?;
        if all.iter().any(|intent| {
            intent.schema != INTENT_SCHEMA
                || !chain
                    .iter()
                    .any(|generation| generation.matches_binding(&intent.binding))
        }) || chain
            .iter()
            .any(|g| g.generation == binding.generation || g.disk == binding.disk)
            || all
                .iter()
                .any(|i| i.binding.attempt == binding.attempt || i.binding.disk == binding.disk)
        {
            return Err(io::Error::other(
                "HOLD: generation or identity already used or unclaimed history",
            ));
        }
        let previous = match chain.last() {
            None => {
                self.require_fresh()?;
                None
            }
            Some(last) => Some(self.previous_completed(last, binding)?),
        };
        Ok(GenerationClaim {
            schema: SCHEMA.into(),
            name: self.name.into(),
            generation: binding.generation.clone(),
            owner: binding.owner.clone(),
            disk: binding.disk.clone(),
            ordinal: u32::try_from(chain.len()).map_err(io::Error::other)?,
            previous,
        })
    }
    fn previous_completed(
        &self,
        last: &GenerationClaim,
        binding: &Binding,
    ) -> io::Result<Completed> {
        if last.owner != binding.owner {
            return Err(io::Error::other("HOLD: generation owner changed"));
        }
        let previous = self.intents_for(&last.generation)?;
        let current = previous
            .last()
            .ok_or_else(|| io::Error::other("HOLD: incomplete prior generation"))?;
        let completed = read_completion(&self.locks, self.name, &last.generation)?;
        if completed.attempt_id != current.binding.attempt
            || completed.disk_id != last.disk
            || completed.owner_run_id != last.owner
        {
            return Err(io::Error::other(
                "HOLD: prior completion does not bind latest attempt",
            ));
        }
        // This read is before the successor generation exists, so validates
        // both complete ledger and actual empty previous generation names.
        let raw = crate::firecracker_retirement::read_completed(self, &completed.input())?
            .ok_or_else(|| io::Error::other("HOLD: previous retirement not verified"))?;
        let value: serde_json::Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
        if value["completion_sha256"].as_str() != Some(completed.completion_sha256.as_str())
            || !self.generation_cids_released(&previous)?
        {
            return Err(io::Error::other(
                "HOLD: previous retirement/CID release incomplete",
            ));
        }
        Ok(completed)
    }
    pub(super) fn publish_generation(&self, record: &GenerationClaim) -> io::Result<()> {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        publish_record(
            &self.locks,
            &component(&format!("{}.{}{SUFFIX}", self.name, record.generation))?,
            &bytes,
        )?;
        self.verify_scope()
    }

    pub(crate) fn is_current_generation(&self, expected: &RetirementInput<'_>) -> io::Result<bool> {
        let chain = self.generations()?;
        Ok(chain.last().is_some_and(|last| {
            last.generation == expected.generation
                && last.name == expected.name
                && last.owner == expected.owner
                && last.disk == expected.disk
        }))
    }

    pub(crate) fn historical_generation(&self, expected: &RetirementInput<'_>) -> io::Result<bool> {
        let chain = self.generations()?;
        Ok(chain.iter().any(|generation| {
            generation
                .previous
                .as_ref()
                .is_some_and(|proof| proof.matches_input(expected))
        }))
    }
}
