//! Exact state-root scoped CID release. No legacy marker absence credit.
use super::RetirementInput;
use super::generations::{Completed, read_completion};
use super::{IntentRecord, LaunchScope, component, publish_record, read_record};
use crate::purge_history::open_at;
use crate::sha256_hex;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::io;

const SCHEMA: &str = "veltile.dev/firecracker-cid-release/v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseAttempt {
    attempt: String,
    cid: u32,
    intent_sha256: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    schema: String,
    completion: Completed,
    attempts: Vec<ReleaseAttempt>,
}

/// Full release wire shape, not evidence of CID freedom.
pub(super) fn sibling_release_shape(raw: &[u8]) -> io::Result<bool> {
    let release: Release = serde_json::from_slice(raw).map_err(io::Error::other)?;
    Ok(release.schema == SCHEMA
        && !release.attempts.is_empty()
        && release.attempts.len() <= 32
        && release.attempts.iter().all(|entry| {
            entry.cid >= 3
                && super::canonical_run_id(&entry.attempt)
                && super::lower_hex(&entry.intent_sha256, 64)
        })
        && serde_json::to_vec(&release).map_err(io::Error::other)? == raw)
}

fn leaf(name: &str, generation: &str) -> io::Result<CString> {
    component(&format!("{name}.{generation}.firecracker-cid-release.json"))
}

impl LaunchScope<'_> {
    // May only be consumed with the state-root global CID lock held. The
    // release is immutable and bound to exact completion and intent bytes.
    pub(super) fn released_cid(&self, record: &IntentRecord, raw: &[u8]) -> io::Result<bool> {
        let binding = &record.binding;
        let name = leaf(&binding.name, &binding.generation)?;
        let held = match open_at(&self.locks, &name, libc::O_RDONLY, 0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let bytes = read_record(&held)?;
        let release: Release = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if release.schema != SCHEMA
            || serde_json::to_vec(&release).map_err(io::Error::other)? != bytes
            || release.completion
                != read_completion(&self.locks, &binding.name, &binding.generation)?
            || release.completion.owner_run_id != binding.owner
            || release.completion.disk_id != binding.disk
            || release.attempts.is_empty()
            || release.attempts.len() > 32
        {
            return Err(io::Error::other("HOLD: invalid CID retirement proof"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (ordinal, attempt) in release.attempts.iter().enumerate() {
            if !seen.insert(&attempt.attempt)
                || !super::canonical_run_id(&attempt.attempt)
                || attempt.cid < 3
            {
                return Err(io::Error::other("HOLD: ambiguous CID release attempt"));
            }
            let leaf = component(&format!(
                "{}.{}.firecracker-intent.json",
                binding.name, attempt.attempt
            ))?;
            let source = read_record(&open_at(&self.locks, &leaf, libc::O_RDONLY, 0)?)?;
            let parsed: IntentRecord = serde_json::from_slice(&source).map_err(io::Error::other)?;
            if parsed.binding.name != binding.name
                || parsed.binding.owner != binding.owner
                || parsed.binding.generation != binding.generation
                || parsed.binding.disk != binding.disk
                || parsed.binding.attempt != attempt.attempt
                || parsed.cid != attempt.cid
                || parsed.ordinal as usize != ordinal
                || sha256_hex(&source) != attempt.intent_sha256
            {
                return Err(io::Error::other("HOLD: CID release history differs"));
            }
        }
        if !release.attempts.iter().any(|entry| {
            entry.attempt == binding.attempt
                && entry.cid == record.cid
                && entry.intent_sha256 == sha256_hex(raw)
        }) {
            return Err(io::Error::other(
                "HOLD: generation CID release omits exact intent",
            ));
        }
        Ok(true)
    }

    pub(super) fn generation_cids_released(&self, records: &[IntentRecord]) -> io::Result<bool> {
        if records.is_empty() {
            return Ok(false);
        }
        for record in records {
            let raw = read_record(&open_at(
                &self.locks,
                &self.intent_leaf(&record.binding.attempt)?,
                libc::O_RDONLY,
                0,
            )?)?;
            if !self.released_cid(record, &raw)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn require_historical_cid_release(
        &self,
        expected: &RetirementInput<'_>,
    ) -> io::Result<()> {
        if !self.historical_generation(expected)?
            || !self.generation_cids_released(&self.intents_for(expected.generation)?)?
        {
            return Err(io::Error::other(
                "HOLD: historical CID release evidence missing",
            ));
        }
        Ok(())
    }

    /// Must be called under lifecycle -> CID allocation lock order after
    /// independently verifying the exact current completed Purge. No
    /// signal, stale marker cleanup or global host assumption.
    pub(crate) fn publish_cid_release(
        &self,
        expected: &RetirementInput<'_>,
        verified_response: &[u8],
    ) -> io::Result<()> {
        self.verify_scope()?;
        let completion = read_completion(&self.locks, expected.name, expected.generation)?;
        let response: serde_json::Value =
            serde_json::from_slice(verified_response).map_err(io::Error::other)?;
        let exact = crate::firecracker_retirement::read_completed(self, expected)?
            .ok_or_else(|| io::Error::other("HOLD: no complete retirement"))?;
        if exact != verified_response
            || !completion.matches_input(expected)
            || response["completion_sha256"].as_str() != Some(completion.completion_sha256.as_str())
        {
            return Err(io::Error::other(
                "HOLD: CID release not bound to exact completion",
            ));
        }
        let records = self.intents_for(expected.generation)?;
        let mut attempts = Vec::with_capacity(records.len());
        for record in &records {
            let raw = read_record(&open_at(
                &self.locks,
                &self.intent_leaf(&record.binding.attempt)?,
                libc::O_RDONLY,
                0,
            )?)?;
            attempts.push(ReleaseAttempt {
                attempt: record.binding.attempt.clone(),
                cid: record.cid,
                intent_sha256: sha256_hex(&raw),
            });
        }
        if attempts.is_empty() {
            return Err(io::Error::other("HOLD: no exact CID intents to release"));
        }
        let release = Release {
            schema: SCHEMA.into(),
            completion,
            attempts,
        };
        let bytes = serde_json::to_vec(&release).map_err(io::Error::other)?;
        let name = leaf(expected.name, expected.generation)?;
        match open_at(&self.locks, &name, libc::O_RDONLY, 0) {
            Ok(file) if read_record(&file)? == bytes => {}
            Ok(_) => return Err(io::Error::other("HOLD: CID release cannot be replaced")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                publish_record(&self.locks, &name, &bytes)?;
            }
            Err(error) => return Err(error),
        }
        if !self.generation_cids_released(&records)? {
            return Err(io::Error::other("HOLD: CID release readback failed"));
        }
        self.verify_scope()
    }
}
