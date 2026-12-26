//! Independent semantic replay of the exact root-owned catalog v3 journal.
//! The caller owns held descriptor verification and reobservation. This
//! read-only replay cannot reserve, mutate, launch or authorize a provider.

mod core;
mod ledger;
mod operation;
mod schema;
#[cfg(test)]
mod tests;

use crate::Sha256State;
#[cfg(test)]
pub(super) use core::{Binding, LeaseKey, ScopeSeal};
pub(super) use core::{Budget, Digest, Provider};
use ledger::{Ledger, Outcome};
pub(super) use operation::{
    OperationExpectation, OperationPhase, OperationSnapshot, independently_replay_operation,
};
use schema::Event;
pub(super) use schema::{Policy, Target};
use serde::{Deserialize, Serialize};
use std::io;

const MAX_JOURNAL: usize = 16 * 1024 * 1024;
const MAX_EVENTS: u32 = 65_536;
type Decision<T> = Result<T, Refusal>;

#[derive(Debug)]
enum Refusal {
    Capacity,
    Corrupt,
    Identity,
    Uncertain,
}
impl From<Refusal> for io::Error {
    fn from(value: Refusal) -> Self {
        Self::other(format!("HOLD: root semantic replay {value:?}"))
    }
}

fn hash(bytes: &[u8]) -> Digest {
    let mut hash = Sha256State::new();
    hash.update(bytes);
    hash.finish_bytes()
}

fn canonical<T: Serialize>(value: &T) -> Decision<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Refusal::Corrupt)
}

fn parse<T: for<'de> Deserialize<'de> + Serialize>(raw: &[u8]) -> Decision<T> {
    let value: T = serde_json::from_slice(raw).map_err(|_| Refusal::Corrupt)?;
    if canonical(&value)? != raw {
        return Err(Refusal::Corrupt);
    }
    Ok(value)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: u32,
    prior: Digest,
    event: Event,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    frame: Frame,
    checksum: Digest,
}

fn checksum(frame: &Frame) -> Decision<Digest> {
    let mut sha = Sha256State::new();
    sha.update(b"veltile-host-generation-frame-v3-catalog\0");
    sha.update(&canonical(frame)?);
    Ok(sha.finish_bytes())
}

struct Replayed {
    ledger: Ledger,
    index: u32,
    frame_tip: Digest,
    last: Option<Event>,
}
impl Replayed {
    fn apply_row(&mut self, raw: &[u8]) -> Decision<()> {
        if raw.is_empty() {
            return Err(Refusal::Corrupt);
        }
        let checked: Checked = parse(raw)?;
        let index = self.index.checked_add(1).ok_or(Refusal::Corrupt)?;
        if index > MAX_EVENTS
            || checked.frame.index != index
            || checked.frame.prior != self.frame_tip
            || checksum(&checked.frame)? != checked.checksum
            || self
                .ledger
                .apply(&checked.frame.event)
                .map_err(|_| Refusal::Corrupt)?
                != Outcome::Changed
        {
            return Err(Refusal::Corrupt);
        }
        self.index = index;
        self.frame_tip = hash(raw);
        self.last = Some(checked.frame.event);
        Ok(())
    }
}

fn replay(journal: &[u8], expected: &Policy) -> Decision<Replayed> {
    if journal.is_empty() || journal.len() > MAX_JOURNAL {
        return Err(Refusal::Corrupt);
    }
    let records = journal.strip_suffix(b"\n").ok_or(Refusal::Corrupt)?;
    let mut records = records.split(|byte| *byte == b'\n');
    let genesis_raw = records.next().ok_or(Refusal::Corrupt)?;
    let genesis: Policy = parse(genesis_raw)?;
    if &genesis != expected || !genesis.valid() {
        return Err(Refusal::Identity);
    }
    let mut state = Replayed {
        ledger: Ledger::new(genesis)?,
        index: 0,
        frame_tip: hash(genesis_raw),
        last: None,
    };
    for row in records {
        state.apply_row(row)?;
    }
    state.ledger.summary()?;
    Ok(state)
}

/// Typed receipt from exact semantic and anchored prefix replay. These
/// fields are compared to the trusted, independently held dispatch record.
#[derive(Debug)]
pub(super) struct SemanticSnapshot {
    pub(super) index: u32,
    pub(super) frame_tip_sha256: Digest,
    pub(super) journal_sha256: Digest,
    pub(super) anchor_sha256: Digest,
    pub(super) charged: Budget,
    pub(super) remaining_quota: Budget,
    pub(super) active_leases: usize,
    pub(super) stopped_leases: usize,
    pub(super) current_target: Target,
    pub(super) event_sha256: Digest,
}

/// The expected policy comes from an authenticated root enrollment, not
/// the parsed genesis or sender bytes. The target must be the independently
/// verified native-order target in the held dispatch record. The original
/// journal and anchor remain held by the caller across this read-only check.
/// No worker flock or recovery-by-adoption is performed.
pub(super) fn independently_replay(
    journal: &[u8],
    anchor: &[u8],
    expected_policy: &Policy,
    expected_last_target: &[u8],
    expected_event_sha256: Digest,
) -> io::Result<SemanticSnapshot> {
    let target: Target = parse(expected_last_target)?;
    if !target.valid_create(expected_policy) {
        return Err(Refusal::Identity.into());
    }
    let anchored = super::anchor::verify(journal, anchor, expected_policy.installation)?;
    let replayed = replay(journal, expected_policy)?;
    let expected_event = Event::ReserveAndDispatch(target.clone());
    if (replayed.index, replayed.frame_tip) != (anchored.index, anchored.frame_sha256)
        || replayed.last.as_ref() != Some(&expected_event)
        || hash(&canonical(&expected_event)?) != expected_event_sha256
    {
        return Err(Refusal::Identity.into());
    }
    // The first enrolled catalog permits precisely one fresh Create. A
    // semantically valid old history cannot be adopted as new authority.
    if replayed.index != 1 {
        return Err(Refusal::Uncertain.into());
    }
    let summary = replayed.ledger.require_pending(&target)?;
    if summary.active_leases != 1
        || summary.stopped_leases != 0
        || summary.charged != target.binding.compute
    {
        return Err(Refusal::Identity.into());
    }
    Ok(SemanticSnapshot {
        index: replayed.index,
        frame_tip_sha256: replayed.frame_tip,
        journal_sha256: anchored.journal_sha256,
        anchor_sha256: anchored.anchor_sha256,
        charged: summary.charged,
        remaining_quota: summary.remaining_quota,
        active_leases: summary.active_leases,
        stopped_leases: summary.stopped_leases,
        current_target: target,
        event_sha256: expected_event_sha256,
    })
}
