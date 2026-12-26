//! Independently replay existing generation authority for one transient
//! operation. No Create, Resume, recovery or resource admission is granted.
use super::{
    Budget, Checked, Digest, Event, Policy, Refusal, Target, canonical, hash, parse, replay,
};
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::host_worker) enum OperationPhase {
    Committed,
    Stopped,
}

pub(in crate::host_worker) struct OperationExpectation<'a> {
    pub(in crate::host_worker) policy: &'a Policy,
    pub(in crate::host_worker) target: &'a [u8],
    pub(in crate::host_worker) original_event_sha256: Digest,
    pub(in crate::host_worker) phase: OperationPhase,
    pub(in crate::host_worker) commit_sha256: Digest,
    pub(in crate::host_worker) terminal_v3_sha256: Option<Digest>,
}

#[derive(Debug)]
pub(in crate::host_worker) struct OperationSnapshot {
    pub(in crate::host_worker) index: u32,
    pub(in crate::host_worker) frame_tip_sha256: Digest,
    pub(in crate::host_worker) journal_sha256: Digest,
    pub(in crate::host_worker) anchor_sha256: Digest,
    pub(in crate::host_worker) target: Target,
    pub(in crate::host_worker) phase: OperationPhase,
    pub(in crate::host_worker) commit_sha256: Digest,
    pub(in crate::host_worker) terminal_v3_sha256: Option<Digest>,
    pub(in crate::host_worker) charged: Budget,
    pub(in crate::host_worker) provider: crate::firecracker::ProviderLifetime,
    pub(in crate::host_worker) intent_sha256: Digest,
    pub(in crate::host_worker) cid: u32,
}

fn require_original_create(
    journal: &[u8],
    target: &Target,
    expected_event_sha256: Digest,
) -> super::Decision<()> {
    let raw = journal
        .split(|byte| *byte == b'\n')
        .nth(1)
        .ok_or(Refusal::Corrupt)?;
    let checked: Checked = parse(raw)?;
    let event = Event::ReserveAndDispatch(target.clone());
    if checked.frame.index != 1
        || checked.frame.event != event
        || hash(&canonical(&event)?) != expected_event_sha256
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}

/// Verify exact current semantic prefix and independently retained original
/// Create event. The caller must authenticate and reobserve root named files.
pub(in crate::host_worker) fn independently_replay_operation(
    journal: &[u8],
    anchor: &[u8],
    expected: &OperationExpectation<'_>,
) -> io::Result<OperationSnapshot> {
    let target: Target = parse(expected.target)?;
    if !target.valid_create(expected.policy) {
        return Err(Refusal::Identity.into());
    }
    let anchored = super::super::anchor::verify(journal, anchor, expected.policy.installation)?;
    let replayed = replay(journal, expected.policy)?;
    require_original_create(journal, &target, expected.original_event_sha256)?;
    let (commit, terminal, summary) = replayed.ledger.operation_proof(&target)?;
    let phase = if terminal.is_some() {
        OperationPhase::Stopped
    } else {
        OperationPhase::Committed
    };
    // This fixed first catalog admits one Create and no Resume or second
    // generation. Even a valid extra closed sibling is not this authority.
    let expected_index = match expected.phase {
        OperationPhase::Committed => 2,
        OperationPhase::Stopped => 3,
    };
    if replayed.index != expected_index
        || replayed.index != anchored.index
        || replayed.frame_tip != anchored.frame_sha256
        || phase != expected.phase
        || commit.launch_commit_sha256 != expected.commit_sha256
        || terminal != expected.terminal_v3_sha256
        || summary.active_leases != 1
        || summary.stopped_leases != usize::from(terminal.is_some())
        || summary.charged != target.binding.compute
    {
        return Err(Refusal::Identity.into());
    }
    Ok(OperationSnapshot {
        index: replayed.index,
        frame_tip_sha256: replayed.frame_tip,
        journal_sha256: anchored.journal_sha256,
        anchor_sha256: anchored.anchor_sha256,
        target,
        phase,
        commit_sha256: commit.launch_commit_sha256,
        terminal_v3_sha256: terminal,
        charged: summary.charged,
        intent_sha256: commit.launch_intent_sha256,
        cid: commit.cid,
        provider: crate::firecracker::ProviderLifetime {
            pid: commit.pid,
            birth: commit.process_birth,
            pidfs_device: commit.pidfs_device,
            pidfs_inode: commit.pidfs_inode,
        },
    })
}
