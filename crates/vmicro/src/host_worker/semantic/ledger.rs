//! Atomic generation quota decisions: a Stop does not free a charge.
//! Only the sole verified whole-generation Purge closes it. No dispatch token.

use super::core::{Budget, Digest, LeaseKey, Summary};
use super::schema::{
    ATTEMPT_LIMIT, CidRelease, CommitProof, Event, LEASE_LIMIT, Policy, PurgeProof, RetiredAttempt,
    StorageIdentity, Target, TerminalProof, unique_hashes,
};
use super::{Decision, Refusal};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
enum Phase {
    MayHaveDispatched,
    Committed(CommitProof),
    Stopped(TerminalProof),
}

#[derive(Clone, Debug)]
struct Run {
    target: Target,
    expected_backing: Option<StorageIdentity>,
    phase: Phase,
}

#[derive(Clone, Debug)]
struct Lease {
    runs: Vec<Run>,
    closed: Option<PurgeProof>,
}

impl Lease {
    fn latest(&self) -> Decision<&Run> {
        self.runs.last().ok_or(Refusal::Corrupt)
    }

    fn latest_mut(&mut self) -> Decision<&mut Run> {
        self.runs.last_mut().ok_or(Refusal::Corrupt)
    }

    fn exact(&self, target: &Target) -> Decision<&Run> {
        let current = self.latest()?;
        if current.target != *target {
            return Err(Refusal::Identity);
        }
        Ok(current)
    }

    const fn active(&self) -> bool {
        self.closed.is_none()
    }

    fn ordered_retirement(&self) -> Decision<(Vec<RetiredAttempt>, Vec<CidRelease>)> {
        let mut retired = Vec::with_capacity(self.runs.len());
        let mut cids = Vec::with_capacity(self.runs.len());
        for run in &self.runs {
            let Phase::Stopped(proof) = &run.phase else {
                return Err(Refusal::Uncertain);
            };
            retired.push(RetiredAttempt {
                attempt: run.target.attempt.clone(),
                terminal_v3_sha256: proof.terminal_v3_sha256,
                launch_commit_sha256: proof.commit.launch_commit_sha256,
                spec_sha256: run.target.spec_sha256,
                backing: proof.commit.backing,
                cid: proof.commit.cid,
            });
            cids.push(CidRelease {
                attempt: run.target.attempt.clone(),
                cid: proof.commit.cid,
                launch_intent_sha256: proof.commit.launch_intent_sha256,
            });
        }
        Ok((retired, cids))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Changed,
    AlreadyRecorded,
}

#[derive(Clone, Debug)]
pub(super) struct Ledger {
    policy: Policy,
    leases: BTreeMap<LeaseKey, Lease>,
    attempts: BTreeSet<String>,
    evidence: BTreeSet<Digest>,
}

impl Ledger {
    pub(super) fn new(policy: Policy) -> Decision<Self> {
        if !policy.valid() {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            policy,
            leases: BTreeMap::new(),
            attempts: BTreeSet::new(),
            evidence: BTreeSet::new(),
        })
    }

    pub(super) fn summary(&self) -> Decision<Summary> {
        let active = self.leases.values().filter(|lease| lease.active());
        let mut charged = Budget::default();
        let mut active_leases = 0;
        let mut stopped_leases = 0;
        for lease in active {
            let run = lease.latest()?;
            charged = charged.add(run.target.binding.compute)?;
            active_leases += 1;
            if matches!(run.phase, Phase::Stopped(_)) {
                stopped_leases += 1;
            }
        }
        Ok(Summary {
            charged,
            remaining_quota: self
                .policy
                .limit
                .available(charged)
                .ok_or(Refusal::Capacity)?,
            active_leases,
            stopped_leases,
        })
    }

    pub(super) fn apply(&mut self, event: &Event) -> Decision<Outcome> {
        let mut candidate = self.clone();
        let outcome = candidate.transition(event)?;
        if outcome == Outcome::Changed {
            *self = candidate;
        }
        Ok(outcome)
    }

    fn transition(&mut self, event: &Event) -> Decision<Outcome> {
        match event {
            Event::ReserveAndDispatch(target) => self.reserve_and_dispatch(target),
            Event::Commit { target, proof } => self.commit(target, proof),
            Event::Stop { target, proof } => self.stop(target, proof),
            Event::ResumeAndDispatch {
                previous,
                prior,
                next,
            } => self.resume_and_dispatch(previous, prior, next.as_ref()),
            Event::Purge { target, proof } => self.purge(target, proof),
        }
    }

    fn remember<const N: usize>(&mut self, hashes: [Digest; N]) -> Decision<()> {
        if !unique_hashes(hashes) || hashes.iter().any(|sha| self.evidence.contains(sha)) {
            return Err(Refusal::Identity);
        }
        self.evidence.extend(hashes);
        Ok(())
    }

    fn conflicts(&self, target: &Target) -> Decision<bool> {
        let key = &target.binding.key;
        for (prior, lease) in &self.leases {
            let old = &lease.latest()?.target.binding;
            if prior.generation == key.generation || old.disk_id == target.binding.disk_id {
                return Ok(true);
            }
            if !lease.active() {
                continue;
            }
            let scope = &target.binding.scope;
            let same_state = old.scope.canonical_state_path_sha256
                == scope.canonical_state_path_sha256
                || (old.scope.state_device == scope.state_device
                    && old.scope.state_inode == scope.state_inode);
            let conflict = if prior.owner == key.owner {
                prior.uid != key.uid || prior.machine == key.machine || old.scope != *scope
            } else {
                same_state
            };
            if conflict {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn reserve_and_dispatch(&mut self, target: &Target) -> Decision<Outcome> {
        if self.leases.len() >= LEASE_LIMIT {
            return Err(Refusal::Capacity);
        }
        if !target.valid_create(&self.policy)
            || self.conflicts(target)?
            || !self.attempts.insert(target.attempt.clone())
        {
            return Err(Refusal::Identity);
        }
        self.remember([target.spec_sha256])?;
        self.leases.insert(
            target.binding.key.clone(),
            Lease {
                runs: vec![Run {
                    target: target.clone(),
                    expected_backing: None,
                    phase: Phase::MayHaveDispatched,
                }],
                closed: None,
            },
        );
        self.summary().map_err(|_| Refusal::Capacity)?;
        Ok(Outcome::Changed)
    }

    fn lease(&self, target: &Target) -> Decision<&Lease> {
        let lease = self
            .leases
            .get(&target.binding.key)
            .ok_or(Refusal::Identity)?;
        lease.exact(target)?;
        Ok(lease)
    }
    fn lease_mut(&mut self, target: &Target) -> Decision<&mut Lease> {
        let lease = self
            .leases
            .get_mut(&target.binding.key)
            .ok_or(Refusal::Identity)?;
        lease.exact(target)?;
        Ok(lease)
    }
    pub(super) fn require_pending(&self, target: &Target) -> Decision<Summary> {
        if !matches!(self.current(target)?.phase, Phase::MayHaveDispatched) {
            return Err(Refusal::Identity);
        }
        self.summary()
    }

    pub(super) fn operation_proof(
        &self,
        target: &Target,
    ) -> Decision<(&CommitProof, Option<Digest>, Summary)> {
        let run = self.current(target)?;
        let (commit, terminal) = match &run.phase {
            Phase::Committed(commit) => (commit, None),
            Phase::Stopped(proof) => (&proof.commit, Some(proof.terminal_v3_sha256)),
            Phase::MayHaveDispatched => return Err(Refusal::Uncertain),
        };
        Ok((commit, terminal, self.summary()?))
    }

    fn current(&self, target: &Target) -> Decision<&Run> {
        let lease = self.lease(target)?;
        if !lease.active() {
            return Err(Refusal::Identity);
        }
        lease.exact(target)
    }

    fn resources_available(&self, target: &Target, proof: &CommitProof) -> bool {
        self.leases
            .values()
            .filter(|lease| lease.active())
            .flat_map(|lease| lease.runs.iter())
            .all(|run| {
                let old = match &run.phase {
                    Phase::MayHaveDispatched => return true,
                    Phase::Committed(old) => old,
                    Phase::Stopped(old) => &old.commit,
                };
                let same_lease = run.target.binding.key == target.binding.key;
                let same_scope = run.target.binding.scope == target.binding.scope;
                let process_alias = (old.pid == proof.pid
                    && old.process_birth == proof.process_birth)
                    || (old.pidfs_device == proof.pidfs_device
                        && old.pidfs_inode == proof.pidfs_inode);
                !process_alias
                    && old.jail != proof.jail
                    && old.jail != proof.backing
                    && old.backing != proof.jail
                    && (same_lease || old.backing != proof.backing)
                    && (!same_scope || old.cid != proof.cid)
            })
    }

    fn commit(&mut self, target: &Target, proof: &CommitProof) -> Decision<Outcome> {
        let run = self.current(target)?;
        match &run.phase {
            Phase::Committed(existing) if existing == proof => return Ok(Outcome::AlreadyRecorded),
            Phase::MayHaveDispatched => {}
            _ => return Err(Refusal::Identity),
        }
        if !proof.valid(target)
            || run
                .expected_backing
                .is_some_and(|backing| backing != proof.backing)
            || !self.resources_available(target, proof)
        {
            return Err(Refusal::Identity);
        }
        self.remember([proof.launch_intent_sha256, proof.launch_commit_sha256])?;
        self.lease_mut(target)?.latest_mut()?.phase = Phase::Committed(proof.clone());
        Ok(Outcome::Changed)
    }

    fn stop(&mut self, target: &Target, proof: &TerminalProof) -> Decision<Outcome> {
        let commit = match &self.current(target)?.phase {
            Phase::Stopped(existing) if existing == proof => return Ok(Outcome::AlreadyRecorded),
            Phase::Committed(commit) => commit,
            _ => return Err(Refusal::Uncertain),
        };
        if !proof.valid(target, commit) {
            return Err(Refusal::Identity);
        }
        self.remember(proof.raw_hashes())?;
        self.lease_mut(target)?.latest_mut()?.phase = Phase::Stopped(proof.clone());
        Ok(Outcome::Changed)
    }

    fn resume_and_dispatch(
        &mut self,
        previous: &Target,
        prior: &TerminalProof,
        next: &Target,
    ) -> Decision<Outcome> {
        let Phase::Stopped(exact) = &self.current(previous)?.phase else {
            return Err(Refusal::Uncertain);
        };
        if exact != prior
            || !next.valid(&self.policy)
            || next.binding != previous.binding
            || next.workspace_bytes != previous.workspace_bytes
            || next.kernel_bytes != previous.kernel_bytes
            || next.rootfs_bytes != previous.rootfs_bytes
            || next.firecracker_bytes != previous.firecracker_bytes
            || next.guest_memory_mib != previous.guest_memory_mib
            || next.provider_memory_max_bytes != previous.provider_memory_max_bytes
            || next.boot_id != previous.boot_id
            || next.attempt == previous.attempt
            || next.spec_sha256 == previous.spec_sha256
        {
            return Err(Refusal::Identity);
        }
        if self.lease(previous)?.runs.len() >= ATTEMPT_LIMIT {
            return Err(Refusal::Capacity);
        }
        if !self.attempts.insert(next.attempt.clone()) {
            return Err(Refusal::Identity);
        }
        self.remember([next.spec_sha256])?;
        self.lease_mut(previous)?.runs.push(Run {
            target: next.clone(),
            expected_backing: Some(prior.commit.backing),
            phase: Phase::MayHaveDispatched,
        });
        Ok(Outcome::Changed)
    }

    fn purge(&mut self, target: &Target, proof: &PurgeProof) -> Decision<Outcome> {
        let lease = self.lease(target)?;
        if let Some(existing) = &lease.closed {
            return if existing == proof {
                Ok(Outcome::AlreadyRecorded)
            } else {
                Err(Refusal::Identity)
            };
        }
        let Phase::Stopped(last) = &lease.exact(target)?.phase else {
            return Err(Refusal::Uncertain);
        };
        let (retired, cids) = lease.ordered_retirement()?;
        if retired.is_empty()
            || proof.retired != retired
            || proof.released_cids != cids
            || proof.last_terminal_v3_sha256 != last.terminal_v3_sha256
        {
            return Err(Refusal::Identity);
        }
        self.remember(proof.raw_hashes())?;
        self.lease_mut(target)?.closed = Some(proof.clone());
        Ok(Outcome::Changed)
    }
}
