use super::schema::{
    CidRelease, CommitProof, PurgeProof, RetiredAttempt, StorageIdentity, TerminalProof,
};
use super::{
    Budget, Checked, Event, Frame, Policy, Target, canonical, checksum, hash, independently_replay,
    parse, replay,
};

const JOURNAL: &[u8] = include_bytes!("../golden/journal");
const ANCHOR: &[u8] = include_bytes!("../golden/ledger-tip");
const TARGET: &[u8] = include_bytes!("../golden/v3-target.json");
const EVENT: &[u8] = include_bytes!("../golden/v3-event.json");

fn fixture() -> (Policy, Target) {
    let genesis = JOURNAL.split(|byte| *byte == b'\n').next().unwrap();
    (parse(genesis).unwrap(), parse(TARGET).unwrap())
}

fn anchored_history(policy: &Policy, events: &[Event]) -> (Vec<u8>, Vec<u8>) {
    let mut journal = Vec::new();
    let mut anchor = [b"VHTIPC03".as_slice(), &policy.installation].concat();
    let mut previous = hash(&anchor);
    let mut prior = [0; 32];
    let genesis = canonical(policy).unwrap();
    for index in 0..=events.len() {
        let index = u32::try_from(index).unwrap();
        let raw = if index == 0 {
            genesis.clone()
        } else {
            let frame = Frame {
                index,
                prior,
                event: events[index as usize - 1].clone(),
            };
            let checksum = checksum(&frame).unwrap();
            canonical(&Checked { frame, checksum }).unwrap()
        };
        journal.extend(&raw);
        journal.push(b'\n');
        prior = hash(&raw);
        let row = [
            index.to_be_bytes().as_slice(),
            &u64::try_from(journal.len()).unwrap().to_be_bytes(),
            &prior,
            &hash(&journal),
            &previous,
        ]
        .concat();
        previous = hash(&row);
        anchor.extend(row);
    }
    (journal, anchor)
}

#[test]
fn catalog_semantic_replay_matches_shared_canonical_dispatch() {
    let (policy, target) = fixture();
    let snapshot = independently_replay(JOURNAL, ANCHOR, &policy, TARGET, hash(EVENT)).unwrap();
    assert_eq!(snapshot.index, 1);
    assert_eq!(snapshot.journal_sha256, hash(JOURNAL));
    assert_eq!(snapshot.anchor_sha256, hash(ANCHOR));
    assert_eq!(snapshot.charged, target.binding.compute);
    assert_eq!(
        snapshot.remaining_quota,
        policy.limit.available(snapshot.charged).unwrap()
    );
    assert_eq!(snapshot.active_leases, 1);
    assert_eq!(snapshot.stopped_leases, 0);
    assert_eq!(snapshot.current_target, target);
    assert_eq!(snapshot.event_sha256, hash(EVENT));
    assert_eq!(
        snapshot.frame_tip_sha256,
        hash(
            JOURNAL
                .strip_suffix(b"\n")
                .unwrap()
                .rsplit(|byte| *byte == b'\n')
                .next()
                .unwrap()
        )
    );
    assert_eq!(
        canonical(&Event::ReserveAndDispatch(target)).unwrap(),
        EVENT
    );
}

#[test]
fn catalog_semantic_replay_refuses_wrong_enrollment_target_event_or_anchor() {
    let (policy, mut target) = fixture();
    let mut wrong = policy.clone();
    wrong.limit.vcpu += 1;
    assert!(independently_replay(JOURNAL, ANCHOR, &wrong, TARGET, hash(EVENT)).is_err());
    target.spec_sha256 = [91; 32];
    assert!(
        independently_replay(
            JOURNAL,
            ANCHOR,
            &policy,
            &canonical(&target).unwrap(),
            hash(EVENT)
        )
        .is_err()
    );
    assert!(independently_replay(JOURNAL, ANCHOR, &policy, TARGET, [91; 32]).is_err());
    let mut anchor = ANCHOR.to_vec();
    anchor[24 + 108 + 44] ^= 1;
    assert!(independently_replay(JOURNAL, &anchor, &policy, TARGET, hash(EVENT)).is_err());
    let mut target = TARGET.to_vec();
    target.push(b' ');
    assert!(independently_replay(JOURNAL, ANCHOR, &policy, &target, hash(EVENT)).is_err());
}

#[test]
fn catalog_semantic_replay_refuses_reanchored_wrong_charge_and_duplicate_dispatch() {
    let (policy, target) = fixture();
    let mut undercharged = target.clone();
    undercharged.binding.compute.memory_mib -= 1;
    let mut overcharged = target.clone();
    overcharged.binding.compute.disk_bytes += 1;
    for events in [
        vec![Event::ReserveAndDispatch(undercharged)],
        vec![Event::ReserveAndDispatch(overcharged)],
        vec![
            Event::ReserveAndDispatch(target.clone()),
            Event::ReserveAndDispatch(target),
        ],
    ] {
        let (journal, anchor) = anchored_history(&policy, &events);
        assert!(super::super::anchor::verify(&journal, &anchor, policy.installation).is_ok());
        assert!(replay(&journal, &policy).is_err());
    }
}

fn terminal(target: &Target, base: u8) -> TerminalProof {
    let id = u64::from(base);
    let commit = CommitProof {
        launch_intent_sha256: [base; 32],
        launch_commit_sha256: [base + 1; 32],
        spec_sha256: target.spec_sha256,
        boot_id: target.boot_id.clone(),
        backing: StorageIdentity {
            device: 11,
            inode: 12,
            mount: 13,
        },
        jail: StorageIdentity {
            device: 21,
            inode: id,
            mount: 23,
        },
        pid: u32::from(base),
        process_birth: id,
        pidfs_device: 1,
        pidfs_inode: id,
        cid: u32::from(base),
    };
    TerminalProof {
        commit,
        terminal_v3_sha256: [base + 2; 32],
        terminal_v2_sha256: [base + 3; 32],
        stop_intent_sha256: [base + 4; 32],
        guest_ack_sha256: [base + 5; 32],
        child_wait_sha256: [base + 6; 32],
        guest_flush_confirmed: true,
        child_wait_exited: true,
        child_exit_status: 0,
    }
}

fn retirement(target: &Target, proof: &TerminalProof) -> RetiredAttempt {
    RetiredAttempt {
        attempt: target.attempt.clone(),
        terminal_v3_sha256: proof.terminal_v3_sha256,
        launch_commit_sha256: proof.commit.launch_commit_sha256,
        spec_sha256: target.spec_sha256,
        backing: proof.commit.backing,
        cid: proof.commit.cid,
    }
}

fn cid_release(target: &Target, proof: &TerminalProof) -> CidRelease {
    CidRelease {
        attempt: target.attempt.clone(),
        cid: proof.commit.cid,
        launch_intent_sha256: proof.commit.launch_intent_sha256,
    }
}

fn lifecycle(target: &Target) -> Vec<Event> {
    let mut next = target.clone();
    next.attempt = "8".repeat(32);
    next.spec_sha256 = [91; 32];
    let first = terminal(target, 32);
    let second = terminal(&next, 48);
    let purge = PurgeProof {
        retired: vec![retirement(target, &first), retirement(&next, &second)],
        released_cids: vec![cid_release(target, &first), cid_release(&next, &second)],
        last_terminal_v3_sha256: second.terminal_v3_sha256,
        plan_sha256: [61; 32],
        ledger_tip_sha256: [62; 32],
        completion_sha256: [63; 32],
        cid_release_sha256: [64; 32],
        cache_retirement_sha256: [65; 32],
    };
    vec![
        Event::ReserveAndDispatch(target.clone()),
        Event::Commit {
            target: target.clone(),
            proof: first.commit.clone(),
        },
        Event::Stop {
            target: target.clone(),
            proof: first.clone(),
        },
        Event::ResumeAndDispatch {
            previous: target.clone(),
            prior: first,
            next: Box::new(next.clone()),
        },
        Event::Commit {
            target: next.clone(),
            proof: second.commit.clone(),
        },
        Event::Stop {
            target: next.clone(),
            proof: second,
        },
        Event::Purge {
            target: next,
            proof: purge,
        },
    ]
}

#[test]
fn catalog_semantic_history_retains_charge_until_exact_full_purge() {
    let (policy, target) = fixture();
    let history = lifecycle(&target);
    for count in 1..=history.len() {
        let (journal, anchor) = anchored_history(&policy, &history[..count]);
        let anchored =
            super::super::anchor::verify(&journal, &anchor, policy.installation).unwrap();
        let replayed = replay(&journal, &policy).unwrap();
        assert_eq!(replayed.index, anchored.index);
        assert_eq!(replayed.frame_tip, anchored.frame_sha256);
        let summary = replayed.ledger.summary().unwrap();
        if count == history.len() {
            assert_eq!(summary.charged, Budget::default());
            assert_eq!(summary.active_leases, 0);
        } else {
            assert_eq!(summary.charged, target.binding.compute);
            assert_eq!(summary.active_leases, 1);
        }
        assert_eq!(
            independently_replay(&journal, &anchor, &policy, TARGET, hash(EVENT)).is_ok(),
            count == 1
        );
    }
}

#[test]
fn catalog_semantic_history_refuses_reanchored_flush_failure_and_wrong_retirement() {
    let (policy, target) = fixture();
    let history = lifecycle(&target);
    let mut wrong = history.clone();
    assert!(matches!(&wrong[2], Event::Stop { .. }));
    if let Event::Stop { proof, .. } = &mut wrong[2] {
        proof.guest_flush_confirmed = false;
    }
    let (journal, anchor) = anchored_history(&policy, &wrong);
    assert!(super::super::anchor::verify(&journal, &anchor, policy.installation).is_ok());
    assert!(replay(&journal, &policy).is_err());
    let mut wrong = history.clone();
    assert!(matches!(wrong.last(), Some(Event::Purge { .. })));
    if let Some(Event::Purge { proof, .. }) = wrong.last_mut() {
        proof.cache_retirement_sha256 = [0; 32];
    }
    let (journal, anchor) = anchored_history(&policy, &wrong);
    assert!(super::super::anchor::verify(&journal, &anchor, policy.installation).is_ok());
    assert!(replay(&journal, &policy).is_err());
    let mut wrong = history;
    assert!(matches!(wrong.last(), Some(Event::Purge { .. })));
    if let Some(Event::Purge { proof, .. }) = wrong.last_mut() {
        proof.released_cids.reverse();
    }
    let (journal, anchor) = anchored_history(&policy, &wrong);
    assert!(super::super::anchor::verify(&journal, &anchor, policy.installation).is_ok());
    assert!(replay(&journal, &policy).is_err());
}

#[test]
fn catalog_semantic_charge_tracks_provider_limit_not_guest_ram() {
    let (policy, mut target) = fixture();
    target.guest_memory_mib -= 1;
    let event = Event::ReserveAndDispatch(target.clone());
    let (journal, anchor) = anchored_history(&policy, std::slice::from_ref(&event));
    let snapshot = independently_replay(
        &journal,
        &anchor,
        &policy,
        &canonical(&target).unwrap(),
        hash(&canonical(&event).unwrap()),
    )
    .unwrap();
    assert_eq!(snapshot.charged.memory_mib, target.guest_memory_mib + 1);
    assert_eq!(
        snapshot.charged.memory_mib,
        target.binding.compute.memory_mib
    );
}

#[test]
fn catalog_semantic_history_rejects_reanchored_idempotent_commit_frame() {
    let (policy, target) = fixture();
    let history = lifecycle(&target);
    let events = vec![history[0].clone(), history[1].clone(), history[1].clone()];
    let (journal, anchor) = anchored_history(&policy, &events);
    assert!(super::super::anchor::verify(&journal, &anchor, policy.installation).is_ok());
    assert!(replay(&journal, &policy).is_err());
}
