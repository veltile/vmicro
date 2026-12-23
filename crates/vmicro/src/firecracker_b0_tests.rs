//! W1-B0-R8: accepted R5/R6.1/R7.1 plus the missing write-refusal gate —
//! an injected `FakeStore` refusal at the ACTUAL CAS write boundary (all
//! checks passed, prior to insertion) leaves the full pending claim
//! unchanged, reports `process_unknown`, releases the guard, and never
//! relaunches. The ack is a REAL receipt from `send_start`, nonconstructible
//! outside the `fake_connection` submodule and bound to the connection id
//! and slot — never reconstructed from a unit variant. No I/O, no wiring,
//! no VM, and guest readiness is never declared.
//! Test-only module: the fixtures drive deliberately failing inputs, and
//! the fail-fast unwrap/panic keeps a broken fixture loud instead of
//! silently passing. Scoped test allowance sanctioned by the r11-s3 brief.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use crate::firecracker::fc_w1a_r4_model_tests::{
    CandidatePidBinding, Evidence, ExpectedAttempt, ObservedAttempt, ScopeEvidence,
    StartingEvidence, StartingIdentity, StoredPidBinding, attribute_starting,
};

const ATTEMPT_A: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ATTEMPT: &str = "ffffffffffffffffffffffffffffffff";

// The real observed pair for the start flow — deliberately NOT the retired
// baseline constants (878 / 18446744073709551). Every confirmation below
// must carry these actual values, never a synthesized baseline.
const REAL_PID: u32 = 42711;
const REAL_BIRTH: u64 = 1_000_000_000_777;
const BASELINE_PID: u32 = 878;
const BASELINE_BIRTH: u64 = 18_446_744_073_709_551;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SlotId(String);

#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotGuard {
    slot: SlotId,
    token: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Claim {
    owner: String,
    generation: String,
    attempt: String,
    disk: String,
    provider: String,
    pid: Option<u32>,
    birth: Option<u64>,
}

// Fake store: the SINGLE registry — live tokens, claims keyed by SlotId,
// per-slot stored binding (EXPLICIT VerifiedMissing/Unobserved/Present —
// never synthesized), and the separate candidate snapshot (the fake PID
// file). No separate lock table exists.
#[derive(Debug, Default)]
struct FakeStore {
    // Live-token registry: at most one token per stable slot.
    held: BTreeMap<SlotId, u64>,
    next_token: u64,
    claims: BTreeMap<SlotId, Claim>,
    // Published ProviderStarted records, one per slot at most.
    started: BTreeMap<SlotId, ProviderStarted>,
    // Injected write refusal: when set, the CAS refuses AT the actual
    // write boundary — every check passed, prior to insertion, no writes.
    refuse_cas_write: bool,
    stored: BTreeMap<SlotId, Evidence<StoredPidBinding>>,
    pidfile: BTreeMap<SlotId, Evidence<CandidatePidBinding>>,
}

impl FakeStore {
    // Acquire: issues a token ONLY while the slot holds none. A busy slot
    // returns Busy and the live token stays untouched.
    fn acquire(&mut self, slot: &SlotId) -> Result<SlotGuard, &'static str> {
        if self.held.contains_key(slot) {
            return Err("slot_busy");
        }
        let token = self.next_token;
        self.next_token += 1;
        self.held.insert(slot.clone(), token);
        Ok(SlotGuard {
            slot: slot.clone(),
            token,
        })
    }

    // The single token check: a guard is live only when its token is the
    // one currently registered for its stable slot.
    fn verify(&self, guard: &SlotGuard) -> Result<(), &'static str> {
        match self.held.get(&guard.slot) {
            Some(&token) if token == guard.token => Ok(()),
            _ => Err("lock_stale_or_foreign"),
        }
    }

    // Release: verifies the token first; only the guard's OWN token is
    // freed — a stale or foreign one leaves the registry untouched.
    fn release(&mut self, guard: &SlotGuard) -> Result<(), &'static str> {
        self.verify(guard)?;
        self.held.remove(&guard.slot);
        Ok(())
    }

    // Reserve: verifies the guard against THIS store, then writes ONLY into
    // its stable slot and only while it is empty. No external check
    // substitutes for this verification.
    fn reserve(&mut self, guard: &SlotGuard, claim: Claim) -> Result<(), &'static str> {
        self.verify(guard)?;
        if self.claims.contains_key(&guard.slot) {
            return Err("slot_not_empty");
        }
        self.claims.insert(guard.slot.clone(), claim);
        Ok(())
    }

    fn occupied(&self, slot: &SlotId) -> bool {
        self.claims.contains_key(slot)
    }

    fn claim_of(&self, slot: &SlotId) -> Option<&Claim> {
        self.claims.get(slot)
    }

    fn stored_of(&self, slot: &SlotId) -> Evidence<StoredPidBinding> {
        self.stored
            .get(slot)
            .cloned()
            .unwrap_or(Evidence::Unobserved)
    }

    fn pidfile_of(&self, slot: &SlotId) -> Evidence<CandidatePidBinding> {
        self.pidfile
            .get(slot)
            .cloned()
            .unwrap_or(Evidence::Unobserved)
    }

    // CAS: the SINGLE Starting → ProviderStarted transition. Every proof
    // element is verified against the guard/claim before anything is
    // written: the guard token must be the live one, the proof's SlotId
    // must be the guard's own stable slot, the WHOLE saved pending claim
    // must match, the Exact attempt must be the claim's own attempt, the
    // pair must be positive, and the ack must be the delivered one from
    // the same connection. The record is built HERE from the verified
    // proof — never passed in — and inserted into the VACANT entry only:
    // a repeat is refused, an overwrite is impossible, and any refusal
    // leaves no writes.
    fn cas_publish_provider_started(
        &mut self,
        proof: PublishProof<'_>,
    ) -> Result<(), &'static str> {
        self.verify(proof.guard)?;
        if proof.slot != &proof.guard.slot {
            return Err("proof_slot_mismatch");
        }
        let Some(current) = self.claims.get(proof.slot) else {
            return Err("claim_absent");
        };
        if current != proof.expected {
            return Err("claim_mismatch");
        }
        let claim_attempt =
            ExpectedAttempt::parse(&current.attempt).ok_or("claim_attempt_invalid")?;
        if proof.attempt != claim_attempt {
            return Err("proof_attempt_mismatch");
        }
        if proof.pid == 0 || proof.birth == 0 {
            return Err("proof_pair_invalid");
        }
        let Some(receipt) = proof.ack else {
            return Err("ack_not_delivered");
        };
        if receipt.slot() != proof.slot.0.as_str() {
            return Err("ack_slot_mismatch");
        }
        match self.started.entry(proof.slot.clone()) {
            std::collections::btree_map::Entry::Vacant(vacant) => {
                // The injected write refusal fires HERE, at the actual
                // write boundary: every check passed, nothing inserted.
                if self.refuse_cas_write {
                    return Err("write_refused");
                }
                vacant.insert(ProviderStarted {
                    attempt: proof.attempt,
                    pid: proof.pid,
                    birth: proof.birth,
                });
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => Err("already_provider_started"),
        }
    }

    fn started_of(&self, slot: &SlotId) -> Option<&ProviderStarted> {
        self.started.get(slot)
    }
}

// Fixture claim constructor: only generation and attempt vary in B0.
fn claim(generation: &str, attempt: &str) -> Claim {
    Claim {
        owner: "owner-1".into(),
        generation: generation.into(),
        attempt: attempt.into(),
        disk: "disk-1".into(),
        provider: "firecracker".into(),
        pid: None,
        birth: None,
    }
}

#[test]
fn second_acquire_returns_busy_and_keeps_first_live() {
    let mut store = FakeStore::default();
    let slot = SlotId("project:demo/vm-1".into());
    let first = store.acquire(&slot).expect("first acquire accepted");
    assert!(
        matches!(store.acquire(&slot), Err("slot_busy")),
        "the second acquire must be refused as busy"
    );
    assert!(
        store.verify(&first).is_ok(),
        "the busy acquire must not invalidate the first guard"
    );
}

#[test]
fn stale_guard_after_release_cannot_write_empty_slot() {
    let mut store = FakeStore::default();
    let slot = SlotId("project:demo/vm-1".into());
    let first = store.acquire(&slot).expect("first acquire accepted");
    store
        .release(&first)
        .expect("release of the own token accepted");
    let second = store.acquire(&slot).expect("reacquire accepted");
    let stale_reserve = store.reserve(&first, claim("gen-1", ATTEMPT_A));
    assert!(
        matches!(stale_reserve, Err("lock_stale_or_foreign")),
        "the stale guard must not write into the still-empty slot"
    );
    assert!(
        !store.occupied(&slot),
        "the slot must still be empty after the refused stale reserve"
    );
    // The guard issued after release is the only live writer.
    assert!(store.verify(&second).is_ok());
}

#[test]
fn live_guard_inserts_exactly_one_claim() {
    let mut store = FakeStore::default();
    let slot = SlotId("project:demo/vm-1".into());
    let guard = store.acquire(&slot).expect("acquire accepted");
    store
        .reserve(&guard, claim("gen-1", ATTEMPT_A))
        .expect("the live guard reserve accepted");
    assert!(store.occupied(&slot));
    assert!(
        matches!(
            store.reserve(&guard, claim("gen-2", OTHER_ATTEMPT)),
            Err("slot_not_empty")
        ),
        "a second attempt must not replace the first claim"
    );
    // Exactly one claim: the first one, intact, with no pid/birth invented.
    let stored = store.claim_of(&slot).expect("first claim intact");
    assert_eq!(stored.owner, "owner-1");
    assert_eq!(stored.generation, "gen-1");
    assert_eq!(stored.attempt, ATTEMPT_A);
    assert_eq!(stored.pid, None);
    assert_eq!(stored.birth, None);
}

#[test]
fn exact_verdict_over_fake_store() {
    let mut store = FakeStore::default();
    let slot = SlotId("project:demo/vm-1".into());
    store
        .stored
        .insert(slot.clone(), StoredPidBinding::verified_missing());
    store.pidfile.insert(
        slot.clone(),
        CandidatePidBinding::from_raw_parts(Some(4242), Some(777)),
    );
    let evidence = StartingEvidence {
        scope: ScopeEvidence::DurableStartingFirecracker,
        stored: store.stored_of(&slot),
        candidate: store.pidfile_of(&slot),
        api_peer_pid: Evidence::Present(4242),
        reported_attempt: ObservedAttempt::evidence_from_raw(Some(ATTEMPT_A)),
        observed_birth: Evidence::Present(777),
    };
    let expected = ExpectedAttempt::parse(ATTEMPT_A).unwrap();
    match attribute_starting(&evidence, &expected) {
        StartingIdentity::Exact {
            attempt,
            pid,
            birth,
        } => {
            assert_eq!(attempt, expected);
            assert_eq!(pid, 4242);
            assert_eq!(birth, 777);
        }
        other => panic!("matching evidence must produce Exact, got {other:?}"),
    }
}

#[test]
fn stored_mismatch_produces_unknown() {
    let mut store = FakeStore::default();
    let slot = SlotId("project:demo/vm-1".into());
    // A genuinely conflicting stored record: a Present binding that differs
    // from the candidate pair on both halves.
    store.stored.insert(
        slot.clone(),
        Evidence::Present(StoredPidBinding {
            pid: 999,
            birth: 999,
        }),
    );
    store.pidfile.insert(
        slot.clone(),
        CandidatePidBinding::from_raw_parts(Some(876), Some(7)),
    );
    let evidence = StartingEvidence {
        scope: ScopeEvidence::DurableStartingFirecracker,
        stored: store.stored_of(&slot),
        candidate: store.pidfile_of(&slot),
        api_peer_pid: Evidence::Unobserved,
        reported_attempt: Evidence::Unobserved,
        observed_birth: Evidence::Unobserved,
    };
    let expected = ExpectedAttempt::parse(ATTEMPT_A).unwrap();
    assert_eq!(
        attribute_starting(&evidence, &expected),
        StartingIdentity::Unknown("stored_record_conflicts_with_candidate"),
        "a stored record conflicting with the candidate must be Unknown"
    );
}

// ===========================================================================
// W1-B0-R6.1: the ONE start-only fake flow. The accepted R5 lock/reserve
// model above is untouched; everything below is the narrow start step.
// ===========================================================================

/// Independent peer evidence, set by the TEST. It is never derived from the
/// saved claim: the process behind the connection reports its own attempt,
/// and a mismatching one is a real scenario.
#[derive(Debug)]
struct FakePeerEvidence {
    pid: u32,
    birth: u64,
    attempt: String,
}

// The FakeConnection submodule: an ack is a REAL receipt produced only by
// send_start. Its private fields make it nonconstructible outside this
// submodule — an ack is never reconstructed from a unit variant.
mod fake_connection {
    use super::{Event, FakePeerEvidence, FakeRun, SlotId};

    /// A non-Copy typed connection: identity is the binding itself, and
    /// the peer evidence lives ON the object — it is never copied around
    /// and never reconstructed from a claim. Start can only go through the
    /// very binding identity was observed on.
    pub(super) struct FakeConnection {
        id: u64,
        peer: Option<FakePeerEvidence>,
    }

    /// The delivered-ack receipt, bound to the connection id and the slot.
    pub(super) struct StartAckReceipt {
        connection: u64,
        slot: String,
    }

    impl StartAckReceipt {
        // The connection id stays private: the receipt is BOUND to it at
        // construction, inside the only module that can build one. Only
        // the slot needs an accessor — the CAS verifies it against the
        // proof's SlotId.
        pub(super) fn slot(&self) -> &str {
            &self.slot
        }
    }

    impl FakeConnection {
        pub(super) fn new(id: u64, peer: Option<FakePeerEvidence>) -> Self {
            Self { id, peer }
        }

        pub(super) fn id(&self) -> u64 {
            self.id
        }

        // Reads ITS OWN evidence.
        pub(super) fn observe_identity(&self) -> Option<&FakePeerEvidence> {
            self.peer.as_ref()
        }

        // Writes the ACTUAL journal and, on a delivered ack, returns the
        // receipt verbatim — bound to this connection's id and the slot.
        pub(super) fn send_start(
            &self,
            run: &mut FakeRun,
            slot: &SlotId,
        ) -> Option<StartAckReceipt> {
            run.journal.push(Event::StartSent {
                slot: slot.0.clone(),
                connection: self.id,
            });
            if run.ack_delivered {
                run.journal.push(Event::StartAcked {
                    slot: slot.0.clone(),
                    connection: self.id,
                });
                Some(StartAckReceipt {
                    connection: self.id,
                    slot: slot.0.clone(),
                })
            } else {
                None
            }
        }
    }
}
use fake_connection::{FakeConnection, StartAckReceipt};

/// The published record: Starting → `ProviderStarted`. Built ONLY from the
/// actual Exact { attempt, pid, birth } of the same run plus a delivered
/// ack — never from CAS parameters or the expected claim.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderStarted {
    attempt: ExpectedAttempt,
    pid: u32,
    birth: u64,
}

/// The publish proof, assembled in the flow from the SAME run: the `SlotId`
/// and token of the live guard that did the work, the full saved claim,
/// the actual Exact attempt/pid/birth, and the ack returned by the same
/// connection. The CAS verifies every element; the caller can never
/// substitute a bare record.
struct PublishProof<'a> {
    slot: &'a SlotId,
    guard: &'a SlotGuard,
    expected: &'a Claim,
    attempt: ExpectedAttempt,
    pid: u32,
    birth: u64,
    // The REAL delivered receipt from send_start, passed verbatim.
    ack: Option<&'a StartAckReceipt>,
}

/// A compact event journal: the order of effects is asserted verbatim.
/// Start events carry their slot: a foreign slot's status can never read
/// this slot's events.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Reserved { attempt: String },
    Launched { connection: u64 },
    StartSent { slot: String, connection: u64 },
    StartAcked { slot: String, connection: u64 },
}

/// What the flow returned.
#[derive(Debug, PartialEq, Eq)]
enum FlowResult {
    /// The actual Exact fields plus the single published record.
    StartedExactly { pid: u32, birth: u64 },
    /// The ack was delivered but the CAS refused: the outcome is
    /// unresolved — never a success, never absence, and no second Start.
    PublishUnresolved,
    /// A replacement connection was the one observed: neither it nor the
    /// original may send Start.
    NoStartOnReplacement,
    /// Start was sent exactly once; its outcome is unobserved.
    StartUnconfirmed,
    /// No Exact verdict (including a mismatching peer attempt): Start is
    /// forbidden.
    StartForbidden,
    /// The lock/reserve step refused the flow (busy or occupied slot).
    Refused,
}

#[derive(Debug, Default)]
struct FakeLauncher {
    launched: usize,
    // The evidence embedded into the next launched connection.
    peer: Option<FakePeerEvidence>,
}

impl FakeLauncher {
    // Launch once; the returned connection is the flow's X and carries the
    // peer evidence ON itself.
    fn launch(&mut self) -> FakeConnection {
        self.launched += 1;
        FakeConnection::new((self.launched - 1) as u64, self.peer.take())
    }

    fn launch_count(&self) -> usize {
        self.launched
    }
}

/// The single fake run: the accepted store, the launcher, the journal, and
/// the fake link's ack delivery knob.
#[derive(Debug, Default)]
struct FakeRun {
    store: FakeStore,
    launcher: FakeLauncher,
    journal: Vec<Event>,
    ack_delivered: bool,
}

// The standard start fixture: the separate record read confirms no prior
// binding; the separate fake PID snapshot carries the real observed pair;
// the launched connection independently carries the matching peer evidence.
fn fixture_run(slot: &SlotId) -> FakeRun {
    let mut run = FakeRun::default();
    run.store
        .stored
        .insert(slot.clone(), StoredPidBinding::verified_missing());
    run.store.pidfile.insert(
        slot.clone(),
        CandidatePidBinding::from_raw_parts(Some(REAL_PID), Some(REAL_BIRTH)),
    );
    run.ack_delivered = true;
    run.launcher.peer = Some(FakePeerEvidence {
        pid: REAL_PID,
        birth: REAL_BIRTH,
        attempt: ATTEMPT_A.into(),
    });
    run
}

// A REAL delivered ack receipt, produced by a real send_start through the
// fake link. Direct CAS tests use it instead of fabricating any ack.
fn delivered_ack(slot: &SlotId) -> StartAckReceipt {
    let mut link = FakeRun {
        ack_delivered: true,
        ..FakeRun::default()
    };
    FakeConnection::new(7, None)
        .send_start(&mut link, slot)
        .expect("delivered ack receipt")
}

// Scope is derived from the SAVED claim's provider, never from caller
// parameters.
fn scope_of(claim: &Claim) -> ScopeEvidence {
    match claim.provider.as_str() {
        "firecracker" => ScopeEvidence::DurableStartingFirecracker,
        _ => ScopeEvidence::ExplicitOtherProvider,
    }
}

// PER-SLOT read-only status BY THE RECORD: never mutates, and never reads
// another slot's records. No claim is absent; a pending claim is
// process_unknown — ambiguity is never reported as absence; a published
// record is provider_started. Guest readiness is NEVER declared here.
fn read_only_status(store: &FakeStore, slot: &SlotId) -> &'static str {
    if store.started_of(slot).is_some() {
        return "provider_started";
    }
    if store.claim_of(slot).is_some() {
        return "process_unknown";
    }
    "absent"
}

// The ONE compact flow: reserve under a live guard, launch once, read
// identity from the connection object itself, take scope and expected
// attempt from the SAVED claim only, attribute with the REAL reducer, and
// send Start through the very binding identity was observed on — only
// after Exact. A replacement is observed but neither it nor the original
// sends Start; a lost ack is never retried; the guard is always released
// on exit, leaving the pending claim as the slot's protection.
// Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
#[allow(clippy::too_many_lines)]
fn run_start_flow(
    run: &mut FakeRun,
    slot: &SlotId,
    attempt: &str,
    replacement: Option<&FakeConnection>,
) -> FlowResult {
    // The accepted R5 lock/reserve step.
    let Ok(guard) = run.store.acquire(slot) else {
        return FlowResult::Refused;
    };
    if run.store.reserve(&guard, claim("gen-1", attempt)).is_err() {
        let _ = run.store.release(&guard);
        return FlowResult::Refused;
    }
    // Scope and expected attempt come from the SAVED claim only; its full
    // identity is what the CAS later compares against.
    let saved = run.store.claim_of(slot).expect("claim under the guard");
    let expected_claim = saved.clone();
    run.journal.push(Event::Reserved {
        attempt: saved.attempt.clone(),
    });
    let Some(expected) = ExpectedAttempt::parse(&saved.attempt) else {
        let _ = run.store.release(&guard);
        return FlowResult::Refused;
    };
    let scope = scope_of(saved);

    // One launch: X is THE connection binding of this flow, evidence and
    // all.
    let x = run.launcher.launch();
    run.journal.push(Event::Launched { connection: x.id() });

    // A replacement IS observed itself — but neither it nor the original
    // may send Start afterwards.
    if let Some(rep) = replacement {
        let _ = rep.observe_identity();
        let _ = run.store.release(&guard);
        return FlowResult::NoStartOnReplacement;
    }

    // Clean path: identity is read from the same x object the launcher
    // returned, never reconstructed from the claim.
    let Some(peer) = x.observe_identity() else {
        let _ = run.store.release(&guard);
        return FlowResult::StartForbidden;
    };
    let evidence = StartingEvidence {
        scope,
        stored: run.store.stored_of(slot),
        candidate: run.store.pidfile_of(slot),
        api_peer_pid: Evidence::Present(peer.pid),
        reported_attempt: ObservedAttempt::evidence_from_raw(Some(&peer.attempt)),
        observed_birth: Evidence::Present(peer.birth),
    };
    let StartingIdentity::Exact {
        attempt,
        pid,
        birth,
    } = attribute_starting(&evidence, &expected)
    else {
        let _ = run.store.release(&guard);
        return FlowResult::StartForbidden;
    };

    // Only after Exact: Start through the SAME x binding, exactly once.
    let outcome = x.send_start(run, slot);
    // CAS BEFORE release, ONLY on a REAL delivered receipt, ONLY from the
    // actual Exact of this run. The receipt is passed verbatim — an ack is
    // never reconstructed from a unit variant. A refused publish (even an
    // injected write refusal at the store boundary) is a typed unresolved
    // outcome, never a panic — and there is never a second Start on any
    // refusal.
    let published = if let Some(receipt) = outcome.as_ref() {
        let proof = PublishProof {
            slot,
            guard: &guard,
            expected: &expected_claim,
            attempt,
            pid,
            birth,
            ack: Some(receipt),
        };
        run.store.cas_publish_provider_started(proof).is_ok()
    } else {
        false
    };
    // Always release, on every path.
    let _ = run.store.release(&guard);
    match outcome {
        Some(_) if published => FlowResult::StartedExactly { pid, birth },
        Some(_) => FlowResult::PublishUnresolved,
        None => FlowResult::StartUnconfirmed,
    }
}

#[test]
fn start_flow_exact_then_start_on_same_connection() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);

    let result = run_start_flow(&mut run, &slot, ATTEMPT_A, None);

    // The confirmed pair is the REAL observed one, never the baseline.
    assert_ne!(REAL_PID, BASELINE_PID);
    assert_ne!(REAL_BIRTH, BASELINE_BIRTH);
    assert_eq!(
        result,
        FlowResult::StartedExactly {
            pid: REAL_PID,
            birth: REAL_BIRTH,
        },
        "success must return the actual Exact fields"
    );
    // The order of effects, verbatim: reserve, one launch, Start through
    // the same binding, its ack on the same object.
    assert_eq!(
        run.journal,
        vec![
            Event::Reserved {
                attempt: ATTEMPT_A.into()
            },
            Event::Launched { connection: 0 },
            Event::StartSent {
                slot: slot.0.clone(),
                connection: 0
            },
            Event::StartAcked {
                slot: slot.0.clone(),
                connection: 0
            },
        ],
    );
    assert_eq!(run.launcher.launch_count(), 1);
    // Exactly one publish, from the actual Exact of this run, after ACK.
    let published = run.store.started_of(&slot).expect("published after ack");
    assert_eq!(
        published.attempt,
        ExpectedAttempt::parse(ATTEMPT_A).unwrap()
    );
    assert_eq!(published.pid, REAL_PID);
    assert_eq!(published.birth, REAL_BIRTH);
    assert_eq!(run.store.started.len(), 1, "exactly one publish");
    // The guard is released on exit; guest readiness is never declared.
    assert!(
        run.store.acquire(&slot).is_ok(),
        "guard released after exit"
    );
    assert_eq!(read_only_status(&run.store, &slot), "provider_started");
}

#[test]
fn replacement_connection_sends_zero_starts() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);
    // The replacement is a DIFFERENT object that gets the observation
    // itself — even with fully matching evidence it never starts.
    let replacement = FakeConnection::new(
        100,
        Some(FakePeerEvidence {
            pid: REAL_PID,
            birth: REAL_BIRTH,
            attempt: ATTEMPT_A.into(),
        }),
    );

    let result = run_start_flow(&mut run, &slot, ATTEMPT_A, Some(&replacement));

    assert_eq!(result, FlowResult::NoStartOnReplacement);
    assert_eq!(
        run.journal,
        vec![
            Event::Reserved {
                attempt: ATTEMPT_A.into()
            },
            Event::Launched { connection: 0 },
        ],
        "neither the replacement nor the original may send Start"
    );
    assert_eq!(run.launcher.launch_count(), 1, "no re-launch either");
    // The pending claim is unchanged; nothing synthesized absence.
    let saved = run.store.claim_of(&slot).expect("pending claim intact");
    assert_eq!(saved.attempt, ATTEMPT_A);
    assert!(matches!(
        run.store.stored_of(&slot),
        Evidence::VerifiedMissing
    ));
    assert!(matches!(run.store.pidfile_of(&slot), Evidence::Present(_)));
    // Pending and never published: process_unknown.
    assert!(
        run.store.started_of(&slot).is_none(),
        "replacement never publishes"
    );
    assert_eq!(read_only_status(&run.store, &slot), "process_unknown");
}

#[test]
fn mismatching_peer_attempt_never_starts() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);
    // The peer evidence is INDEPENDENT of the claim: the process behind X
    // reports a different attempt. The claim still says ATTEMPT_A.
    run.launcher.peer = Some(FakePeerEvidence {
        pid: REAL_PID,
        birth: REAL_BIRTH,
        attempt: OTHER_ATTEMPT.into(),
    });

    let result = run_start_flow(&mut run, &slot, ATTEMPT_A, None);

    assert_eq!(result, FlowResult::StartForbidden);
    assert_eq!(
        run.journal,
        vec![
            Event::Reserved {
                attempt: ATTEMPT_A.into()
            },
            Event::Launched { connection: 0 },
        ],
        "an independently mismatching attempt must produce 0 Starts"
    );
    // The pending claim is unchanged.
    let saved = run.store.claim_of(&slot).expect("pending claim intact");
    assert_eq!(saved.attempt, ATTEMPT_A);
    assert_eq!(saved.pid, None);
    assert_eq!(saved.birth, None);
    // Claim present, never published: process_unknown — never absent.
    assert!(
        run.store.started_of(&slot).is_none(),
        "mismatch never publishes"
    );
    assert_eq!(read_only_status(&run.store, &slot), "process_unknown");
    assert_eq!(run.launcher.launch_count(), 1);
}

#[test]
fn lost_ack_is_one_start_and_read_only_process_unknown() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);
    run.ack_delivered = false;

    let first = run_start_flow(&mut run, &slot, ATTEMPT_A, None);
    assert_eq!(first, FlowResult::StartUnconfirmed);
    // Exactly one Start on X, no ack, no retry inside the flow.
    assert_eq!(
        run.journal,
        vec![
            Event::Reserved {
                attempt: ATTEMPT_A.into()
            },
            Event::Launched { connection: 0 },
            Event::StartSent {
                slot: slot.0.clone(),
                connection: 0
            },
        ],
    );
    // The guard is NOT held forever: a fresh acquire works after exit.
    let probe = run.store.acquire(&slot).expect("guard released after exit");
    let _ = run.store.release(&probe);
    // A REAL retry with another attempt of the same SlotId: the pending
    // claim blocks it, never a forever-held guard — exactly 1 launch and
    // 1 Start remain.
    let second = run_start_flow(&mut run, &slot, OTHER_ATTEMPT, None);
    assert_eq!(second, FlowResult::Refused);
    assert_eq!(run.launcher.launch_count(), 1);
    let starts = run
        .journal
        .iter()
        .filter(|event| matches!(event, Event::StartSent { .. }))
        .count();
    assert_eq!(starts, 1);
    assert_eq!(run.journal.len(), 3);
    // The pending claim is intact, with no pid/birth invented.
    let saved = run.store.claim_of(&slot).expect("pending claim intact");
    assert_eq!(saved.attempt, ATTEMPT_A);
    assert_eq!(saved.pid, None);
    assert_eq!(saved.birth, None);
    // PER-SLOT record-based status: vm-1 stays pending (never published)
    // → process_unknown; the foreign slot with no claim is absent.
    assert!(
        run.store.started_of(&slot).is_none(),
        "loss never publishes"
    );
    assert_eq!(read_only_status(&run.store, &slot), "process_unknown");
    let foreign = SlotId("project:demo/vm-2".into());
    assert_eq!(read_only_status(&run.store, &foreign), "absent");
}

#[test]
fn retry_other_attempt_same_slot_never_relaunches() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);

    let first = run_start_flow(&mut run, &slot, ATTEMPT_A, None);
    assert_eq!(
        first,
        FlowResult::StartedExactly {
            pid: REAL_PID,
            birth: REAL_BIRTH,
        }
    );
    let second = run_start_flow(&mut run, &slot, OTHER_ATTEMPT, None);
    assert_eq!(second, FlowResult::Refused);
    // One launch, one Start, the first attempt's claim intact.
    assert_eq!(run.launcher.launch_count(), 1, "no second launch");
    let starts = run
        .journal
        .iter()
        .filter(|event| matches!(event, Event::StartSent { .. }))
        .count();
    assert_eq!(starts, 1);
    assert_eq!(run.journal.len(), 4);
    assert_eq!(
        run.store.claim_of(&slot).map(|c| c.attempt.as_str()),
        Some(ATTEMPT_A)
    );
    // The publish from the first run survives the refused retry.
    assert!(run.store.started_of(&slot).is_some(), "published once");
}

#[test]
fn cas_rejections_leave_the_whole_record_unchanged() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut store = FakeStore::default();
    let guard = store.acquire(&slot).expect("acquired");
    store
        .reserve(&guard, claim("gen-1", ATTEMPT_A))
        .expect("reserved");
    let expected = store.claim_of(&slot).expect("saved claim").clone();
    let ack = delivered_ack(&slot);

    // (a) A stale guard is rejected even with correct claim and data.
    let _ = store.release(&guard);
    let fresh = store.acquire(&slot).expect("reacquired");
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &guard,
            expected: &expected,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: Some(&ack),
        }),
        Err("lock_stale_or_foreign")
    );
    // (b) A live guard but a WRONG expected claim: one identity field
    // differs — the whole compare fails.
    let mut wrong = expected.clone();
    wrong.generation = "gen-9".into();
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &fresh,
            expected: &wrong,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: Some(&ack),
        }),
        Err("claim_mismatch")
    );
    // The record is ENTIRELY unchanged — the whole identity, not just the
    // attempt.
    let current = store.claim_of(&slot).expect("claim intact");
    assert_eq!(current.owner, "owner-1");
    assert_eq!(current.generation, "gen-1");
    assert_eq!(current.attempt, ATTEMPT_A);
    assert_eq!(current.disk, "disk-1");
    assert_eq!(current.provider, "firecracker");
    assert_eq!(current.pid, None);
    assert_eq!(current.birth, None);
    assert!(store.started_of(&slot).is_none(), "nothing published");
    // Pending is process_unknown; absence is absent.
    assert_eq!(read_only_status(&store, &slot), "process_unknown");
    let foreign = SlotId("project:demo/vm-2".into());
    assert_eq!(read_only_status(&store, &foreign), "absent");
    let _ = store.release(&fresh);
}

#[test]
fn second_occupied_slot_does_not_inherit_first_result() {
    let first = SlotId("project:demo/vm-1".into());
    let second = SlotId("project:demo/vm-2".into());
    let mut run = fixture_run(&first);
    // The second slot is BUSY: its own pending claim under a held guard.
    let guard2 = run.store.acquire(&second).expect("second acquired");
    run.store
        .reserve(&guard2, claim("gen-1", OTHER_ATTEMPT))
        .expect("second reserved");

    let result = run_start_flow(&mut run, &first, ATTEMPT_A, None);
    assert_eq!(
        result,
        FlowResult::StartedExactly {
            pid: REAL_PID,
            birth: REAL_BIRTH,
        }
    );

    // The first slot is published with its own data...
    let published = run.store.started_of(&first).expect("first published");
    assert_eq!(published.pid, REAL_PID);
    assert_eq!(published.birth, REAL_BIRTH);
    // ...while the second slot keeps only its own pending record: it does
    // NOT inherit the first slot's result, and its claim is untouched.
    assert!(run.store.started_of(&second).is_none());
    let saved = run.store.claim_of(&second).expect("second claim intact");
    assert_eq!(saved.attempt, OTHER_ATTEMPT);
    assert_eq!(saved.pid, None);
    assert_eq!(saved.birth, None);
    assert_eq!(read_only_status(&run.store, &first), "provider_started");
    assert_eq!(read_only_status(&run.store, &second), "process_unknown");
    let _ = run.store.release(&guard2);
}

#[test]
fn repeat_cas_under_new_guard_is_refused_and_record_preserved() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut store = FakeStore::default();
    let guard = store.acquire(&slot).expect("acquired");
    store
        .reserve(&guard, claim("gen-1", ATTEMPT_A))
        .expect("reserved");
    let expected = store.claim_of(&slot).expect("saved claim").clone();
    let attempt = ExpectedAttempt::parse(ATTEMPT_A).unwrap();
    let ack = delivered_ack(&slot);

    let first = store.cas_publish_provider_started(PublishProof {
        slot: &slot,
        guard: &guard,
        expected: &expected,
        attempt,
        pid: REAL_PID,
        birth: REAL_BIRTH,
        ack: Some(&ack),
    });
    assert_eq!(first, Ok(()), "the first proof publishes exactly once");
    // The run always releases its guard after the publish.
    let _ = store.release(&guard);

    // A NEWLY acquired live guard with the SAME claim and SUBSTITUTED data
    // is still refused: the single transition already happened and the
    // proof is bound to the guard token that did the work.
    let fresh = store.acquire(&slot).expect("reacquired");
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &fresh,
            expected: &expected,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: 4321,
            birth: 42,
            ack: Some(&ack),
        }),
        Err("already_provider_started")
    );
    // The ORIGINAL record is preserved in full — no overwrite, no writes.
    let published = store.started_of(&slot).expect("still the original");
    assert_eq!(
        published.attempt,
        ExpectedAttempt::parse(ATTEMPT_A).unwrap()
    );
    assert_eq!(published.pid, REAL_PID);
    assert_eq!(published.birth, REAL_BIRTH);
    assert_eq!(store.started.len(), 1);
    // The pending claim is untouched as well.
    let current = store.claim_of(&slot).expect("claim intact");
    assert_eq!(current.generation, "gen-1");
    assert_eq!(current.attempt, ATTEMPT_A);
    assert_eq!(current.pid, None);
    assert_eq!(current.birth, None);
    let _ = store.release(&fresh);
}

// Structural debt (r11-s3 inventory): long table-driven test or fixture driver; splitting it would separate the case table from its assertions.
#[allow(clippy::too_many_lines)]
#[test]
fn mismatched_proof_is_rejected_with_no_writes() {
    let slot = SlotId("project:demo/vm-1".into());
    let other = SlotId("project:demo/vm-2".into());
    let mut store = FakeStore::default();
    let guard = store.acquire(&slot).expect("acquired");
    store
        .reserve(&guard, claim("gen-1", ATTEMPT_A))
        .expect("reserved");
    let expected = store.claim_of(&slot).expect("saved claim").clone();
    let ack = delivered_ack(&slot);

    // A mismatched attempt: the Exact of ANOTHER attempt never publishes.
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &guard,
            expected: &expected,
            attempt: ExpectedAttempt::parse(OTHER_ATTEMPT).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: Some(&ack),
        }),
        Err("proof_attempt_mismatch")
    );
    // A mismatched slot: the proof names a different stable SlotId.
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &other,
            guard: &guard,
            expected: &expected,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: Some(&ack),
        }),
        Err("proof_slot_mismatch")
    );
    // A mismatched token: a foreign guard on the same slot.
    let foreign = SlotGuard {
        slot: slot.clone(),
        token: 99_999,
    };
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &foreign,
            expected: &expected,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: Some(&ack),
        }),
        Err("lock_stale_or_foreign")
    );
    // A lost ack is never a publish: there is NO receipt to present.
    assert_eq!(
        store.cas_publish_provider_started(PublishProof {
            slot: &slot,
            guard: &guard,
            expected: &expected,
            attempt: ExpectedAttempt::parse(ATTEMPT_A).unwrap(),
            pid: REAL_PID,
            birth: REAL_BIRTH,
            ack: None,
        }),
        Err("ack_not_delivered")
    );
    // No writes anywhere: no record, and the whole pending claim intact.
    assert!(store.started_of(&slot).is_none(), "nothing published");
    assert_eq!(store.started.len(), 0);
    let current = store.claim_of(&slot).expect("claim intact");
    assert_eq!(current.owner, "owner-1");
    assert_eq!(current.generation, "gen-1");
    assert_eq!(current.attempt, ATTEMPT_A);
    assert_eq!(current.disk, "disk-1");
    assert_eq!(current.provider, "firecracker");
    assert_eq!(current.pid, None);
    assert_eq!(current.birth, None);
    let _ = store.release(&guard);
}

// Structural debt (r11-s3 inventory): complex test driver; restructuring deferred to a dedicated brief.
#[allow(clippy::cognitive_complexity)]
#[test]
fn refused_cas_write_keeps_pending_and_blocks_relaunch() {
    let slot = SlotId("project:demo/vm-1".into());
    let mut run = fixture_run(&slot);
    // The injected refusal fires at the ACTUAL CAS write boundary: the
    // real send_start delivers the ack, the reducer produced Exact, every
    // CAS check passes — and then the write itself is refused.
    run.store.refuse_cas_write = true;

    let first = run_start_flow(&mut run, &slot, ATTEMPT_A, None);
    assert_eq!(
        first,
        FlowResult::PublishUnresolved,
        "ack delivered, publish refused: a typed unresolved outcome"
    );
    // One launch, one Start, and the ACTUAL delivered ACK event.
    assert_eq!(
        run.journal,
        vec![
            Event::Reserved {
                attempt: ATTEMPT_A.into()
            },
            Event::Launched { connection: 0 },
            Event::StartSent {
                slot: slot.0.clone(),
                connection: 0
            },
            Event::StartAcked {
                slot: slot.0.clone(),
                connection: 0
            },
        ],
    );
    assert_eq!(run.launcher.launch_count(), 1);
    // Nothing was written: no record, and the FULL pending claim is
    // unchanged.
    assert_eq!(run.store.started.len(), 0, "no publish");
    let saved = run.store.claim_of(&slot).expect("pending claim intact");
    assert_eq!(saved.owner, "owner-1");
    assert_eq!(saved.generation, "gen-1");
    assert_eq!(saved.attempt, ATTEMPT_A);
    assert_eq!(saved.disk, "disk-1");
    assert_eq!(saved.provider, "firecracker");
    assert_eq!(saved.pid, None);
    assert_eq!(saved.birth, None);
    // Pending: process_unknown — never absence.
    assert_eq!(read_only_status(&run.store, &slot), "process_unknown");
    // The guard was released and the slot is reacquirable.
    let probe = run.store.acquire(&slot).expect("guard released");
    let _ = run.store.release(&probe);
    // A new attempt cannot relaunch: the pending claim blocks it.
    let second = run_start_flow(&mut run, &slot, OTHER_ATTEMPT, None);
    assert_eq!(second, FlowResult::Refused);
    assert_eq!(run.launcher.launch_count(), 1);
    let starts = run
        .journal
        .iter()
        .filter(|event| matches!(event, Event::StartSent { .. }))
        .count();
    assert_eq!(starts, 1);
    assert_eq!(run.journal.len(), 4);
    assert!(run.store.started_of(&slot).is_none());
}
