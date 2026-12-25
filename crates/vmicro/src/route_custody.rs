//! Internal dormant route effect guard. No authority is minted here.
#![allow(
    clippy::redundant_pub_crate,
    reason = "Keep experimental binary internals private"
)]
use micro_rpc::route::{EndpointRole, RouteBinding, RoutePeerIdentity, RoutePrepare};

/// Input from the independently held application authority. This is only a
/// correlation pin; the owner must verify it against the actual anchored
/// checkpoint and both launch projections before committing pending.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AuthorityPin {
    pub checkpoint_sequence: u32,
    pub checkpoint_digest: [u8; 32],
    pub projections: ([u8; 32], [u8; 32]),
}

/// Exact validated role bindings and boot/request correlations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Intent {
    pub bindings: (RouteBinding, RouteBinding),
    pub peers: (RoutePeerIdentity, RoutePeerIdentity),
    pub requests: ([u8; 16], [u8; 16]),
    pub anchor: AuthorityPin,
}

impl Intent {
    fn validated(&self) -> bool {
        let (binding, other) = &self.bindings;
        let peers = &self.peers;
        let mut expected = binding.clone();
        expected.role = EndpointRole::Destination;
        expected.challenge = other.challenge;
        binding.role == EndpointRole::Source
            && *other == expected
            && binding.challenge != other.challenge
            && peers.0.scope_digest == binding.scope_digest
            && peers.1.scope_digest == binding.scope_digest
            && peers.0.endpoint == binding.source
            && peers.1.endpoint == binding.destination
            && peers.0.endpoint != peers.1.endpoint
            && peers.0.endpoint.attempt != peers.1.endpoint.attempt
            && peers.0.boot_nonce != peers.1.boot_nonce
            && self.requests.0 != self.requests.1
            && self.anchor.checkpoint_sequence > 0
            && self.anchor.checkpoint_digest != [0; 32]
            && self.anchor.projections.0 != [0; 32]
            && self.anchor.projections.1 != [0; 32]
            && RoutePrepare::new(binding.clone(), peers.0.boot_nonce, self.requests.0).is_ok()
            && RoutePrepare::new(other.clone(), peers.1.boot_nonce, self.requests.1).is_ok()
    }
}

/// Future host owner must implement this against durable, protected custody.
/// No default implementation and no existing dispatch implements it.
pub(super) trait RouteCustody {
    /// Verify exact existing reservation/epoch and commit an effect-pending
    /// marker before returning Ok. It survives restart, cancellation or panic;
    /// both peer lifecycles must remain fenced until exact dual drain proof.
    fn mark_effect_pending(&mut self, intent: &Intent) -> Result<(), String>;

    /// Close exact route data admission in memory, then commit quarantine.
    /// An error or panic preserves effect-pending authority; do not substitute
    /// successful cleanup, a release, a peer stop or a second by-name dial.
    fn quarantine(&mut self, intent: &Intent) -> Result<(), String>;
}

pub(super) fn guarded_cycle<P: RouteCustody, T>(
    owner: &mut P,
    intent: &Intent,
    dispatch: impl FnOnce(&mut P) -> Result<T, String>,
) -> Result<T, String> {
    if !intent.validated() {
        return Err("HOLD: route custody does not match held peers and exact pair".into());
    }
    owner
        .mark_effect_pending(intent)
        .map_err(|_| "HOLD: durable effect custody unresolved".to_owned())?;
    // No unwinding handler can manufacture a terminal receipt. An interrupted
    // callback still has the durable marker installed above; no release API.
    match dispatch(owner) {
        Ok(value) => Ok(value),
        Err(original) => {
            owner
                .quarantine(intent)
                .map_err(|_| "HOLD: route effect and quarantine unresolved".to_owned())?;
            Err(original)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use micro_rpc::route::EndpointKey;

    fn inputs() -> Intent {
        let source = EndpointKey {
            machine_digest: [1; 32],
            generation: [2; 16],
            attempt: [3; 16],
        };
        let destination = EndpointKey {
            machine_digest: [4; 32],
            generation: [5; 16],
            attempt: [6; 16],
        };
        let scope = [7; 32];
        let peers = (
            RoutePeerIdentity {
                scope_digest: scope,
                endpoint: source.clone(),
                boot_nonce: [8; 16],
            },
            RoutePeerIdentity {
                scope_digest: scope,
                endpoint: destination.clone(),
                boot_nonce: [9; 16],
            },
        );
        let binding = RouteBinding {
            installation: [10; 16],
            incarnation: [11; 16],
            epoch: [12; 32],
            scope_digest: scope,
            stream: [13; 16],
            source,
            destination,
            port: 1026,
            role: EndpointRole::Source,
            challenge: [14; 32],
        };
        let mut destination = binding.clone();
        destination.role = EndpointRole::Destination;
        destination.challenge = [15; 32];
        Intent {
            bindings: (binding, destination),
            peers,
            requests: ([16; 16], [17; 16]),
            anchor: AuthorityPin {
                checkpoint_sequence: 1,
                checkpoint_digest: [18; 32],
                projections: ([19; 32], [20; 32]),
            },
        }
    }

    #[derive(Default, PartialEq)]
    enum Fault {
        #[default]
        None,
        Mark,
        Fence,
    }
    #[derive(Default)]
    struct Owner {
        pending: bool,
        fenced: bool,
        fault: Fault,
        recorded: Option<Intent>,
    }
    impl RouteCustody for Owner {
        fn mark_effect_pending(&mut self, intent: &Intent) -> Result<(), String> {
            self.pending = true;
            self.recorded = Some(intent.clone());
            if self.fault == Fault::Mark {
                return Err("commit uncertain".into());
            }
            Ok(())
        }
        fn quarantine(&mut self, intent: &Intent) -> Result<(), String> {
            assert_eq!(self.recorded.as_ref(), Some(intent));
            self.fenced = true;
            if self.fault == Fault::Fence {
                return Err("commit uncertain".into());
            }
            Ok(())
        }
    }
    #[test]
    fn every_failed_stage_is_fenced_without_success_or_release() {
        let intent = inputs();
        for stage in ["activation", "relay", "close-data", "drain"] {
            let mut owner = Owner::default();
            let result: Result<(), _> = guarded_cycle(&mut owner, &intent, |o| {
                assert!(o.pending);
                Err(format!("HOLD: {stage}"))
            });
            assert_eq!(result, Err(format!("HOLD: {stage}")));
            assert!(owner.pending && owner.fenced);
        }
    }
    #[test]
    fn marker_or_quarantine_errors_never_report_success() {
        let intent = inputs();
        let mut owner = Owner {
            fault: Fault::Mark,
            ..Owner::default()
        };
        assert!(
            guarded_cycle(&mut owner, &intent, |_| -> Result<(), String> {
                std::panic::resume_unwind(Box::new("must not dispatch"))
            })
            .is_err()
        );
        let mut owner = Owner {
            fault: Fault::Fence,
            ..Owner::default()
        };
        let result: Result<(), _> =
            guarded_cycle(&mut owner, &intent, |_| Err("HOLD: relay".into()));
        assert_eq!(
            result,
            Err("HOLD: route effect and quarantine unresolved".into())
        );
        assert!(owner.pending && owner.fenced);
    }
    #[test]
    fn mismatched_peer_attempt_never_touches_custody() {
        let mut intent = inputs();
        intent.peers.1.endpoint.attempt = [21; 16];
        let mut owner = Owner::default();
        assert!(
            guarded_cycle(&mut owner, &intent, |_| -> Result<(), String> {
                std::panic::resume_unwind(Box::new("must not dispatch"))
            })
            .is_err()
        );
        assert!(!owner.pending && !owner.fenced);
    }
    #[test]
    fn panic_leaves_pending_marker_and_success_does_not_release_it() {
        let intent = inputs();
        let mut owner = Owner::default();
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), String> = guarded_cycle(&mut owner, &intent, |_| {
                std::panic::resume_unwind(Box::new("synthetic interruption"))
            });
        }));
        assert!(interrupted.is_err() && owner.pending);
        let mut owner = Owner::default();
        assert_eq!(guarded_cycle(&mut owner, &intent, |_| Ok(7)), Ok(7));
        assert!(owner.pending && !owner.fenced);
    }
    #[test]
    fn wrong_role_pair_boot_requests_and_anchor_refuse_before_marker() {
        for change in 0..7 {
            let mut intent = inputs();
            match change {
                0 => intent.bindings.1.challenge = intent.bindings.0.challenge,
                1 => intent.bindings.1.epoch = [99; 32],
                2 => intent.requests.1 = intent.requests.0,
                3 => intent.peers.1.boot_nonce = intent.peers.0.boot_nonce,
                4 => intent.anchor.checkpoint_sequence = 0,
                5 => intent.anchor.projections.0 = [0; 32],
                _ => intent.requests.1 = [0; 16],
            }
            let mut owner = Owner::default();
            assert!(
                guarded_cycle(&mut owner, &intent, |_| -> Result<(), String> {
                    std::panic::resume_unwind(Box::new("must not dispatch"))
                })
                .is_err()
            );
            assert!(!owner.pending);
        }
    }
}
