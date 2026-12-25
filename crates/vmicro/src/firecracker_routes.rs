//! Internal Linux adapter for an independently admitted host policy.
//! No CLI command, capability advertisement or production route is
//! registered until durable route custody and real two-VM proof exist.
#![allow(
    dead_code,
    reason = "Private route adapter pending provider qualification"
)]
#![allow(
    clippy::redundant_pub_crate,
    reason = "Private binary route API must not be public"
)]

use crate::ResolvedPaths;
use crate::firecracker::VsockStream;
use crate::firecracker_guest::{HeldRoutePeer, RouteTarget, with_two_committed_attempts};
use crate::route_custody::{AuthorityPin, Intent, RouteCustody, guarded_cycle};
use micro_rpc::route::{
    CommittedRoutePeer, EndpointKey, Flow, OwnedRoutePair, RelayStep, RouteBinding,
    RouteDrainFence, RouteFence, RoutePeerIdentity, RouteResult, decode_boot_id,
};
use std::io;
use std::time::{Duration, Instant};

#[allow(
    clippy::redundant_pub_crate,
    reason = "Internal sealed custody-to-transport seam"
)]
pub(crate) mod host_channel;
mod launch;
mod projection;

const CONTROL_LIFETIME: Duration = Duration::from_secs(8);
const MAX_STEPS: usize = 16;

fn hex32(value: &str) -> RouteResult<[u8; 32]> {
    if value.len() != 64 {
        return Err(io::Error::other("invalid canonical owner digest").into());
    }
    let mut out = [0; 32];
    let (pairs, rest) = value.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(io::Error::other("invalid owner digest").into());
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(io::Error::other("noncanonical route digest")),
    };
    for (target, pair) in out.iter_mut().zip(pairs) {
        *target = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    if out == [0; 32] {
        return Err(io::Error::other("null owner digest").into());
    }
    Ok(out)
}

fn machine_digest(scope_digest: [u8; 32], name: &str) -> RouteResult<[u8; 32]> {
    crate::validate_name(name).map_err(io::Error::other)?;
    let mut identity = b"veltile-route-machine-v1\0".to_vec();
    identity.extend_from_slice(&scope_digest);
    identity.extend_from_slice(&u32::try_from(name.len())?.to_be_bytes());
    identity.extend_from_slice(name.as_bytes());
    hex32(&crate::sha256_hex(&identity))
}

fn route_identity(target: RouteTarget<'_>, boot_nonce: [u8; 16]) -> RouteResult<RoutePeerIdentity> {
    // Exact engine instance name, not the manifest's human display name.
    crate::validate_name(target.name).map_err(io::Error::other)?;
    let scope_digest = hex32(
        target
            .owner
            .strip_prefix('p')
            .ok_or_else(|| io::Error::other("invalid route project owner"))?,
    )?;
    if boot_nonce == [0; 16] {
        return Err(io::Error::other("null boot discriminator").into());
    }
    Ok(RoutePeerIdentity {
        scope_digest,
        endpoint: EndpointKey {
            machine_digest: machine_digest(scope_digest, target.name)?,
            generation: decode_boot_id(target.generation)?,
            attempt: decode_boot_id(target.attempt)?,
        },
        boot_nonce,
    })
}

impl CommittedRoutePeer for HeldRoutePeer<'_> {
    type Stream = VsockStream;

    fn identity(&self) -> RouteResult<RoutePeerIdentity> {
        HeldRoutePeer::verify(self).map_err(io::Error::other)?;
        route_identity(self.target(), self.boot_discriminator())
    }

    fn verify(&self) -> RouteResult<()> {
        HeldRoutePeer::verify(self).map_err(io::Error::other)?;
        Ok(())
    }

    fn dial(&self, deadline: Instant) -> RouteResult<Self::Stream> {
        Ok(HeldRoutePeer::dial(self, deadline)?)
    }
}

/// Application authority owns manifest validation and custody outside
/// this bounded adapter. Close data admission before exclusive drain.
/// Neither `close_data` nor the `RouteDrainFence` callback may release durable
/// custody here: the outer held-attempt check runs after this callback.
pub(super) trait HostRoutePolicy: RouteFence + RouteDrainFence + RouteCustody {
    /// Close data admission for exactly this session before exclusive drain.
    fn close_data(&mut self, binding: &RouteBinding) -> RouteResult<()>;
}

/// A bounded, internal route cycle. Each peer lock remains held until
/// the exclusive two-peer drain completes. Not a public data-plane loop.
///
/// The caller must hold durable route admission/uncertainty custody;
/// this helper cannot release reservations or infer a terminal receipt.
pub(super) struct RouteCycle<'a> {
    pub targets: (RouteTarget<'a>, RouteTarget<'a>),
    pub bindings: (RouteBinding, RouteBinding),
    pub request_ids: ([u8; 16], [u8; 16]),
    pub authority: AuthorityPin,
    pub steps: &'a [Flow],
    pub deadline: Instant,
}

fn exact_route_evidence(
    source: &HeldRoutePeer<'_>,
    destination: &HeldRoutePeer<'_>,
    authority: &AuthorityPin,
) -> Result<(RoutePeerIdentity, RoutePeerIdentity), String> {
    let identities = (
        source
            .identity()
            .map_err(|_| "HOLD: source identity unresolved")?,
        destination
            .identity()
            .map_err(|_| "HOLD: destination identity unresolved")?,
    );
    // Caller-supplied projection digests alone are not launch evidence.
    // Existing immutable launch intent schema has no route boot pin.
    // Keep the adapter closed until a producer commits one.
    let source_pin = source.committed_route_projection()?;
    let destination_pin = destination.committed_route_projection()?;
    if (source_pin, destination_pin) != authority.projections {
        return Err("HOLD: held route boot projections differ from authority".into());
    }
    Ok(identities)
}

pub(super) fn run_bounded_route<P: HostRoutePolicy>(
    paths: &ResolvedPaths,
    cycle: RouteCycle<'_>,
    policy: &mut P,
) -> Result<Vec<RelayStep>, String> {
    let RouteCycle {
        targets,
        bindings,
        request_ids,
        authority,
        steps,
        deadline,
    } = cycle;
    if steps.len() > MAX_STEPS || deadline <= Instant::now() {
        return Err("HOLD: route control exceeds bounded operation".into());
    }
    let deadline = deadline.min(Instant::now() + CONTROL_LIFETIME);
    with_two_committed_attempts(paths, targets.0, targets.1, |source, destination| {
        let binding = bindings.0.clone();
        let identities = exact_route_evidence(source, destination, &authority)?;
        let intent = Intent {
            bindings: bindings.clone(),
            peers: identities,
            requests: request_ids,
            anchor: authority,
        };
        guarded_cycle(policy, &intent, |policy| {
            let mut pair = OwnedRoutePair::open(
                (source, destination),
                bindings,
                request_ids,
                deadline,
                policy,
            )
            .map_err(|error| format!("HOLD: route activation unresolved: {error}"))?;
            let mut outcomes = Vec::with_capacity(steps.len());
            for flow in steps {
                outcomes.push(
                    pair.relay_once(*flow, policy)
                        .map_err(|error| format!("HOLD: route effect unresolved: {error}"))?,
                );
            }
            policy
                .close_data(&binding)
                .map_err(|error| format!("HOLD: route data admission unresolved: {error}"))?;
            pair.drain(policy)
                .map_err(|error| format!("HOLD: route drain unresolved: {error}"))?;
            source
                .verify()
                .map_err(|_| "HOLD: source postcallback reverify unresolved")?;
            destination
                .verify()
                .map_err(|_| "HOLD: destination postcallback reverify unresolved")?;
            Ok(outcomes)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_wire_run_identity_is_canonical_and_attempt_scoped() -> RouteResult<()> {
        let owner = format!("p{}", "12".repeat(32));
        let generation = "34".repeat(16);
        let attempt = "56".repeat(16);
        let target = RouteTarget {
            name: "route-vm",
            owner: &owner,
            generation: &generation,
            attempt: &attempt,
        };
        let identity = route_identity(target, [1; 16])?;
        assert_eq!(identity.scope_digest, [0x12; 32]);
        assert_eq!(identity.endpoint.generation, [0x34; 16]);
        assert_eq!(identity.endpoint.attempt, [0x56; 16]);
        assert_eq!(
            identity.endpoint.machine_digest,
            hex32("d32345877b8d4757b2bbde1b7bbf8a0951111b56e13840de588077df635c99e2")?
        );
        let other = route_identity(
            RouteTarget {
                name: "other-vm",
                ..target
            },
            [1; 16],
        )?;
        assert_ne!(
            identity.endpoint.machine_digest,
            other.endpoint.machine_digest
        );
        assert!(
            route_identity(
                RouteTarget {
                    owner: "bad",
                    ..target
                },
                [1; 16]
            )
            .is_err()
        );
        assert!(route_identity(target, [0; 16]).is_err());
        Ok(())
    }
}
