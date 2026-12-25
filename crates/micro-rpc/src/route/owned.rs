use super::{
    EndpointKey, EndpointRole, Flow, RelayStep, RouteBinding, RouteFence, RoutePair, RoutePrepare,
};
use crate::ByteStream;
use anyhow::{Result, ensure};
use std::time::Instant;

/// Exact current launch identity from a trusted held provider adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePeerIdentity {
    /// Scope derived from the canonical project owner.
    pub scope_digest: [u8; 32],
    /// Machine and immutable launch attempt.
    pub endpoint: EndpointKey,
    /// Actual boot discriminator from committed attempt, not a secret.
    pub boot_nonce: [u8; 16],
}

/// Provider-side held current attempt, never a raw address or cached PID.
///
/// Implement only on an adapter that retains the exact committed
/// lifecycle authority and independently proves the provider endpoint.
/// A dial must return the same authenticated peer, not a by-name retry.
pub trait CommittedRoutePeer {
    /// Concrete, retained authenticated stream type.
    type Stream: ByteStream;

    /// Read the independently held launch identity.
    ///
    /// # Errors
    ///
    /// Missing or unverified ownership and attempt.
    fn identity(&self) -> Result<RoutePeerIdentity>;

    /// Re-observe exact live provider and committed attempt at effect time.
    ///
    /// # Errors
    ///
    /// Any unknown, replaced, stopped or retiring attempt.
    fn verify(&self) -> Result<()>;

    /// Open only the existing authenticated provider guest-control endpoint.
    ///
    /// # Errors
    ///
    /// Missing or untrusted peer or expired deadline.
    fn dial(&self, deadline: Instant) -> Result<Self::Stream>;
}

/// Exclusive host-policy drain admission after new data admission closes.
pub trait RouteDrainFence {
    /// Hold exclusive drain authority for this exact route and execute
    /// the callback once, not a different or stale stream.
    ///
    /// # Errors
    ///
    /// Unknown/revoked drain authority or uncertain effect.
    fn drain<T>(&mut self, binding: &RouteBinding, effect: impl FnOnce() -> Result<T>)
    -> Result<T>;
}

/// Route session borrows both independently held launch authorities.
///
/// The session cannot outlive the provider/lifecycle custody objects.
/// Policy must separately authorize every effect and exclusive drain.
/// This adapter does not implement a public route or grant policy.
pub struct OwnedRoutePair<'a, P: CommittedRoutePeer, Q: CommittedRoutePeer> {
    source: &'a P,
    destination: &'a Q,
    source_identity: RoutePeerIdentity,
    dest_identity: RoutePeerIdentity,
    binding: RouteBinding,
    pair: RoutePair<P::Stream, Q::Stream>,
}

impl<P: CommittedRoutePeer, Q: CommittedRoutePeer> std::fmt::Debug for OwnedRoutePair<'_, P, Q> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedRoutePair").finish_non_exhaustive()
    }
}

struct VerifiedFence<'a, P: CommittedRoutePeer, Q: CommittedRoutePeer, F> {
    source: &'a P,
    destination: &'a Q,
    source_identity: &'a RoutePeerIdentity,
    dest_identity: &'a RoutePeerIdentity,
    expected: &'a RouteBinding,
    fence: &'a mut F,
}

fn checked<P: CommittedRoutePeer>(peer: &P, expected: &RoutePeerIdentity) -> Result<()> {
    peer.verify()?;
    ensure!(
        peer.identity()? == *expected,
        "committed route attempt changed"
    );
    Ok(())
}

impl<P: CommittedRoutePeer, Q: CommittedRoutePeer, F: RouteFence> RouteFence
    for VerifiedFence<'_, P, Q, F>
{
    fn admitted<T>(
        &mut self,
        binding: &RouteBinding,
        effect: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        ensure!(binding == self.expected, "effect differs from owned route");
        self.fence.admitted(binding, || {
            checked(self.source, self.source_identity)?;
            checked(self.destination, self.dest_identity)?;
            let result = effect()?;
            checked(self.source, self.source_identity)?;
            checked(self.destination, self.dest_identity)?;
            Ok(result)
        })
    }
}

impl<'a, P: CommittedRoutePeer, Q: CommittedRoutePeer> OwnedRoutePair<'a, P, Q> {
    /// On two held committed peers, provision and open only the exact
    /// independently approved tuple. Policy admission is separate from
    /// provider ownership; request IDs must be freshly host-generated.
    ///
    /// # Errors
    ///
    /// Foreign scope/run, unknown current provider, wrong role or stale
    /// policy, malformed or uncertain provision/open. Keep custody held
    /// if any proposal may have been dispatched.
    pub fn open(
        peers: (&'a P, &'a Q),
        bindings: (RouteBinding, RouteBinding),
        request_ids: ([u8; 16], [u8; 16]),
        deadline: Instant,
        fence: &mut impl RouteFence,
    ) -> Result<Self> {
        let (source, destination) = peers;
        let (binding, other) = bindings;
        let source_identity = source.identity()?;
        let dest_identity = destination.identity()?;
        super::pair::validate_pair(&binding, &other)?;
        ensure!(
            binding.role == EndpointRole::Source
                && source_identity.scope_digest == binding.scope_digest
                && dest_identity.scope_digest == binding.scope_digest
                && source_identity.endpoint == binding.source
                && dest_identity.endpoint == binding.destination
                && source_identity.endpoint != dest_identity.endpoint,
            "route differs from held committed endpoint identities"
        );
        let source_proposal =
            RoutePrepare::new(binding.clone(), source_identity.boot_nonce, request_ids.0)?;
        let dest_proposal = RoutePrepare::new(other, dest_identity.boot_nonce, request_ids.1)?;
        ensure!(
            request_ids.0 != request_ids.1
                && source_identity.boot_nonce != dest_identity.boot_nonce
                && binding.source.attempt != binding.destination.attempt,
            "route lacks independent boot correlations"
        );
        let mut verified = VerifiedFence {
            source,
            destination,
            source_identity: &source_identity,
            dest_identity: &dest_identity,
            expected: &binding,
            fence,
        };
        let source_stream = verified.admitted(&binding, || source.dial(deadline))?;
        let dest_stream = verified.admitted(&binding, || destination.dial(deadline))?;
        let pair = RoutePair::open_provisioned(
            (source_stream, source_proposal),
            (dest_stream, dest_proposal),
            deadline,
            &mut verified,
        )?;
        Ok(Self {
            source,
            destination,
            source_identity,
            dest_identity,
            binding,
            pair,
        })
    }

    /// Relay one bounded chunk through the current exact provider and policy fences.
    ///
    /// # Errors
    ///
    /// Unknown current attempt, revoked policy, or uncertain I/O.
    pub fn relay_once(&mut self, flow: Flow, fence: &mut impl RouteFence) -> Result<RelayStep> {
        let mut verified = VerifiedFence {
            source: self.source,
            destination: self.destination,
            source_identity: &self.source_identity,
            dest_identity: &self.dest_identity,
            expected: &self.binding,
            fence,
        };
        self.pair.relay_once(flow, &mut verified)
    }

    /// Drain both exact peers under exclusive policy authority.
    ///
    /// # Errors
    ///
    /// Any missing terminal acknowledgement, stale provider or unknown
    /// exclusive drain authority remains held, not released quota.
    pub fn drain(self, fence: &mut impl RouteDrainFence) -> Result<()> {
        fence.drain(&self.binding, || {
            checked(self.source, &self.source_identity)?;
            checked(self.destination, &self.dest_identity)?;
            self.pair.drain()?;
            checked(self.source, &self.source_identity)?;
            checked(self.destination, &self.dest_identity)
        })
    }
}
