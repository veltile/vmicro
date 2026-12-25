use super::{
    EndpointRole, RouteBinding, RouteClient, RoutePrepare, RouteRead, control::prepare_peer,
};
use crate::ByteStream;
use anyhow::{Result, ensure};
use std::time::Instant;

/// Host-owned directional session. A response is part of the existing
/// admitted TCP flow and does not authorize an independent reverse flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    /// Forward data from source to registered destination.
    Request,
    /// Return data on that same flow.
    Response,
}

/// Result of one synchronously bounded relay step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayStep {
    /// A chunk was acknowledged on the opposite held endpoint.
    Forwarded(usize),
    /// There is currently no available data.
    Empty,
    /// The read side reported EOF; no implicit close or route reuse.
    End,
}

/// Application-owned admission barrier.
///
/// An implementation must acquire
/// the current exact route/session admission, hold an effect guard for the
/// entire callback and release it on return. Revocation closes admission
/// and waits for an already admitted bounded effect before drain.
/// Merely comparing IDs or consulting a cached policy is insufficient.
pub trait RouteFence {
    /// Execute one effect only while current session admission is held.
    ///
    /// # Errors
    ///
    /// Return error without invoking the callback if revoked, stale or
    /// unknown. Do not replay the callback after any attempted effect.
    fn admitted<T>(
        &mut self,
        binding: &RouteBinding,
        effect: impl FnOnce() -> Result<T>,
    ) -> Result<T>;
}

/// Two retained, independently authenticated endpoint streams of a single
/// host-authorized route. No arbitrary network destinations or dialers.
#[derive(Debug)]
pub struct RoutePair<S, D> {
    source: Option<RouteClient<S>>,
    destination: Option<RouteClient<D>>,
    binding: RouteBinding,
}

impl<S: ByteStream, D: ByteStream> RoutePair<S, D> {
    /// Open two already held, independently authenticated peer streams
    /// under current admission. The full tuple is validated before any
    /// OPEN frame; each endpoint has a separate role and challenge.
    ///
    /// # Errors
    ///
    /// A failed admission or uncertain open drops both streams; the
    /// caller retains endpoint custody until independent teardown.
    pub fn open(
        source: (S, RouteBinding),
        destination: (D, RouteBinding),
        deadline: Instant,
        fence: &mut impl RouteFence,
    ) -> Result<Self> {
        let (source_stream, binding) = source;
        let (destination_stream, other) = destination;
        validate_pair(&binding, &other)?;
        let source = fence.admitted(&binding, || {
            RouteClient::open(source_stream, binding.clone(), deadline)
        })?;
        let destination = fence.admitted(&binding, || {
            RouteClient::open(destination_stream, other, deadline)
        })?;
        Ok(Self {
            source: Some(source),
            destination: Some(destination),
            binding,
        })
    }

    /// Provision both independently held attempts before opening either
    /// data endpoint. Each peer receives its exact boot-bound proposal.
    /// Admission is checked separately for both provisions and both opens.
    ///
    /// # Errors
    ///
    /// Any mismatch or ambiguous provision/open fails closed. Do not
    /// retry either proposal; retain both endpoint custody and quota.
    pub fn open_provisioned(
        source: (S, RoutePrepare),
        destination: (D, RoutePrepare),
        deadline: Instant,
        fence: &mut impl RouteFence,
    ) -> Result<Self> {
        let (source_stream, source_proposal) = source;
        let (dest_stream, dest_proposal) = destination;
        let source_binding = source_proposal.binding();
        let dest_binding = dest_proposal.binding();
        validate_pair(source_binding, dest_binding)?;
        ensure!(
            source_proposal.boot_nonce() != dest_proposal.boot_nonce()
                && source_proposal.request_id() != dest_proposal.request_id()
                && source_binding.source.attempt != source_binding.destination.attempt,
            "route pair requires independent attempt correlations"
        );
        let source_stream = fence.admitted(source_binding, || {
            prepare_peer(source_stream, &source_proposal, deadline)
        })?;
        let dest_stream = fence.admitted(source_binding, || {
            prepare_peer(dest_stream, &dest_proposal, deadline)
        })?;
        Self::open(
            (source_stream, source_binding.clone()),
            (dest_stream, dest_binding.clone()),
            deadline,
            fence,
        )
    }

    /// Read at most one bounded chunk, then admit any write separately.
    /// Revocation between the read and write discards the chunk instead
    /// of delivering it; uncertainty fences both streams. The policy
    /// owner must retain quota until independent drain proof.
    ///
    /// # Errors
    ///
    /// Failed admission, missing endpoint, I/O or invalid reply.
    pub fn relay_once(&mut self, flow: Flow, fence: &mut impl RouteFence) -> Result<RelayStep> {
        let result = self.relay_inner(flow, fence);
        if result.is_err() {
            self.source.take();
            self.destination.take();
        }
        result
    }

    fn relay_inner(&mut self, flow: Flow, fence: &mut impl RouteFence) -> Result<RelayStep> {
        let source = self
            .source
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("route fenced"))?;
        let destination = self
            .destination
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("route fenced"))?;
        let bytes = fence.admitted(&self.binding, || match flow {
            Flow::Request => source.pull(),
            Flow::Response => destination.pull(),
        })?;
        match bytes {
            RouteRead::Data(bytes) => {
                fence.admitted(&self.binding, || match flow {
                    Flow::Request => destination.push(&bytes),
                    Flow::Response => source.push(&bytes),
                })?;
                Ok(RelayStep::Forwarded(bytes.len()))
            }
            RouteRead::Empty => Ok(RelayStep::Empty),
            RouteRead::End => Ok(RelayStep::End),
        }
    }

    /// Close both exact retained endpoints, never another route. Both
    /// terminal acknowledgements are required for a successful drain.
    /// Caller must already have closed new data admission and acquired
    /// the exclusive route drain guard.
    ///
    /// # Errors
    ///
    /// Missing endpoint or any unresolved acknowledgement holds custody.
    pub fn drain(mut self) -> Result<()> {
        let source = self
            .source
            .take()
            .ok_or_else(|| anyhow::anyhow!("source drain unknown"))?
            .close();
        let destination = self
            .destination
            .take()
            .ok_or_else(|| anyhow::anyhow!("destination drain unknown"))?
            .close();
        source?;
        destination
    }
}

pub(super) fn validate_pair(binding: &RouteBinding, other: &RouteBinding) -> Result<()> {
    binding.validate()?;
    other.validate()?;
    let mut expected = binding.clone();
    expected.role = EndpointRole::Destination;
    expected.challenge = other.challenge;
    ensure!(
        binding.role == EndpointRole::Source
            && other == &expected
            && binding.challenge != other.challenge,
        "route pair has no matching independently bound endpoints"
    );
    Ok(())
}
