use super::{EndpointRole, RouteBinding};
use crate::{ByteStream, framing};
use anyhow::{Result, ensure};
use std::time::Instant;

/// Separate route provisioning on an independently authenticated host
/// control connection; no reserved v2 PING/STREAM bit is consumed.
const PREPARE: u8 = b't';
const PREPARED: u8 = b'T';
const VERSION: u8 = 1;
const BINDING_SIZE: usize = 278;
const PREPARE_SIZE: usize = 2 + 16 + 16 + 16 + BINDING_SIZE;

/// Exact host-approved route proposal with boot-attempt correlation.
///
/// Correlation is not authorization. A guest supervisor must verify the
/// independent boot profile and directional service registry, and the
/// provider adapter must bind the same held stream to the exact launch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePrepare {
    binding: RouteBinding,
    boot_nonce: [u8; 16],
    request_id: [u8; 16],
}

impl RoutePrepare {
    /// Construct a proposal from an already authorized binding, verified
    /// boot discriminator and fresh host request identifier.
    ///
    /// # Errors
    ///
    /// Malformed binding or null boot/request correlation.
    pub fn new(binding: RouteBinding, boot_nonce: [u8; 16], request_id: [u8; 16]) -> Result<Self> {
        binding.validate()?;
        ensure!(
            boot_nonce != [0; 16] && request_id != [0; 16],
            "invalid route preparation identity"
        );
        Ok(Self {
            binding,
            boot_nonce,
            request_id,
        })
    }

    /// Exact directional binding (must still be independently authorized).
    #[must_use]
    pub const fn binding(&self) -> &RouteBinding {
        &self.binding
    }

    /// Local boot discriminator, not a secret or authentication proof.
    #[must_use]
    pub const fn boot_nonce(&self) -> [u8; 16] {
        self.boot_nonce
    }

    /// Fresh request correlation.
    #[must_use]
    pub const fn request_id(&self) -> [u8; 16] {
        self.request_id
    }

    const fn attempt(&self) -> [u8; 16] {
        match self.binding.role {
            EndpointRole::Source => self.binding.source.attempt,
            EndpointRole::Destination => self.binding.destination.attempt,
        }
    }

    fn bytes(&self, reply: bool) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(PREPARE_SIZE);
        bytes.extend_from_slice(&[if reply { PREPARED } else { PREPARE }, VERSION]);
        bytes.extend_from_slice(&self.attempt());
        bytes.extend_from_slice(&self.boot_nonce);
        bytes.extend_from_slice(&self.request_id);
        bytes.extend_from_slice(&self.binding.negotiation(false)?);
        ensure!(
            bytes.len() == PREPARE_SIZE,
            "route preparation shape changed"
        );
        Ok(bytes)
    }

    /// Decode a pre-consumed request frame for a trusted guest dispatcher.
    /// Decoding does not confer authority.
    ///
    /// # Errors
    ///
    /// Unknown opcode/version, malformed binding, stale local-attempt
    /// field, truncation, excess data or noncanonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == PREPARE_SIZE && bytes[..2] == [PREPARE, VERSION],
            "invalid route preparation frame"
        );
        let binding = RouteBinding::decode_negotiation(&bytes[50..])?;
        let proposal = Self::new(
            binding,
            bytes[18..34].try_into()?,
            bytes[34..50].try_into()?,
        )?;
        ensure!(
            proposal.bytes(false)? == bytes,
            "route preparation correlation mismatch"
        );
        Ok(proposal)
    }
}

/// Read a single bounded proposal on an already held control connection.
///
/// # Errors
///
/// Wrong framing or proposal encoding, deadline or transport failure.
pub fn read_prepare(stream: &mut impl ByteStream, deadline: Instant) -> Result<RoutePrepare> {
    RoutePrepare::decode(&framing::read_frame_bounded(
        stream,
        deadline,
        PREPARE_SIZE,
    )?)
}

/// Acknowledge only an independently admitted and now-retained proposal.
/// Callers must not send this reply before registering exact guest custody.
///
/// # Errors
///
/// Failed response or deadline. Do not retry or infer remote acceptance.
pub fn write_prepared(
    stream: &mut impl ByteStream,
    proposal: &RoutePrepare,
    deadline: Instant,
) -> Result<()> {
    framing::write_frame(stream, &proposal.bytes(true)?, deadline)
}

pub(super) fn prepare_peer<S: ByteStream>(
    mut stream: S,
    proposal: &RoutePrepare,
    deadline: Instant,
) -> Result<S> {
    let deadline = super::step(deadline)?;
    framing::write_frame(&mut stream, &proposal.bytes(false)?, deadline)?;
    let expected = proposal.bytes(true)?;
    let actual = framing::read_frame_bounded(&mut stream, deadline, expected.len())?;
    ensure!(
        actual == expected,
        "route preparation not acknowledged for exact binding"
    );
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::EndpointKey;

    fn binding() -> RouteBinding {
        RouteBinding {
            installation: [1; 16],
            incarnation: [2; 16],
            epoch: [3; 32],
            scope_digest: [4; 32],
            stream: [5; 16],
            source: EndpointKey {
                machine_digest: [6; 32],
                generation: [7; 16],
                attempt: [8; 16],
            },
            destination: EndpointKey {
                machine_digest: [9; 32],
                generation: [10; 16],
                attempt: [11; 16],
            },
            port: 8080,
            role: EndpointRole::Source,
            challenge: [12; 32],
        }
    }

    #[test]
    fn proposal_requires_canonical_complete_and_matching_local_attempt() -> Result<()> {
        let proposal = RoutePrepare::new(binding(), [13; 16], [14; 16])?;
        let bytes = proposal.bytes(false)?;
        assert_eq!(RoutePrepare::decode(&bytes)?, proposal);
        assert!(RoutePrepare::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut invalid = bytes.clone();
        invalid[2] ^= 1;
        assert!(RoutePrepare::decode(&invalid).is_err());
        let mut invalid = bytes;
        invalid.push(0);
        assert!(RoutePrepare::decode(&invalid).is_err());
        assert!(RoutePrepare::decode(&proposal.bytes(true)?).is_err());
        assert!(RoutePrepare::new(binding(), [0; 16], [14; 16]).is_err());
        Ok(())
    }
}
