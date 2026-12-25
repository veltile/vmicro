use anyhow::{Result, bail, ensure};

/// Separate route-extension negotiation. Existing v2 PING and reserved
/// STREAM keep their existing meanings.
pub(super) const NEGOTIATE: u8 = b'r';
pub(super) const ROUTE: u8 = b'R';
pub(super) const VERSION: u8 = 1;
pub(super) const OPEN: u8 = 1;
pub(super) const PUSH: u8 = 2;
pub(super) const PULL: u8 = 3;
pub(super) const CLOSE: u8 = 4;
pub(super) const ACK: u8 = 0x81;
pub(super) const DATA: u8 = 0x82;
pub(super) const EMPTY: u8 = 0x83;
pub(super) const EOF: u8 = 0x84;
pub(super) const DRAINED: u8 = 0x85;

pub(super) const FRAME_CAP: usize = 64 * 1024;
const HEADER: usize = 2 + 16 + 32 + 4 + 1;
pub(super) const WIRE_CAP: usize = HEADER + FRAME_CAP;
pub(super) const BYTE_CAP: usize = 16 * 1024 * 1024;
pub(super) const STEP_CAP: u32 = 8192;

/// Role of the already bound endpoint on this connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRole {
    /// Source-side service, not an independent reverse route.
    Source,
    /// Destination-side explicitly registered service.
    Destination,
}

/// The exact host-owned run's canonical machine identity and lifecycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointKey {
    /// Domain-separated digest of the canonical machine key in the scope.
    pub machine_digest: [u8; 32],
    /// Exact lifecycle generation.
    pub generation: [u8; 16],
    /// Exact launch attempt.
    pub attempt: [u8; 16],
}

/// Pre-authorized route binding.
///
/// Values must be supplied by trusted host
/// and guest supervisors, not decoded as authority from guest data. A
/// successful echo correlates a connection but is not authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteBinding {
    /// Verified host broker installation.
    pub installation: [u8; 16],
    /// Fresh broker process incarnation.
    pub incarnation: [u8; 16],
    /// Digest of the exact manifest revision.
    pub epoch: [u8; 32],
    /// Digest of the source and destination's shared project scope.
    pub scope_digest: [u8; 32],
    /// Fresh host-owned session identifier.
    pub stream: [u8; 16],
    /// Exact admitted source run.
    pub source: EndpointKey,
    /// Exact admitted destination run.
    pub destination: EndpointKey,
    /// Manifest-approved destination TCP service port, not a host address.
    pub port: u16,
    /// Which endpoint the held transport connects to.
    pub role: EndpointRole,
    /// Fresh host challenge pinned by both trusted supervisors.
    pub challenge: [u8; 32],
}

impl RouteBinding {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.port != 0 && self.source.machine_digest != self.destination.machine_digest,
            "invalid directional route binding"
        );
        for field in [
            &self.installation,
            &self.incarnation,
            &self.stream,
            &self.source.generation,
            &self.source.attempt,
            &self.destination.generation,
            &self.destination.attempt,
        ] {
            ensure!(*field != [0; 16], "null route binding identity");
        }
        for field in [
            &self.epoch,
            &self.scope_digest,
            &self.source.machine_digest,
            &self.destination.machine_digest,
            &self.challenge,
        ] {
            ensure!(*field != [0; 32], "null route binding digest");
        }
        Ok(())
    }

    pub(super) fn negotiation(&self, reply: bool) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = vec![NEGOTIATE, VERSION, u8::from(reply)];
        bytes.extend_from_slice(&self.installation);
        bytes.extend_from_slice(&self.incarnation);
        bytes.extend_from_slice(&self.epoch);
        bytes.extend_from_slice(&self.scope_digest);
        bytes.extend_from_slice(&self.stream);
        for endpoint in [&self.source, &self.destination] {
            bytes.extend_from_slice(&endpoint.machine_digest);
            bytes.extend_from_slice(&endpoint.generation);
            bytes.extend_from_slice(&endpoint.attempt);
        }
        bytes.extend_from_slice(&self.port.to_be_bytes());
        bytes.push(match self.role {
            EndpointRole::Source => 1,
            EndpointRole::Destination => 2,
        });
        bytes.extend_from_slice(&self.challenge);
        Ok(bytes)
    }

    pub(super) fn decode_negotiation(data: &[u8]) -> Result<Self> {
        let mut fields = data
            .strip_prefix(&[NEGOTIATE, VERSION, 0])
            .ok_or_else(|| anyhow::anyhow!("invalid route binding prefix"))?;
        let installation = take(&mut fields)?;
        let incarnation = take(&mut fields)?;
        let epoch = take(&mut fields)?;
        let scope_digest = take(&mut fields)?;
        let stream = take(&mut fields)?;
        let source = take_key(&mut fields)?;
        let destination = take_key(&mut fields)?;
        let port = u16::from_be_bytes(take(&mut fields)?);
        let role = match take::<1>(&mut fields)?[0] {
            1 => EndpointRole::Source,
            2 => EndpointRole::Destination,
            _ => bail!("invalid route endpoint role"),
        };
        let challenge = take(&mut fields)?;
        ensure!(fields.is_empty(), "route binding has trailing bytes");
        let binding = Self {
            installation,
            incarnation,
            epoch,
            scope_digest,
            stream,
            source,
            destination,
            port,
            role,
            challenge,
        };
        binding.validate()?;
        ensure!(
            binding.negotiation(false)? == data,
            "noncanonical route binding"
        );
        Ok(binding)
    }

    pub(super) fn message(&self, sequence: u32, opcode: u8, data: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            (1..=STEP_CAP).contains(&sequence) && data.len() <= FRAME_CAP,
            "route frame limit"
        );
        let mut out = Vec::with_capacity(HEADER + data.len());
        out.extend_from_slice(&[ROUTE, VERSION]);
        out.extend_from_slice(&self.stream);
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&sequence.to_be_bytes());
        out.push(opcode);
        out.extend_from_slice(data);
        Ok(out)
    }

    pub(super) fn parse<'a>(&self, sequence: u32, bytes: &'a [u8]) -> Result<(u8, &'a [u8])> {
        let prefix = self.message(sequence, 0, &[])?;
        if bytes.len() < HEADER
            || bytes.len() > WIRE_CAP
            || bytes[..HEADER - 1] != prefix[..HEADER - 1]
        {
            bail!("route frame belongs to another stream, challenge or sequence");
        }
        Ok((bytes[HEADER - 1], &bytes[HEADER..]))
    }
}

pub(super) fn charge(total: &mut usize, count: usize) -> Result<()> {
    let next = total
        .checked_add(count)
        .ok_or_else(|| anyhow::anyhow!("route byte limit"))?;
    ensure!(next <= BYTE_CAP, "route byte limit");
    *total = next;
    Ok(())
}

fn take<const N: usize>(remaining: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = remaining
        .split_at_checked(N)
        .ok_or_else(|| anyhow::anyhow!("truncated route binding"))?;
    *remaining = rest;
    field
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid route field size"))
}

fn take_key(fields: &mut &[u8]) -> Result<EndpointKey> {
    Ok(EndpointKey {
        machine_digest: take(fields)?,
        generation: take(fields)?,
        attempt: take(fields)?,
    })
}
