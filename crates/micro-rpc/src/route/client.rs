use super::server::RouteRead;
use super::wire::{self, RouteBinding};
use crate::{ByteStream, framing};
use anyhow::{Result, bail, ensure};
use std::time::Instant;

/// Host-side session on one already authenticated and effect-fenced
/// provider stream.
///
/// Ownership proof remains the caller's responsibility.
/// Failed exchanges poison and drop this stream; no resend/reconnect occurs.
/// A close acknowledgement is meaningful only from that exact held peer.
#[derive(Debug)]
pub struct RouteClient<S> {
    stream: Option<S>,
    binding: RouteBinding,
    sequence: u32,
    total: usize,
    expiry: Instant,
}

impl<S: ByteStream> RouteClient<S> {
    /// Spend the pre-authorized host route grant on the exact stream.
    ///
    /// # Errors
    ///
    /// Unsupported negotiation, wrong binding, timeout or uncertain open
    /// all fail closed. The caller must retain ownership/quota when OPEN
    /// may have been sent, and independently prove any needed teardown.
    pub fn open(mut stream: S, binding: RouteBinding, deadline: Instant) -> Result<Self> {
        let expiry = super::lifetime(deadline)?;
        let deadline = super::step(expiry)?;
        let opening = binding.negotiation(false)?;
        framing::write_frame(&mut stream, &opening, deadline)?;
        let expected = binding.negotiation(true)?;
        let reply = framing::read_frame_bounded(&mut stream, deadline, expected.len())?;
        ensure!(
            reply == expected,
            "route extension not negotiated for exact binding"
        );
        let mut client = Self {
            stream: Some(stream),
            binding,
            sequence: 0,
            total: 0,
            expiry,
        };
        client.ack(wire::OPEN, &[], wire::ACK)?;
        Ok(client)
    }

    /// Send bounded application data over the already established stream.
    ///
    /// # Errors
    ///
    /// Excess capacity, malformed acknowledgement or expired/uncertain
    /// exchange fails closed. The caller must not retry the same frame.
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty()
            || bytes.len() > wire::FRAME_CAP
            || wire::charge(&mut self.total, bytes.len()).is_err()
        {
            self.stream.take();
            bail!("route send limit");
        }
        self.ack(wire::PUSH, bytes, wire::ACK)
    }

    /// Receive one bounded chunk or a typed empty/EOF result.
    ///
    /// # Errors
    ///
    /// A malformed or unbound reply poisons this session.
    pub fn pull(&mut self) -> Result<RouteRead> {
        let result = self.exchange(wire::PULL, &[]).and_then(|bytes| {
            let (opcode, body) = self.binding.parse(self.sequence, &bytes)?;
            match (opcode, body.is_empty()) {
                (wire::DATA, false) => {
                    wire::charge(&mut self.total, body.len())?;
                    Ok(RouteRead::Data(body.to_vec()))
                }
                (wire::EMPTY, true) => Ok(RouteRead::Empty),
                (wire::EOF, true) => Ok(RouteRead::End),
                _ => bail!("invalid route read reply"),
            }
        });
        if result.is_err() {
            self.stream.take();
        }
        result
    }

    /// Request close and require an explicit exact drain acknowledgement.
    ///
    /// # Errors
    ///
    /// Absence, disconnect or timeout is not a drained acknowledgement.
    pub fn close(mut self) -> Result<()> {
        self.ack(wire::CLOSE, &[], wire::DRAINED)
    }

    fn ack(&mut self, operation: u8, body: &[u8], expected: u8) -> Result<()> {
        let result = self.exchange(operation, body).and_then(|bytes| {
            let (opcode, data) = self.binding.parse(self.sequence, &bytes)?;
            ensure!(
                opcode == expected && data.is_empty(),
                "unexpected route acknowledgement"
            );
            Ok(())
        });
        if result.is_err() {
            self.stream.take();
        }
        result
    }

    fn exchange(&mut self, opcode: u8, body: &[u8]) -> Result<Vec<u8>> {
        let result = self.exchange_inner(opcode, body);
        if result.is_err() {
            self.stream.take();
        }
        result
    }

    fn exchange_inner(&mut self, opcode: u8, body: &[u8]) -> Result<Vec<u8>> {
        let Some(stream) = self.stream.as_mut() else {
            bail!("route session is closed or uncertain");
        };
        let deadline = super::step(self.expiry)?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("route sequence exhausted"))?;
        let frame = self.binding.message(self.sequence, opcode, body)?;
        framing::write_frame(stream, &frame, deadline)?;
        framing::read_frame_bounded(stream, deadline, wire::WIRE_CAP)
    }
}
