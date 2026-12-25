use super::wire::{self, RouteBinding};
use crate::{ByteStream, framing};
use anyhow::{Result, bail, ensure};
use std::time::Instant;

/// Bounded application data read from the exact registered local endpoint.
#[derive(Debug, Eq, PartialEq)]
pub enum RouteRead {
    /// Nonempty bytes, bounded by the route frame cap.
    Data(Vec<u8>),
    /// Temporarily no available data.
    Empty,
    /// Confirmed end of the read side.
    End,
}

/// Guest-side port for a pre-registered local service only.
///
/// No arbitrary
/// guest or host address can be provided by a wire message; the approved
/// binding is independently supplied by the authenticated supervisor.
/// Every operation must complete within its supplied deadline.
pub trait GuestEndpoint {
    /// Open only the service/role in the pre-authorized binding.
    ///
    /// # Errors
    ///
    /// Reject unavailable custody or endpoint.
    fn open(&mut self, approved: &RouteBinding, deadline: Instant) -> Result<()>;

    /// Synchronously submit one bounded chunk to the retained endpoint.
    ///
    /// # Errors
    ///
    /// Reject any unconfirmed or incomplete delivery.
    fn push(&mut self, bytes: &[u8], deadline: Instant) -> Result<()>;

    /// Read one chunk, bounded in time and size.
    ///
    /// # Errors
    ///
    /// Reject timeout and unknown endpoint state.
    fn pull(&mut self, deadline: Instant) -> Result<RouteRead>;

    /// Confirm exact endpoint closure and drain, including in-flight writes.
    ///
    /// # Errors
    ///
    /// Return error instead of guessing terminal state.
    fn close(&mut self, deadline: Instant) -> Result<()>;

    /// Fence a possibly opened endpoint after an uncertain exchange.
    /// This is a best-effort cancellation, NOT drain proof.
    fn abort(&mut self, deadline: Instant);
}

/// Serve one explicit route-extension connection.
///
/// The expected binding
/// must be independently admitted by a trusted supervisor for this held
/// authenticated transport; there is no default production registration.
///
/// # Errors
///
/// Malformed negotiation, stale binding, unknown operation, sequence or
/// budget error, failed endpoint effect or missing close receipt. An
/// uncertain effect invokes cancellation and returns no drained receipt.
pub fn serve_route<S: ByteStream>(
    mut stream: S,
    approved: &RouteBinding,
    endpoint: &mut impl GuestEndpoint,
    deadline: Instant,
) -> Result<()> {
    let expiry = super::lifetime(deadline)?;
    negotiate(&mut stream, approved, expiry)?;
    let deadline = super::step(expiry)?;
    let request = framing::read_frame_bounded(&mut stream, deadline, wire::WIRE_CAP)?;
    ensure!(
        approved.parse(1, &request)? == (wire::OPEN, &[][..]),
        "route must open explicitly"
    );
    let result = endpoint
        .open(approved, deadline)
        .and_then(|()| {
            framing::write_frame(&mut stream, &approved.message(1, wire::ACK, &[])?, deadline)
        })
        .and_then(|()| serve_open(&mut stream, approved, endpoint, expiry));
    if result.is_err() {
        endpoint.abort(Instant::now() + super::STEP_BUDGET);
    }
    result
}

fn negotiate(stream: &mut impl ByteStream, approved: &RouteBinding, expiry: Instant) -> Result<()> {
    let deadline = super::step(expiry)?;
    let expected = approved.negotiation(false)?;
    let actual = framing::read_frame_bounded(stream, deadline, expected.len())?;
    ensure!(actual == expected, "route negotiation rejected");
    framing::write_frame(stream, &approved.negotiation(true)?, deadline)
}

fn serve_open(
    stream: &mut impl ByteStream,
    approved: &RouteBinding,
    endpoint: &mut impl GuestEndpoint,
    expiry: Instant,
) -> Result<()> {
    let mut total = 0;
    for sequence in 2..=wire::STEP_CAP {
        let deadline = super::step(expiry)?;
        let request = framing::read_frame_bounded(stream, deadline, wire::WIRE_CAP)?;
        let (operation, body) = approved.parse(sequence, &request)?;
        let response = dispatch(endpoint, operation, body, &mut total, deadline)?;
        let (opcode, data) = response;
        framing::write_frame(
            stream,
            &approved.message(sequence, opcode, &data)?,
            deadline,
        )?;
        if opcode == wire::DRAINED {
            return Ok(());
        }
    }
    bail!("route session step limit")
}

fn dispatch(
    endpoint: &mut impl GuestEndpoint,
    operation: u8,
    body: &[u8],
    total: &mut usize,
    deadline: Instant,
) -> Result<(u8, Vec<u8>)> {
    match (operation, body.is_empty()) {
        (wire::PUSH, false) => {
            wire::charge(total, body.len())?;
            endpoint.push(body, deadline)?;
            Ok((wire::ACK, Vec::new()))
        }
        (wire::PULL, true) => match endpoint.pull(deadline)? {
            RouteRead::Data(bytes) => {
                ensure!(
                    !bytes.is_empty() && bytes.len() <= wire::FRAME_CAP,
                    "route endpoint read limit"
                );
                wire::charge(total, bytes.len())?;
                Ok((wire::DATA, bytes))
            }
            RouteRead::Empty => Ok((wire::EMPTY, Vec::new())),
            RouteRead::End => Ok((wire::EOF, Vec::new())),
        },
        (wire::CLOSE, true) => {
            endpoint.close(deadline)?;
            Ok((wire::DRAINED, Vec::new()))
        }
        _ => bail!("invalid route operation"),
    }
}
