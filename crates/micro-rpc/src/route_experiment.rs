//! Internal monotonic relay budgets and a test-only route-open codec.
//! These do not authenticate a connection or enable a runtime feature.
//!
//! The proposed, separate ingress stream begins with exactly one header:
//! "VLTR" | version (1) | destination length | service length | both names.
//! Lengths are u8 byte counts. Inspect exactly PREFIX_BYTES before reading
//! any body, then read only the rest of the admitted length. No payload,
//! address, port, or claimed source appears in this header. Keep management
//! RPC framing and its reserved STREAM opcode separate.

use std::time::{Duration, Instant};

#[cfg(test)]
const MAGIC: &[u8; 4] = b"VLTR";
#[cfg(test)]
const VERSION: u8 = 1;
#[cfg(test)]
const PREFIX_BYTES: usize = MAGIC.len() + 3;
#[cfg(test)]
const MAX_DESTINATION_BYTES: usize = 128;
#[cfg(test)]
const MAX_SERVICE_BYTES: usize = 32;
#[cfg(test)]
const MAX_OPEN_BYTES: usize = PREFIX_BYTES + MAX_DESTINATION_BYTES + MAX_SERVICE_BYTES;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderError {
    Truncated,
    WrongRouteProtocol,
    UnsupportedVersion,
    DestinationLength,
    ServiceLength,
    InvalidDestination,
    InvalidService,
    TrailingBytes,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OpenRequest<'a> {
    destination: &'a str,
    service: &'a str,
}

#[cfg(test)]
impl<'a> OpenRequest<'a> {
    fn new(destination: &'a str, service: &'a str) -> Result<Self, HeaderError> {
        let dest = destination.as_bytes();
        let name = service.as_bytes();
        let _ = declared_length(dest.len(), name.len())?;
        // Same lexical vocabulary as the project manifest. A dotted name
        // is always a lookup key and never resolved as an address.
        if !dest
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || !dest
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(HeaderError::InvalidDestination);
        }
        fn service_edge(byte: &u8) -> bool {
            byte.is_ascii_lowercase() || byte.is_ascii_digit()
        }
        if !name.first().is_some_and(service_edge)
            || !name.last().is_some_and(service_edge)
            || !name.iter().all(|b| service_edge(b) || *b == b'-')
        {
            return Err(HeaderError::InvalidService);
        }
        Ok(Self {
            destination,
            service,
        })
    }

    fn encode(self) -> Vec<u8> {
        let mut header =
            Vec::with_capacity(PREFIX_BYTES + self.destination.len() + self.service.len());
        header.extend(MAGIC);
        header.push(VERSION);
        header.push(self.destination.len() as u8);
        header.push(self.service.len() as u8);
        header.extend(self.destination.as_bytes());
        header.extend(self.service.as_bytes());
        header
    }

    fn parse(header: &'a [u8]) -> Result<Self, HeaderError> {
        let prefix = header.first_chunk().ok_or(HeaderError::Truncated)?;
        let announced = frame_length(prefix)?;
        if header.len() < announced {
            return Err(HeaderError::Truncated);
        }
        if header.len() > announced {
            return Err(HeaderError::TrailingBytes);
        }
        let (destination, service) = header[PREFIX_BYTES..].split_at(usize::from(prefix[5]));
        Self::new(
            std::str::from_utf8(destination).map_err(|_| HeaderError::InvalidDestination)?,
            std::str::from_utf8(service).map_err(|_| HeaderError::InvalidService)?,
        )
    }
}

/// Validate the entire fixed prefix before allocating or reading anything
/// after it. The result includes the prefix itself.
#[cfg(test)]
fn frame_length(prefix: &[u8; PREFIX_BYTES]) -> Result<usize, HeaderError> {
    if &prefix[..MAGIC.len()] != MAGIC {
        return Err(HeaderError::WrongRouteProtocol);
    }
    if prefix[4] != VERSION {
        return Err(HeaderError::UnsupportedVersion);
    }
    declared_length(usize::from(prefix[5]), usize::from(prefix[6]))
}

#[cfg(test)]
fn declared_length(destination: usize, service: usize) -> Result<usize, HeaderError> {
    if !(1..=MAX_DESTINATION_BYTES).contains(&destination) {
        return Err(HeaderError::DestinationLength);
    }
    if !(1..=MAX_SERVICE_BYTES).contains(&service) {
        return Err(HeaderError::ServiceLength);
    }
    let size = PREFIX_BYTES + destination + service;
    debug_assert!(size <= MAX_OPEN_BYTES);
    Ok(size)
}

const SETUP_TIME: Duration = Duration::from_secs(2);
const IDLE_TIME: Duration = Duration::from_secs(15);
const TOTAL_TIME: Duration = Duration::from_secs(60);
const BUFFER_BYTES_PER_DIRECTION: usize = 16 * 1024;
const PAYLOAD_BYTES_PER_DIRECTION: usize = 4 * 1024 * 1024;

/// Refusal or completion reason from monotonic route accounting.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetError {
    ClockOutOfRange,
    ClockWentBack,
    SetupExpired,
    LifetimeExpired,
    IdleExpired,
    BytesExhausted,
    InvalidProgress,
}

fn deadline_after(now: Instant, duration: Duration) -> Result<Instant, BudgetError> {
    now.checked_add(duration)
        .ok_or(BudgetError::ClockOutOfRange)
}

/// One non-renewing budget for header read, admission, outbound dial and
/// successful open acknowledgement. Passing it along must not reset it.
pub struct SetupBudget {
    accepted_at: Instant,
    open_deadline: Instant,
    final_deadline: Instant,
}

impl SetupBudget {
    /// Start the non-renewing setup budget at trusted ingress.
    pub fn new(accepted_at: Instant) -> Result<Self, BudgetError> {
        Ok(Self {
            accepted_at,
            open_deadline: deadline_after(accepted_at, SETUP_TIME)?,
            final_deadline: deadline_after(accepted_at, TOTAL_TIME)?,
        })
    }

    /// Inspect the existing setup deadline without extending it.
    pub fn deadline(&self, now: Instant) -> Result<Instant, BudgetError> {
        if now < self.accepted_at {
            return Err(BudgetError::ClockWentBack);
        }
        if now >= self.open_deadline {
            return Err(BudgetError::SetupExpired);
        }
        Ok(self.open_deadline)
    }

    /// Consume the setup budget when transitioning to data. The maximum
    /// lifetime remains anchored at ingress, never extended by a slow dial.
    fn finish(self, now: Instant) -> Result<RelayBudget, BudgetError> {
        self.deadline(now)?;
        Ok(RelayBudget {
            last_progress: now,
            idle_deadline: deadline_after(now, IDLE_TIME)?,
            final_deadline: self.final_deadline,
            remaining: [PAYLOAD_BYTES_PER_DIRECTION; 2],
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum Direction {
    ToService = 0,
    ToCaller = 1,
}

/// Accounting for a single relay. A future broker must arm/check deadlines
/// at actual nonblocking I/O and serialize writes with revocation. Merely
/// constructing a budget does not cancel I/O or own a stream.
struct RelayBudget {
    last_progress: Instant,
    idle_deadline: Instant,
    final_deadline: Instant,
    remaining: [usize; 2],
}

impl RelayBudget {
    fn deadline(&self, now: Instant) -> Result<Instant, BudgetError> {
        if now < self.last_progress {
            return Err(BudgetError::ClockWentBack);
        }
        if now >= self.final_deadline {
            return Err(BudgetError::LifetimeExpired);
        }
        if now >= self.idle_deadline {
            return Err(BudgetError::IdleExpired);
        }
        Ok(self.final_deadline.min(self.idle_deadline))
    }

    /// Clamp the next read or write; no buffer expansion to accept a larger
    /// frame. Only one worker may account writes for a connection.
    fn next_chunk(
        &self,
        direction: Direction,
        wanted: usize,
        now: Instant,
    ) -> Result<usize, BudgetError> {
        self.deadline(now)?;
        if wanted == 0 {
            return Ok(0);
        }
        let remaining = self.remaining[direction as usize];
        if remaining == 0 {
            return Err(BudgetError::BytesExhausted);
        }
        Ok(wanted.min(remaining).min(BUFFER_BYTES_PER_DIRECTION))
    }

    /// Count only bytes actually written, not polling, queued bytes or
    /// a zero-byte write. A stale budget cannot be brought back to life.
    fn record_written(
        &mut self,
        direction: Direction,
        written: usize,
        now: Instant,
    ) -> Result<(), BudgetError> {
        if self.next_chunk(direction, written, now)? != written {
            return Err(BudgetError::InvalidProgress);
        }
        if written != 0 {
            let new_idle_deadline = deadline_after(now, IDLE_TIME)?;
            self.remaining[direction as usize] -= written;
            self.last_progress = now;
            self.idle_deadline = new_idle_deadline;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "route_experiment/tests.rs"]
mod tests;

#[cfg(unix)]
#[path = "route_experiment/relay.rs"]
mod relay;
#[cfg(unix)]
pub use relay::{End, Epoch, Fenced, Relay, StaleFence, Turn};
