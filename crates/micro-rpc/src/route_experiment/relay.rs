//! Test-only duplex pump over connected Unix socket pairs. One actor
//! owns both descriptors and its epoch; no shared lock or blocking I/O.
//!
//! Revocation linearizes when the actor handles the fence, not when an
//! external sender enqueues one. The reactor must handle control before
//! starting another data turn. Dropping queued user-space data and the
//! descriptors makes further forwarding impossible after the receipt.
//! Bytes already accepted by the kernel before that point are irrevocable.

use std::{
    io::{self, Read, Write},
    net::Shutdown,
    num::{NonZeroU64, NonZeroU128},
    ops::Range,
    os::unix::net::UnixStream,
    time::Instant,
};

use super::{BUFFER_BYTES_PER_DIRECTION, BudgetError, Direction, RelayBudget, SetupBudget};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub struct Epoch {
    pub incarnation: NonZeroU128,
    pub revision: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub enum End {
    Complete,
    Revoked,
    Budget(BudgetError),
    Socket(io::ErrorKind),
}

impl From<BudgetError> for End {
    fn from(error: BudgetError) -> Self {
        Self::Budget(error)
    }
}

impl From<io::Error> for End {
    fn from(error: io::Error) -> Self {
        Self::Socket(error.kind())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub enum Turn {
    Progress,
    Waiting,
    Closed(End),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub struct Fenced {
    epoch: Epoch,
    closed_with: End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub struct StaleFence;

struct Half {
    buffer: Box<[u8; BUFFER_BYTES_PER_DIRECTION]>,
    pending: Range<usize>,
    write_closed: bool,
}

impl Half {
    fn new() -> Self {
        Self {
            buffer: Box::new([0; BUFFER_BYTES_PER_DIRECTION]),
            pending: 0..0,
            write_closed: false,
        }
    }

    fn close_write(&mut self, target: &UnixStream) -> Result<bool, End> {
        debug_assert!(self.pending.is_empty());
        target.shutdown(Shutdown::Write)?;
        self.write_closed = true;
        Ok(true)
    }

    /// At most one nonblocking read or write per direction per data turn.
    /// Queue only one chunk; never read more until that chunk is written.
    fn turn(
        &mut self,
        mut source: &UnixStream,
        mut target: &UnixStream,
        budget: &mut RelayBudget,
        direction: Direction,
        now: Instant,
    ) -> Result<bool, End> {
        if self.write_closed {
            return Ok(false);
        }
        if !self.pending.is_empty() {
            let size = budget.next_chunk(direction, self.pending.len(), now)?;
            let payload = &self.buffer[self.pending.start..self.pending.start + size];
            return match target.write(payload) {
                Ok(0) => Err(End::Socket(io::ErrorKind::WriteZero)),
                Ok(written) => {
                    budget.record_written(direction, written, now)?;
                    self.pending.start += written;
                    Ok(true)
                }
                Err(error) if would_wait(&error) => Ok(false),
                Err(error) => Err(error.into()),
            };
        }
        let size = match budget.next_chunk(direction, self.buffer.len(), now) {
            // Exhausting one direction closes only that write half. In
            // particular a capped request may still receive its reply.
            Err(BudgetError::BytesExhausted) => return self.close_write(target),
            Err(other) => return Err(other.into()),
            Ok(size) => size,
        };
        match source.read(&mut self.buffer[..size]) {
            Ok(0) => self.close_write(target),
            Ok(read) => {
                self.pending = 0..read;
                Ok(true)
            }
            Err(error) if would_wait(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

fn would_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

struct Live {
    caller: UnixStream,
    service: UnixStream,
    to_service: Half,
    to_caller: Half,
    budget: RelayBudget,
}

impl Live {
    fn turn(&mut self, mut clock: impl FnMut() -> Instant) -> Result<Turn, End> {
        let to_service = self.to_service.turn(
            &self.caller,
            &self.service,
            &mut self.budget,
            Direction::ToService,
            clock(),
        )?;
        let to_caller = self.to_caller.turn(
            &self.service,
            &self.caller,
            &mut self.budget,
            Direction::ToCaller,
            clock(),
        )?;
        if self.to_service.write_closed && self.to_caller.write_closed {
            Ok(Turn::Closed(End::Complete))
        } else if to_service || to_caller {
            Ok(Turn::Progress)
        } else {
            Ok(Turn::Waiting)
        }
    }
}

enum Phase {
    Live(Live),
    Closed(End),
}

#[allow(missing_docs)]
pub struct Relay {
    epoch: Epoch,
    phase: Phase,
}

impl Relay {
    /// Take sole ownership of both endpoints after the synthetic setup.
    /// No clone or other writer may outlive this actor in a future adapter.
    pub fn new(
        caller: UnixStream,
        service: UnixStream,
        epoch: Epoch,
        setup: SetupBudget,
        now: Instant,
    ) -> Result<Self, End> {
        let budget = setup.finish(now)?;
        caller.set_nonblocking(true)?;
        service.set_nonblocking(true)?;
        Ok(Self {
            epoch,
            phase: Phase::Live(Live {
                caller,
                service,
                to_service: Half::new(),
                to_caller: Half::new(),
                budget,
            }),
        })
    }

    /// The broker supplies the current epoch after handling queued control.
    /// Any loss, uncertainty or supersession of policy fences before I/O.
    pub fn turn(&mut self, active: Option<Epoch>, clock: impl FnMut() -> Instant) -> Turn {
        let turn = match &mut self.phase {
            Phase::Closed(why) => return Turn::Closed(*why),
            Phase::Live(_) if active != Some(self.epoch) => {
                return Turn::Closed(self.close(End::Revoked));
            }
            Phase::Live(live) => live.turn(clock),
        };
        match turn {
            Ok(Turn::Closed(why)) | Err(why) => Turn::Closed(self.close(why)),
            Ok(turn) => turn,
        }
    }

    /// A reactor must wake even if no descriptor becomes ready:
    /// poll no later than this deadline and drive another data turn.
    pub fn next_deadline(&self, now: Instant) -> Result<Instant, End> {
        match &self.phase {
            Phase::Live(live) => live.budget.deadline(now).map_err(End::from),
            Phase::Closed(why) => Err(*why),
        }
    }

    /// A fence for another incarnation/revision cannot close this relay.
    /// A successful receipt is returned only after both owned fds dropped.
    pub fn revoke(&mut self, exact_epoch: Epoch) -> Result<Fenced, StaleFence> {
        if exact_epoch != self.epoch {
            return Err(StaleFence);
        }
        let closed_with = self.close(End::Revoked);
        Ok(Fenced {
            epoch: exact_epoch,
            closed_with,
        })
    }

    /// The owned streams and their current read/write readiness interests.
    /// Returned descriptors are borrowed and never authorize new I/O.
    pub fn poll_interests(&self) -> Option<[(std::os::fd::BorrowedFd<'_>, bool, bool); 2]> {
        use std::os::fd::AsFd as _;
        let Phase::Live(live) = &self.phase else {
            return None;
        };
        let read = |half: &Half| !half.write_closed && half.pending.is_empty();
        let write = |half: &Half| !half.write_closed && !half.pending.is_empty();
        Some([
            (
                live.caller.as_fd(),
                read(&live.to_service),
                write(&live.to_caller),
            ),
            (
                live.service.as_fd(),
                read(&live.to_caller),
                write(&live.to_service),
            ),
        ])
    }

    fn close(&mut self, requested: End) -> End {
        if let Phase::Closed(previous) = &self.phase {
            return *previous;
        }
        let phase = std::mem::replace(&mut self.phase, Phase::Closed(requested));
        if let Phase::Live(live) = phase {
            if requested != End::Complete {
                // No duplicate handles; even when shutdown reports a
                // disconnected peer, dropping both descriptors fences writes.
                let _ = live.caller.shutdown(Shutdown::Both);
                let _ = live.service.shutdown(Shutdown::Both);
            }
            drop(live);
        }
        requested
    }
}

#[cfg(test)]
#[path = "relay/tests.rs"]
mod tests;
