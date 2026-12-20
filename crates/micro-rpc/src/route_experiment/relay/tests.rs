use super::*;
use crate::route_experiment::{IDLE_TIME, SETUP_TIME, TOTAL_TIME};
use std::time::Duration;

fn epoch(incarnation: u128, revision: u64) -> Epoch {
    Epoch {
        incarnation: NonZeroU128::new(incarnation).unwrap(),
        revision: NonZeroU64::new(revision).unwrap(),
    }
}

struct Fixture {
    caller: UnixStream,
    service: UnixStream,
    relay: Relay,
    now: Instant,
    epoch: Epoch,
}

impl Fixture {
    fn new() -> Self {
        let (caller, in_caller) = UnixStream::pair().unwrap();
        let (in_service, service) = UnixStream::pair().unwrap();
        // Even the test participants may not make the test hang.
        caller.set_nonblocking(true).unwrap();
        service.set_nonblocking(true).unwrap();
        let now = Instant::now();
        let epoch = epoch(1, 1);
        let relay = Relay::new(
            in_caller,
            in_service,
            epoch,
            SetupBudget::new(now).unwrap(),
            now,
        )
        .unwrap_or_else(|why| panic!("{why:?}"));
        Self {
            caller,
            service,
            relay,
            now,
            epoch,
        }
    }

    fn step(&mut self) -> Turn {
        self.relay.turn(Some(self.epoch), || self.now)
    }

    fn live(&mut self) -> &mut Live {
        let Phase::Live(live) = &mut self.relay.phase else {
            panic!("expected live relay")
        };
        live
    }

    fn put_both(&mut self) {
        self.caller.write_all(b"request").unwrap();
        self.service.write_all(b"response").unwrap();
    }
}

fn waiting(stream: &mut UnixStream) {
    assert_eq!(
        stream.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
    );
}

fn eof(stream: &mut UnixStream) {
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

fn read<const N: usize>(stream: &mut UnixStream) -> [u8; N] {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

#[test]
fn moves_one_chunk_in_each_direction_and_then_yields_until_more_input() {
    let mut f = Fixture::new();
    assert_eq!(f.step(), Turn::Waiting);
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    waiting(&mut f.caller);
    waiting(&mut f.service);
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(&read::<7>(&mut f.service), b"request");
    assert_eq!(&read::<8>(&mut f.caller), b"response");
    assert_eq!(f.step(), Turn::Waiting);
}

#[test]
fn caller_write_eof_follows_queued_data_without_cutting_the_response() {
    let mut f = Fixture::new();
    f.caller.write_all(b"request").unwrap();
    f.caller.shutdown(Shutdown::Write).unwrap();
    assert_eq!(f.step(), Turn::Progress); // queues the request
    assert_eq!(f.step(), Turn::Progress); // forwards the request
    assert_eq!(&read::<7>(&mut f.service), b"request");
    assert_eq!(f.step(), Turn::Progress); // propagates the caller's EOF
    eof(&mut f.service);

    f.service.write_all(b"response").unwrap();
    f.service.shutdown(Shutdown::Write).unwrap();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(&read::<8>(&mut f.caller), b"response");
    assert_eq!(f.step(), Turn::Closed(End::Complete));
    eof(&mut f.caller);
}

#[test]
fn revoke_between_read_and_write_discards_queued_data_in_both_directions() {
    let mut f = Fixture::new();
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.live().to_service.pending.len(), 7);
    assert_eq!(f.live().to_caller.pending.len(), 8);
    waiting(&mut f.caller);
    waiting(&mut f.service);

    let receipt = Fenced {
        epoch: f.epoch,
        closed_with: End::Revoked,
    };
    assert_eq!(f.relay.revoke(f.epoch), Ok(receipt));
    eof(&mut f.service);
    eof(&mut f.caller);
    assert_eq!(f.step(), Turn::Closed(End::Revoked));
    assert_eq!(f.relay.revoke(f.epoch), Ok(receipt));
}

#[test]
fn unknown_or_replaced_epoch_fences_before_the_next_nonblocking_write() {
    for replacement in [None, Some(epoch(1, 2)), Some(epoch(2, 1))] {
        let mut f = Fixture::new();
        f.put_both();
        assert_eq!(f.step(), Turn::Progress);
        assert_eq!(
            f.relay.turn(replacement, || f.now),
            Turn::Closed(End::Revoked),
        );
        eof(&mut f.service);
        eof(&mut f.caller);
    }
}

#[test]
fn an_outdated_control_request_cannot_fence_the_current_epoch() {
    let mut f = Fixture::new();
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.relay.revoke(epoch(1, 2)), Err(StaleFence));
    assert_eq!(f.relay.revoke(epoch(2, 1)), Err(StaleFence));
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(&read::<7>(&mut f.service), b"request");
    assert_eq!(&read::<8>(&mut f.caller), b"response");
}

#[test]
fn an_expired_setup_never_activates_or_leaves_a_descriptor_open() {
    let (mut caller, in_caller) = UnixStream::pair().unwrap();
    let (in_service, mut service) = UnixStream::pair().unwrap();
    caller.set_nonblocking(true).unwrap();
    service.set_nonblocking(true).unwrap();
    let now = Instant::now();
    let setup = SetupBudget::new(now).unwrap();
    assert!(matches!(
        Relay::new(in_caller, in_service, epoch(1, 1), setup, now + SETUP_TIME),
        Err(End::Budget(BudgetError::SetupExpired))
    ));
    eof(&mut caller);
    eof(&mut service);
}

#[test]
fn reading_into_a_queue_never_refreshes_idle_or_permits_expired_writes() {
    let mut f = Fixture::new();
    let idle_at = f.now + IDLE_TIME;
    f.now = idle_at - Duration::from_millis(1);
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    f.now = idle_at;
    assert_eq!(
        f.step(),
        Turn::Closed(End::Budget(BudgetError::IdleExpired))
    );
    eof(&mut f.service);
    eof(&mut f.caller);
}

#[test]
fn successful_writes_do_not_extend_the_absolute_lifetime() {
    let mut f = Fixture::new();
    let start = f.now;
    for sent_at in (10..60).step_by(10) {
        f.now = start + Duration::from_secs(sent_at);
        f.caller.write_all(b"A").unwrap();
        assert_eq!(f.step(), Turn::Progress);
        assert_eq!(f.step(), Turn::Progress);
        assert_eq!(read::<1>(&mut f.service), [b'A']);
    }
    f.now = start + TOTAL_TIME - Duration::from_millis(1);
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    f.now = start + TOTAL_TIME;
    assert_eq!(
        f.step(),
        Turn::Closed(End::Budget(BudgetError::LifetimeExpired))
    );
    eof(&mut f.service);
    eof(&mut f.caller);
}

#[test]
fn waiting_reports_a_poll_cutoff_even_without_a_ready_descriptor() {
    let mut f = Fixture::new();
    assert_eq!(f.step(), Turn::Waiting);
    assert_eq!(f.relay.next_deadline(f.now), Ok(f.now + IDLE_TIME));
    f.now += IDLE_TIME;
    assert_eq!(
        f.step(),
        Turn::Closed(End::Budget(BudgetError::IdleExpired))
    );
    assert_eq!(
        f.relay.next_deadline(f.now),
        Err(End::Budget(BudgetError::IdleExpired))
    );
}

#[test]
fn an_old_kernel_write_can_be_read_but_the_pending_later_chunk_is_discarded() {
    let mut f = Fixture::new();
    f.caller.write_all(b"accepted-before").unwrap();
    assert_eq!(f.step(), Turn::Progress); // read into userspace
    assert_eq!(f.step(), Turn::Progress); // write to receiving socket's queue
    f.caller.write_all(b"queued-at-fence").unwrap();
    assert_eq!(f.step(), Turn::Progress); // read only
    assert_eq!(f.relay.revoke(f.epoch).unwrap().closed_with, End::Revoked);
    assert_eq!(&read::<15>(&mut f.service), b"accepted-before");
    eof(&mut f.service);
}

#[test]
fn cap_half_closes_only_that_direction_and_never_forwards_excess_bytes() {
    let mut f = Fixture::new();
    // Tiny fixture limits exercise the real propagation and byte ledger.
    // The default 4 MiB budgets are covered independently by codec tests.
    f.live().budget.remaining = [3, 5];
    f.caller.write_all(b"ABCextra").unwrap();
    f.service.write_all(b"back").unwrap();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(&read::<3>(&mut f.service), b"ABC");
    assert_eq!(&read::<4>(&mut f.caller), b"back");
    assert_eq!(f.step(), Turn::Progress);
    eof(&mut f.service);
    f.service.write_all(b"!").unwrap();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(read::<1>(&mut f.caller), [b'!']);
    assert_eq!(f.step(), Turn::Closed(End::Complete));
}

#[test]
fn a_blocked_sink_keeps_one_pending_chunk_while_the_other_direction_works() {
    let mut f = Fixture::new();
    // Put synthetic filler into the service-side kernel queue until that
    // nonblocking sink will not accept even a single byte. The filler is
    // already sent by this fixture, not part of the relay or its accounting.
    {
        let mut sink = &f.live().service;
        let mut blocked = false;
        for attempt in 0..8192 {
            let block = [0; 4096];
            let write = if attempt < 4096 {
                &block[..]
            } else {
                &block[..1]
            };
            match sink.write(write) {
                Ok(n) if n > 0 => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if write.len() == 1 {
                        blocked = true;
                        break;
                    }
                    match sink.write(&[0]) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            blocked = true;
                            break;
                        }
                        Ok(1) => {}
                        other => panic!("filling socket byte: {other:?}"),
                    }
                }
                other => panic!("filling socket chunk: {other:?}"),
            }
        }
        assert!(blocked, "synthetic sink should reach backpressure");
    }
    f.put_both();
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(f.live().to_service.pending.len(), 7);
    // The request cannot be sent, but the independent reply should be.
    assert_eq!(f.step(), Turn::Progress);
    assert_eq!(&read::<8>(&mut f.caller), b"response");
    assert_eq!(f.live().to_service.pending.len(), 7);
    assert_eq!(f.step(), Turn::Waiting);
    assert_eq!(f.relay.revoke(f.epoch).unwrap().closed_with, End::Revoked);
}
