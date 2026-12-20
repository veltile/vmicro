//! One owner for the connected route endpoints and their exact policy epochs.
//! The trusted adapter supplies already admitted, uniquely held sockets.
//! This layer cannot derive a principal from guest bytes or dial a host address.
//! Adapters must fence every route touching either endpoint before a worker
//! or service registration can be replaced, and await every exact receipt.
//! Route IDs must not be reused for a different source, destination, or
//! service within an epoch.

use micro_rpc::route_transport::{Epoch, Relay, SetupBudget, Turn};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    num::NonZeroU128,
    os::{fd::AsRawFd as _, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    time::{Duration, Instant},
};

const MAX_ROUTES: usize = 8;
const MAX_RELAYS: usize = 8;
const MAX_RELAYS_PER_ROUTE: usize = 2;
// Pending handoffs are separately mailbox-bounded. The real admission
// adapter must reserve its project/route slot before starting a dial.
const REGISTRATION_CAPACITY: usize = 8;
const FENCE_CAPACITY: usize = 4;
const MAX_WAIT: Duration = Duration::from_millis(50);

/// Opaque, host-issued exact policy route ID. Never synthesized by the guest.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct RouteKey(pub(crate) NonZeroU128);

/// Import ownership of two connected endpoints. The trusted caller is
/// responsible for completing authenticated admission and bounded success
/// negotiation before handoff, and for retaining no duplicate descriptors.
/// The setup budget carries a host-local Instant, never a guest or cross-
/// process wall-clock value.
pub(crate) struct RetainedHandoff {
    route: RouteKey,
    epoch: Epoch,
    caller: UnixStream,
    service: UnixStream,
    setup: SetupBudget,
}

impl RetainedHandoff {
    pub(crate) fn new(
        route: RouteKey,
        epoch: Epoch,
        caller: UnixStream,
        service: UnixStream,
        setup: SetupBudget,
    ) -> io::Result<Self> {
        caller.peer_addr()?;
        service.peer_addr()?;
        Ok(Self {
            route,
            epoch,
            caller,
            service,
            setup,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    RouteMissing,
    StaleEpoch,
    Revoked,
    AtCapacity,
    InvalidHandoff,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Revoked {
    pub(crate) route: RouteKey,
    pub(crate) epoch: Epoch,
    pub(crate) closed_relays: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SubmitError {
    Busy,
    FenceOverload,
    Closed,
}

type Reply<T> = SyncSender<Result<T, Refusal>>;

type Registration = (RetainedHandoff, Reply<()>);
type Fence = (RouteKey, Epoch, Reply<Revoked>);

/// Bounded ingress for trusted control. Registration cannot crowd out a
/// fence. Saturating its independent fence lane trips broker-wide closure;
/// no accepted or refused command is inferred from that failure.
pub(crate) struct BrokerControl {
    registrations: SyncSender<Registration>,
    fences: SyncSender<Fence>,
    trip: Arc<AtomicBool>,
    wake: UnixStream,
}

impl BrokerControl {
    pub(crate) fn register(
        &self,
        handoff: RetainedHandoff,
    ) -> Result<Receiver<Result<(), Refusal>>, SubmitError> {
        if self.trip.load(Ordering::Acquire) {
            return Err(SubmitError::Closed);
        }
        let (sender, reply) = mpsc::sync_channel(1);
        self.registrations
            .try_send((handoff, sender))
            .map_err(|error| match error {
                TrySendError::Full(_) => SubmitError::Busy,
                TrySendError::Disconnected(_) => SubmitError::Closed,
            })?;
        self.wake();
        Ok(reply)
    }

    pub(crate) fn revoke(
        &self,
        route: RouteKey,
        epoch: Epoch,
    ) -> Result<Receiver<Result<Revoked, Refusal>>, SubmitError> {
        if self.trip.load(Ordering::Acquire) {
            return Err(SubmitError::Closed);
        }
        let (sender, reply) = mpsc::sync_channel(1);
        match self.fences.try_send((route, epoch, sender)) {
            Ok(()) => {
                self.wake();
                Ok(reply)
            }
            Err(TrySendError::Full(_)) => {
                self.trip.store(true, Ordering::Release);
                self.wake();
                Err(SubmitError::FenceOverload)
            }
            Err(TrySendError::Disconnected(_)) => Err(SubmitError::Closed),
        }
    }

    fn wake(&self) {
        // Backlogged wake bytes coalesce; the reactor also wakes at most
        // MAX_WAIT later even if an interrupt suppresses this notification.
        let _ = (&self.wake).write(&[1]);
    }
}

struct ActiveRoute {
    epoch: Epoch,
    revoked: bool,
    relays: Vec<Relay>,
}

/// Single-owner reactor. Never share/clone a relay descriptor. Policies are
/// installed when the actor starts; a fenced epoch cannot be reactivated on
/// the same actor. Epoch rollover will require a fresh trusted broker.
pub(crate) struct Broker {
    registrations: Option<Receiver<Registration>>,
    fences: Option<Receiver<Fence>>,
    trip: Arc<AtomicBool>,
    wake: UnixStream,
    routes: BTreeMap<RouteKey, ActiveRoute>,
    relay_count: usize,
    control_closed: bool,
}

impl Broker {
    pub(crate) fn new(
        routes: impl IntoIterator<Item = (RouteKey, Epoch)>,
    ) -> io::Result<(Self, BrokerControl)> {
        let mut installed = BTreeMap::new();
        for (key, epoch) in routes {
            if installed.len() >= MAX_ROUTES || installed.contains_key(&key) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate or excessive route policy",
                ));
            }
            installed.insert(
                key,
                ActiveRoute {
                    epoch,
                    revoked: false,
                    relays: Vec::new(),
                },
            );
        }
        let (wake_write, wake) = UnixStream::pair()?;
        wake_write.set_nonblocking(true)?;
        wake.set_nonblocking(true)?;
        let (register, registrations) = mpsc::sync_channel(REGISTRATION_CAPACITY);
        let (revoke, fences) = mpsc::sync_channel(FENCE_CAPACITY);
        let trip = Arc::new(AtomicBool::new(false));
        Ok((
            Self {
                registrations: Some(registrations),
                fences: Some(fences),
                trip: Arc::clone(&trip),
                wake,
                routes: installed,
                relay_count: 0,
                control_closed: false,
            },
            BrokerControl {
                registrations: register,
                fences: revoke,
                trip,
                wake: wake_write,
            },
        ))
    }

    fn route_exact(&mut self, key: RouteKey, epoch: Epoch) -> Result<&mut ActiveRoute, Refusal> {
        let route = self.routes.get_mut(&key).ok_or(Refusal::RouteMissing)?;
        if route.epoch != epoch {
            return Err(Refusal::StaleEpoch);
        }
        Ok(route)
    }

    fn register(&mut self, handoff: RetainedHandoff, now: Instant) -> Result<(), Refusal> {
        let capacity = self.relay_count >= MAX_RELAYS;
        let route = self.route_exact(handoff.route, handoff.epoch)?;
        if route.revoked {
            return Err(Refusal::Revoked);
        }
        if capacity || route.relays.len() >= MAX_RELAYS_PER_ROUTE {
            return Err(Refusal::AtCapacity);
        }
        let relay = Relay::new(
            handoff.caller,
            handoff.service,
            handoff.epoch,
            handoff.setup,
            now,
        )
        .map_err(|_| Refusal::InvalidHandoff)?;
        route.relays.push(relay);
        self.relay_count += 1;
        Ok(())
    }

    fn revoke(&mut self, key: RouteKey, epoch: Epoch) -> Result<Revoked, Refusal> {
        let route = self.route_exact(key, epoch)?;
        route.revoked = true;
        let closed_relays = route.relays.len();
        for mut relay in route.relays.drain(..) {
            // All relays are inserted only after checking this exact epoch.
            if relay.revoke(epoch).is_err() {
                // Dropping closes the descriptor even if the invariant broke.
                drop(relay);
            }
        }
        self.relay_count -= closed_relays;
        Ok(Revoked {
            route: key,
            epoch,
            closed_relays,
        })
    }

    fn close_control(&mut self) {
        for route in self.routes.values_mut() {
            route.revoked = true;
            for mut relay in route.relays.drain(..) {
                let _ = relay.revoke(route.epoch);
            }
        }
        self.relay_count = 0;
        self.control_closed = true;
        self.trip.store(true, Ordering::Release);
        self.registrations.take();
        self.fences.take();
    }

    // Returns whether this fence batch exhausted its finite work budget.
    fn drain_fences(&mut self, progress: &mut bool) -> bool {
        for _ in 0..FENCE_CAPACITY {
            if self.trip.load(Ordering::Acquire) {
                self.close_control();
                return false;
            }
            match self.fences.as_ref().expect("live fence lane").try_recv() {
                Ok((key, epoch, reply)) => {
                    let _ = reply.try_send(self.revoke(key, epoch));
                    *progress = true;
                }
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => {
                    self.close_control();
                    return false;
                }
            }
        }
        true
    }

    /// One deterministic control/data turn. Outstanding control is serviced
    /// before data; if bounded draining uses up its budget the reactor
    /// skips data for this turn entirely. Control arriving during data
    /// linearizes at the next control turn, never retroactively.
    pub(crate) fn turn(&mut self, mut clock: impl FnMut() -> Instant) -> io::Result<bool> {
        if self.control_closed {
            return Ok(false);
        }
        let mut wake = [0; REGISTRATION_CAPACITY + FENCE_CAPACITY];
        match self.wake.read(&mut wake) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                self.close_control();
                return Err(error);
            }
        }
        let mut progress = false;
        if self.drain_fences(&mut progress) || self.control_closed {
            return Ok(progress);
        }
        let mut registrations_drained = false;
        for _ in 0..REGISTRATION_CAPACITY {
            match self
                .registrations
                .as_ref()
                .expect("live registration lane")
                .try_recv()
            {
                Ok((handoff, reply)) => {
                    if reply.try_send(self.register(handoff, clock())).is_err() {
                        // A lost response does not leave newly registered
                        // endpoints serving without a control acknowledgement.
                        self.close_control();
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "registration reply dropped",
                        ));
                    }
                    progress = true;
                }
                Err(TryRecvError::Empty) => {
                    registrations_drained = true;
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    self.close_control();
                    return Ok(false);
                }
            }
        }
        if self.drain_fences(&mut progress) || self.control_closed || !registrations_drained {
            return Ok(progress);
        }
        for route in self.routes.values_mut() {
            let before = route.relays.len();
            route.relays.retain_mut(|relay| {
                match relay.turn((!route.revoked).then_some(route.epoch), &mut clock) {
                    Turn::Closed(_) => {
                        progress = true;
                        false
                    }
                    Turn::Progress => {
                        progress = true;
                        true
                    }
                    Turn::Waiting => true,
                }
            });
            self.relay_count -= before - route.relays.len();
        }
        Ok(progress)
    }

    /// Drive one turn and, only if idle, wait on kernel readiness or the
    /// earliest accounting deadline. Bounded by both max_wait and MAX_WAIT.
    /// A caller repeatedly invokes this while its trusted control is live.
    pub(crate) fn poll_once(&mut self, max_wait: Duration) -> io::Result<bool> {
        if self.turn(Instant::now)? || self.control_closed || max_wait.is_zero() {
            return Ok(!self.control_closed);
        }
        let now = Instant::now();
        let mut wait = max_wait.min(MAX_WAIT);
        let mut fds = Vec::with_capacity(1 + 2 * self.relay_count);
        fds.push(libc::pollfd {
            fd: self.wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for relay in self.routes.values().flat_map(|route| &route.relays) {
            wait = wait.min(relay.next_deadline(now).map_or(Duration::ZERO, |deadline| {
                deadline.saturating_duration_since(now)
            }));
            if let Some(interest) = relay.poll_interests() {
                for (fd, readable, writable) in interest {
                    let events = (if readable { libc::POLLIN } else { 0 })
                        | (if writable { libc::POLLOUT } else { 0 });
                    if events != 0 {
                        fds.push(libc::pollfd {
                            fd: fd.as_raw_fd(),
                            events,
                            revents: 0,
                        });
                    }
                }
            }
        }
        // Round a positive sub-millisecond budget down: never sleep past a
        // relay deadline because of conversion. All descriptors stay owned by
        // this broker across the call; poll writes only the supplied array.
        let result = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                wait.as_millis() as libc::c_int,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                self.close_control();
                return Err(error);
            }
        }
        self.turn(Instant::now)?;
        Ok(!self.control_closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    fn key(id: u128) -> RouteKey {
        RouteKey(NonZeroU128::new(id).unwrap())
    }

    fn epoch(revision: u64) -> Epoch {
        Epoch {
            incarnation: NonZeroU128::new(1).unwrap(),
            revision: NonZeroU64::new(revision).unwrap(),
        }
    }

    fn sockets(
        route: RouteKey,
        epoch: Epoch,
        now: Instant,
    ) -> (RetainedHandoff, UnixStream, UnixStream) {
        let (incoming, caller) = UnixStream::pair().unwrap();
        let (outgoing, service) = UnixStream::pair().unwrap();
        for peer in [&caller, &service] {
            peer.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        let handoff = RetainedHandoff::new(
            route,
            epoch,
            incoming,
            outgoing,
            SetupBudget::new(now).unwrap(),
        )
        .unwrap();
        (handoff, caller, service)
    }

    #[test]
    fn revoke_precedes_queued_data_and_ack_requires_endpoint_drop() {
        let now = Instant::now();
        let (mut broker, control) = Broker::new([(key(1), epoch(1)), (key(2), epoch(1))]).unwrap();
        let (handoff, mut caller, mut service) = sockets(key(1), epoch(1), now);
        let (second, mut other_caller, mut other_service) = sockets(key(2), epoch(1), now);
        let registered = control.register(handoff).unwrap();
        let other_registered = control.register(second).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(registered.try_recv().unwrap(), Ok(()));
        assert_eq!(other_registered.try_recv().unwrap(), Ok(()));
        caller.write_all(b"not forwarded").unwrap();
        broker.turn(|| now).unwrap(); // Queue bytes inside the relay only.
        let revoked = control.revoke(key(1), epoch(1)).unwrap();
        assert!(matches!(revoked.try_recv(), Err(TryRecvError::Empty)));
        broker.turn(|| now).unwrap();
        assert_eq!(revoked.try_recv().unwrap().unwrap().closed_relays, 1);
        let mut byte = [0; 1];
        assert_eq!(service.read(&mut byte).unwrap(), 0);
        assert_eq!(caller.read(&mut byte).unwrap(), 0);

        other_caller.write_all(b"still live").unwrap();
        broker.turn(|| now).unwrap();
        broker.turn(|| now).unwrap();
        let mut payload = [0; 10];
        other_service.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"still live");

        let (later, _, _) = sockets(key(1), epoch(1), now);
        let refused = control.register(later).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(refused.try_recv().unwrap(), Err(Refusal::Revoked));
    }

    #[test]
    fn stale_epochs_do_not_register_or_revoke_the_current_route() {
        let now = Instant::now();
        let (mut broker, control) = Broker::new([(key(1), epoch(2))]).unwrap();
        let (fresh, mut caller, mut service) = sockets(key(1), epoch(2), now);
        let (stale, _, _) = sockets(key(1), epoch(1), now);
        let old = control.register(stale).unwrap();
        let current = control.register(fresh).unwrap();
        let revoke = control.revoke(key(1), epoch(1)).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(current.try_recv().unwrap(), Ok(()));
        assert_eq!(old.try_recv().unwrap(), Err(Refusal::StaleEpoch));
        assert_eq!(revoke.try_recv().unwrap(), Err(Refusal::StaleEpoch));
        caller.write_all(b"x").unwrap();
        broker.turn(|| now).unwrap();
        broker.turn(|| now).unwrap();
        let mut payload = [0; 1];
        service.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"x");
    }

    #[test]
    fn capacity_setup_and_control_disconnect_fail_closed() {
        let now = Instant::now();
        let (mut broker, control) = Broker::new([(key(1), epoch(1)), (key(2), epoch(1))]).unwrap();
        let mut peers = Vec::new();
        let mut replies = Vec::new();
        for _ in 0..3 {
            let (stream, caller, service) = sockets(key(1), epoch(1), now);
            replies.push(control.register(stream).unwrap());
            peers.push((caller, service));
        }
        let (late, _, _) = sockets(key(2), epoch(1), now - Duration::from_secs(2));
        let old = control.register(late).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(replies[0].try_recv().unwrap(), Ok(()));
        assert_eq!(replies[1].try_recv().unwrap(), Ok(()));
        assert_eq!(replies[2].try_recv().unwrap(), Err(Refusal::AtCapacity));
        assert_eq!(old.try_recv().unwrap(), Err(Refusal::InvalidHandoff));
        drop(control);
        assert!(!broker.poll_once(Duration::from_millis(20)).unwrap());
        for (mut caller, mut service) in peers {
            assert_eq!(caller.read(&mut [0; 1]).unwrap(), 0);
            assert_eq!(service.read(&mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn full_registration_queue_cannot_delay_fencing_buffered_data() {
        let now = Instant::now();
        let (mut broker, control) = Broker::new([(key(1), epoch(1))]).unwrap();
        let (handoff, mut caller, mut service) = sockets(key(1), epoch(1), now);
        let registered = control.register(handoff).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(registered.try_recv().unwrap(), Ok(()));
        caller.write_all(b"should not cross").unwrap();
        broker.turn(|| now).unwrap();
        let pending: Vec<_> = (0..REGISTRATION_CAPACITY)
            .map(|_| control.register(sockets(key(1), epoch(1), now).0).unwrap())
            .collect();
        assert!(matches!(
            control.register(sockets(key(1), epoch(1), now).0),
            Err(SubmitError::Busy)
        ));
        let revoked = control.revoke(key(1), epoch(1)).unwrap();
        assert!(matches!(revoked.try_recv(), Err(TryRecvError::Empty)));
        broker.turn(|| now).unwrap();
        assert_eq!(revoked.try_recv().unwrap().unwrap().closed_relays, 1);
        assert_eq!(service.read(&mut [0; 1]).unwrap(), 0);
        assert!(
            pending
                .iter()
                .all(|reply| reply.try_recv().unwrap() == Err(Refusal::Revoked))
        );
    }

    #[test]
    fn saturated_fence_queue_closes_the_broker_without_an_ack() {
        let now = Instant::now();
        let (mut broker, control) = Broker::new([(key(1), epoch(1))]).unwrap();
        let (handoff, _, mut service) = sockets(key(1), epoch(1), now);
        let registered = control.register(handoff).unwrap();
        broker.turn(|| now).unwrap();
        assert_eq!(registered.try_recv().unwrap(), Ok(()));
        let replies: Vec<_> = (0..FENCE_CAPACITY)
            .map(|_| control.revoke(key(1), epoch(1)).unwrap())
            .collect();
        assert!(matches!(
            control.revoke(key(1), epoch(1)),
            Err(SubmitError::FenceOverload)
        ));
        assert!(!broker.poll_once(Duration::ZERO).unwrap());
        assert_eq!(service.read(&mut [0; 1]).unwrap(), 0);
        assert!(
            replies
                .iter()
                .all(|reply| matches!(reply.try_recv(), Err(TryRecvError::Disconnected)))
        );
    }
}
