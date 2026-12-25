use super::endpoint::{Endpoint, LocalSocket, lock_until};
use micro_rpc::ByteStream;
use micro_rpc::route::{EndpointKey, EndpointRole, RouteBinding, RouteResult, serve_route};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 64;

/// Exact local guest launch and independently reviewed route epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestRun {
    /// Trusted broker installation.
    pub installation: [u8; 16],
    /// Independently established broker incarnation.
    pub incarnation: [u8; 16],
    /// Manifest revision digest.
    pub epoch: [u8; 32],
    /// Exact project scope digest.
    pub scope_digest: [u8; 32],
    /// This guest's canonical run identity, not wire-supplied.
    pub run: EndpointKey,
}

impl GuestRun {
    fn validate(&self) -> io::Result<()> {
        insist(
            self.installation != [0; 16]
                && self.incarnation != [0; 16]
                && self.epoch != [0; 32]
                && self.scope_digest != [0; 32]
                && valid_key(&self.run),
            "invalid independently bound guest run",
        )
    }

    fn check(&self, binding: &RouteBinding, role: EndpointRole) -> io::Result<()> {
        let local = match role {
            EndpointRole::Source => &binding.source,
            EndpointRole::Destination => &binding.destination,
        };
        insist(
            binding.installation == self.installation
                && binding.incarnation == self.incarnation
                && binding.epoch == self.epoch
                && binding.scope_digest == self.scope_digest
                && binding.role == role
                && local == &self.run
                && valid_key(&binding.source)
                && valid_key(&binding.destination)
                && binding.source.machine_digest != binding.destination.machine_digest
                && binding.challenge != [0; 32]
                && binding.stream != [0; 16]
                && binding.port != 0,
            "route does not belong to exact local run and epoch",
        )
    }
}

fn valid_key(key: &EndpointKey) -> bool {
    key.machine_digest != [0; 32] && key.generation != [0; 16] && key.attempt != [0; 16]
}

pub(super) fn insist(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, reason))
    }
}

/// Local endpoint status, not independent host terminal proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteStatus {
    /// Registered, no service connection effect.
    Prepared,
    /// Exact endpoint opened.
    Active,
    /// New effects refused; explicit close acknowledgement pending.
    Revoking,
    /// Exact local socket closed after admitted socket calls completed.
    Drained,
    /// Uncertain effect or acknowledgement; custody remains fenced.
    Held,
}

#[derive(Debug)]
pub(super) struct Gate {
    pub(super) status: RouteStatus,
    pub(super) claimed: bool,
    pub(super) opened: bool,
    pub(super) socket: Option<LocalSocket>,
    pub(super) shut_down: bool,
}

#[derive(Debug)]
pub(super) struct Session {
    pub(super) binding: RouteBinding,
    pub(super) registry_closed: Arc<AtomicBool>,
    pub(super) revoked: AtomicBool,
    pub(super) aborted: AtomicBool,
    pub(super) gate: Mutex<Gate>,
}

/// Opaque single-use server-side lease. Not cloneable or wire-decodable.
#[derive(Debug)]
pub struct RouteLease(Arc<Session>);

/// Exact local control handle minted with its one-use lease.
#[derive(Debug)]
pub struct RouteControl(Arc<Session>);

/// Guest-owned registry of independently admitted sessions.
///
/// Valid for one exact run and broker incarnation. Bounded terminal
/// tombstones prevent session ID reuse. A new registry requires verified
/// fresh authority and independent resolution of prior custody.
#[derive(Debug)]
pub struct RouteRegistry {
    run: GuestRun,
    services: BTreeSet<u16>,
    sessions: BTreeMap<[u8; 16], Arc<Session>>,
    closed: Arc<AtomicBool>,
}

impl RouteRegistry {
    /// Construct from trusted launch identity and approved ports.
    ///
    /// # Errors
    ///
    /// Invalid identity, duplicate or zero ports, or excess services.
    /// An empty port set grants no routes.
    pub fn new(run: GuestRun, ports: &[u16]) -> io::Result<Self> {
        run.validate()?;
        let services: BTreeSet<_> = ports.iter().copied().collect();
        insist(
            services.len() == ports.len() && ports.len() <= MAX_SESSIONS && !services.contains(&0),
            "invalid service registry",
        )?;
        Ok(Self {
            run,
            services,
            sessions: BTreeMap::new(),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Prepare source with private already-held local stream.
    ///
    /// # Errors
    ///
    /// Foreign identity, role, port, duplicate route or closed admission.
    pub fn prepare_source(
        &mut self,
        binding: RouteBinding,
        stream: UnixStream,
    ) -> io::Result<(RouteLease, RouteControl)> {
        self.prepare(
            binding,
            EndpointRole::Source,
            Some(LocalSocket::Private(stream)),
        )
    }

    /// Prepare destination for a pre-registered loopback service.
    ///
    /// # Errors
    ///
    /// Foreign identity, role, port, duplicate route or closed admission.
    pub fn prepare_destination(
        &mut self,
        binding: RouteBinding,
    ) -> io::Result<(RouteLease, RouteControl)> {
        self.prepare(binding, EndpointRole::Destination, None)
    }

    fn prepare(
        &mut self,
        binding: RouteBinding,
        role: EndpointRole,
        socket: Option<LocalSocket>,
    ) -> io::Result<(RouteLease, RouteControl)> {
        self.check_prepare(&binding, role)?;
        let session = Arc::new(Session {
            binding,
            registry_closed: Arc::clone(&self.closed),
            revoked: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            gate: Mutex::new(Gate {
                status: RouteStatus::Prepared,
                claimed: false,
                opened: false,
                socket,
                shut_down: false,
            }),
        });
        self.sessions
            .insert(session.binding.stream, Arc::clone(&session));
        Ok((RouteLease(Arc::clone(&session)), RouteControl(session)))
    }

    pub(super) fn check_prepare(
        &self,
        binding: &RouteBinding,
        role: EndpointRole,
    ) -> io::Result<()> {
        self.run.check(binding, role)?;
        insist(
            !self.closed.load(Ordering::Acquire),
            "route admission closed",
        )?;
        insist(
            self.services.contains(&binding.port),
            "service not registered",
        )?;
        insist(
            self.sessions.len() < MAX_SESSIONS && !self.sessions.contains_key(&binding.stream),
            "route inventory or duplicate session limit",
        )?;
        Ok(())
    }

    fn owns(&self, session: &Arc<Session>) -> io::Result<()> {
        insist(
            self.sessions
                .get(&session.binding.stream)
                .is_some_and(|stored| Arc::ptr_eq(stored, session)),
            "foreign route lease or control",
        )
    }

    /// Serve exactly one pre-admitted route over a retained transport.
    ///
    /// The caller must establish provider authentication independently; no
    /// lease may be obtained from the bytes on this transport.
    ///
    /// # Errors
    ///
    /// Foreign, duplicate or revoked lease; uncertain I/O holds custody.
    pub fn serve<S: ByteStream>(
        &self,
        stream: S,
        lease: RouteLease,
        deadline: Instant,
    ) -> RouteResult<()> {
        let session = lease.0;
        self.owns(&session)?;
        {
            let mut gate = lock_until(&session.gate, deadline)?;
            insist(
                !self.closed.load(Ordering::Acquire)
                    && !session.revoked.load(Ordering::Acquire)
                    && gate.status == RouteStatus::Prepared
                    && !gate.claimed,
                "route lease admission closed",
            )?;
            gate.claimed = true;
        }
        let mut endpoint = Endpoint::new(Arc::clone(&session));
        let result =
            serve_route(stream, &session.binding, &mut endpoint, deadline).and_then(|()| {
                let mut gate = lock_until(&session.gate, deadline)?;
                insist(
                    gate.opened
                        && gate.shut_down
                        && gate.socket.is_none()
                        && gate.status == RouteStatus::Revoking
                        && !session.aborted.load(Ordering::Acquire),
                    "route completion not proven",
                )?;
                gate.status = RouteStatus::Drained;
                drop(gate);
                Ok(())
            });
        if result.is_err() {
            endpoint.fence(Instant::now() + Duration::from_secs(2));
        }
        result
    }

    /// Read exact status without treating absence as drain.
    ///
    /// # Errors
    ///
    /// Foreign handle or unavailable gate.
    pub fn status(&self, control: &RouteControl, deadline: Instant) -> io::Result<RouteStatus> {
        self.owns(&control.0)?;
        let gate = lock_until(&control.0.gate, deadline)?;
        Ok(if control.0.aborted.load(Ordering::Acquire) {
            RouteStatus::Held
        } else {
            gate.status
        })
    }

    /// Close admission and fence the exact local socket.
    ///
    /// Revocation must not be mistaken for explicit drain; the exact
    /// control connection still needs its CLOSE and DRAINED exchange.
    ///
    /// # Errors
    ///
    /// Foreign handle, expired gate acquisition or uncertain shutdown.
    pub fn revoke(&self, control: &RouteControl, deadline: Instant) -> io::Result<RouteStatus> {
        self.owns(&control.0)?;
        Self::revoke_session(&control.0, deadline)
    }

    fn revoke_session(session: &Session, deadline: Instant) -> io::Result<RouteStatus> {
        session.revoked.store(true, Ordering::Release);
        let result = (|| {
            let mut gate = lock_until(&session.gate, deadline)?;
            if session.aborted.load(Ordering::Acquire) {
                return Ok(RouteStatus::Held);
            }
            if gate.status == RouteStatus::Drained {
                return Ok(RouteStatus::Drained);
            }
            gate.status = RouteStatus::Revoking;
            gate.shutdown_socket()?;
            drop(gate);
            Ok(RouteStatus::Revoking)
        })();
        if result.is_err() {
            session.aborted.store(true, Ordering::Release);
        }
        result
    }

    /// Close all registry admission and revoke exact active sessions.
    ///
    /// # Errors
    ///
    /// Bounded revocation cannot finish; admission remains closed.
    pub fn revoke_all(&self, deadline: Instant) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        for session in self.sessions.values() {
            session.revoked.store(true, Ordering::Release);
        }
        let mut failed = false;
        for session in self.sessions.values() {
            failed |= matches!(
                Self::revoke_session(session, deadline),
                Ok(RouteStatus::Held) | Err(_)
            );
        }
        insist(!failed, "route revocation incomplete")
    }

    /// Check local shutdown barrier after all admission is closed.
    ///
    /// # Errors
    ///
    /// Any local endpoint, error or unconfirmed drain remains.
    pub fn confirm_local_drain(&self, deadline: Instant) -> io::Result<()> {
        insist(
            self.closed.load(Ordering::Acquire),
            "route admission still open",
        )?;
        for session in self.sessions.values() {
            let gate = lock_until(&session.gate, deadline)?;
            insist(
                !session.aborted.load(Ordering::Acquire)
                    && gate.status == RouteStatus::Drained
                    && gate.socket.is_none(),
                "route local drain unconfirmed",
            )?;
        }
        Ok(())
    }
}
