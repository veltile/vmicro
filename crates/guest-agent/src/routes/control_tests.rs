use super::{AuthenticatedRouteChannel, GuestRouteController};
use micro_rpc::route::{
    CommittedRoutePeer, EndpointKey, EndpointRole, Flow, OwnedRoutePair, RelayStep, RouteBinding,
    RouteBootProfile, RouteDrainFence, RouteFence, RoutePeerIdentity, RouteResult, RouteRule,
};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::net::UnixStream;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

fn binding(role: EndpointRole, port: u16) -> RouteBinding {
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
        port,
        role,
        challenge: match role {
            EndpointRole::Source => [12; 32],
            EndpointRole::Destination => [13; 32],
        },
    }
}

fn profile(binding: &RouteBinding) -> RouteBootProfile {
    RouteBootProfile {
        installation: binding.installation,
        incarnation: binding.incarnation,
        epoch: binding.epoch,
        scope_digest: binding.scope_digest,
        local: match binding.role {
            EndpointRole::Source => binding.source.clone(),
            EndpointRole::Destination => binding.destination.clone(),
        },
        rules: vec![RouteRule {
            source: binding.source.machine_digest,
            destination: binding.destination.machine_digest,
            port: binding.port,
        }],
    }
}

fn cmdline(binding: &RouteBinding) -> RouteResult<String> {
    let (attempt, nonce) = match binding.role {
        EndpointRole::Source => ("08".repeat(16), "14".repeat(16)),
        EndpointRole::Destination => ("0b".repeat(16), "15".repeat(16)),
    };
    Ok(format!(
        "root=/dev/vda vmagent.shutdown_attempt={attempt} vmagent.shutdown_nonce={nonce} vmagent.route_profile={}",
        profile(binding).encode()?
    ))
}

fn d() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

#[derive(Debug)]
struct Peer {
    identity: RoutePeerIdentity,
    stream: Mutex<Option<UnixStream>>,
    live: AtomicBool,
    dials: AtomicUsize,
}

impl Peer {
    fn new(binding: &RouteBinding, stream: UnixStream) -> Self {
        let profile = profile(binding);
        Self {
            identity: RoutePeerIdentity {
                scope_digest: binding.scope_digest,
                endpoint: profile.local,
                boot_nonce: match binding.role {
                    EndpointRole::Source => [0x14; 16],
                    EndpointRole::Destination => [0x15; 16],
                },
            },
            stream: Mutex::new(Some(stream)),
            live: AtomicBool::new(true),
            dials: AtomicUsize::new(0),
        }
    }
}

impl CommittedRoutePeer for Peer {
    type Stream = UnixStream;
    fn identity(&self) -> RouteResult<RoutePeerIdentity> {
        Ok(self.identity.clone())
    }
    fn verify(&self) -> RouteResult<()> {
        if !self.live.load(Ordering::Acquire) {
            return Err(io::Error::other("fixture provider stale").into());
        }
        Ok(())
    }
    fn dial(&self, _: Instant) -> RouteResult<UnixStream> {
        self.verify()?;
        self.dials.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .stream
            .lock()
            .map_err(|_| io::Error::other("fixture lock poisoned"))?
            .take()
            .ok_or_else(|| io::Error::other("no held fixture stream"))?)
    }
}

struct Policy {
    allow: usize,
    drained: bool,
}

impl RouteFence for Policy {
    fn admitted<T>(
        &mut self,
        _: &RouteBinding,
        effect: impl FnOnce() -> RouteResult<T>,
    ) -> RouteResult<T> {
        if self.allow == 0 || self.drained {
            return Err(io::Error::other("fixture policy revoked").into());
        }
        self.allow -= 1;
        effect()
    }
}

impl RouteDrainFence for Policy {
    fn drain<T>(
        &mut self,
        _: &RouteBinding,
        effect: impl FnOnce() -> RouteResult<T>,
    ) -> RouteResult<T> {
        if !self.drained {
            return Err(io::Error::other("fixture lacks exclusive drain").into());
        }
        effect()
    }
}

fn joined<T>(result: thread::Result<T>) -> io::Result<T> {
    result.map_err(|_| io::Error::other("fixture panicked"))
}

struct Fixture {
    source_binding: RouteBinding,
    dest_binding: RouteBinding,
    source: GuestRouteController,
    dest: GuestRouteController,
    source_peer: Peer,
    dest_peer: Peer,
    source_guest: UnixStream,
    dest_guest: UnixStream,
    application: UnixStream,
    service: TcpListener,
}

impl Fixture {
    fn new() -> RouteResult<Self> {
        let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        service.set_nonblocking(true)?;
        let port = service.local_addr()?.port();
        let source_binding = binding(EndpointRole::Source, port);
        let dest_binding = binding(EndpointRole::Destination, port);
        let mut source = GuestRouteController::from_cmdline(&cmdline(&source_binding)?)?;
        let dest = GuestRouteController::from_cmdline(&cmdline(&dest_binding)?)?;
        let (source_local, application) = UnixStream::pair()?;
        application.set_read_timeout(Some(Duration::from_secs(2)))?;
        source.install_source(profile(&source_binding).rules[0], source_local)?;
        let (source_host, source_guest) = UnixStream::pair()?;
        let (dest_host, dest_guest) = UnixStream::pair()?;
        let source_peer = Peer::new(&source_binding, source_host);
        let dest_peer = Peer::new(&dest_binding, dest_host);
        Ok(Self {
            source_binding,
            dest_binding,
            source,
            dest,
            source_peer,
            dest_peer,
            source_guest,
            dest_guest,
            application,
            service,
        })
    }
}

#[test]
fn owned_pair_provisions_both_boot_profiles_then_relays_and_drains() -> RouteResult<()> {
    let Fixture {
        source_binding,
        dest_binding,
        mut source,
        mut dest,
        source_peer,
        dest_peer,
        source_guest,
        dest_guest,
        mut application,
        service,
    } = Fixture::new()?;
    thread::scope(|scope| -> RouteResult<()> {
        let source_worker = scope.spawn(move || {
            source.serve(AuthenticatedRouteChannel::fixture(source_guest), d())?;
            source.before_shutdown(d())
        });
        let dest_worker = scope.spawn(move || {
            dest.serve(AuthenticatedRouteChannel::fixture(dest_guest), d())?;
            dest.before_shutdown(d())
        });
        let mut policy = Policy {
            allow: 10,
            drained: false,
        };
        let mut route = OwnedRoutePair::open(
            (&source_peer, &dest_peer),
            (source_binding, dest_binding),
            ([31; 16], [32; 16]),
            d(),
            &mut policy,
        )?;
        let (mut local, _) = service.accept()?;
        local.set_read_timeout(Some(Duration::from_secs(2)))?;
        application.write_all(b"request")?;
        assert_eq!(
            route.relay_once(Flow::Request, &mut policy)?,
            RelayStep::Forwarded(7)
        );
        let mut request = [0; 7];
        local.read_exact(&mut request)?;
        assert_eq!(&request, b"request");
        local.write_all(b"reply")?;
        assert_eq!(
            route.relay_once(Flow::Response, &mut policy)?,
            RelayStep::Forwarded(5)
        );
        let mut reply = [0; 5];
        application.read_exact(&mut reply)?;
        assert_eq!(&reply, b"reply");
        policy.drained = true;
        route.drain(&mut policy)?;
        joined(source_worker.join())??;
        joined(dest_worker.join())??;
        assert_eq!(source_peer.dials.load(Ordering::Relaxed), 1);
        assert_eq!(dest_peer.dials.load(Ordering::Relaxed), 1);
        Ok(())
    })
}

#[test]
fn foreign_current_attempt_refuses_before_any_dial() -> RouteResult<()> {
    let mut fixture = Fixture::new()?;
    fixture.source_peer.identity.endpoint.attempt[0] ^= 1;
    let mut policy = Policy {
        allow: 10,
        drained: false,
    };
    assert!(
        OwnedRoutePair::open(
            (&fixture.source_peer, &fixture.dest_peer),
            (fixture.source_binding, fixture.dest_binding),
            ([31; 16], [32; 16]),
            d(),
            &mut policy
        )
        .is_err()
    );
    assert_eq!(fixture.source_peer.dials.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.dest_peer.dials.load(Ordering::Relaxed), 0);
    assert_eq!(policy.allow, 10);
    Ok(())
}

#[test]
fn wrong_boot_nonce_fails_prepare_before_destination_connect() -> RouteResult<()> {
    let Fixture {
        source_binding,
        dest_binding,
        mut source,
        mut dest,
        mut source_peer,
        dest_peer,
        source_guest,
        dest_guest,
        service,
        ..
    } = Fixture::new()?;
    source_peer.identity.boot_nonce[0] ^= 1;
    thread::scope(|scope| -> RouteResult<()> {
        let a = scope
            .spawn(move || source.serve(AuthenticatedRouteChannel::fixture(source_guest), d()));
        let b =
            scope.spawn(move || dest.serve(AuthenticatedRouteChannel::fixture(dest_guest), d()));
        let mut policy = Policy {
            allow: 10,
            drained: false,
        };
        assert!(
            OwnedRoutePair::open(
                (&source_peer, &dest_peer),
                (source_binding, dest_binding),
                ([31; 16], [32; 16]),
                d(),
                &mut policy
            )
            .is_err()
        );
        assert!(joined(a.join())?.is_err());
        assert!(joined(b.join())?.is_err());
        let Err(e) = service.accept() else {
            return Err(io::Error::other("unexpected connection").into());
        };
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        Ok(())
    })
}

#[test]
fn revoke_before_write_keeps_both_guest_shutdown_barriers_held() -> RouteResult<()> {
    let Fixture {
        source_binding,
        dest_binding,
        mut source,
        mut dest,
        source_peer,
        dest_peer,
        source_guest,
        dest_guest,
        mut application,
        service,
    } = Fixture::new()?;
    thread::scope(|scope| -> RouteResult<()> {
        let a = scope.spawn(move || {
            let result = source.serve(AuthenticatedRouteChannel::fixture(source_guest), d());
            (result, source.before_shutdown(d()))
        });
        let b = scope.spawn(move || {
            let result = dest.serve(AuthenticatedRouteChannel::fixture(dest_guest), d());
            (result, dest.before_shutdown(d()))
        });
        // 2 dials, 2 provisions, 2 opens, then one read. The write is denied.
        let mut policy = Policy {
            allow: 7,
            drained: false,
        };
        let mut route = OwnedRoutePair::open(
            (&source_peer, &dest_peer),
            (source_binding, dest_binding),
            ([31; 16], [32; 16]),
            d(),
            &mut policy,
        )?;
        let (mut local, _) = service.accept()?;
        local.set_read_timeout(Some(Duration::from_secs(2)))?;
        application.write_all(b"must not arrive")?;
        assert!(route.relay_once(Flow::Request, &mut policy).is_err());
        policy.drained = true;
        assert!(route.drain(&mut policy).is_err());
        let (a, ad) = joined(a.join())?;
        let (b, bd) = joined(b.join())?;
        assert!(a.is_err() && ad.is_err() && b.is_err() && bd.is_err());
        let mut bytes = Vec::new();
        local.read_to_end(&mut bytes)?;
        assert_eq!(bytes, [] as [u8; 0]);
        Ok(())
    })
}

#[test]
fn non_host_unix_stream_and_missing_or_duplicate_boot_pin_refused() -> RouteResult<()> {
    let (stream, _) = UnixStream::pair()?;
    assert!(AuthenticatedRouteChannel::from_vsock(stream).is_err());
    assert!(GuestRouteController::from_cmdline("root=/dev/vda").is_err());
    let approved = binding(EndpointRole::Source, 8080);
    let valid = cmdline(&approved)?;
    assert!(GuestRouteController::from_cmdline(&valid).is_ok());
    assert!(
        GuestRouteController::from_cmdline(&format!(
            "{valid} vmagent.shutdown_attempt={}",
            "08".repeat(16)
        ))
        .is_err()
    );
    assert!(
        GuestRouteController::from_cmdline(&valid.replacen(&"08".repeat(16), &"01".repeat(16), 1))
            .is_err()
    );
    let mut bad = profile(&approved);
    bad.rules[0].port = 0;
    assert!(bad.encode().is_err());
    Ok(())
}
