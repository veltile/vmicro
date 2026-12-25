use super::{GuestRun, RouteRegistry, RouteStatus};
use micro_rpc::route::{
    EndpointKey, EndpointRole, Flow, RelayStep, RouteBinding, RouteClient, RouteFence, RoutePair,
    RouteRead, RouteResult,
};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::net::UnixStream;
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

fn run(binding: &RouteBinding) -> GuestRun {
    GuestRun {
        installation: binding.installation,
        incarnation: binding.incarnation,
        epoch: binding.epoch,
        scope_digest: binding.scope_digest,
        run: match binding.role {
            EndpointRole::Source => binding.source.clone(),
            EndpointRole::Destination => binding.destination.clone(),
        },
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

fn joined<T>(result: thread::Result<T>) -> io::Result<T> {
    result.map_err(|_| io::Error::other("route fixture worker panicked"))
}

fn no_connection(listener: &TcpListener) -> io::Result<()> {
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        _ => Err(io::Error::other("unexpected service connection")),
    }
}

#[test]
fn source_held_stream_requires_explicit_close_before_shutdown() -> RouteResult<()> {
    let approved = binding(EndpointRole::Source, 8080);
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    let (source, mut application) = UnixStream::pair()?;
    application.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (lease, control) = registry.prepare_source(approved.clone(), source)?;
    let (host, guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let worker = scope.spawn(|| registry.serve(guest, lease, deadline()));
        let mut client = RouteClient::open(host, approved, deadline())?;
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Active);
        application.write_all(b"request")?;
        assert_eq!(client.pull()?, RouteRead::Data(b"request".to_vec()));
        client.push(b"response")?;
        let mut bytes = [0; 8];
        application.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"response");
        assert!(registry.confirm_local_drain(deadline()).is_err());
        client.close()?;
        joined(worker.join())??;
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Drained);
        registry.revoke_all(deadline())?;
        registry.confirm_local_drain(deadline()).map_err(Into::into)
    })
}

#[test]
fn destination_connects_only_approved_loopback_and_returns_bytes() -> RouteResult<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let approved = binding(EndpointRole::Destination, port);
    let mut registry = RouteRegistry::new(run(&approved), &[port])?;
    let (lease, control) = registry.prepare_destination(approved.clone())?;
    let (host, guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let worker = scope.spawn(|| registry.serve(guest, lease, deadline()));
        let mut client = RouteClient::open(host, approved, deadline())?;
        let (mut service, peer) = listener.accept()?;
        assert!(peer.ip().is_loopback());
        service.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.push(b"request")?;
        let mut bytes = [0; 7];
        service.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"request");
        service.write_all(b"response")?;
        assert_eq!(client.pull()?, RouteRead::Data(b"response".to_vec()));
        assert_eq!(
            registry.revoke(&control, deadline())?,
            RouteStatus::Revoking
        );
        client.close()?;
        joined(worker.join())??;
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Drained);
        registry.revoke_all(deadline())?;
        registry.confirm_local_drain(deadline())?;
        Ok(())
    })
}

#[test]
fn foreign_binding_and_revoked_lease_refuse_before_loopback_connect() -> RouteResult<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let approved = binding(EndpointRole::Destination, port);
    let mut registry = RouteRegistry::new(run(&approved), &[port])?;
    let (lease, control) = registry.prepare_destination(approved.clone())?;
    let mut foreign = approved.clone();
    foreign.destination.attempt[0] ^= 1;
    let (host, guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let worker = scope.spawn(|| registry.serve(guest, lease, deadline()));
        assert!(RouteClient::open(host, foreign, deadline()).is_err());
        assert!(joined(worker.join())?.is_err());
        no_connection(&listener)?;
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Held);
        Ok(())
    })?;
    let mut next = approved;
    next.stream[0] ^= 1;
    let (lease, control) = registry.prepare_destination(next)?;
    assert_eq!(
        registry.revoke(&control, deadline())?,
        RouteStatus::Revoking
    );
    let (_host, guest) = UnixStream::pair()?;
    assert!(registry.serve(guest, lease, deadline()).is_err());
    no_connection(&listener)?;
    assert!(registry.revoke_all(deadline()).is_err());
    assert!(registry.confirm_local_drain(deadline()).is_err());
    Ok(())
}

#[test]
fn foreign_run_scope_epoch_role_port_and_duplicate_refused() -> RouteResult<()> {
    let approved = binding(EndpointRole::Destination, 8080);
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    let mut invalid = approved.clone();
    invalid.destination.generation[0] ^= 1;
    assert!(registry.prepare_destination(invalid).is_err());
    let mut invalid = approved.clone();
    invalid.scope_digest[0] ^= 1;
    assert!(registry.prepare_destination(invalid).is_err());
    let mut invalid = approved.clone();
    invalid.epoch[0] ^= 1;
    assert!(registry.prepare_destination(invalid).is_err());
    let mut invalid = approved.clone();
    invalid.role = EndpointRole::Source;
    assert!(registry.prepare_destination(invalid).is_err());
    let mut invalid = approved.clone();
    invalid.port += 1;
    assert!(registry.prepare_destination(invalid).is_err());
    let mut invalid = approved.clone();
    invalid.stream = [0; 16];
    assert!(registry.prepare_destination(invalid).is_err());
    let mut empty = RouteRegistry::new(run(&approved), &[])?;
    assert!(empty.prepare_destination(approved.clone()).is_err());
    let (_lease, _control) = registry.prepare_destination(approved.clone())?;
    assert!(registry.prepare_destination(approved).is_err());
    Ok(())
}

#[test]
fn foreign_control_and_lease_cannot_cordon_another_registry() -> RouteResult<()> {
    let approved = binding(EndpointRole::Source, 8080);
    let mut first = RouteRegistry::new(run(&approved), &[8080])?;
    let mut second = RouteRegistry::new(run(&approved), &[8080])?;
    let (a, _app) = UnixStream::pair()?;
    let (lease, control) = first.prepare_source(approved.clone(), a)?;
    let (b, _app) = UnixStream::pair()?;
    let (_other_lease, other_control) = second.prepare_source(approved, b)?;
    assert!(second.revoke(&control, deadline()).is_err());
    let (_host, guest) = UnixStream::pair()?;
    assert!(second.serve(guest, lease, deadline()).is_err());
    assert_eq!(
        second.status(&other_control, deadline())?,
        RouteStatus::Prepared
    );
    Ok(())
}

#[test]
fn revoke_then_data_refused_and_disconnect_held() -> RouteResult<()> {
    let approved = binding(EndpointRole::Source, 8080);
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    let (source, mut application) = UnixStream::pair()?;
    let (lease, control) = registry.prepare_source(approved.clone(), source)?;
    let (host, guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let worker = scope.spawn(|| registry.serve(guest, lease, deadline()));
        let mut client = RouteClient::open(host, approved, deadline())?;
        assert_eq!(
            registry.revoke(&control, deadline())?,
            RouteStatus::Revoking
        );
        assert!(client.push(b"must not arrive").is_err());
        assert!(joined(worker.join())?.is_err());
        let mut bytes = Vec::new();
        application.read_to_end(&mut bytes)?;
        assert_eq!(bytes, [] as [u8; 0]);
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Held);
        assert!(registry.revoke_all(deadline()).is_err());
        assert!(registry.confirm_local_drain(deadline()).is_err());
        Ok(())
    })
}

#[test]
fn unclaimed_disconnect_holds_custody_and_shutdown_closes_new_admission() -> RouteResult<()> {
    let approved = binding(EndpointRole::Source, 8080);
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    let (source, _app) = UnixStream::pair()?;
    let (lease, control) = registry.prepare_source(approved.clone(), source)?;
    let (host, guest) = UnixStream::pair()?;
    drop(host);
    assert!(registry.serve(guest, lease, deadline()).is_err());
    assert_eq!(registry.status(&control, deadline())?, RouteStatus::Held);
    assert!(registry.revoke_all(deadline()).is_err());
    assert!(registry.confirm_local_drain(deadline()).is_err());
    let (source, _app) = UnixStream::pair()?;
    let mut new = approved;
    new.stream[0] ^= 1;
    assert!(registry.prepare_source(new, source).is_err());
    Ok(())
}

struct TestFence;

impl RouteFence for TestFence {
    fn admitted<T>(
        &mut self,
        _: &RouteBinding,
        effect: impl FnOnce() -> RouteResult<T>,
    ) -> RouteResult<T> {
        effect()
    }
}

#[test]
fn two_guest_adapters_exchange_request_and_response_through_host_pair() -> RouteResult<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let source_binding = binding(EndpointRole::Source, port);
    let dest_binding = binding(EndpointRole::Destination, port);
    let mut source_registry = RouteRegistry::new(run(&source_binding), &[port])?;
    let mut dest_registry = RouteRegistry::new(run(&dest_binding), &[port])?;
    let (source, mut application) = UnixStream::pair()?;
    application.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (source_lease, source_control) =
        source_registry.prepare_source(source_binding.clone(), source)?;
    let (dest_lease, dest_control) = dest_registry.prepare_destination(dest_binding.clone())?;
    let (source_host, source_guest) = UnixStream::pair()?;
    let (dest_host, dest_guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let source_worker =
            scope.spawn(|| source_registry.serve(source_guest, source_lease, deadline()));
        let dest_worker = scope.spawn(|| dest_registry.serve(dest_guest, dest_lease, deadline()));
        let mut fence = TestFence;
        let mut pair = RoutePair::open(
            (source_host, source_binding),
            (dest_host, dest_binding),
            deadline(),
            &mut fence,
        )?;
        let (mut service, _) = listener.accept()?;
        service.set_read_timeout(Some(Duration::from_secs(2)))?;
        application.write_all(b"request")?;
        assert_eq!(
            pair.relay_once(Flow::Request, &mut fence)?,
            RelayStep::Forwarded(7)
        );
        let mut request = [0; 7];
        service.read_exact(&mut request)?;
        assert_eq!(&request, b"request");
        service.write_all(b"reply")?;
        assert_eq!(
            pair.relay_once(Flow::Response, &mut fence)?,
            RelayStep::Forwarded(5)
        );
        let mut reply = [0; 5];
        application.read_exact(&mut reply)?;
        assert_eq!(&reply, b"reply");
        pair.drain()?;
        joined(source_worker.join())??;
        joined(dest_worker.join())??;
        assert_eq!(
            source_registry.status(&source_control, deadline())?,
            RouteStatus::Drained
        );
        assert_eq!(
            dest_registry.status(&dest_control, deadline())?,
            RouteStatus::Drained
        );
        source_registry.revoke_all(deadline())?;
        dest_registry.revoke_all(deadline())?;
        source_registry.confirm_local_drain(deadline())?;
        dest_registry.confirm_local_drain(deadline())?;
        Ok(())
    })
}

#[derive(Debug)]
struct FailDrainStream(UnixStream);

impl Read for FailDrainStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for FailDrainStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // H2 frame: 4-byte length, 55-byte zero-body R response.
        if buf.len() == 59 && buf[4] == b'R' && buf[58] == 0x85 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lost drain response",
            ));
        }
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl micro_rpc::ByteStream for FailDrainStream {
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        micro_rpc::ByteStream::set_deadline(&mut self.0, deadline)
    }
}

#[test]
fn local_close_with_lost_terminal_response_stays_held() -> RouteResult<()> {
    let approved = binding(EndpointRole::Source, 8080);
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    let (source, _app) = UnixStream::pair()?;
    let (lease, control) = registry.prepare_source(approved.clone(), source)?;
    let (host, guest) = UnixStream::pair()?;
    thread::scope(|scope| -> RouteResult<()> {
        let worker = scope.spawn(|| registry.serve(FailDrainStream(guest), lease, deadline()));
        let client = RouteClient::open(host, approved, deadline())?;
        registry.revoke_all(deadline())?;
        assert!(registry.confirm_local_drain(deadline()).is_err());
        assert!(client.close().is_err());
        assert!(joined(worker.join())?.is_err());
        assert_eq!(registry.status(&control, deadline())?, RouteStatus::Held);
        assert!(registry.confirm_local_drain(deadline()).is_err());
        Ok(())
    })
}

#[test]
fn bounded_registry_never_reuses_tombstones_or_admits_zero_ports() -> RouteResult<()> {
    let approved = binding(EndpointRole::Destination, 8080);
    assert!(RouteRegistry::new(run(&approved), &[0]).is_err());
    assert!(RouteRegistry::new(run(&approved), &[8080, 8080]).is_err());
    let mut registry = RouteRegistry::new(run(&approved), &[8080])?;
    for id in 1_u8..=64 {
        let mut item = approved.clone();
        item.stream = [id; 16];
        registry.prepare_destination(item)?;
    }
    let mut item = approved;
    item.stream = [65; 16];
    assert!(registry.prepare_destination(item).is_err());
    registry.revoke_all(deadline())?;
    assert!(registry.confirm_local_drain(deadline()).is_err());
    Ok(())
}

#[test]
fn bounded_gate_does_not_wait_indefinitely_for_an_effect() -> RouteResult<()> {
    let gate = std::sync::Mutex::new(());
    let guard = gate
        .lock()
        .map_err(|_| io::Error::other("fixture lock poisoned"))?;
    let expiry = Instant::now() + Duration::from_millis(10);
    assert!(super::endpoint::lock_until(&gate, expiry).is_err());
    drop(guard);
    Ok(())
}
