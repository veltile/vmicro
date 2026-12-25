#![cfg(unix)]

use super::{
    EndpointKey, EndpointRole, GuestEndpoint, RouteBinding, RouteClient, RouteRead, serve_route,
    wire,
};
use super::{Flow, RelayStep, RouteFence, RoutePair};
use crate::framing;
use anyhow::{Result, anyhow, ensure};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

fn binding(role: EndpointRole) -> RouteBinding {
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
        port: 8080,
        role,
        challenge: match role {
            EndpointRole::Source => [12; 32],
            EndpointRole::Destination => [13; 32],
        },
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

struct Endpoint {
    service: UnixStream,
    expected: RouteBinding,
    open: bool,
    closed: bool,
    aborted: bool,
}

impl GuestEndpoint for Endpoint {
    fn open(&mut self, approved: &RouteBinding, _: Instant) -> Result<()> {
        ensure!(
            approved == &self.expected && !self.open,
            "unauthorized endpoint"
        );
        self.open = true;
        Ok(())
    }

    fn push(&mut self, bytes: &[u8], deadline: Instant) -> Result<()> {
        ensure!(self.open && !self.closed, "not open");
        self.service
            .set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        self.service.write_all(bytes)?;
        Ok(())
    }

    fn pull(&mut self, deadline: Instant) -> Result<RouteRead> {
        ensure!(self.open && !self.closed, "not open");
        self.service
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut bytes = vec![0; wire::FRAME_CAP];
        let count = self.service.read(&mut bytes)?;
        bytes.truncate(count);
        Ok(if count == 0 {
            RouteRead::End
        } else {
            RouteRead::Data(bytes)
        })
    }

    fn close(&mut self, _: Instant) -> Result<()> {
        self.service.shutdown(std::net::Shutdown::Both)?;
        self.closed = true;
        Ok(())
    }

    fn abort(&mut self, _: Instant) {
        self.aborted = true;
        let _ = self.service.shutdown(std::net::Shutdown::Both);
    }
}

fn endpoint(role: EndpointRole) -> Result<(Endpoint, UnixStream)> {
    let (service, application) = UnixStream::pair()?;
    application.set_read_timeout(Some(Duration::from_secs(2)))?;
    let endpoint = Endpoint {
        service,
        expected: binding(role),
        open: false,
        closed: false,
        aborted: false,
    };
    Ok((endpoint, application))
}

fn worker(peer: UnixStream, mut endpoint: Endpoint) -> thread::JoinHandle<(Result<()>, Endpoint)> {
    thread::spawn(move || {
        let approved = endpoint.expected.clone();
        let result = serve_route(peer, &approved, &mut endpoint, deadline());
        (result, endpoint)
    })
}

fn complete(worker: thread::JoinHandle<(Result<()>, Endpoint)>) -> Result<(Result<()>, Endpoint)> {
    worker
        .join()
        .map_err(|_| anyhow!("fixture worker panicked"))
}

#[test]
fn two_held_streams_transfer_request_response_and_confirm_both_drains() -> Result<()> {
    let (source, mut source_app) = endpoint(EndpointRole::Source)?;
    let (destination, mut dest_app) = endpoint(EndpointRole::Destination)?;
    let (source_host, source_peer) = UnixStream::pair()?;
    let (dest_host, dest_peer) = UnixStream::pair()?;
    let source_worker = worker(source_peer, source);
    let dest_worker = worker(dest_peer, destination);

    let mut admission = FixtureFence { remaining: 6 };
    let mut pair = RoutePair::open(
        (source_host, binding(EndpointRole::Source)),
        (dest_host, binding(EndpointRole::Destination)),
        deadline(),
        &mut admission,
    )?;
    source_app.write_all(b"request")?;
    assert_eq!(
        pair.relay_once(Flow::Request, &mut admission)?,
        RelayStep::Forwarded(7)
    );
    let mut request = [0; 7];
    dest_app.read_exact(&mut request)?;
    assert_eq!(&request, b"request");
    dest_app.write_all(b"response")?;
    assert_eq!(
        pair.relay_once(Flow::Response, &mut admission)?,
        RelayStep::Forwarded(8)
    );
    let mut response = [0; 8];
    source_app.read_exact(&mut response)?;
    assert_eq!(&response, b"response");

    pair.drain()?;
    for handle in [source_worker, dest_worker] {
        let (result, endpoint) = complete(handle)?;
        result?;
        assert!(endpoint.open && endpoint.closed && !endpoint.aborted);
    }
    Ok(())
}

#[test]
fn changes_in_any_binding_identity_refuse_before_endpoint_open() -> Result<()> {
    let expected = binding(EndpointRole::Source);
    let mut candidates = Vec::new();
    let mut changed = expected.clone();
    changed.role = EndpointRole::Destination;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.source.attempt[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.destination.generation[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.destination.attempt[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.epoch[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.scope_digest[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.incarnation[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected.clone();
    changed.challenge[0] ^= 1;
    candidates.push(changed);
    let mut changed = expected;
    changed.port += 1;
    candidates.push(changed);

    for candidate in candidates {
        let (endpoint, _) = endpoint(EndpointRole::Source)?;
        let (host, peer) = UnixStream::pair()?;
        let server = worker(peer, endpoint);
        assert!(RouteClient::open(host, candidate, deadline()).is_err());
        let (result, endpoint) = complete(server)?;
        assert!(result.is_err());
        assert!(!endpoint.open && !endpoint.closed && !endpoint.aborted);
    }
    Ok(())
}

#[test]
fn old_peer_reply_is_never_treated_as_route_negotiation() -> Result<()> {
    let (host, mut peer) = UnixStream::pair()?;
    let server = thread::spawn(move || -> Result<()> {
        let deadline = deadline();
        let _ = framing::read_frame_bounded(&mut peer, deadline, 512)?;
        framing::write_frame(&mut peer, b"unsupported", deadline)
    });
    assert!(RouteClient::open(host, binding(EndpointRole::Source), deadline()).is_err());
    server.join().map_err(|_| anyhow!("peer panicked"))??;
    Ok(())
}

#[test]
fn peer_disconnect_after_open_fences_without_claiming_drain() -> Result<()> {
    let (endpoint, _application) = endpoint(EndpointRole::Source)?;
    let (host, peer) = UnixStream::pair()?;
    let server = worker(peer, endpoint);
    let host = RouteClient::open(host, binding(EndpointRole::Source), deadline())?;
    drop(host);
    let (result, endpoint) = complete(server)?;
    assert!(result.is_err() && endpoint.open && endpoint.aborted && !endpoint.closed);
    Ok(())
}

#[test]
fn wrong_sequence_after_open_fences_without_effect() -> Result<()> {
    let approved = binding(EndpointRole::Source);
    let (endpoint, _application) = endpoint(EndpointRole::Source)?;
    let (mut host, peer) = UnixStream::pair()?;
    let server = worker(peer, endpoint);
    let d = deadline();
    framing::write_frame(&mut host, &approved.negotiation(false)?, d)?;
    assert_eq!(
        framing::read_frame_bounded(&mut host, d, 512)?,
        approved.negotiation(true)?
    );
    framing::write_frame(&mut host, &approved.message(1, wire::OPEN, &[])?, d)?;
    assert_eq!(
        framing::read_frame_bounded(&mut host, d, 512)?,
        approved.message(1, wire::ACK, &[])?
    );
    framing::write_frame(&mut host, &approved.message(1, wire::CLOSE, &[])?, d)?;
    let (result, endpoint) = complete(server)?;
    assert!(result.is_err() && endpoint.open && endpoint.aborted && !endpoint.closed);
    Ok(())
}

#[test]
fn missing_close_ack_is_not_drain_proof() -> Result<()> {
    let approved = binding(EndpointRole::Source);
    let expected = approved.clone();
    let (host, mut peer) = UnixStream::pair()?;
    let server = thread::spawn(move || -> Result<()> {
        let d = deadline();
        assert_eq!(
            framing::read_frame_bounded(&mut peer, d, 512)?,
            expected.negotiation(false)?
        );
        framing::write_frame(&mut peer, &expected.negotiation(true)?, d)?;
        assert_eq!(
            framing::read_frame_bounded(&mut peer, d, 512)?,
            expected.message(1, wire::OPEN, &[])?
        );
        framing::write_frame(&mut peer, &expected.message(1, wire::ACK, &[])?, d)?;
        assert_eq!(
            framing::read_frame_bounded(&mut peer, d, 512)?,
            expected.message(2, wire::CLOSE, &[])?
        );
        Ok(())
    });
    let host = RouteClient::open(host, approved, deadline())?;
    assert!(host.close().is_err());
    server.join().map_err(|_| anyhow!("peer panicked"))??;
    Ok(())
}

#[test]
fn limits_are_checked_before_delivery() -> Result<()> {
    let approved = binding(EndpointRole::Source);
    assert!(approved.message(0, wire::OPEN, &[]).is_err());
    assert!(
        approved
            .message(wire::STEP_CAP + 1, wire::CLOSE, &[])
            .is_err()
    );
    assert!(
        approved
            .message(2, wire::PUSH, &vec![0; wire::FRAME_CAP + 1])
            .is_err()
    );
    let mut total = wire::BYTE_CAP - 1;
    wire::charge(&mut total, 1)?;
    assert!(wire::charge(&mut total, 1).is_err());
    assert!(super::lifetime(Instant::now()).is_err());
    let (endpoint, _application) = endpoint(EndpointRole::Source)?;
    let (host, peer) = UnixStream::pair()?;
    let server = worker(peer, endpoint);
    let mut host = RouteClient::open(host, approved, deadline())?;
    assert!(host.push(&vec![0; wire::FRAME_CAP + 1]).is_err());
    assert!(host.close().is_err());
    let (result, endpoint) = complete(server)?;
    assert!(result.is_err() && !endpoint.closed && endpoint.aborted);
    Ok(())
}

struct FixtureFence {
    remaining: usize,
}

impl RouteFence for FixtureFence {
    fn admitted<T>(&mut self, _: &RouteBinding, effect: impl FnOnce() -> Result<T>) -> Result<T> {
        ensure!(self.remaining != 0, "route revoked");
        self.remaining -= 1;
        effect()
    }
}

#[test]
fn revoked_between_read_and_write_does_not_deliver_chunk_or_claim_drain() -> Result<()> {
    let (source, mut source_app) = endpoint(EndpointRole::Source)?;
    let (destination, mut dest_app) = endpoint(EndpointRole::Destination)?;
    let (source_host, source_peer) = UnixStream::pair()?;
    let (dest_host, dest_peer) = UnixStream::pair()?;
    let source_worker = worker(source_peer, source);
    let dest_worker = worker(dest_peer, destination);
    let mut fence = FixtureFence { remaining: 3 };
    let mut pair = RoutePair::open(
        (source_host, binding(EndpointRole::Source)),
        (dest_host, binding(EndpointRole::Destination)),
        deadline(),
        &mut fence,
    )?;
    source_app.write_all(b"must not arrive")?;
    assert!(pair.relay_once(Flow::Request, &mut fence).is_err());
    assert!(pair.drain().is_err());
    for handle in [source_worker, dest_worker] {
        let (result, endpoint) = complete(handle)?;
        assert!(result.is_err() && endpoint.aborted && !endpoint.closed);
    }
    let mut bytes = Vec::new();
    dest_app.read_to_end(&mut bytes)?;
    assert_eq!(bytes, [] as [u8; 0]);
    Ok(())
}

#[test]
fn mismatched_pair_refuses_before_any_open_or_admission() -> Result<()> {
    let (source, _source_app) = endpoint(EndpointRole::Source)?;
    let (destination, _dest_app) = endpoint(EndpointRole::Destination)?;
    let (source_host, source_peer) = UnixStream::pair()?;
    let (dest_host, dest_peer) = UnixStream::pair()?;
    let source_worker = worker(source_peer, source);
    let dest_worker = worker(dest_peer, destination);
    let mut fence = FixtureFence { remaining: 2 };
    let mut foreign = binding(EndpointRole::Destination);
    foreign.destination.attempt = [22; 16];
    assert!(
        RoutePair::open(
            (source_host, binding(EndpointRole::Source)),
            (dest_host, foreign),
            deadline(),
            &mut fence,
        )
        .is_err()
    );
    assert_eq!(fence.remaining, 2);
    for handle in [source_worker, dest_worker] {
        let (result, endpoint) = complete(handle)?;
        assert!(result.is_err() && !endpoint.open && !endpoint.aborted);
    }
    Ok(())
}
