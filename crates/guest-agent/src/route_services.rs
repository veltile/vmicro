//! Test-only destination-side connector. Nothing in the guest's live boot,
//! management or forwarding paths registers entries or calls this module.
//! Wire parsing and authentication are outside this boundary. A future
//! caller must supply host-authorized destination admission first, and
//! trusted guest configuration (never wire input) must supply the registry.

use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    num::NonZeroU16,
    time::{Duration, Instant},
};

const MAX_SERVICES: usize = 32;
const MAX_SERVICE_NAME_BYTES: usize = 32;
const MAX_CONNECT_TIME: Duration = Duration::from_secs(2);

#[derive(Debug, Eq, PartialEq)]
enum RegistrationError {
    InvalidName,
    AlreadyRegistered,
    CapacityReached,
}

/// An empty allowlist is disabled by default. There is no wildcard, address,
/// DNS resolution, implicit port, or replace-existing operation.
#[derive(Default)]
struct LoopbackServices {
    ports: BTreeMap<String, NonZeroU16>,
}

impl LoopbackServices {
    /// Only trusted guest bootstrap code may supply the locally chosen port.
    fn register(&mut self, name: &str, port: NonZeroU16) -> Result<(), RegistrationError> {
        if !valid_service_name(name) {
            return Err(RegistrationError::InvalidName);
        }
        if self.ports.contains_key(name) {
            return Err(RegistrationError::AlreadyRegistered);
        }
        if self.ports.len() == MAX_SERVICES {
            return Err(RegistrationError::CapacityReached);
        }
        self.ports.insert(name.to_owned(), port);
        Ok(())
    }

    /// Connect once, only to IPv4 loopback, for the exact registered service.
    /// The original setup deadline includes all earlier authorization and
    /// handshake steps; neither lookup nor connect renews it.
    fn connect(&self, name: &str, setup_deadline: Instant) -> io::Result<TcpStream> {
        self.connect_with(name, setup_deadline, Instant::now, |address, budget| {
            TcpStream::connect_timeout(&address, budget)
        })
    }

    fn connect_with<T>(
        &self,
        name: &str,
        setup_deadline: Instant,
        mut now: impl FnMut() -> Instant,
        dial: impl FnOnce(SocketAddr, Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        if !valid_service_name(name) {
            return Err(service_not_admitted());
        }
        let port = self.ports.get(name).ok_or_else(service_not_admitted)?;
        let started_at = now();
        let remaining = setup_deadline.saturating_duration_since(started_at);
        let timeout = remaining.min(MAX_CONNECT_TIME);
        if timeout.is_zero() {
            return Err(connect_expired());
        }

        let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.get()));
        let connected = dial(address, timeout)?;
        let elapsed = now()
            .checked_duration_since(started_at)
            .ok_or_else(connect_expired)?;
        if elapsed >= timeout {
            // An OS timeout is not itself proof that the deadline held.
            // Drop even a successful late socket before handing it off.
            return Err(connect_expired());
        }
        Ok(connected)
    }
}

fn service_not_admitted() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "service is not registered")
}

fn connect_expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "route connect deadline expired")
}

/// Experimental route codec vocabulary; consolidate once that codec is
/// available outside its own test build. Names never act as addresses.
fn valid_service_name(name: &str) -> bool {
    fn alphanumeric(byte: &u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    let bytes = name.as_bytes();
    bytes.len() <= MAX_SERVICE_NAME_BYTES
        && bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
        && bytes.iter().all(|byte| alphanumeric(byte) || *byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        io::{Read as _, Write as _},
        net::TcpListener,
    };

    fn port(port: u16) -> NonZeroU16 {
        NonZeroU16::new(port).unwrap()
    }

    #[test]
    fn default_and_unknown_service_never_dial() {
        let now = Instant::now();
        let mut services = LoopbackServices::default();
        let try_connect = |services: &LoopbackServices, name| {
            services
                .connect_with::<()>(
                    name,
                    now + Duration::from_secs(1),
                    || now,
                    |_, _| panic!("denied service must never reach the dialer"),
                )
                .unwrap_err()
                .kind()
        };
        assert_eq!(
            try_connect(&services, "web"),
            io::ErrorKind::PermissionDenied
        );
        services.register("web", port(8080)).unwrap();
        for missing in ["Web", "127.0.0.1", "web:8080", "admin", "web-"] {
            assert_eq!(
                try_connect(&services, missing),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn registration_rejects_ambiguous_names_rebinding_and_overflow() {
        let mut services = LoopbackServices::default();
        for invalid in ["", "Web", "a_b", "-foo", "foo-", "é", "127.0.0.1", "web:80"] {
            assert_eq!(
                services.register(invalid, port(8080)),
                Err(RegistrationError::InvalidName)
            );
        }
        assert_eq!(
            services.register(&"x".repeat(33), port(8080)),
            Err(RegistrationError::InvalidName)
        );
        services.register("web", port(8080)).unwrap();
        assert_eq!(
            services.register("web", port(9090)),
            Err(RegistrationError::AlreadyRegistered)
        );
        for index in 1..MAX_SERVICES {
            services
                .register(&format!("service-{index}"), port(8080))
                .unwrap();
        }
        assert_eq!(
            services.register("overflow", port(8080)),
            Err(RegistrationError::CapacityReached)
        );
        assert_eq!(services.ports["web"], port(8080));
    }

    #[test]
    fn dial_receives_only_fixed_localhost_and_original_remaining_budget() {
        let mut services = LoopbackServices::default();
        services.register("web", port(8080)).unwrap();
        let now = Instant::now();
        let short = Duration::from_millis(100);
        let calls = Cell::new(0);
        services
            .connect_with(
                "web",
                now + short,
                || now,
                |address, timeout| {
                    calls.set(calls.get() + 1);
                    assert_eq!(
                        address,
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080))
                    );
                    assert_eq!(timeout, short);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(calls.get(), 1);
        services
            .connect_with(
                "web",
                now + Duration::from_secs(60),
                || now,
                |_, timeout| {
                    assert_eq!(timeout, MAX_CONNECT_TIME);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn expired_dials_and_late_success_are_refused() {
        let mut services = LoopbackServices::default();
        services.register("web", port(8080)).unwrap();
        let first = Instant::now();
        let deadline = first + Duration::from_millis(1);
        let expired = services
            .connect_with::<()>(
                "web",
                deadline,
                || deadline,
                |_, _| panic!("expired service must never reach the dialer"),
            )
            .unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);

        let mut times = [first, deadline].into_iter();
        let late = services
            .connect_with("web", deadline, || times.next().unwrap(), |_, _| Ok(()))
            .unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn connector_reaches_an_explicitly_registered_local_service() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut services = LoopbackServices::default();
        services
            .register("web", port(listener.local_addr().unwrap().port()))
            .unwrap();
        let mut stream = services
            .connect("web", Instant::now() + MAX_CONNECT_TIME)
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        let deadline = Instant::now() + MAX_CONNECT_TIME;
        let (mut accepted, peer) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("loopback test accept failed: {error}"),
            }
        };
        assert_eq!(stream.local_addr().unwrap(), peer);
        assert_eq!(accepted.local_addr().unwrap(), stream.peer_addr().unwrap());
        stream.write_all(b"v").unwrap();
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(MAX_CONNECT_TIME)).unwrap();
        let mut payload = [0];
        accepted.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"v");
    }
}
