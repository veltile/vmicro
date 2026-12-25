use super::registry::{Gate, RouteStatus, Session, insist};
use micro_rpc::route::{EndpointRole, GuestEndpoint, RouteBinding, RouteRead, RouteResult};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

const READ_CAP: usize = 64 * 1024;
const POLL_BUDGET: Duration = Duration::from_millis(50);
const FENCE_BUDGET: Duration = Duration::from_secs(2);

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "route deadline expired",
        ))
    } else {
        Ok(budget)
    }
}

pub(super) fn lock_until<T>(lock: &Mutex<T>, deadline: Instant) -> io::Result<MutexGuard<'_, T>> {
    loop {
        let budget = remaining(deadline)?;
        match lock.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(budget.min(Duration::from_millis(1)));
            }
            Err(TryLockError::Poisoned(_)) => return Err(io::Error::other("route gate poisoned")),
        }
    }
}

#[derive(Debug)]
pub(super) enum LocalSocket {
    Private(UnixStream),
    Service(TcpStream),
}

impl LocalSocket {
    fn connect(port: u16, deadline: Instant) -> io::Result<Self> {
        // Independently admitted port only, fixed IPv4 loopback. No
        // address from the wire, DNS, NIC or host TCP.
        let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        TcpStream::connect_timeout(&address, remaining(deadline)?).map(Self::Service)
    }

    fn shutdown(&self) -> io::Result<()> {
        match self {
            Self::Private(socket) => socket.shutdown(Shutdown::Both),
            Self::Service(socket) => socket.shutdown(Shutdown::Both),
        }
    }

    fn push(&mut self, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
        while !bytes.is_empty() {
            let timeout = Some(remaining(deadline)?);
            let result = match self {
                Self::Private(socket) => {
                    socket.set_write_timeout(timeout)?;
                    socket.write(bytes)
                }
                Self::Service(socket) => {
                    socket.set_write_timeout(timeout)?;
                    socket.write(bytes)
                }
            };
            match result {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "route endpoint closed",
                    ));
                }
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn pull(&mut self, deadline: Instant) -> io::Result<RouteRead> {
        let timeout = Some(remaining(deadline)?.min(POLL_BUDGET));
        let mut bytes = vec![0; READ_CAP];
        let result = match self {
            Self::Private(socket) => {
                socket.set_read_timeout(timeout)?;
                socket.read(&mut bytes)
            }
            Self::Service(socket) => {
                socket.set_read_timeout(timeout)?;
                socket.read(&mut bytes)
            }
        };
        match result {
            Ok(0) => Ok(RouteRead::End),
            Ok(count) => {
                bytes.truncate(count);
                Ok(RouteRead::Data(bytes))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                remaining(deadline)?;
                Ok(RouteRead::Empty)
            }
            Err(error) => Err(error),
        }
    }
}

impl Gate {
    pub(super) fn shutdown_socket(&mut self) -> io::Result<()> {
        if !self.shut_down
            && let Some(socket) = self.socket.as_ref()
        {
            socket.shutdown()?;
            self.shut_down = true;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct Endpoint {
    session: Arc<Session>,
}

impl Endpoint {
    pub(super) const fn new(session: Arc<Session>) -> Self {
        Self { session }
    }

    fn admitted(&self, gate: &Gate, status: RouteStatus) -> io::Result<()> {
        insist(
            !self.session.registry_closed.load(Ordering::Acquire)
                && !self.session.revoked.load(Ordering::Acquire)
                && !self.session.aborted.load(Ordering::Acquire)
                && gate.claimed
                && gate.status == status,
            "route effect not admitted",
        )
    }

    pub(super) fn fence(&self, deadline: Instant) {
        self.session.aborted.store(true, Ordering::Release);
        self.session.revoked.store(true, Ordering::Release);
        // Refuse new effects even if an already-admitted effect holds
        // the gate. Cancellation is not drain and cannot release custody.
        if let Ok(mut gate) = lock_until(
            &self.session.gate,
            deadline.min(Instant::now() + FENCE_BUDGET),
        ) {
            let _ = gate.shutdown_socket();
            gate.socket.take();
            gate.status = RouteStatus::Held;
        }
    }
}

impl GuestEndpoint for Endpoint {
    fn open(&mut self, approved: &RouteBinding, deadline: Instant) -> RouteResult<()> {
        let mut gate = lock_until(&self.session.gate, deadline)?;
        self.admitted(&gate, RouteStatus::Prepared)?;
        insist(
            approved == &self.session.binding && !gate.opened,
            "route binding mismatch before open",
        )?;
        match approved.role {
            EndpointRole::Source => insist(
                matches!(gate.socket, Some(LocalSocket::Private(_))),
                "source stream custody unavailable",
            )?,
            EndpointRole::Destination => {
                insist(gate.socket.is_none(), "destination already has socket")?;
                gate.socket = Some(LocalSocket::connect(approved.port, deadline)?);
            }
        }
        gate.opened = true;
        gate.status = RouteStatus::Active;
        drop(gate);
        Ok(())
    }

    fn push(&mut self, bytes: &[u8], deadline: Instant) -> RouteResult<()> {
        let mut gate = lock_until(&self.session.gate, deadline)?;
        self.admitted(&gate, RouteStatus::Active)?;
        let socket = gate
            .socket
            .as_mut()
            .ok_or_else(|| io::Error::other("route endpoint not held"))?;
        socket.push(bytes, deadline)?;
        drop(gate);
        Ok(())
    }

    fn pull(&mut self, deadline: Instant) -> RouteResult<RouteRead> {
        let mut gate = lock_until(&self.session.gate, deadline)?;
        self.admitted(&gate, RouteStatus::Active)?;
        let socket = gate
            .socket
            .as_mut()
            .ok_or_else(|| io::Error::other("route endpoint not held"))?;
        let result = socket.pull(deadline)?;
        drop(gate);
        Ok(result)
    }

    fn close(&mut self, deadline: Instant) -> RouteResult<()> {
        let mut gate = lock_until(&self.session.gate, deadline)?;
        insist(
            gate.opened
                && gate.claimed
                && !self.session.aborted.load(Ordering::Acquire)
                && matches!(gate.status, RouteStatus::Active | RouteStatus::Revoking)
                && gate.socket.is_some(),
            "route terminal state unknown",
        )?;
        // Gate excludes in-flight effects. All writes have either been
        // accepted by the kernel or failed; no application-level ACK is
        // invented. No local adapter queue remains.
        gate.shutdown_socket()?;
        gate.socket.take();
        // Local closure is not the completed control exchange. The
        // registry marks Drained only after H2 successfully writes DRAINED.
        gate.status = RouteStatus::Revoking;
        drop(gate);
        Ok(())
    }

    fn abort(&mut self, deadline: Instant) {
        self.fence(deadline);
    }
}
