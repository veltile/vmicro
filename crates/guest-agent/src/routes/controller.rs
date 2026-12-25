use super::registry::insist;
use super::{GuestRun, RouteRegistry};
use micro_rpc::route::{
    EndpointRole, RouteBootProfile, RoutePrepare, RouteResult, RouteRule, decode_boot_id,
    read_prepare, write_prepared,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(2);

/// Only a kernel-verified host vsock connection can reach the adapter.
/// Ordinary serial and Unix guest connections cannot construct this port.
#[derive(Debug)]
pub struct AuthenticatedRouteChannel(UnixStream);

impl AuthenticatedRouteChannel {
    /// Bind the actual held stream to the kernel-verified host CID.
    ///
    /// # Errors
    ///
    /// Not an `AF_VSOCK` host peer, or unavailable identity.
    pub fn from_vsock(stream: UnixStream) -> io::Result<Self> {
        insist(
            crate::vsock::is_host_peer(&stream),
            "route control requires kernel host peer",
        )?;
        Ok(Self(stream))
    }

    #[cfg(test)]
    pub(super) const fn fixture(stream: UnixStream) -> Self {
        Self(stream)
    }
}

/// Per-boot Linux guest route control (not registered by ordinary dispatch).
///
/// Boot authority is immutable and separate from the host proposal. One
/// exact local source stream comes from a trusted guest supervisor; no
/// guest address, listener or arbitrary service port can be created here.
#[derive(Debug)]
pub struct GuestRouteController {
    profile: RouteBootProfile,
    boot_nonce: [u8; 16],
    registry: RouteRegistry,
    sources: BTreeMap<RouteRule, UnixStream>,
    closed: bool,
}

impl GuestRouteController {
    /// Obtain independently pinned route profile and attempt nonce from
    /// Linux PID 1 boot data. No profile means no route capability.
    ///
    /// The launch producer must be reviewed before runtime registration;
    /// this method does not enable the capability.
    ///
    /// # Errors
    ///
    /// Non-PID1, forwarding present, missing/duplicate/noncanonical boot
    /// data or mismatched immutable attempt.
    pub fn from_boot(no_forwards: bool) -> RouteResult<Self> {
        insist(
            crate::pid1::is_pid1() && no_forwards,
            "route profile requires managed PID1 without forwarding",
        )?;
        let mut line = String::new();
        File::open("/proc/cmdline")?
            .take(4097)
            .read_to_string(&mut line)?;
        Self::from_cmdline(&line)
    }

    pub(super) fn from_cmdline(line: &str) -> RouteResult<Self> {
        insist(line.len() <= 4096, "route boot input exceeds limit")?;
        let profile = RouteBootProfile::decode(argument(line, "vmagent.route_profile=")?)?;
        let attempt = decode_boot_id(argument(line, "vmagent.shutdown_attempt=")?)?;
        let boot_nonce = decode_boot_id(argument(line, "vmagent.shutdown_nonce=")?)?;
        insist(
            profile.local.attempt == attempt,
            "route profile differs from immutable boot attempt",
        )?;
        let run = GuestRun {
            installation: profile.installation,
            incarnation: profile.incarnation,
            epoch: profile.epoch,
            scope_digest: profile.scope_digest,
            run: profile.local.clone(),
        };
        let mut ports: Vec<u16> = profile.rules.iter().map(|rule| rule.port).collect();
        ports.sort_unstable();
        ports.dedup();
        let registry = RouteRegistry::new(run, &ports)?;
        Ok(Self {
            profile,
            boot_nonce,
            registry,
            sources: BTreeMap::new(),
            closed: false,
        })
    }

    /// Install one exact private local source stream from the trusted
    /// application supervisor. No listener or wire-selected stream.
    ///
    /// # Errors
    ///
    /// Closed authority, unregistered source rule or duplicate custody.
    pub fn install_source(&mut self, rule: RouteRule, stream: UnixStream) -> io::Result<()> {
        insist(
            !self.closed
                && rule.source == self.profile.local.machine_digest
                && self.profile.rules.contains(&rule)
                && !self.sources.contains_key(&rule),
            "source stream not independently registered",
        )?;
        self.sources.insert(rule, stream);
        Ok(())
    }

    /// Serve one host-provisioned route on the same authenticated stream.
    ///
    /// # Errors
    ///
    /// Invalid boot/manifest/rule, missing source custody or uncertain
    /// control or endpoint effect. No implicit retry.
    pub fn serve(
        &mut self,
        mut channel: AuthenticatedRouteChannel,
        deadline: Instant,
    ) -> RouteResult<()> {
        let request = read_prepare(&mut channel.0, deadline.min(Instant::now() + BUDGET))?;
        self.serve_proposal(channel, &request, deadline)
    }

    /// Dispatcher seam when the first frame has already been consumed.
    /// The frame is only a proposal; the channel and boot profile must
    /// already be independently verified.
    ///
    /// # Errors
    ///
    /// Malformed proposal or route custody refused.
    pub fn serve_consumed(
        &mut self,
        channel: AuthenticatedRouteChannel,
        frame: &[u8],
        deadline: Instant,
    ) -> RouteResult<()> {
        self.serve_proposal(channel, &RoutePrepare::decode(frame)?, deadline)
    }

    fn serve_proposal(
        &mut self,
        mut channel: AuthenticatedRouteChannel,
        proposal: &RoutePrepare,
        deadline: Instant,
    ) -> RouteResult<()> {
        let binding = proposal.binding();
        let rule = RouteRule {
            source: binding.source.machine_digest,
            destination: binding.destination.machine_digest,
            port: binding.port,
        };
        insist(
            !self.closed
                && proposal.boot_nonce() == self.boot_nonce
                && self.profile.rules.contains(&rule),
            "route proposal lacks boot profile/rule authority",
        )?;
        let lease = match binding.role {
            EndpointRole::Source => {
                // Verify full registry scope/epoch/run before spending the
                // private stream by passing the exact binding into registry.
                self.registry.check_prepare(binding, EndpointRole::Source)?;
                let stream = self
                    .sources
                    .remove(&rule)
                    .ok_or_else(|| io::Error::other("private source stream unavailable"))?;
                self.registry.prepare_source(binding.clone(), stream)?
            }
            EndpointRole::Destination => self.registry.prepare_destination(binding.clone())?,
        };
        // Custody exists before Prepared, on the same retained stream.
        let result = write_prepared(
            &mut channel.0,
            proposal,
            deadline.min(Instant::now() + BUDGET),
        )
        .and_then(|()| self.registry.serve(channel.0, lease.0, deadline));
        if result.is_err() {
            // Any uncertain effect holds the whole registry and disables
            // fresh provisions. No teardown by guest name or retry.
            self.closed = true;
            let _ = self.registry.revoke_all(Instant::now() + BUDGET);
        }
        result
    }

    /// D3 pre-shutdown barrier. Refuse all new provisions and require
    /// confirmed local drains before quiescing filesystems.
    ///
    /// Host-side exclusive two-peer drain is additionally required.
    ///
    /// # Errors
    ///
    /// A route/source remains held or route closure is unconfirmed.
    pub fn before_shutdown(&mut self, deadline: Instant) -> RouteResult<()> {
        self.closed = true;
        self.registry.revoke_all(deadline)?;
        // These exact private sockets were never spent into a route.
        // They have no host route OPEN effect. Retain on unknown shutdown.
        let unspent: Vec<_> = self.sources.keys().copied().collect();
        for rule in unspent {
            insist(Instant::now() < deadline, "private source drain deadline")?;
            let stream = self
                .sources
                .get(&rule)
                .ok_or_else(|| io::Error::other("source custody changed"))?;
            stream.shutdown(Shutdown::Both)?;
            self.sources.remove(&rule);
        }
        self.registry.confirm_local_drain(deadline)?;
        Ok(())
    }
}

fn argument<'a>(line: &'a str, key: &str) -> io::Result<&'a str> {
    let mut values = line
        .split_ascii_whitespace()
        .filter_map(|part| part.strip_prefix(key));
    let value = values
        .next()
        .ok_or_else(|| io::Error::other("missing route boot argument"))?;
    insist(values.next().is_none(), "duplicate route boot argument")?;
    Ok(value)
}
