//! Experimental, separately negotiated route session over an already-held
//! authenticated provider byte stream.
//!
//! Neither the legacy control handler
//! nor versioned PING advertises it until provider ownership and guest
//! shutdown coordination are actually wired and qualified.
//!
//! Numeric route fields, challenge echo and guest application bytes are
//! correlation, not authorization or identity attestation. The host must
//! retain the exact provider/channel proof and guest supervisor must supply
//! the independently admitted same route binding. No dial, host NIC,
//! listener, arbitrary host destination or automatic v2 fallback exists here.

mod boot;
mod client;
mod control;
mod owned;
mod pair;
mod server;
mod wire;

pub use boot::{RouteBootProfile, RouteRule, decode_boot_id};
pub use client::RouteClient;
pub use control::{RoutePrepare, read_prepare, write_prepared};
pub use owned::{CommittedRoutePeer, OwnedRoutePair, RouteDrainFence, RoutePeerIdentity};
pub use pair::{Flow, RelayStep, RouteFence, RoutePair};
pub use server::{GuestEndpoint, RouteRead, serve_route};
pub use wire::{EndpointKey, EndpointRole, RouteBinding};

use anyhow::{Result, ensure};
use std::time::{Duration, Instant};

const MAX_LIFETIME: Duration = Duration::from_secs(300);
const STEP_BUDGET: Duration = Duration::from_secs(2);

fn lifetime(requested: Instant) -> Result<Instant> {
    let now = Instant::now();
    ensure!(requested > now, "route lifetime expired");
    Ok(requested.min(now + MAX_LIFETIME))
}

fn step(lifetime: Instant) -> Result<Instant> {
    let now = Instant::now();
    ensure!(lifetime > now, "route lifetime expired");
    Ok(lifetime.min(now + STEP_BUDGET))
}

#[cfg(test)]
mod tests;

/// Error result shared by independently admitted guest adapters.
pub type RouteResult<T> = Result<T>;
