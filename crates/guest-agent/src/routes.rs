//! Linux guest-local route authority.
//!
//! Not registered by PING or the ordinary guest RPC handler. The trusted
//! launch/controller must supply independently established run, manifest
//! and service authority and a single-use lease to the held authenticated
//! transport. Wire bytes cannot create leases or select destinations.

mod controller;
mod endpoint;
mod registry;

pub use controller::{AuthenticatedRouteChannel, GuestRouteController};
pub use registry::{GuestRun, RouteControl, RouteLease, RouteRegistry, RouteStatus};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod control_tests;
