#![cfg(unix)]
//! Platform-specific public CLI contracts.
//!
//! VZ's reference-relay lifecycle is intentionally unavailable on Linux;
//! Linux requires an exact committed Firecracker launch before guest/control
//! effects. Keeping the fixtures separate prevents false cross-platform
//! positives and indefinite blocking of unused relay peers.

#[cfg(target_os = "macos")]
#[path = "instance_cli/macos.rs"]
mod macos;

#[cfg(target_os = "linux")]
#[path = "instance_cli/linux.rs"]
mod linux;
