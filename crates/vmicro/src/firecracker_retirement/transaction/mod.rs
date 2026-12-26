//! Descriptor-relative retirement over one exact committed generation.

#![allow(
    clippy::redundant_pub_crate,
    reason = "Private protocol types are consumed across the Linux binary module boundary"
)]
#![allow(
    dead_code,
    reason = "Runtime qualification stays closed pending full release-route verification"
)]

mod escrow;
mod generation;
mod ledger;
mod paths;
mod plan;
mod walk;

mod pending;
pub(crate) use pending::completed as read_completed;
mod prepare;
#[cfg(test)]
pub(crate) use pending::exercise_fixture;
mod stages;

use crate::ResolvedPaths;
use crate::firecracker_launch_journal::LaunchScope;
use crate::firecracker_launch_journal::RetirementInput;
use crate::firecracker_launch_journal::lock_existing;
use crate::firecracker_launch_journal::route_fence::require_route_free;

#[allow(
    clippy::redundant_pub_crate,
    reason = "Private Linux Purge preflight for the CLI"
)]
pub(crate) fn purge_generation(
    expected: &RetirementInput<'_>,
    flush: bool,
    paths: &ResolvedPaths,
) -> Result<Vec<u8>, String> {
    if !flush {
        return Err("HOLD: Purge requires prior qualified terminal".into());
    }
    let lock = lock_existing(&paths.state_dir, expected.name).map_err(|error| error.to_string())?;
    require_route_free(&lock).map_err(|error| error.to_string())?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, expected.name, &lock)
        .map_err(|error| error.to_string())?;
    // Missing/rebound CID lock is HOLD before destructive retirement.
    let cid = scope
        .lock_cid_allocation(false)
        .map_err(|error| error.to_string())?;
    if scope
        .historical_generation(expected)
        .map_err(|e| e.to_string())?
    {
        cid.verify().map_err(|error| error.to_string())?;
        scope
            .require_historical_cid_release(expected)
            .map_err(|e| e.to_string())?;
        let completion = pending::completed(&scope, expected)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "HOLD: historical completion unavailable".to_string())?;
        cid.verify().map_err(|error| error.to_string())?;
        return Ok(completion);
    }
    if !scope
        .is_current_generation(expected)
        .map_err(|e| e.to_string())?
    {
        return Err("HOLD: Purge does not address current generation".into());
    }
    cid.verify().map_err(|error| error.to_string())?;
    let result = pending::purge(
        &scope,
        expected,
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
    )
    .map_err(|e| e.to_string())?;
    cid.verify().map_err(|error| error.to_string())?;
    scope
        .publish_cid_release(expected, &result)
        .map_err(|e| e.to_string())?;
    cid.verify().map_err(|error| error.to_string())?;
    Ok(result)
}
