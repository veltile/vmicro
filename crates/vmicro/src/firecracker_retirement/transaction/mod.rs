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
pub(crate) use pending::{completed as read_completed, sibling_purge_binding_shape};
mod prepare;
#[cfg(test)]
pub(crate) use pending::exercise_fixture;
mod stages;

use crate::ResolvedPaths;
use crate::firecracker_launch_journal::LaunchScope;
use crate::firecracker_launch_journal::OperationBinding;
use crate::firecracker_launch_journal::RetirementInput;
use crate::firecracker_launch_journal::lock_existing;
use crate::firecracker_retirement::RetirementLogWitness;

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
    purge_checked(expected, None, paths)
}

/// Private operation requires exact stopped evidence under the same native
/// lifecycle and CID locks before a destructive retirement.
pub(crate) fn purge_generation_bound(
    operation: &OperationBinding<'_>,
    terminal_sha256: &str,
    witness: RetirementLogWitness,
    paths: &ResolvedPaths,
) -> Result<Vec<u8>, String> {
    purge_checked(
        &operation.target,
        Some((operation, terminal_sha256, witness)),
        paths,
    )
}

fn purge_checked(
    expected: &RetirementInput<'_>,
    operation: Option<(&OperationBinding<'_>, &str, RetirementLogWitness)>,
    paths: &ResolvedPaths,
) -> Result<Vec<u8>, String> {
    let lock = lock_existing(&paths.state_dir, expected.name).map_err(|error| error.to_string())?;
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
        if operation.is_some() {
            return Err("HOLD: private operation cannot adopt historical retirement".into());
        }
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
    let uid = paths.config.fc_uid.unwrap_or(1000);
    let gid = paths.config.fc_gid.unwrap_or(1000);
    let result = if let Some((binding, terminal_sha256, witness)) = operation {
        require_private_terminal(&scope, binding, terminal_sha256)?;
        cid.verify().map_err(|error| error.to_string())?;
        pending::purge_with_output_witness(&scope, expected, uid, gid, witness)
    } else {
        pending::purge(&scope, expected, uid, gid)
    }
    .map_err(|e| e.to_string())?;
    cid.verify().map_err(|error| error.to_string())?;
    scope
        .publish_cid_release(expected, &result)
        .map_err(|e| e.to_string())?;
    cid.verify().map_err(|error| error.to_string())?;
    Ok(result)
}

fn require_private_terminal(
    scope: &LaunchScope<'_>,
    binding: &OperationBinding<'_>,
    terminal_sha256: &str,
) -> Result<(), String> {
    let launch = scope
        .active(binding.key())
        .map_err(|error| error.to_string())?;
    launch
        .require_operation(binding)
        .map_err(|error| error.to_string())?;
    let raw = launch
        .qualified_terminal_bytes()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "HOLD: exact V3 terminal missing".to_string())?;
    if crate::sha256_hex(&raw) != terminal_sha256 {
        return Err("HOLD: private Purge terminal differs".into());
    }
    Ok(())
}
