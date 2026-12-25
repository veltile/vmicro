//! Strict private app projection decoder. Independent launch custody must
//! supply the expected projection digest and broker identity; the caller
//! cannot establish these from the same request. This seam performs no I/O,
//! cannot register a provider effect, and is not called by the public CLI.
use super::{hex32, machine_digest, route_identity};
use crate::firecracker_guest::RouteTarget;
use micro_rpc::route::{RouteBootProfile, RouteResult, RouteRule, decode_boot_id};
use serde::{Deserialize, Serialize};
use std::io;

const SCHEMA: &str = "veltile.dev/route-launch-profile/v1";
const MAX_BYTES: usize = 4096;

/// Expected values from a future immutable route/launch reservation.
/// A digest from the supplied JSON itself is not admission evidence.
#[derive(Debug)]
pub(super) struct ProjectionAuthority {
    pub(super) installation: [u8; 16],
    pub(super) incarnation: [u8; 16],
    pub(super) epoch: [u8; 32],
    pub(super) sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRule {
    source: String,
    destination: String,
    port: u16,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    owner_run_id: String,
    installation: String,
    incarnation: String,
    manifest_sha256: String,
    name: String,
    generation: String,
    attempt_id: String,
    rules: Vec<LaunchRule>,
}

/// Validate the exact canonical app projection against independently
/// retained authority and the actual reserved local launch tuple/nonce.
/// The returned profile is a *proposal*, not permission to start a guest.
pub(super) fn project_boot_profile(
    raw: &[u8],
    target: RouteTarget<'_>,
    boot_nonce: [u8; 16],
    authority: &ProjectionAuthority,
) -> RouteResult<RouteBootProfile> {
    insist(
        !raw.is_empty()
            && raw.len() <= MAX_BYTES
            && hex32(&crate::sha256_hex(raw))? == authority.sha256,
        "route projection differs from independent custody pin",
    )?;
    let document: Document = serde_json::from_slice(raw)?;
    insist(
        serde_json::to_vec(&document)? == raw && document.schema == SCHEMA,
        "route projection is not canonical",
    )?;
    verify_launch_tuple(&document, target)?;
    let installation = decode_boot_id(&document.installation)?;
    let incarnation = decode_boot_id(&document.incarnation)?;
    let epoch = hex32(&document.manifest_sha256)?;
    insist(
        installation == authority.installation
            && incarnation == authority.incarnation
            && epoch == authority.epoch,
        "route projection has stale manifest or broker authority",
    )?;
    let identity = route_identity(target, boot_nonce)?;
    let rules = project_rules(document.rules, target.name, identity.scope_digest)?;
    let profile = RouteBootProfile {
        installation,
        incarnation,
        epoch,
        scope_digest: identity.scope_digest,
        local: identity.endpoint,
        rules,
    };
    // The actual guest's boot parser independently validates its canonical
    // binary projection, including nonzero IDs and no duplicate digest tuple.
    let encoded = profile.encode()?;
    insist(
        RouteBootProfile::decode(&encoded)? == profile,
        "route boot profile differs",
    )?;
    Ok(profile)
}

/// Future held committed launch adapter supplies the exact encoded boot bytes
/// independently of the approved app projection. Do not derive this from the
/// request or mark it as trusted just because the parser accepts it.
#[derive(Clone, Copy)]
pub(super) struct CommittedProjection<'a> {
    pub(super) raw: &'a [u8],
    pub(super) boot_bytes: &'a str,
    pub(super) target: RouteTarget<'a>,
    pub(super) boot_nonce: [u8; 16],
    pub(super) authority: &'a ProjectionAuthority,
}

fn verified_boot(input: CommittedProjection<'_>) -> RouteResult<RouteBootProfile> {
    let approved =
        project_boot_profile(input.raw, input.target, input.boot_nonce, input.authority)?;
    let actual = RouteBootProfile::decode(input.boot_bytes)?;
    insist(
        actual == approved,
        "committed guest boot profile differs from approved projection",
    )?;
    Ok(actual)
}

/// Pure comparison only; actual boot bytes still need a held committed-record
/// adapter. Both independently supplied profiles must authorize the same
/// directed service against exact held local attempt identities.
pub(super) fn verify_committed_pair(
    pair: (CommittedProjection<'_>, CommittedProjection<'_>),
    binding: &micro_rpc::route::RouteBinding,
) -> RouteResult<()> {
    let source = verified_boot(pair.0)?;
    let destination = verified_boot(pair.1)?;
    let rule = RouteRule {
        source: binding.source.machine_digest,
        destination: binding.destination.machine_digest,
        port: binding.port,
    };
    insist(
        source.local == binding.source
            && destination.local == binding.destination
            && source.scope_digest == binding.scope_digest
            && destination.scope_digest == binding.scope_digest
            && source.installation == binding.installation
            && destination.installation == binding.installation
            && source.incarnation == binding.incarnation
            && destination.incarnation == binding.incarnation
            && source.epoch == binding.epoch
            && destination.epoch == binding.epoch
            && source.rules.contains(&rule)
            && destination.rules.contains(&rule),
        "committed pair does not authorize this exact directional service",
    )
}

fn verify_launch_tuple(document: &Document, target: RouteTarget<'_>) -> RouteResult<()> {
    let RouteTarget {
        owner,
        name,
        generation,
        attempt,
    } = target;
    insist(
        document.name == name
            && document.owner_run_id == owner
            && document.generation == generation
            && document.attempt_id == attempt
            && valid_name(name),
        "route projection differs from actual launch tuple",
    )
}

fn project_rules(
    rules: Vec<LaunchRule>,
    local_name: &str,
    scope_digest: [u8; 32],
) -> RouteResult<Vec<RouteRule>> {
    insist(
        (1..=8).contains(&rules.len()) && rules.windows(2).all(|pair| pair[0] < pair[1]),
        "route projection rules are not unique, ordered and bounded",
    )?;
    let mut projected = Vec::with_capacity(rules.len());
    for rule in rules {
        insist(
            valid_name(&rule.source)
                && valid_name(&rule.destination)
                && rule.source != rule.destination
                && rule.port != 0
                && (rule.source == local_name || rule.destination == local_name),
            "route projection has foreign or invalid directional service",
        )?;
        projected.push(RouteRule {
            source: machine_digest(scope_digest, &rule.source)?,
            destination: machine_digest(scope_digest, &rule.destination)?,
            port: rule.port,
        });
    }
    projected.sort_unstable();
    Ok(projected)
}

fn insist(condition: bool, message: &'static str) -> RouteResult<()> {
    if !condition {
        return Err(io::Error::other(message).into());
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    crate::validate_name(name).is_ok()
        && name.len() <= 24
        && name.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
        && name == name.to_ascii_lowercase()
        && ![
            "images",
            "logs",
            "reservations",
            "locks",
            "receipts",
            "terminals",
            "vz-stop",
            "firecracker",
        ]
        .contains(&name)
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod tests;
