//! Separate dormant route boot proposal and immutable commit validation.
//! The route-less launch schemas and launch path remain untouched.
//! No files, provider, guest or externally retained authority are mutated here.
use super::{
    hex32,
    projection::{ProjectionAuthority, project_boot_profile},
};
use crate::{firecracker_guest::RouteTarget, firecracker_launch_journal::Binding};
use micro_rpc::route::{RouteResult, RouteRule, decode_boot_id};
use serde::{Deserialize, Serialize};
use std::io;

const INTENT_SCHEMA: &str = "veltile.dev/firecracker-route-launch-intent/v2";
const COMMIT_SCHEMA: &str = "veltile.dev/firecracker-route-launch-commit/v2";
const MAX_ARGS: usize = 2048;
const MAX_RECORD: usize = 16384;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Source,
    Destination,
}

/// Serialized approval fields, not authority. The opaque pair is separately
/// constructed only by the trusted adapter (fixture only today).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalFields {
    binding: Binding,
    role: Role,
    peer: Binding,
    peer_projection_sha256: [u8; 32],
    peer_shutdown_nonce: [u8; 16],
    service_port: u16,
    broker_installation: [u8; 16],
    broker_incarnation: [u8; 16],
    policy_epoch: [u8; 32],
    projection_sha256: [u8; 32],
    route_anchor_sequence: u32,
    route_anchor_digest: [u8; 32],
    /// Fresh nonce minted under the exact launch lifecycle authority.
    shutdown_nonce: [u8; 16],
    cpu: u32,
    memory_mb: u32,
    cid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    approved: ApprovalFields,
    boot_profile: String,
    boot_profile_sha256: String,
    cmdline: String,
    cmdline_sha256: String,
    configuration: String,
    configuration_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    schema: String,
    intent_sha256: String,
    configuration_sha256: String,
    guest_cmdline_sha256: String,
    provider_commit_sha256: String,
}

fn require(ok: bool, message: &'static str) -> RouteResult<()> {
    if !ok {
        return Err(io::Error::other(message).into());
    }
    Ok(())
}
fn canonical<T: Serialize>(object: &T) -> RouteResult<Vec<u8>> {
    let raw = serde_json::to_vec(object)?;
    require(raw.len() <= MAX_RECORD, "route record exceeds bound")?;
    Ok(raw)
}
fn valid_binding(b: &Binding) -> bool {
    crate::firecracker_launch_journal::canonical_owner(&b.owner)
        && crate::valid_digest(&b.image_digest)
        && crate::firecracker_launch_journal::canonical_run_id(&b.disk)
        && hex32(&b.spec_sha256).is_ok()
}
fn verify_approval(approval: &ApprovalFields) -> RouteResult<()> {
    require(
        valid_binding(&approval.binding)
            && valid_binding(&approval.peer)
            && approval.binding.owner == approval.peer.owner
            && approval.binding.name != approval.peer.name
            && approval.binding.disk != approval.peer.disk
            && approval.binding.attempt != approval.peer.attempt
            && approval.route_anchor_sequence > 0
            && approval.route_anchor_digest != [0; 32]
            && approval.service_port != 0
            && approval.cpu > 0
            && approval.memory_mb > 0
            && approval.cid >= 3
            && approval.shutdown_nonce != [0; 16]
            && approval.peer_shutdown_nonce != [0; 16]
            && approval.shutdown_nonce != approval.peer_shutdown_nonce,
        "route launch approval incomplete or pair not distinct",
    )
}

/// Opaque dual approval from an independent authority. A serialization or
/// a requested digest cannot construct it. No production factory exists.
pub(super) struct TrustedPair {
    source: ApprovalFields,
    destination: ApprovalFields,
}
impl TrustedPair {
    fn verify(&self) -> RouteResult<()> {
        let a = &self.source;
        let b = &self.destination;
        verify_approval(a)?;
        verify_approval(b)?;
        require(
            a.role == Role::Source
                && b.role == Role::Destination
                && a.binding == b.peer
                && a.peer == b.binding
                && a.projection_sha256 == b.peer_projection_sha256
                && a.peer_projection_sha256 == b.projection_sha256
                && a.shutdown_nonce == b.peer_shutdown_nonce
                && a.peer_shutdown_nonce == b.shutdown_nonce
                && a.broker_installation == b.broker_installation
                && a.broker_incarnation == b.broker_incarnation
                && a.policy_epoch == b.policy_epoch
                && a.service_port == b.service_port
                && a.route_anchor_sequence == b.route_anchor_sequence
                && a.route_anchor_digest == b.route_anchor_digest
                && a.cid != b.cid,
            "route launch pair does not match independent reciprocal authority",
        )
    }

    #[cfg(test)]
    const fn fixture(source: ApprovalFields, destination: ApprovalFields) -> Self {
        Self {
            source,
            destination,
        }
    }
}

/// Opaque fully checked proposed records. No public dispatch method.
pub(super) struct PreparedPair {
    source: Vec<u8>,
    destination: Vec<u8>,
    approval: crate::firecracker_launch_journal::route_pair::ApprovalPin,
}
/// Retain two real existing engine lifecycle guards in sorted order.
/// The app must already hold actual account/project authority. No route
/// provider effect, shadow lock or lock descriptor transfer here.
struct HeldFreshLifecyclePair<'a> {
    pair: &'a PreparedPair,
    state: &'a std::path::Path,
    first: crate::firecracker_launch_journal::LifecycleGuard<'a>,
    second: crate::firecracker_launch_journal::LifecycleGuard<'a>,
}
impl HeldFreshLifecyclePair<'_> {
    fn verify(&self) -> RouteResult<()> {
        self.pair
            .verify_held_engine_lifecycles(self.state, &self.first, &self.second)?;
        crate::firecracker_launch_journal::route_fence::require_route_free(&self.first)?;
        crate::firecracker_launch_journal::route_fence::require_route_free(&self.second)?;
        Ok(())
    }
    /// Only the independently rooted ApprovedPairFence may bind this exact
    /// prepared pair. Marker receipt is not boot authorization.
    fn publish_pending(
        &self,
        approved: &crate::firecracker_launch_journal::route_fence::ApprovedPairFence,
    ) -> RouteResult<crate::firecracker_launch_journal::route_fence::PendingFences<'_, '_>> {
        self.verify()?;
        let a: Intent = serde_json::from_slice(&self.pair.source)?;
        let b: Intent = serde_json::from_slice(&self.pair.destination)?;
        if !approved.matches_prepared_pair(
            &a.approved.binding,
            &b.approved.binding,
            &self.pair.approval.complete_approval_sha256,
            self.pair.approval.anchor_sequence,
            self.pair.approval.anchor_digest,
        ) {
            return Err(io::Error::other(
                "HOLD: per-name fence approval differs from exact prepared pair",
            )
            .into());
        }
        Ok(
            crate::firecracker_launch_journal::route_fence::publish_pair_fences(
                &self.first,
                &self.second,
                approved,
            )?,
        )
    }
}
impl PreparedPair {
    /// Existing real locks only. Missing enrollment is HOLD; the opaque pair
    /// cannot be constructed by ordinary CLI/worker code.
    fn hold_existing_lifecycles<'a>(
        &'a self,
        state: &'a std::path::Path,
    ) -> RouteResult<HeldFreshLifecyclePair<'a>> {
        use crate::firecracker_launch_journal::lock_existing;
        let mut names = [
            self.approval.source_name.as_str(),
            self.approval.destination_name.as_str(),
        ];
        names.sort_unstable();
        let first = lock_existing(state, names[0])?;
        let second = lock_existing(state, names[1])?;
        let guards = HeldFreshLifecyclePair {
            pair: self,
            state,
            first,
            second,
        };
        guards.verify()?;
        Ok(guards)
    }

    /// A future coordinator must acquire real existing engine lifecycle guards
    /// in lexical name order only after the actual app account/project guard
    /// and before route anchor/custody. This read-only check verifies both
    /// exact held scopes for a fresh boot; it cannot acquire locks or grant
    /// launch authority. Route fixture locks are not accepted by this type.
    fn verify_held_engine_lifecycles<'a>(
        &'a self,
        state: &'a std::path::Path,
        first: &'a crate::firecracker_launch_journal::LifecycleGuard<'a>,
        second: &'a crate::firecracker_launch_journal::LifecycleGuard<'a>,
    ) -> RouteResult<()> {
        use crate::firecracker_launch_journal::LaunchScope;
        let mut names = [
            self.approval.source_name.as_str(),
            self.approval.destination_name.as_str(),
        ];
        names.sort_unstable();
        let first_scope = LaunchScope::from_held_guard(state, names[0], first)?;
        let second_scope = LaunchScope::from_held_guard(state, names[1], second)?;
        first_scope.require_fresh()?;
        second_scope.require_fresh()?;
        first_scope.require_fresh()?;
        Ok(())
    }

    /// Storage requires a separate pre-enrolled namespace and both exact
    /// externally retained intention hashes. Does not confer boot authority.
    #[cfg(test)]
    fn reserve<'a>(
        &self,
        path: &'a std::path::Path,
        enrollment: &'a crate::firecracker_launch_journal::route_pair::Enrollment,
    ) -> RouteResult<crate::firecracker_launch_journal::route_pair::PendingPair<'a>> {
        Ok(
            crate::firecracker_launch_journal::route_pair::reserve_fixture(
                path,
                enrollment,
                &self.approval,
                &self.source,
                &self.destination,
            )?,
        )
    }
}
pub(super) fn prepare_pair(
    pair: &TrustedPair,
    projections: Projections<'_>,
) -> RouteResult<PreparedPair> {
    pair.verify()?;
    let source = propose(&pair.source, projections)?;
    let destination = propose(
        &pair.destination,
        Projections {
            local: projections.peer,
            peer: projections.local,
        },
    )?;
    let approval = crate::firecracker_launch_journal::route_pair::ApprovalPin {
        source_name: pair.source.binding.name.clone(),
        destination_name: pair.destination.binding.name.clone(),
        source_hash: crate::sha256_hex(&source),
        destination_hash: crate::sha256_hex(&destination),
        complete_approval_sha256: crate::sha256_hex(&canonical(&(
            &pair.source,
            &pair.destination,
        ))?),
        installation: pair.source.broker_installation,
        incarnation: pair.source.broker_incarnation,
        policy_epoch: pair.source.policy_epoch,
        anchor_sequence: pair.source.route_anchor_sequence,
        anchor_digest: pair.source.route_anchor_digest,
    };
    Ok(PreparedPair {
        source,
        destination,
        approval,
    })
}

#[derive(Clone, Copy)]
pub(super) struct Projections<'a> {
    pub(super) local: &'a [u8],
    pub(super) peer: &'a [u8],
}
fn profile(
    approval: &ApprovalFields,
    binding: &Binding,
    raw: &[u8],
    nonce: [u8; 16],
    expected: [u8; 32],
) -> RouteResult<micro_rpc::route::RouteBootProfile> {
    let target = RouteTarget {
        name: &binding.name,
        owner: &binding.owner,
        generation: &binding.generation,
        attempt: &binding.attempt,
    };
    let authority = ProjectionAuthority {
        installation: approval.broker_installation,
        incarnation: approval.broker_incarnation,
        epoch: approval.policy_epoch,
        sha256: expected,
    };
    project_boot_profile(raw, target, nonce, &authority)
}

/// Build exact immutable route-specific intent bytes from an independently
/// approved launch and canonical app projection. A proposal is not permission
/// to create a disk, launch a VM, or advertise a route.
fn propose(approval: &ApprovalFields, projections: Projections<'_>) -> RouteResult<Vec<u8>> {
    verify_approval(approval)?;
    let b = &approval.binding;
    let local = profile(
        approval,
        b,
        projections.local,
        approval.shutdown_nonce,
        approval.projection_sha256,
    )?;
    let peer = profile(
        approval,
        &approval.peer,
        projections.peer,
        approval.peer_shutdown_nonce,
        approval.peer_projection_sha256,
    )?;
    let (source, destination) = match approval.role {
        Role::Source => (local.local.machine_digest, peer.local.machine_digest),
        Role::Destination => (peer.local.machine_digest, local.local.machine_digest),
    };
    let rule = RouteRule {
        source,
        destination,
        port: approval.service_port,
    };
    require(
        local.rules.contains(&rule) && peer.rules.contains(&rule),
        "route launch role lacks dual approved directional service",
    )?;
    let encoded = local.encode()?;
    let nonce = format!("{:032x}", u128::from_be_bytes(approval.shutdown_nonce));
    let base = crate::firecracker::guest_boot_args("aarch64").map_err(io::Error::other)?;
    let cmdline = format!(
        "{base} vmagent.shutdown_nonce={nonce} vmagent.shutdown_attempt={} vmagent.route_profile={encoded}",
        b.attempt
    );
    require(
        cmdline.len() <= MAX_ARGS
            && !cmdline.as_bytes().contains(&0)
            && decode_boot_id(&b.attempt)? == local.local.attempt,
        "route launch cmdline exceeds bound or differs from attempt",
    )?;
    let configuration = canonical_configuration(approval, &cmdline)?;
    let configuration_sha256 = crate::sha256_hex(configuration.as_bytes());
    canonical(&Intent {
        schema: INTENT_SCHEMA.into(),
        approved: approval.clone(),
        boot_profile_sha256: crate::sha256_hex(encoded.as_bytes()),
        boot_profile: encoded,
        cmdline_sha256: crate::sha256_hex(cmdline.as_bytes()),
        cmdline,
        configuration,
        configuration_sha256,
    })
}

fn canonical_configuration(approval: &ApprovalFields, cmdline: &str) -> RouteResult<String> {
    Ok(serde_json::to_string(&crate::firecracker::config_json(
        std::path::Path::new(crate::firecracker::JAIL_KERNEL_PATH),
        std::path::Path::new(crate::firecracker::JAIL_ROOTFS_PATH),
        std::path::Path::new(crate::firecracker::JAIL_WORKSPACE_PATH),
        approval.cpu,
        approval.memory_mb,
        approval.cid,
        std::path::Path::new(crate::firecracker::JAIL_VSOCK_UDS),
        cmdline,
    ))?)
}

/// Strict readback before effect. Independent expected hash must come from
/// already-held reservation, and the approval is a separate authority.
fn validate_intent(
    raw: &[u8],
    expected: &str,
    approval: &ApprovalFields,
    projection: Projections<'_>,
) -> RouteResult<Intent> {
    require(
        raw.len() <= MAX_RECORD && crate::sha256_hex(raw) == expected,
        "route intent pin mismatch",
    )?;
    let actual: Intent = serde_json::from_slice(raw)?;
    require(
        canonical(&actual)? == raw && propose(approval, projection)? == raw,
        "route intent differs from independently approved canonical bytes",
    )?;
    Ok(actual)
}

/// Future trusted held Firecracker configuration and authenticated same-boot
/// PID1 observation. No production factory; never accept a sidecar supplied
/// by caller or guest-supplied self-attestation as provider authority.
pub(super) struct ObservedBoot<'a> {
    configuration: &'a str,
    held_binding: &'a Binding,
    held_intent_sha256: &'a str,
    guest_cmdline: &'a str,
    provider_commit_sha256: &'a str,
}
impl ObservedBoot<'_> {
    #[cfg(test)]
    const fn fixture<'a>(
        configuration: &'a str,
        held_binding: &'a Binding,
        held_intent_sha256: &'a str,
        guest_cmdline: &'a str,
        provider_commit_sha256: &'a str,
    ) -> ObservedBoot<'a> {
        ObservedBoot {
            configuration,
            held_binding,
            held_intent_sha256,
            guest_cmdline,
            provider_commit_sha256,
        }
    }
}

/// Pure commit validation for a future held provider adapter. No terminal
/// receipt, route permission, or actual configuration mutation is implied.
fn commit_proposal(
    raw: &[u8],
    expected: &str,
    approval: &ApprovalFields,
    projection: Projections<'_>,
    observed: &ObservedBoot<'_>,
) -> RouteResult<Vec<u8>> {
    let intent = validate_intent(raw, expected, approval, projection)?;
    require(
        observed.configuration == intent.configuration
            && observed.held_binding == &approval.binding
            && observed.held_intent_sha256 == expected
            && observed.guest_cmdline.strip_suffix('\n') == Some(intent.cmdline.as_str())
            && hex32(observed.provider_commit_sha256).is_ok(),
        "observed provider/guest boot differs from route intent",
    )?;
    canonical(&Commit {
        schema: COMMIT_SCHEMA.into(),
        intent_sha256: expected.into(),
        configuration_sha256: crate::sha256_hex(observed.configuration.as_bytes()),
        guest_cmdline_sha256: crate::sha256_hex(observed.guest_cmdline.as_bytes()),
        provider_commit_sha256: observed.provider_commit_sha256.into(),
    })
}

/// Compare both canonical record bytes with independently retained expected
/// hashes, never self-promote an unlinked route sidecar.
fn verify_commit(raw: &[u8], expected: &str, inputs: CommitInputs<'_>) -> RouteResult<()> {
    require(
        raw.len() <= MAX_RECORD && crate::sha256_hex(raw) == expected,
        "route commit pin mismatch",
    )?;
    let actual: Commit = serde_json::from_slice(raw)?;
    require(
        canonical(&actual)? == raw
            && commit_proposal(
                inputs.intent,
                inputs.intent_sha,
                inputs.approval,
                inputs.projection,
                inputs.observed,
            )? == raw,
        "route commit differs from held approved witness",
    )
}

#[derive(Clone, Copy)]
struct CommitInputs<'a> {
    pub(super) intent: &'a [u8],
    pub(super) intent_sha: &'a str,
    pub(super) approval: &'a ApprovalFields,
    pub(super) projection: Projections<'a>,
    pub(super) observed: &'a ObservedBoot<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    const LOCAL: &[u8] = include_bytes!("fixtures/api.json");
    const PEER: &[u8] = include_bytes!("fixtures/db.json");
    const OWNER: &str = "p390e2db2c75f67c1ab97c47e3259804347ed154e1276065d99d3855b3afeab6f";
    fn binding(name: &str, generation: &str, attempt: &str, disk: &str) -> Binding {
        Binding {
            name: name.into(),
            owner: OWNER.into(),
            generation: generation.repeat(16),
            attempt: attempt.repeat(16),
            disk: disk.repeat(16),
            image_digest: format!("sha256:{}", "41".repeat(32)),
            spec_sha256: "42".repeat(32),
        }
    }
    fn fixture() -> RouteResult<ApprovalFields> {
        Ok(ApprovalFields {
            binding: binding("api", "11", "33", "10"),
            peer: binding("db", "44", "55", "20"),
            role: Role::Source,
            peer_projection_sha256: hex32(&crate::sha256_hex(PEER))?,
            peer_shutdown_nonce: [4; 16],
            service_port: 8080,
            broker_installation: [1; 16],
            broker_incarnation: [2; 16],
            policy_epoch: hex32(
                "a0908b1cbec5ddde9e2c20329edd5f00f9aeed225b0fa15305d4c725d6b63873",
            )?,
            projection_sha256: hex32(&crate::sha256_hex(LOCAL))?,
            route_anchor_sequence: 1,
            route_anchor_digest: [21; 32],
            shutdown_nonce: [3; 16],
            cpu: 1,
            memory_mb: 512,
            cid: 7,
        })
    }
    fn projections() -> Projections<'static> {
        Projections {
            local: LOCAL,
            peer: PEER,
        }
    }
    #[test]
    fn exact_dual_projection_generates_and_checks_immutable_boot_and_commit() -> RouteResult<()> {
        let a = fixture()?;
        let raw = propose(&a, projections())?;
        let hash = crate::sha256_hex(&raw);
        let intent = validate_intent(&raw, &hash, &a, projections())?;
        assert!(intent.cmdline.len() <= MAX_ARGS);
        assert!(
            intent
                .cmdline
                .contains("vmagent.shutdown_attempt=33333333333333333333333333333333")
        );
        assert_eq!(intent.cmdline.matches("vmagent.route_profile=").count(), 1);
        let provider = "73".repeat(32);
        let guest_line = format!("{}\n", intent.cmdline);
        let observed = ObservedBoot::fixture(
            &intent.configuration,
            &a.binding,
            &hash,
            &guest_line,
            &provider,
        );
        let commit = commit_proposal(&raw, &hash, &a, projections(), &observed)?;
        let pin = crate::sha256_hex(&commit);
        let inputs = CommitInputs {
            intent: &raw,
            intent_sha: &hash,
            approval: &a,
            projection: projections(),
            observed: &observed,
        };
        verify_commit(&commit, &pin, inputs)?;
        assert!(verify_commit(&commit, &"7a".repeat(32), inputs).is_err());
        // Symmetric build is not reverse authorization: role is destination
        // and both profiles still allow source api -> destination db only.
        let mut receiver = a.clone();
        std::mem::swap(&mut receiver.binding, &mut receiver.peer);
        std::mem::swap(
            &mut receiver.projection_sha256,
            &mut receiver.peer_projection_sha256,
        );
        std::mem::swap(
            &mut receiver.shutdown_nonce,
            &mut receiver.peer_shutdown_nonce,
        );
        receiver.role = Role::Destination;
        receiver.cid = 8;
        assert!(
            propose(
                &receiver,
                Projections {
                    local: PEER,
                    peer: LOCAL
                }
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn unknown_or_rederived_approval_and_sidecar_refused() -> RouteResult<()> {
        let a = fixture()?;
        let raw = propose(&a, projections())?;
        let hash = crate::sha256_hex(&raw);
        for change in 0..7 {
            let mut edited = a.clone();
            match change {
                0 => edited.role = Role::Destination,
                1 => edited.binding.disk = edited.peer.disk.clone(),
                2 => edited.peer.attempt = edited.binding.attempt.clone(),
                3 => edited.route_anchor_sequence = 0,
                4 => edited.shutdown_nonce = edited.peer_shutdown_nonce,
                5 => edited.projection_sha256 = edited.peer_projection_sha256,
                _ => edited.policy_epoch = [0; 32],
            }
            assert!(propose(&edited, projections()).is_err());
        }
        let mut intent = validate_intent(&raw, &hash, &a, projections())?;
        intent.approved.binding.image_digest = format!("sha256:{}", "43".repeat(32));
        let changed = canonical(&intent)?;
        assert!(
            validate_intent(&changed, &crate::sha256_hex(&changed), &a, projections()).is_err()
        );
        assert!(validate_intent(LOCAL, &crate::sha256_hex(LOCAL), &a, projections()).is_err());
        Ok(())
    }

    #[test]
    fn duplicate_override_or_changed_boot_witness_never_commit() -> RouteResult<()> {
        let a = fixture()?;
        let raw = propose(&a, projections())?;
        let hash = crate::sha256_hex(&raw);
        let intent = validate_intent(&raw, &hash, &a, projections())?;
        for suffix in [
            " vmagent.shutdown_nonce=123",
            " vmagent.route_profile=ff",
            " init=/bin/sh",
            "\0",
        ] {
            let mut changed = validate_intent(&raw, &hash, &a, projections())?;
            changed.cmdline.push_str(suffix);
            changed.cmdline_sha256 = crate::sha256_hex(changed.cmdline.as_bytes());
            let edited = canonical(&changed)?;
            assert!(
                validate_intent(&edited, &crate::sha256_hex(&edited), &a, projections()).is_err()
            );
            let provider = "73".repeat(32);
            let guest_line = format!("{}\n", changed.cmdline);
            let observed = ObservedBoot::fixture(
                &intent.configuration,
                &a.binding,
                &hash,
                &guest_line,
                &provider,
            );
            assert!(commit_proposal(&raw, &hash, &a, projections(), &observed).is_err());
        }
        let mut dup = raw;
        dup.pop();
        dup.extend_from_slice(b",\"schema\":\"duplicate\"}");
        assert!(validate_intent(&dup, &crate::sha256_hex(&dup), &a, projections()).is_err());
        assert!(validate_intent(&vec![0; MAX_RECORD + 1], &hash, &a, projections()).is_err());
        Ok(())
    }
    #[test]
    fn maximum_profile_stays_bounded_and_extra_rule_refuses() -> RouteResult<()> {
        let mut a = fixture()?;
        let mut raw = String::from_utf8(LOCAL.to_vec())?;
        let suffix = "]}";
        require(raw.ends_with(suffix), "fixture projection shape")?;
        raw.truncate(raw.len() - suffix.len());
        for n in 0..7 {
            write!(
                raw,
                ",{{\"source\":\"api\",\"destination\":\"svc{n}\",\"port\":8080}}"
            )?;
        }
        raw.push_str(suffix);
        a.projection_sha256 = hex32(&crate::sha256_hex(raw.as_bytes()))?;
        let p = Projections {
            local: raw.as_bytes(),
            peer: PEER,
        };
        let intent = propose(&a, p)?;
        let value = validate_intent(&intent, &crate::sha256_hex(&intent), &a, p)?;
        assert!(value.cmdline.len() <= MAX_ARGS);
        raw.truncate(raw.len() - suffix.len());
        raw.push_str(",{\"source\":\"api\",\"destination\":\"svc7\",\"port\":8080}]}");
        a.projection_sha256 = hex32(&crate::sha256_hex(raw.as_bytes()))?;
        assert!(
            propose(
                &a,
                Projections {
                    local: raw.as_bytes(),
                    peer: PEER
                }
            )
            .is_err()
        );
        Ok(())
    }
    fn reciprocal(mut a: ApprovalFields) -> TrustedPair {
        let source = a.clone();
        std::mem::swap(&mut a.binding, &mut a.peer);
        std::mem::swap(&mut a.projection_sha256, &mut a.peer_projection_sha256);
        std::mem::swap(&mut a.shutdown_nonce, &mut a.peer_shutdown_nonce);
        a.role = Role::Destination;
        a.cid += 1;
        TrustedPair::fixture(source, a)
    }

    #[test]
    fn opaque_pair_refuses_mismatched_reciprocal_approval() -> RouteResult<()> {
        for n in 0..6 {
            let mut pair = reciprocal(fixture()?);
            match n {
                0 => pair.destination.role = Role::Source,
                1 => pair.destination.route_anchor_digest = [72; 32],
                2 => pair.destination.peer_shutdown_nonce = [72; 16],
                3 => pair.destination.binding.image_digest = format!("sha256:{}", "72".repeat(32)),
                4 => pair.destination.cid = pair.source.cid,
                _ => pair.destination.peer_projection_sha256 = [72; 32],
            }
            assert!(prepare_pair(&pair, projections()).is_err());
        }
        let pair = reciprocal(fixture()?);
        let both = prepare_pair(&pair, projections())?;
        assert_ne!(both.source, both.destination);
        Ok(())
    }

    #[test]
    fn full_configuration_history_and_terminal_newline_must_match() -> RouteResult<()> {
        let a = fixture()?;
        let raw = propose(&a, projections())?;
        let hash = crate::sha256_hex(&raw);
        let intent = validate_intent(&raw, &hash, &a, projections())?;
        let provider = "73".repeat(32);
        let exact_guest = format!("{}\n", intent.cmdline);
        for guest in [
            intent.cmdline.clone(),
            format!("{}\n\n", intent.cmdline),
            format!("{}\r\n", intent.cmdline),
            format!("{} \n", intent.cmdline),
        ] {
            let observed =
                ObservedBoot::fixture(&intent.configuration, &a.binding, &hash, &guest, &provider);
            assert!(commit_proposal(&raw, &hash, &a, projections(), &observed).is_err());
        }
        let altered = intent
            .configuration
            .replace("\"vcpu_count\":1", "\"vcpu_count\":2");
        assert_ne!(altered, intent.configuration);
        let observed = ObservedBoot::fixture(&altered, &a.binding, &hash, &exact_guest, &provider);
        assert!(commit_proposal(&raw, &hash, &a, projections(), &observed).is_err());
        let observed = ObservedBoot::fixture(
            &intent.configuration,
            &a.peer,
            &hash,
            &exact_guest,
            &provider,
        );
        assert!(commit_proposal(&raw, &hash, &a, projections(), &observed).is_err());
        let wrong = "71".repeat(32);
        let observed = ObservedBoot::fixture(
            &intent.configuration,
            &a.binding,
            &wrong,
            &exact_guest,
            &provider,
        );
        assert!(commit_proposal(&raw, &hash, &a, projections(), &observed).is_err());
        Ok(())
    }

    #[test]
    fn exact_actual_engine_guard_pair_read_only_scope() -> RouteResult<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        let pair = reciprocal(fixture()?);
        let prepared = prepare_pair(&pair, projections())?;
        let directory =
            std::env::temp_dir().join(format!("route-real-lock-fixture-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
        // Real existing engine lifecycle guards, not shadow fixture locks.
        // Provision only lock files in the owned temp state, no provider.
        {
            use crate::firecracker_launch_journal::{LifecycleGuard, lock_existing};
            let state = directory.join("actual-engine-lock-fixture");
            let first = LifecycleGuard::acquire(&state, "api", false)?;
            let second = LifecycleGuard::acquire(&state, "db", false)?;
            prepared.verify_held_engine_lifecycles(&state, &first, &second)?;
            assert!(
                prepared
                    .verify_held_engine_lifecycles(&state, &second, &first)
                    .is_err()
            );
            assert!(lock_existing(&state, "api").is_err());
            assert!(lock_existing(&state, "db").is_err());
            // Existing unowned/mismatched runtime slot must block a new pair.
            std::fs::create_dir(state.join("db"))?;
            assert!(
                prepared
                    .verify_held_engine_lifecycles(&state, &first, &second)
                    .is_err()
            );
            std::fs::remove_dir(state.join("db"))?;
        }
        let state = directory.join("actual-engine-lock-fixture");
        let pair = prepared.hold_existing_lifecycles(&state)?;
        pair.verify()?;
        assert!(prepared.hold_existing_lifecycles(&state).is_err());
        drop(pair);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn actual_immutable_pair_file_publication_fixture_no_overwrite() -> RouteResult<()> {
        use crate::firecracker_launch_journal::route_pair;
        use std::os::unix::fs::DirBuilderExt as _;
        let pair = reciprocal(fixture()?);
        let prepared = prepare_pair(&pair, projections())?;
        let directory =
            std::env::temp_dir().join(format!("route-intent-fixture-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
        let enrollment = route_pair::fixture_enrollment(&directory, &prepared.approval)?;
        let mut changed = prepared.approval.clone();
        changed.anchor_sequence += 1;
        assert!(
            route_pair::reserve_fixture(
                &directory,
                &enrollment,
                &changed,
                &prepared.source,
                &prepared.destination
            )
            .is_err()
        );
        changed = prepared.approval.clone();
        changed.complete_approval_sha256 = "75".repeat(32);
        assert!(
            route_pair::reserve_fixture(
                &directory,
                &enrollment,
                &changed,
                &prepared.source,
                &prepared.destination
            )
            .is_err()
        );
        let pending = prepared.reserve(&directory, &enrollment)?;
        let digest = pending.candidate_digest().to_string();
        pending.verify_external(&route_pair::fixture_external(&digest))?;
        let area = directory.join("route-boot-v2");
        assert_eq!(
            std::fs::read(area.join("source-intent-v2.json"))?,
            prepared.source
        );
        assert_eq!(
            std::fs::read(area.join("destination-intent-v2.json"))?,
            prepared.destination
        );
        assert!(
            pending
                .verify_external(&route_pair::fixture_external(&"00".repeat(32)))
                .is_err()
        );
        assert!(
            pending
                .verify_external(&route_pair::fixture_external(&digest))
                .is_err()
        );
        assert!(prepared.reserve(&directory, &enrollment).is_err()); // locks held
        drop(pending);
        assert!(prepared.reserve(&directory, &enrollment).is_err()); // no adoption
        std::fs::remove_dir_all(directory)?; // test fixture only
        Ok(())
    }
}
