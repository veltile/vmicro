//! Per-name route fence on the actual engine lifecycle namespace. Ordinary
//! Spawn, Stop and Purge check the exact marker under the same
//! `LifecycleGuard`. No provider or route admission is granted here.
#![allow(
    dead_code,
    reason = "Private route fence pending reviewed production authority and entry integration"
)]
#![allow(clippy::redundant_pub_crate, reason = "Private binary module")]
use super::{Identity, LifecycleGuard, hold, require_absent_leaf, route_pair::ApprovalPin};
use crate::firecracker_launch_journal::{Binding, component, publish_record, read_record};
use serde::Serialize;
use std::{ffi::CString, fs::File, io, os::unix::fs::MetadataExt as _};

/// Exact reserved leaves derive only from the verified original guard's
/// lifecycle name, never an arbitrary filename or scanned directory.
fn name<'a>(guard: &'a LifecycleGuard<'_>) -> io::Result<&'a str> {
    guard
        .lock_leaf
        .to_str()
        .ok()
        .and_then(|leaf| leaf.strip_suffix(".lifecycle"))
        .ok_or_else(|| hold("route lifecycle guard name invalid"))
}
fn fence_leaf(guard: &LifecycleGuard<'_>) -> io::Result<CString> {
    component(&format!(".route-fence-v2.{}.pending", name(guard)?))
}

fn route_leaf_absent(guard: &LifecycleGuard<'_>, leaf: &CString) -> io::Result<()> {
    require_absent_leaf(&guard.locks, leaf)
        .map_err(|error| io::Error::other(format!("HOLD: route custody not free: {error}")))
}

pub(crate) fn require_route_free(guard: &LifecycleGuard<'_>) -> io::Result<()> {
    guard.verify()?;
    let target = name(guard)?;
    let leaf = fence_leaf(guard)?;
    route_leaf_absent(guard, &leaf)?;
    // Targeted orphaned expected v2 records also HOLD. Never infer absence
    // for this machine by enumerating an unlocked unrelated namespace.
    for suffix in [".route-intent-v2.json", ".route-commit-v2.json"] {
        route_leaf_absent(guard, &component(&format!("{target}{suffix}"))?)?;
    }
    guard.verify()?;
    route_leaf_absent(guard, &leaf)
}

/// Future independently authenticated root coordinator approval. No
/// production constructor exists until typed P1/P2 session + anchored
/// paired reservation provide it. Serialized bytes alone are not authority.
#[derive(Serialize)]
pub(crate) struct ApprovedPairFence {
    source: Binding,
    destination: Binding,
    approval_sha256: String,
    anchor_sequence: u32,
    anchored_digest: [u8; 32],
}

impl ApprovedPairFence {
    pub(crate) fn matches_prepared_pair(
        &self,
        source: &Binding,
        destination: &Binding,
        approval: &ApprovalPin,
    ) -> bool {
        let expected_approval_sha256 = approval.complete_approval_sha256.as_str();
        let expected_anchor_digest = approval.anchor_digest;
        &self.source == source
            && &self.destination == destination
            && self.approval_sha256 == expected_approval_sha256
            && self.anchor_sequence == approval.anchor_sequence
            && self.anchored_digest == expected_anchor_digest
    }
}

#[derive(Serialize)]
struct PairFenceRecord<'a> {
    schema: &'static str,
    addressed_to: &'a str,
    approval: &'a ApprovedPairFence,
}

/// Retains exact per-name `O_EXCL` marker descriptors and both original sorted
/// lifecycle guards through any future independent outer checkpoint. Drop or
/// partial failure leaves HOLD; no cleanup, adoption or provider operation.
pub(crate) struct PendingFences<'a, 'state> {
    first: &'a LifecycleGuard<'state>,
    second: &'a LifecycleGuard<'state>,
    first_leaf: CString,
    second_leaf: CString,
    first_record: Vec<u8>,
    second_record: Vec<u8>,
    first_held: File,
    second_held: File,
    poisoned: std::cell::Cell<bool>,
}
fn exact_marker(
    guard: &LifecycleGuard<'_>,
    leaf: &CString,
    held: &File,
    content: &[u8],
) -> io::Result<()> {
    guard.verify()?;
    let named = super::open_runtime_record(&guard.locks, leaf)?;
    if held.metadata()?.mode() & 0o7777 != 0o600
        || named.metadata()?.mode() & 0o7777 != 0o600
        || crate::firecracker_launch_journal::file_identity(held)?
            != crate::firecracker_launch_journal::file_identity(&named)?
        || Identity::of(held)? != Identity::of(&named)?
        || read_record(held)? != content
        || read_record(&named)? != content
    {
        return Err(hold("route fence marker changed"));
    }
    super::no_acl(held, false)?;
    guard.verify()
}
impl PendingFences<'_, '_> {
    pub(crate) fn verify(&self) -> io::Result<()> {
        if self.poisoned.get() {
            return Err(hold("route fence remains HOLD after failure"));
        }
        let result = self.verify_once();
        if result.is_err() {
            self.poisoned.set(true);
        }
        result
    }
    fn verify_once(&self) -> io::Result<()> {
        exact_marker(
            self.first,
            &self.first_leaf,
            &self.first_held,
            &self.first_record,
        )?;
        exact_marker(
            self.second,
            &self.second_leaf,
            &self.second_held,
            &self.second_record,
        )?;
        self.first.verify()
    }
}

pub(crate) fn publish_pair_fences<'a, 'state>(
    first: &'a LifecycleGuard<'state>,
    second: &'a LifecycleGuard<'state>,
    approved: &ApprovedPairFence,
) -> io::Result<PendingFences<'a, 'state>> {
    let a = name(first)?;
    let b = name(second)?;
    approved.source.validate().map_err(io::Error::other)?;
    approved.destination.validate().map_err(io::Error::other)?;
    if a >= b
        || first.state != second.state
        || Identity::of(&first.locks)? != Identity::of(&second.locks)?
        || !((approved.source.name == a && approved.destination.name == b)
            || (approved.source.name == b && approved.destination.name == a))
        || approved.source.owner != approved.destination.owner
        || approved.source.attempt == approved.destination.attempt
        || approved.source.disk == approved.destination.disk
        || approved.anchor_sequence == 0
        || !crate::firecracker_launch_journal::lower_hex(&approved.approval_sha256, 64)
        || approved.approval_sha256.bytes().all(|b| b == b'0')
        || approved.anchored_digest == [0; 32]
    {
        return Err(hold(
            "route pair marker authority or actual guard order differs",
        ));
    }
    require_route_free(first)?;
    require_route_free(second)?;
    let record = |addressed_to| {
        serde_json::to_vec(&PairFenceRecord {
            schema: "veltile.dev/firecracker-route-fence/v2",
            addressed_to,
            approval: approved,
        })
        .map_err(io::Error::other)
    };
    let first_record = record(a)?;
    let second_record = record(b)?;
    let first_leaf = fence_leaf(first)?;
    let second_leaf = fence_leaf(second)?;
    let first_held = publish_record(&first.locks, &first_leaf, &first_record)?;
    // The second leaf and independent outer checkpoint must be durable
    // before any route effect can begin. Crash here leaves the first HOLD,
    // never permits adoption or dispatch through a half pair.
    let second_held = publish_record(&second.locks, &second_leaf, &second_record)?;
    let pending = PendingFences {
        first,
        second,
        first_leaf,
        second_leaf,
        first_record,
        second_record,
        first_held,
        second_held,
        poisoned: std::cell::Cell::new(false),
    };
    pending.verify()?;
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt as _};
    #[test]
    fn exact_targeted_route_fences_hold_only_addressed_names() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!("real-route-fence-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let state = path.join("state");
        let a = LifecycleGuard::acquire(&state, "alpha", false)?;
        let b = LifecycleGuard::acquire(&state, "beta", false)?;
        let c = LifecycleGuard::acquire(&state, "gamma", false)?;
        require_route_free(&a)?;
        require_route_free(&b)?;
        // Fixture-only approval, never an enlisted root authority.
        let binding = |name: &str, id: &str| Binding {
            name: name.into(),
            owner: format!("p{}", "5".repeat(64)),
            generation: id.repeat(32),
            attempt: id.repeat(32),
            disk: id.repeat(32),
            image_digest: format!("sha256:{}", "6".repeat(64)),
            spec_sha256: "7".repeat(64),
        };
        let approved = ApprovedPairFence {
            source: binding("beta", "1"),
            destination: binding("alpha", "2"),
            approval_sha256: "3".repeat(64),
            anchor_sequence: 1,
            anchored_digest: [4; 32],
        };
        assert!(publish_pair_fences(&b, &a, &approved).is_err());
        let pending = publish_pair_fences(&a, &b, &approved)?;
        pending.verify()?;
        assert!(require_route_free(&a).is_err());
        assert!(require_route_free(&b).is_err());
        require_route_free(&c)?;
        assert!(publish_pair_fences(&a, &b, &approved).is_err());
        drop(pending);
        assert!(require_route_free(&a).is_err());
        assert!(require_route_free(&b).is_err());
        let locks = state.join("locks");
        // Orphan and symlink are targeted HOLD; unrelated names stay free.
        std::os::unix::fs::symlink("missing", locks.join(".route-fence-v2.gamma.pending"))?;
        assert!(require_route_free(&c).is_err());
        drop(c);
        drop(b);
        drop(a);
        fs::remove_dir_all(path)?;
        Ok(())
    }
}
