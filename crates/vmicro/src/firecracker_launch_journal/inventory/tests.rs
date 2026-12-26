//! Native held namespace CID accounting fixtures, without any provider.

use super::*;
use crate::firecracker_launch_journal::{Binding, LifecycleGuard};
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("cid-inventory-{}-{label}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn state(&self) -> PathBuf {
        self.0.join("micro")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn binding(name: &str, attempt: char) -> Binding {
    let attempt = attempt.to_string().repeat(32);
    Binding {
        name: name.into(),
        generation: "b".repeat(32),
        owner: format!("p{}", "a".repeat(64)),
        disk: attempt.clone(),
        attempt,
        image_digest: format!("sha256:{}", "c".repeat(64)),
        spec_sha256: "d".repeat(64),
    }
}
fn fixture_marker(binding: &Binding, cid: u32) -> serde_json::Value {
    serde_json::json!({
      "pid": 12, "proc_start":42,"socket_path":"/fixture","image":"fixture","created_unix":1,
      "generation":binding.generation,"attempt_id":binding.attempt,"disk_id":binding.disk,
      "owner_run_id":binding.owner,"vsock_cid":cid,"transport":"vsock","forwards":[]
    })
}
fn stage(state: &Path, binding: &Binding, cid: u32) -> io::Result<PathBuf> {
    let slot = state.join(&binding.name);
    let attempt = slot.join("attempts").join(&binding.attempt);
    fs::create_dir_all(&attempt)?;
    fs::write(
        slot.join("disk.json"),
        serde_json::to_vec(
            &serde_json::json!({"disk_id":binding.disk,"digest":binding.image_digest}),
        )?,
    )?;
    let marker = attempt.join("instance.json");
    fs::write(&marker, serde_json::to_vec(&fixture_marker(binding, cid))?)?;
    Ok(marker)
}

#[test]
fn immutable_intent_charges_cid_even_before_any_provider_marker() -> io::Result<()> {
    let scratch = Scratch::new("charge")?;
    let state = scratch.state();
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let cid = scope.lock_cid_allocation(true)?;
    assert_eq!(scope.inventory_cids()?, [] as [u32; 0]);
    let bound = binding("alpha", '1');
    let intent = scope.publish(bound.clone(), 42)?;
    assert_eq!(scope.inventory_cids()?, [42]);
    let marker = stage(&state, &bound, 42)?;
    assert_eq!(scope.inventory_cids()?, [42]);
    fs::write(&marker, serde_json::to_vec(&fixture_marker(&bound, 43))?)?;
    assert!(scope.inventory_cids().is_err());
    fs::write(&marker, serde_json::to_vec(&fixture_marker(&bound, 42))?)?;
    cid.verify()?;
    intent.verify()?;
    assert_eq!(scope.inventory_cids()?, [42]);
    Ok(())
}

#[test]
fn legacy_and_unknown_runtime_objects_without_exact_intent_are_hold() -> io::Result<()> {
    let scratch = Scratch::new("legacy")?;
    let state = scratch.state();
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let _cid = scope.lock_cid_allocation(true)?;
    let foreign = state.join("foreign");
    fs::create_dir(&foreign)?;
    fs::write(foreign.join("instance.json"), b"{\"vsock_cid\":42}")?;
    assert!(scope.inventory_cids().is_err());
    assert_eq!(
        fs::read(foreign.join("instance.json"))?,
        b"{\"vsock_cid\":42}"
    );
    Ok(())
}

#[test]
fn unknown_jail_or_attempt_and_symlink_never_grant_reservation() -> io::Result<()> {
    let scratch = Scratch::new("namespace")?;
    let state = scratch.state();
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let _cid = scope.lock_cid_allocation(true)?;
    let bound = binding("alpha", '1');
    let _intent = scope.publish(bound.clone(), 42)?;
    let marker = stage(&state, &bound, 42)?;
    let jail = state.join("firecracker");
    fs::create_dir(&jail)?;
    let unknown = jail.join("1234567890abcdef");
    fs::create_dir(&unknown)?;
    assert!(scope.inventory_cids().is_err());
    fs::remove_dir(&unknown)?;
    let expected = jail.join(crate::jail_short_id(&bound.attempt));
    fs::create_dir(&expected)?;
    assert_eq!(scope.inventory_cids()?, [42]);
    let alien_attempt = marker.parent().unwrap().parent().unwrap().join("unknown");
    fs::create_dir(&alien_attempt)?;
    assert!(scope.inventory_cids().is_err());
    fs::remove_dir(&alien_attempt)?;
    let alien_marker = marker.with_file_name("alien");
    fs::rename(&marker, &alien_marker)?;
    symlink(&alien_marker, &marker)?;
    assert!(scope.inventory_cids().is_err());
    assert!(alien_marker.is_file());
    Ok(())
}

#[test]
fn duplicate_unreleased_cids_are_not_silently_deduplicated() -> io::Result<()> {
    let scratch = Scratch::new("duplicate")?;
    let state = scratch.state();
    let alpha = LifecycleGuard::acquire(&state, "alpha", false)?;
    let beta = LifecycleGuard::acquire(&state, "beta", false)?;
    let scope_a = LaunchScope::from_held_guard(&state, "alpha", &alpha)?;
    let scope_b = LaunchScope::from_held_guard(&state, "beta", &beta)?;
    let _cid = scope_a.lock_cid_allocation(true)?;
    let _a = scope_a.publish(binding("alpha", '1'), 42)?;
    assert_eq!(scope_a.inventory_cids()?, [42]);
    let _b = scope_b.publish(binding("beta", '2'), 42)?;
    assert!(scope_a.inventory_cids().is_err());
    Ok(())
}

#[test]
fn existing_shared_cache_is_allowed_and_not_modified() -> io::Result<()> {
    let scratch = Scratch::new("cache")?;
    let state = scratch.state();
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    let cache = state.join("images");
    fs::create_dir(&cache)?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755))?;
    let object = cache.join("fixture");
    fs::write(&object, b"cache")?;
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let _cid = scope.lock_cid_allocation(true)?;
    assert_eq!(scope.inventory_cids()?, [] as [u32; 0]);
    assert_eq!(fs::read(object)?, b"cache");
    Ok(())
}

#[test]
fn exact_published_intent_creates_only_fixed_held_jail_skeleton() -> io::Result<()> {
    use crate::firecracker::DirectLaunchGuard as _;
    let scratch = Scratch::new("jail-create")?;
    let state = scratch.state();
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let _cid = scope.lock_cid_allocation(true)?;
    let bound = binding("alpha", '1');
    let intent = scope.publish(bound.clone(), 42)?;
    assert!(
        intent
            .prepare_effect_jail(&state, "0000000000000000")
            .is_err()
    );
    assert!(!state.join("firecracker").exists());
    let jail = crate::jail_short_id(&bound.attempt);
    intent.prepare_effect_jail(&state, &jail)?;
    let attempt = state.join("firecracker").join(&jail);
    for path in [
        &state.join("firecracker"),
        &attempt,
        &attempt.join("root"),
        &attempt.join("root/run"),
    ] {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(fs::metadata(path)?.mode() & 0o7777, 0o755);
    }
    assert!(!attempt.join("root/dev").exists());
    assert!(intent.prepare_effect_jail(&state, &jail).is_err());
    assert!(attempt.join("root/run").is_dir());
    Ok(())
}
