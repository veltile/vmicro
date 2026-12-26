//! Native no-provider tests on a private ext-family filesystem.

use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("spawn-lock-{}-{label}", std::process::id()));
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

#[test]
fn create_bootstraps_private_namespace_and_retains_exclusive_locks() -> io::Result<()> {
    let scratch = Scratch::new("create")?;
    let state = scratch.state();
    let guard = LifecycleGuard::acquire(&state, "alpha", false)?;
    let lock = state.join("locks/alpha.lifecycle");
    for path in [&state, &state.join("locks")] {
        assert_eq!(fs::metadata(path)?.mode() & 0o7777, 0o700);
    }
    assert_eq!(fs::metadata(&lock)?.mode() & 0o7777, 0o600);
    assert_eq!(fs::metadata(&lock)?.len(), 0);
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    let second = LifecycleGuard::acquire(&state, "beta", false)?;
    second.verify()?;
    let cid_guard = guard.lock_cid(true)?;
    let cid = state.join("locks/vsock-cid.lock");
    assert_eq!(fs::metadata(&cid)?.mode() & 0o7777, 0o600);
    drop(cid_guard);
    drop(guard);
    let resumed = LifecycleGuard::acquire(&state, "alpha", true)?;
    resumed.verify()?;
    assert_eq!(fs::read_dir(&state)?.count(), 1); // only locks, no runtime effects
    Ok(())
}

#[test]
fn resume_missing_and_unknown_create_never_bootstrap_foreign_scope() -> io::Result<()> {
    let scratch = Scratch::new("missing")?;
    let state = scratch.state();
    assert!(LifecycleGuard::acquire(&state, "alpha", true).is_err());
    assert!(!state.exists());
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    let foreign = state.join("foreign");
    fs::write(&foreign, b"foreign file")?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    assert_eq!(fs::read(&foreign)?, b"foreign file");
    assert!(!state.join("locks").exists());
    fs::remove_file(&foreign)?;
    assert!(LifecycleGuard::acquire(&state, "alpha", true).is_err());
    assert!(!state.join("locks").exists());
    Ok(())
}

#[test]
fn rejects_symlink_root_locks_and_foreign_parent_without_effects() -> io::Result<()> {
    let scratch = Scratch::new("symlink")?;
    let state = scratch.state();
    let foreign = scratch.0.join("foreign");
    fs::DirBuilder::new().mode(0o700).create(&foreign)?;
    symlink(&foreign, &state)?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    assert_eq!(fs::read_dir(&foreign)?.count(), 0);
    fs::remove_file(&state)?;
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    symlink(&foreign, state.join("locks"))?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    assert_eq!(fs::read_dir(&foreign)?.count(), 0);
    let alias = scratch.0.join("alias");
    symlink(&foreign, &alias)?;
    assert!(LifecycleGuard::acquire(&alias.join("micro"), "alpha", false).is_err());
    assert_eq!(fs::read_dir(&foreign)?.count(), 0);
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755))?;
    assert!(LifecycleGuard::acquire(&scratch.0.join("new-state"), "alpha", false).is_err());
    assert!(!scratch.0.join("new-state").exists());
    Ok(())
}

#[test]
fn rejects_foreign_lock_types_and_attempt_evidence_without_lock() -> io::Result<()> {
    let scratch = Scratch::new("lock-types")?;
    let state = scratch.state();
    let guard = LifecycleGuard::acquire(&state, "fixture", false)?;
    drop(guard);
    let locks = state.join("locks");
    let alpha = locks.join("alpha.lifecycle");
    let foreign = locks.join("foreign");
    fs::write(&foreign, b"foreign lock bytes")?;
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600))?;
    symlink(&foreign, &alpha)?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    fs::remove_file(&alpha)?;
    fs::hard_link(&foreign, &alpha)?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    assert_eq!(fs::read(&foreign)?, b"foreign lock bytes");
    fs::remove_file(&alpha)?;

    let fifo = CString::new(alpha.as_os_str().as_bytes())?;
    // SAFETY: test-only disposable FIFO name inside the private scratch scope.
    if unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    fs::remove_file(&alpha)?;
    let evidence = locks.join("alpha.token.json");
    fs::write(&evidence, b"retained attempt")?;
    assert!(LifecycleGuard::acquire(&state, "alpha", false).is_err());
    assert!(!alpha.exists());
    assert_eq!(fs::read(&evidence)?, b"retained attempt");
    Ok(())
}

#[test]
fn held_scope_refuses_root_and_lock_rebinding() -> io::Result<()> {
    let scratch = Scratch::new("rebinding")?;
    let state = scratch.state();
    let guard = LifecycleGuard::acquire(&state, "alpha", false)?;
    let lock = state.join("locks/alpha.lifecycle");
    let copied = state.join("locks/old-lock");
    fs::rename(&lock, &copied)?;
    let replacement = File::create(&lock)?;
    replacement.set_permissions(fs::Permissions::from_mode(0o600))?;
    assert!(guard.verify().is_err());
    assert!(guard.lock_cid(true).is_err());
    assert!(!state.join("locks/vsock-cid.lock").exists());
    fs::remove_file(&lock)?;
    fs::rename(&copied, &lock)?;
    guard.verify()?;
    let retained = scratch.0.join("retained");
    fs::rename(&state, &retained)?;
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    assert!(guard.verify().is_err());
    assert_eq!(fs::read_dir(&state)?.count(), 0);
    assert!(retained.join("locks/alpha.lifecycle").is_file());
    Ok(())
}

#[test]
fn cid_lock_loss_with_retained_intent_never_recreates_lease() -> io::Result<()> {
    let scratch = Scratch::new("cid-loss")?;
    let state = scratch.state();
    let guard = LifecycleGuard::acquire(&state, "alpha", false)?;
    drop(guard.lock_cid(true)?);
    let cid = state.join("locks/vsock-cid.lock");
    fs::remove_file(&cid)?;
    let intent = state.join("locks/alpha.test.firecracker-intent.json");
    fs::write(&intent, b"retained")?;
    assert!(guard.lock_cid(false).is_err());
    assert!(guard.lock_cid(true).is_err());
    assert!(!cid.exists());
    assert_eq!(fs::read(intent)?, b"retained");
    Ok(())
}

#[test]
fn read_only_absence_below_exact_parent_never_creates_state() -> io::Result<()> {
    let scratch = Scratch::new("absence")?;
    let state = scratch.state();
    super::super::never_created(&state, "alpha")?;
    assert!(!state.exists());
    let guard = LifecycleGuard::acquire(&state, "beta", false)?;
    super::super::never_created(&state, "alpha")?;
    assert!(super::super::never_created(&state, "beta").is_err());
    drop(guard);
    let foreign = state.join("alpha");
    fs::write(&foreign, b"foreign")?;
    assert!(super::super::never_created(&state, "alpha").is_err());
    assert_eq!(fs::read(&foreign)?, b"foreign");
    Ok(())
}

#[test]
fn existing_guard_never_adopts_old_modes_or_recreates_cid_lock() -> io::Result<()> {
    let scratch = Scratch::new("legacy-mode")?;
    let state = scratch.state();
    let guard = LifecycleGuard::acquire(&state, "alpha", false)?;
    assert!(guard.lock_cid(false).is_err());
    let cid_guard = guard.lock_cid(true)?;
    cid_guard.verify()?;
    drop(cid_guard);
    drop(guard);
    fs::set_permissions(state.join("locks"), fs::Permissions::from_mode(0o755))?;
    assert!(super::super::lock_existing(&state, "alpha").is_err());
    assert_eq!(fs::metadata(state.join("locks"))?.mode() & 0o7777, 0o755);
    Ok(())
}

fn sibling_binding(name: &str, id: char) -> super::super::Binding {
    let id: String = std::iter::repeat_n(id, 32).collect();
    super::super::Binding {
        name: name.into(),
        generation: id.clone(),
        owner: format!("p{}", "b".repeat(64)),
        attempt: id.clone(),
        disk: id,
        image_digest: format!("sha256:{}", "2".repeat(64)),
        spec_sha256: "3".repeat(64),
    }
}

fn hold_without_new_lock(state: &Path) {
    assert!(super::super::never_created(state, "db").is_err());
    assert!(LifecycleGuard::acquire(state, "db", false).is_err());
    assert!(!state.join("locks/db.lifecycle").exists());
}

#[test]
fn dotted_and_hyphenated_siblings_do_not_hold_fresh_name() -> io::Result<()> {
    let scratch = Scratch::new("sibling-names")?;
    let state = scratch.state();
    let dot = LifecycleGuard::acquire(&state, "db.replica", false)?;
    let dash = LifecycleGuard::acquire(&state, "db-cache", false)?;
    let dot_scope = super::super::LaunchScope::from_held_guard(&state, "db.replica", &dot)?;
    let dash_scope = super::super::LaunchScope::from_held_guard(&state, "db-cache", &dash)?;
    let dotted = sibling_binding("db.replica", 'a');
    let dashed = sibling_binding("db-cache", 'b');
    {
        let cid = dot.lock_cid(true)?;
        dot_scope.publish(dotted.clone(), 42)?;
        cid.verify()?;
    }
    {
        let cid = dash.lock_cid(false)?;
        dash_scope.publish(dashed.clone(), 43)?;
        cid.verify()?;
    }
    let dot_disk = state.join(format!("workspace-db.replica-{}.ext4", dotted.generation));
    let dash_disk = state.join(format!("workspace-db-cache-{}.ext4", dashed.generation));
    fs::write(&dot_disk, b"sibling dot workspace")?;
    fs::write(&dash_disk, b"sibling dash workspace")?;
    super::super::never_created(&state, "db")?;
    assert!(!state.join("locks/db.lifecycle").exists());
    let own = LifecycleGuard::acquire(&state, "db", false)?;
    own.verify()?;
    dot.verify()?;
    dash.verify()?;
    assert_eq!(fs::read(dot_disk)?, b"sibling dot workspace");
    assert_eq!(fs::read(dash_disk)?, b"sibling dash workspace");
    Ok(())
}

#[test]
fn stale_same_name_and_ambiguous_workspace_remain_hold() -> io::Result<()> {
    let scratch = Scratch::new("sibling-workspace-hold")?;
    let state = scratch.state();
    let sibling = LifecycleGuard::acquire(&state, "db-cache", false)?;
    let key = "a".repeat(32);
    for leaf in [
        format!("workspace-db-{key}.ext4"),
        "workspace-db-unknown.ext4".into(),
        format!("workspace-db-cache-{}.ext4", "0".repeat(32)),
        format!("workspace-db-cache-{key}.ext4"),
    ] {
        let path = state.join(leaf);
        fs::write(&path, b"retained unclaimed workspace")?;
        hold_without_new_lock(&state);
        assert_eq!(fs::read(&path)?, b"retained unclaimed workspace");
        fs::remove_file(path)?;
    }
    sibling.verify()?;
    super::super::never_created(&state, "db")
}

#[test]
fn malformed_and_unclaimed_sibling_records_remain_hold() -> io::Result<()> {
    let scratch = Scratch::new("sibling-record-hold")?;
    let state = scratch.state();
    let sibling = LifecycleGuard::acquire(&state, "db.replica", false)?;
    let key = "a".repeat(32);
    let locks = state.join("locks");
    for leaf in [
        format!("db.{key}.firecracker-intent.json"),
        "db.replica.token.json".into(),
        format!("db.other.{key}.firecracker-generation.json"),
        format!("db.replica.{}.firecracker-generation.json", "0".repeat(32)),
        format!("db.replica.{key}.firecracker-generation.json"),
    ] {
        let path = locks.join(leaf);
        fs::write(&path, b"retained unknown record")?;
        hold_without_new_lock(&state);
        assert_eq!(fs::read(&path)?, b"retained unknown record");
        fs::remove_file(path)?;
    }
    // Even a valid schema and generation cannot excuse record bytes whose
    // machine name is the absent current name instead of the sibling.
    let path = locks.join(format!("db.replica.{key}.firecracker-generation.json"));
    let foreign = serde_json::to_vec(&serde_json::json!({
        "schema":"veltile.dev/firecracker-generation/v1","name":"db",
        "generation":key,"owner":format!("p{}", "b".repeat(64)),
        "disk":"a".repeat(32),"ordinal":0,"previous":null
    }))
    .map_err(io::Error::other)?;
    fs::write(&path, &foreign)?;
    hold_without_new_lock(&state);
    assert_eq!(fs::read(&path)?, foreign);
    sibling.verify()
}

#[test]
fn sibling_symlinks_are_not_followed_or_used_as_exclusions() -> io::Result<()> {
    let scratch = Scratch::new("sibling-symlink-hold")?;
    let state = scratch.state();
    let sibling = LifecycleGuard::acquire(&state, "db-cache", false)?;
    let scope = super::super::LaunchScope::from_held_guard(&state, "db-cache", &sibling)?;
    let binding = sibling_binding("db-cache", 'a');
    {
        let cid = sibling.lock_cid(true)?;
        scope.publish(binding.clone(), 42)?;
        cid.verify()?;
    }
    let sentinel = scratch.0.join("foreign");
    fs::write(&sentinel, b"foreign contents")?;
    let link = state.join("locks/db.alias.lifecycle");
    symlink(&sentinel, &link)?;
    hold_without_new_lock(&state);
    assert_eq!(fs::read_link(&link)?, sentinel);
    fs::remove_file(link)?;
    let workspace = state.join(format!("workspace-db-cache-{}.ext4", binding.generation));
    symlink(&sentinel, &workspace)?;
    hold_without_new_lock(&state);
    assert_eq!(fs::read_link(&workspace)?, sentinel);
    assert_eq!(fs::read(&sentinel)?, b"foreign contents");
    sibling.verify()
}

#[test]
fn correct_sibling_identity_without_complete_wire_remains_hold() -> io::Result<()> {
    let scratch = Scratch::new("sibling-incomplete-wire")?;
    let state = scratch.state();
    let sibling = LifecycleGuard::acquire(&state, "db.replica", false)?;
    let binding = sibling_binding("db.replica", 'a');
    let locks = state.join("locks");
    let intent = locks.join(format!(
        "db.replica.{}.firecracker-intent.json",
        binding.attempt
    ));
    let partial = serde_json::to_vec(&serde_json::json!({
        "schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding
    }))
    .map_err(io::Error::other)?;
    fs::write(&intent, &partial)?;
    hold_without_new_lock(&state);
    assert_eq!(fs::read(&intent)?, partial);
    fs::remove_file(intent)?;
    let claim = locks.join(format!(
        "db.replica.{}.firecracker-generation.json",
        binding.generation
    ));
    let partial = serde_json::to_vec(&serde_json::json!({
        "schema":"veltile.dev/firecracker-generation/v1","name":binding.name,
        "generation":binding.generation,"owner":binding.owner,"disk":binding.disk
    }))
    .map_err(io::Error::other)?;
    fs::write(&claim, &partial)?;
    hold_without_new_lock(&state);
    assert_eq!(fs::read(&claim)?, partial);
    sibling.verify()
}
