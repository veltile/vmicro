use super::*;
use crate::firecracker_launch_journal::LifecycleGuard;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, symlink};

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("cache-pin-{}-{label}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn state(&self) -> PathBuf {
        self.0.join("micro")
    }
    fn bundle(&self) -> io::Result<PathBuf> {
        let source = self.0.join("bundle");
        fs::create_dir(&source)?;
        fs::write(source.join("vmlinux"), b"kernel bytes")?;
        fs::write(source.join("rootfs.ext4"), b"rootfs bytes")?;
        Ok(source)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn immutable_pin_reuses_exact_object_without_changing_inode_or_manifest() -> io::Result<()> {
    let scratch = Scratch::new("capture")?;
    let state = scratch.state();
    let source = scratch.bundle()?;
    let digest = crate::hash_bundle(&source, None).map_err(io::Error::other)?;
    let lock = LifecycleGuard::acquire(&state, "worker", false)?;
    let scope = LaunchScope::from_held_guard(&state, "worker", &lock)?;
    let first = scope.pin_linux_bundle(&source, &digest, &"1".repeat(32))?;
    let inode = fs::metadata(&first.0)?.ino();
    assert_eq!(fs::metadata(&first.0)?.mode() & 0o7777, 0o644);
    assert_eq!(fs::read(&first.1)?, b"rootfs bytes");
    fs::write(source.join("vmlinux"), b"source replaced after pin")?;
    let second = scope.pin_linux_bundle(&source, &digest, &"2".repeat(32))?;
    assert_eq!(first, second);
    assert_eq!(fs::metadata(&second.0)?.ino(), inode);
    assert_eq!(fs::read(&second.0)?, b"kernel bytes");
    assert!(!state.join("images/manifest.json").exists());
    fs::write(second.0, b"corrupted object")?;
    assert!(
        scope
            .pin_linux_bundle(&source, &digest, &"3".repeat(32))
            .is_err()
    );
    Ok(())
}
#[test]
fn mismatched_source_and_foreign_cache_alias_never_publish_or_cleanup() -> io::Result<()> {
    let scratch = Scratch::new("wrong")?;
    let state = scratch.state();
    let source = scratch.bundle()?;
    let digest = format!("sha256:{}", "a".repeat(64));
    let lock = LifecycleGuard::acquire(&state, "worker", false)?;
    let scope = LaunchScope::from_held_guard(&state, "worker", &lock)?;
    assert!(
        scope
            .pin_linux_bundle(&source, &digest, &"1".repeat(32))
            .is_err()
    );
    assert!(!state.join("images/objects").join("a".repeat(64)).exists());
    let staging = state
        .join("images/objects")
        .join(format!("staging-{}", "1".repeat(32)));
    assert!(staging.join("vmlinux").is_file());
    let foreign = scratch.0.join("foreign");
    fs::create_dir(&foreign)?;
    let alias = state.join("images/objects").join("a".repeat(64));
    symlink(&foreign, alias)?;
    assert!(
        scope
            .pin_linux_bundle(&source, &digest, &"2".repeat(32))
            .is_err()
    );
    assert_eq!(fs::read_dir(&foreign)?.count(), 0);
    assert!(staging.join("vmlinux").is_file());
    Ok(())
}

#[test]
fn staged_kernel_and_rootfs_rehash_exact_intent_and_refuse_mutation() -> io::Result<()> {
    use crate::firecracker::DirectLaunchGuard as _;
    use crate::firecracker_launch_journal::Binding;
    let scratch = Scratch::new("stage")?;
    let state = scratch.state();
    let source = scratch.bundle()?;
    let digest = crate::hash_bundle(&source, None).map_err(io::Error::other)?;
    let lock = LifecycleGuard::acquire(&state, "worker", false)?;
    let scope = LaunchScope::from_held_guard(&state, "worker", &lock)?;
    let _cid = scope.lock_cid_allocation(true)?;
    let attempt = "1".repeat(32);
    let pinned = scope.pin_linux_bundle(&source, &digest, &attempt)?;
    let intent = scope.publish(
        Binding {
            name: "worker".into(),
            generation: "2".repeat(32),
            attempt: attempt.clone(),
            owner: format!("p{}", "3".repeat(64)),
            disk: attempt.clone(),
            image_digest: digest,
            spec_sha256: "4".repeat(64),
        },
        42,
    )?;
    let jail = crate::jail_short_id(&attempt);
    intent.prepare_effect_jail(&state, &jail)?;
    intent.stage_effect_assets()?;
    intent.verify_effect_assets()?;
    let staged = state.join("firecracker").join(jail).join("root/vmlinux");
    assert_eq!(
        fs::metadata(staged.clone())?.ino(),
        fs::metadata(&pinned.0)?.ino()
    );
    assert!(intent.stage_effect_assets().is_err());
    assert_eq!(fs::read(&staged)?, b"kernel bytes");
    fs::write(&staged, b"corrupted staged kernel")?;
    assert!(intent.verify_effect_assets().is_err());
    Ok(())
}

#[test]
fn cache_noreplace_syscall_retains_both_objects_on_collision() -> io::Result<()> {
    let scratch = Scratch::new("rename-collision")?;
    let original = scratch.0.join("stage");
    let destination = scratch.0.join("object");
    fs::create_dir(&original)?;
    fs::create_dir(&destination)?;
    fs::write(original.join("sentinel"), b"retained stage")?;
    fs::write(destination.join("sentinel"), b"old object")?;
    let parent = super::super::open_root(&scratch.0)?;
    let refused = publish_object(&parent, c"stage", c"object").unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::EEXIST));
    assert_eq!(fs::read(original.join("sentinel"))?, b"retained stage");
    assert_eq!(fs::read(destination.join("sentinel"))?, b"old object");
    publish_object(&parent, c"stage", c"new-object")?;
    assert!(!original.exists());
    assert_eq!(
        fs::read(scratch.0.join("new-object/sentinel"))?,
        b"retained stage"
    );
    Ok(())
}

#[test]
fn held_worker_bundle_copy_reads_exact_descriptor_not_replaced_path_or_cursor() -> io::Result<()> {
    use std::io::{Seek as _, SeekFrom};
    let scratch = Scratch::new("worker-held")?;
    let state = scratch.state();
    let source = scratch.bundle()?;
    let digest = crate::hash_bundle(&source, None).map_err(io::Error::other)?;
    let mut kernel = File::open(source.join("vmlinux"))?;
    let rootfs = File::open(source.join("rootfs.ext4"))?;
    kernel.seek(SeekFrom::End(0))?;
    let cursor = kernel.stream_position()?;
    fs::rename(source.join("vmlinux"), source.join("retained"))?;
    fs::write(source.join("vmlinux"), b"foreign replacement")?;
    let lock = LifecycleGuard::acquire(&state, "worker", false)?;
    let scope = LaunchScope::from_held_guard(&state, "worker", &lock)?;
    let pinned = scope.pin_linux_bundle_held(&kernel, &rootfs, &digest, &"1".repeat(32))?;
    assert_eq!(fs::read(pinned.0)?, b"kernel bytes");
    assert_eq!(fs::read(pinned.1)?, b"rootfs bytes");
    assert_eq!(kernel.stream_position()?, cursor);
    Ok(())
}
