//! Private no-provider directory fixtures.
#![allow(clippy::unwrap_used, clippy::panic)] // setup failures must abort the fixture
use super::*;
use std::fs::{self, DirBuilder};
#[cfg(target_os = "macos")]
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = loop {
            let id = SERIAL.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("vzctl-{}-{id}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("private fixture: {error}"),
            }
        };
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("slot"))
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("slot/ctl"))
            .unwrap();
        Self(root)
    }
    fn slot(&self) -> PathBuf {
        self.0.join("slot")
    }
    fn control(&self) -> PathBuf {
        self.slot().join("ctl")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exact_empty_scope_removed_and_next_launch_gets_new_identity() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    let original = scope.identity();
    scope.remove_with_sync(&f.slot(), File::sync_all).unwrap();
    assert!(!f.control().exists());
    DirBuilder::new().mode(0o700).create(f.control()).unwrap();
    let successor = ControlScope::open(&f.slot()).unwrap();
    assert_ne!(successor.identity(), original);
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert!(f.control().is_dir());
}

#[test]
fn nonempty_scope_preserved_including_nested_file_and_symlink() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    fs::write(f.control().join("sentinel"), b"retain").unwrap();
    symlink(f.0.join("outside"), f.control().join("stray-link")).unwrap();
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert_eq!(fs::read(f.control().join("sentinel")).unwrap(), b"retain");
    assert!(
        fs::symlink_metadata(f.control().join("stray-link"))
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn foreign_same_uid_replacement_and_parent_exchange_refuse() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    fs::rename(f.control(), f.slot().join("retained")).unwrap();
    DirBuilder::new().mode(0o700).create(f.control()).unwrap();
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert!(f.control().is_dir());
    assert!(f.slot().join("retained").is_dir());

    let second = ControlScope::open(&f.slot()).unwrap();
    fs::rename(f.slot(), f.0.join("original-slot")).unwrap();
    DirBuilder::new().mode(0o700).create(f.slot()).unwrap();
    DirBuilder::new().mode(0o700).create(f.control()).unwrap();
    assert!(second.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert!(f.0.join("original-slot/ctl").is_dir());
    assert!(f.control().is_dir());
}

#[test]
fn missing_or_symlink_or_unprivate_control_never_adopted() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    fs::remove_dir(f.control()).unwrap();
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert!(ControlScope::open(&f.slot()).is_err());
    let outside = f.0.join("outside");
    DirBuilder::new().mode(0o700).create(&outside).unwrap();
    symlink(&outside, f.control()).unwrap();
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    assert!(ControlScope::open(&f.slot()).is_err());
    assert!(outside.is_dir());
    fs::remove_file(f.control()).unwrap();
    DirBuilder::new().mode(0o700).create(f.control()).unwrap();
    fs::set_permissions(f.control(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ControlScope::open(&f.slot()).is_err());
}

#[test]
fn failed_parent_sync_or_reappearing_leaf_never_yields_success() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    assert!(
        scope
            .remove_with_sync(&f.slot(), |_| Err(io::Error::other("sync fault")))
            .is_err()
    );
    assert!(!f.control().exists());
    assert!(scope.remove_with_sync(&f.slot(), File::sync_all).is_err());
    DirBuilder::new().mode(0o700).create(f.control()).unwrap();
    let successor = ControlScope::open(&f.slot()).unwrap();
    assert!(
        successor
            .remove_with_sync(&f.slot(), |parent| {
                DirBuilder::new().mode(0o700).create(f.control())?;
                parent.sync_all()
            })
            .is_err()
    );
    assert!(f.control().is_dir());
}

#[test]
fn generic_purge_never_adopts_even_empty_unproven_control_directory() {
    let f = Fixture::new();
    fs::write(f.slot().join("overlay.img"), b"retained-disk").unwrap();
    assert!(crate::validate_instance_directory(&f.slot()).is_err());
    assert!(crate::purge_instance_directory(&f.slot()).is_err());
    assert!(f.control().is_dir());
    assert_eq!(
        fs::read(f.slot().join("overlay.img")).unwrap(),
        b"retained-disk"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn remaining_control_socket_is_not_removed_by_empty_only_cleaner() {
    let f = Fixture::new();
    let scope = ControlScope::open(&f.slot()).unwrap();
    let socket = f.control().join("stop");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(scope.remove_empty(&f.slot()).is_err());
    assert!(
        fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(listener);
    assert!(socket.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn exact_historical_stopped_purge_dispatch_refuses_unproven_ctl() {
    let f = Fixture::new();
    let attempt = "0123456789abcdef0123456789abcdef";
    let disk = "22222222222222222222222222222222";
    let receipt_dir = f.0.join("receipts/slot");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&receipt_dir)
        .unwrap();
    let receipt = receipt_dir.join(format!("{attempt}.json"));
    let receipt_bytes = serde_json::to_vec(&serde_json::json!({
        "name":"slot","generation":"abc1","attempt_id":attempt,"owner_run_id":"owner",
        "disk_id":disk,"stopped_unix":1,"flush":"confirmed","schema":1
    }))
    .unwrap();
    fs::write(&receipt, &receipt_bytes).unwrap();
    fs::write(
        receipt_dir.join("resume.json"),
        serde_json::to_vec(&serde_json::json!({"attempt_id":attempt})).unwrap(),
    )
    .unwrap();
    fs::write(
        f.slot().join("disk.json"),
        serde_json::to_vec(&serde_json::json!({"disk_id":disk})).unwrap(),
    )
    .unwrap();
    fs::write(f.slot().join("overlay.img"), b"retained-disk").unwrap();
    let paths = crate::ResolvedPaths {
        config_path: f.0.join("config.toml"),
        config: crate::Config::default(),
        state_dir: f.0.clone(),
    };
    let result = crate::run_resolved(
        crate::Command::Purge {
            name: "slot".into(),
            generation: "abc1".into(),
            attempt: Some(attempt.into()),
            owner: Some("owner".into()),
            disk_id: Some(disk.into()),
            flush_guest: false,
        },
        &paths,
    );
    assert_eq!(result, 1);
    assert!(f.control().is_dir());
    assert_eq!(
        fs::read(f.slot().join("overlay.img")).unwrap(),
        b"retained-disk"
    );
    assert_eq!(fs::read(&receipt).unwrap(), receipt_bytes);
    assert!(!f.0.join("locks/slot.purge-pending").exists());
}
