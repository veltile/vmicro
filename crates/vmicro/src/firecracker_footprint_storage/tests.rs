use super::{FootprintStore, MAX_BYTES, PublishError, STAGING, SyncPoint, open_at, rename_stage};
use std::sync::atomic::{AtomicU64, Ordering};

use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
use std::path::PathBuf;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    path: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "veltile-footprint-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let fixture = Self { path };
        DirBuilder::new()
            .mode(0o700)
            .create(fixture.instance())
            .unwrap();
        fixture
    }

    fn store(&self) -> FootprintStore {
        FootprintStore::open(&self.path, "vm").unwrap()
    }

    fn instance(&self) -> PathBuf {
        self.path.join("vm")
    }

    fn document(&self) -> PathBuf {
        self.instance().join("provider.json")
    }

    fn staging(&self) -> PathBuf {
        self.instance().join(".provider.json.pending")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn creates_updates_and_confirms_exact_document() {
    let f = Fixture::new();
    let store = f.store();
    assert_ne!(store.state_identity().1, store.instance_identity().1);
    assert!(store.read().unwrap().is_none());
    let first = store.publish(None, b"first").unwrap();
    store.confirm_durable(&first).unwrap();
    assert_eq!(first.bytes(), b"first");
    assert!(matches!(
        store.publish(None, b"ignored"),
        Err(PublishError::BeforeEffect(_))
    ));
    let second = store.publish(Some(&first), b"second").unwrap();
    assert_eq!(f.store().read().unwrap().unwrap().bytes(), b"second");
    assert!(store.confirm_durable(&first).is_err());
    assert!(matches!(
        store.publish(Some(&first), b"stale"),
        Err(PublishError::BeforeEffect(_))
    ));
    store.confirm_durable(&second).unwrap();
    assert!(!f.staging().exists());
}

#[test]
fn refuses_same_bytes_on_replaced_inode_and_different_bytes_on_same_inode() {
    let f = Fixture::new();
    let store = f.store();
    let first = store.publish(None, b"first").unwrap();
    fs::write(f.document(), b"other").unwrap();
    assert!(matches!(
        store.publish(Some(&first), b"new"),
        Err(PublishError::BeforeEffect(_))
    ));
    assert_eq!(fs::read(f.document()).unwrap(), b"other");
    fs::rename(f.document(), f.instance().join("old")).unwrap();
    fs::write(f.document(), b"first").unwrap();
    fs::set_permissions(f.document(), Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        store.publish(Some(&first), b"new"),
        Err(PublishError::BeforeEffect(_))
    ));
    assert_eq!(fs::read(f.document()).unwrap(), b"first");
    assert!(!f.staging().exists());
}

#[test]
fn rejects_unsafe_dirs_and_detached_scope_without_writing_replacement() {
    let f = Fixture::new();
    let store = f.store();
    let first = store.publish(None, b"first").unwrap();
    fs::rename(f.instance(), f.path.join("detached")).unwrap();
    symlink(f.path.join("detached"), f.instance()).unwrap();
    assert!(FootprintStore::open(&f.path, "vm").is_err());
    fs::remove_file(f.instance()).unwrap();
    DirBuilder::new().mode(0o700).create(f.instance()).unwrap();
    assert!(matches!(
        store.publish(Some(&first), b"new"),
        Err(PublishError::BeforeEffect(_))
    ));
    assert!(!f.document().exists());
    assert_eq!(
        fs::read(f.path.join("detached/provider.json")).unwrap(),
        b"first"
    );
    fs::set_permissions(f.instance(), Permissions::from_mode(0o755)).unwrap();
    assert!(FootprintStore::open(&f.path, "vm").is_err());
    assert!(FootprintStore::open(&f.path, "../vm").is_err());
    assert!(FootprintStore::open(&f.path, ".").is_err());
}

#[test]
fn rejects_symlink_hardlink_public_mode_and_oversized_manifest() {
    let f = Fixture::new();
    let store = f.store();
    let other = f.path.join("elsewhere");
    fs::write(&other, b"unchanged").unwrap();
    fs::set_permissions(&other, Permissions::from_mode(0o600)).unwrap();
    symlink(&other, f.document()).unwrap();
    assert!(store.read().is_err());
    assert!(matches!(
        store.publish(None, b"fresh"),
        Err(PublishError::BeforeEffect(_))
    ));
    fs::remove_file(f.document()).unwrap();
    fs::hard_link(&other, f.document()).unwrap();
    assert!(store.read().is_err());
    fs::remove_file(f.document()).unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"unchanged");
    store.publish(None, b"small").unwrap();
    fs::set_permissions(f.document(), Permissions::from_mode(0o644)).unwrap();
    assert!(store.read().is_err());
    fs::set_permissions(f.document(), Permissions::from_mode(0o600)).unwrap();
    fs::write(f.document(), vec![b'x'; MAX_BYTES + 1]).unwrap();
    assert!(store.read().is_err());
    assert!(matches!(
        store.publish(None, &[]),
        Err(PublishError::BeforeEffect(_))
    ));
}

#[test]
fn stale_stage_blocks_reads_and_never_gets_unlinked() {
    let f = Fixture::new();
    let store = f.store();
    store.publish(None, b"old").unwrap();
    fs::write(f.staging(), b"unresolved").unwrap();
    assert!(store.read().is_err());
    assert!(matches!(
        store.publish(None, b"new"),
        Err(PublishError::BeforeEffect(_))
    ));
    assert_eq!(fs::read(f.staging()).unwrap(), b"unresolved");
    assert_eq!(fs::read(f.document()).unwrap(), b"old");
}

#[test]
fn fsync_before_rename_aborts_and_post_rename_is_uncertain() {
    for failure in [SyncPoint::Payload, SyncPoint::Instance, SyncPoint::State] {
        let f = Fixture::new();
        let store = f.store();
        let prior = store.publish(None, b"prior").unwrap();
        let mut seen = Vec::new();
        let error = store
            .publish_with(Some(&prior), b"next", |file, point| {
                seen.push(point as u8);
                if point as u8 == failure as u8 {
                    Err(io::Error::other("fixture fsync failure"))
                } else {
                    file.sync_all()
                }
            })
            .unwrap_err();
        assert_eq!(seen, (0..=failure as u8).collect::<Vec<_>>());
        if matches!(failure, SyncPoint::Payload) {
            assert!(matches!(error, PublishError::BeforeEffect(_)));
            assert_eq!(fs::read(f.document()).unwrap(), b"prior");
        } else {
            assert!(matches!(error, PublishError::Uncertain(_)));
            assert_eq!(fs::read(f.document()).unwrap(), b"next");
            assert!(store.confirm_durable(&prior).is_err());
            store
                .confirm_durable(&store.read().unwrap().unwrap())
                .unwrap();
        }
        assert!(!f.staging().exists());
    }
}

#[test]
fn staged_replace_rechecks_cas_and_only_unlinks_its_own_stage() {
    let f = Fixture::new();
    let store = f.store();
    let prior = store.publish(None, b"prior").unwrap();
    let error = store
        .publish_with(Some(&prior), b"new", |file, point| {
            assert!(matches!(point, SyncPoint::Payload));
            fs::write(f.document(), b"newer").unwrap();
            file.sync_all()
        })
        .unwrap_err();
    assert!(matches!(error, PublishError::BeforeEffect(_)));
    assert_eq!(fs::read(f.document()).unwrap(), b"newer");
    assert!(!f.staging().exists());
}

#[test]
fn changed_staging_inode_is_preserved_for_reconciliation() {
    let f = Fixture::new();
    let store = f.store();
    let error = store
        .publish_with(None, b"ours", |file, _| {
            fs::rename(f.staging(), f.instance().join("original-stage")).unwrap();
            fs::write(f.staging(), b"replacement").unwrap();
            fs::set_permissions(f.staging(), Permissions::from_mode(0o600)).unwrap();
            file.sync_all()
        })
        .unwrap_err();
    assert!(matches!(error, PublishError::Uncertain(_)));
    assert_eq!(fs::read(f.staging()).unwrap(), b"replacement");
    assert_eq!(
        fs::read(f.instance().join("original-stage")).unwrap(),
        b"ours"
    );
    assert!(!f.document().exists());
}

#[test]
fn first_publish_rename_never_overwrites_an_existing_document() {
    let f = Fixture::new();
    let store = f.store();
    let mut staging = open_at(
        &store.instance,
        STAGING,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    )
    .unwrap();
    staging.write_all(b"candidate").unwrap();
    staging.sync_all().unwrap();
    fs::write(f.document(), b"existing").unwrap();
    let error = rename_stage(&store.instance, true).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
    assert_eq!(fs::read(f.document()).unwrap(), b"existing");
    assert_eq!(fs::read(f.staging()).unwrap(), b"candidate");
}
