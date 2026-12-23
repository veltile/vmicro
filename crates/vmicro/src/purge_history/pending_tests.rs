use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("vmicro-pending-{}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }

    fn locks(&self) -> PathBuf {
        self.0.join("locks")
    }

    fn add_locks(&self) {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(self.locks())
            .unwrap();
    }

    fn inspect(&self, fresh_create: bool) -> io::Result<()> {
        require_no_pending_purge(&self.0, "demo", fresh_create)
    }
}

impl Drop for Fixture {
    // Structural debt (r11-s3 inventory): nested setup/teardown block in a test fixture; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    fn drop(&mut self) {
        for leaf in [
            "locks/demo.purge-pending",
            "locks/other.purge-pending",
            "locks",
            "real-locks",
        ] {
            let path = self.0.join(leaf);
            if let Ok(metadata) = fs::symlink_metadata(&path) {
                if metadata.is_dir() {
                    let _ = fs::remove_dir(path);
                } else {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn cold_create_does_not_create_namespace_and_resume_needs_a_real_locks_directory() {
    let lab = Fixture::new();
    assert!(lab.inspect(true).is_ok());
    assert_eq!(
        lab.inspect(false).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(!lab.locks().exists());
    lab.add_locks();
    fs::write(lab.locks().join("other.purge-pending"), b"foreign").unwrap();
    assert!(lab.inspect(true).is_ok());
    assert!(lab.inspect(false).is_ok());
    assert!(!lab.locks().join("demo.lifecycle").exists());
    assert_eq!(
        fs::read(lab.locks().join("other.purge-pending")).unwrap(),
        b"foreign"
    );
}

#[test]
fn any_marker_type_refuses_without_reading_or_changing_it() {
    let lab = Fixture::new();
    lab.add_locks();
    let pending = lab.locks().join("demo.purge-pending");
    for kind in [0, 1, 2] {
        match kind {
            0 => fs::write(&pending, b"not a parsed record").unwrap(),
            1 => fs::create_dir(&pending).unwrap(),
            _ => symlink("expired-target", &pending).unwrap(),
        }
        let before = fs::symlink_metadata(&pending).unwrap();
        for fresh_create in [true, false] {
            let error = lab.inspect(fresh_create).unwrap_err();
            assert!(error.to_string().contains("pending_purge"));
        }
        let after = fs::symlink_metadata(&pending).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        match kind {
            0 => {
                assert_eq!(fs::read(&pending).unwrap(), b"not a parsed record");
                fs::remove_file(&pending).unwrap();
            }
            1 => fs::remove_dir(&pending).unwrap(),
            _ => {
                assert_eq!(
                    fs::read_link(&pending).unwrap(),
                    Path::new("expired-target")
                );
                fs::remove_file(&pending).unwrap();
            }
        }
    }
}

#[test]
fn mismatched_namespace_or_invalid_name_does_not_admit() {
    let lab = Fixture::new();
    fs::create_dir(lab.0.join("real-locks")).unwrap();
    for target in ["real-locks", "missing-locks"] {
        symlink(target, lab.locks()).unwrap();
        assert!(lab.inspect(true).is_err());
        assert!(lab.inspect(false).is_err());
        assert_eq!(fs::read_link(lab.locks()).unwrap(), Path::new(target));
        fs::remove_file(lab.locks()).unwrap();
    }
    fs::write(lab.locks(), b"not a directory").unwrap();
    assert!(lab.inspect(true).is_err());
    assert!(lab.inspect(false).is_err());
    fs::remove_file(lab.locks()).unwrap();
    lab.add_locks();
    fs::set_permissions(lab.locks(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(lab.inspect(true).is_err());
    assert!(lab.inspect(false).is_err());
    for name in ["../other", "demo/child", "LOCKS"] {
        assert!(require_no_pending_purge(&lab.0, name, true).is_err());
    }
}
