//! No-overwrite checkpoint publication relative to held owner directories.

use super::{PublicationError, ReceiptArtifact, ReceiptStore, Stage, open_directory};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RECORD_BYTES: usize = 8192;
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

impl ReceiptStore {
    #[allow(clippy::redundant_pub_crate)] // binary-internal receipt port
    pub(crate) fn publish_new(
        &self,
        artifact: ReceiptArtifact,
        path: &Path,
        payload: &[u8],
    ) -> Result<File, PublicationError> {
        self.publish_new_with(artifact, path, payload, |file, _| file.sync_all())
    }

    fn publish_new_with(
        &self,
        artifact: ReceiptArtifact,
        path: &Path,
        payload: &[u8],
        mut sync: impl FnMut(&File, &Path) -> io::Result<()>,
    ) -> Result<File, PublicationError> {
        let error = |stage, cause| PublicationError::new(artifact, stage, path, cause);
        let (_, parent) = self
            .directories
            .last()
            .filter(|(parent_path, _)| Some(parent_path.as_path()) == path.parent())
            .ok_or_else(|| error(Stage::OpenDirectory, invalid("receipt parent is not held")))?;
        if payload.is_empty() || payload.len() > MAX_RECORD_BYTES {
            return Err(error(
                Stage::WritePayload,
                invalid("receipt size outside bounds"),
            ));
        }
        self.check_directories()
            .map_err(|cause| error(Stage::OpenDirectory, cause))?;
        let leaf = component(path).map_err(|cause| error(Stage::Rename, cause))?;
        let sequence = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging_name = format!(".receipt.{}.{sequence}", std::process::id());
        let staging_leaf = CString::new(staging_name)
            .map_err(|cause| error(Stage::CreateStagingFile, cause.into()))?;
        let mut staging = open_child(
            parent,
            &staging_leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )
        .map_err(|cause| error(Stage::CreateStagingFile, cause))?;
        let result = staging
            .write_all(payload)
            .map_err(|cause| error(Stage::WritePayload, cause))
            .and_then(|()| sync(&staging, path).map_err(|cause| error(Stage::SyncPayload, cause)))
            .and_then(|()| {
                self.check_directories()
                    .map_err(|cause| error(Stage::OpenDirectory, cause))
            })
            .and_then(|()| {
                rename_new(parent, &staging_leaf, &leaf)
                    .map_err(|cause| error(Stage::Rename, cause))
            });
        if let Err(failure) = result {
            // SAFETY: the staging name was exclusively created within the
            // held parent and neither pointer escapes the syscall.
            unsafe { libc::unlinkat(parent.as_raw_fd(), staging_leaf.as_ptr(), 0) };
            return Err(failure);
        }
        // After publication no failure may delete or overwrite the visible
        // checkpoint. Future recovery treats it as incomplete if unconfirmed.
        self.sync_directories(artifact, sync)?;
        self.check_directories()
            .map_err(|cause| error(Stage::OpenDirectory, cause))?;
        let current = open_child(parent, &leaf, libc::O_RDONLY | libc::O_NONBLOCK)
            .map_err(|cause| error(Stage::SyncPayload, cause))?;
        verify_readback(&current, &staging, payload)
            .map_err(|cause| error(Stage::SyncPayload, cause))?;
        Ok(current)
    }

    #[cfg(target_os = "macos")]
    #[allow(clippy::redundant_pub_crate)] // binary-internal receipt port
    pub(crate) fn check_published(
        &self,
        path: &Path,
        held: &File,
        expected: &[u8],
    ) -> io::Result<()> {
        self.check_directories()?;
        let (_, parent) = self
            .directories
            .last()
            .filter(|(parent_path, _)| Some(parent_path.as_path()) == path.parent())
            .ok_or_else(|| invalid("checkpoint parent is not held"))?;
        let current = open_child(parent, &component(path)?, libc::O_RDONLY | libc::O_NONBLOCK)?;
        verify_readback(&current, held, expected)
    }

    fn check_directories(&self) -> io::Result<()> {
        let mut previous = None;
        let mut root_device = None;
        for (path, held) in &self.directories {
            let current = match previous {
                None => open_directory(path)?,
                Some(parent) => open_child(
                    parent,
                    &component(path)?,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )?,
            };
            let identity = directory_identity(held)?;
            let required_device = *root_device.get_or_insert(identity.0);
            if identity.0 != required_device || directory_identity(&current)? != identity {
                return Err(invalid(
                    "receipt directory identity changed or crossed filesystems",
                ));
            }
            previous = Some(held);
        }
        Ok(())
    }
}

fn component(path: &Path) -> io::Result<CString> {
    CString::new(
        path.file_name()
            .ok_or_else(|| invalid("missing receipt name"))?
            .as_encoded_bytes(),
    )
    .map_err(|_| invalid("invalid receipt path component"))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn open_child(parent: &File, leaf: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: descriptor remains held and leaf is a valid NUL-terminated
    // name. openat returns a unique owned descriptor or -1.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is the successful new descriptor from openat.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory_identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    // SAFETY: geteuid takes no arguments and has no memory interaction.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.ino() == 0 || meta.uid() != euid || meta.mode() & 0o077 != 0 {
        return Err(invalid("receipt directory is not privately owned"));
    }
    Ok((meta.dev(), meta.ino()))
}

fn verify_readback(current: &File, staged: &File, expected: &[u8]) -> io::Result<()> {
    let current_meta = current.metadata()?;
    let staged_meta = staged.metadata()?;
    if !current_meta.is_file()
        || current_meta.nlink() != 1
        || current_meta.mode() & 0o077 != 0
        || (current_meta.dev(), current_meta.ino()) != (staged_meta.dev(), staged_meta.ino())
    {
        return Err(invalid("new receipt identity changed"));
    }
    let mut bytes = Vec::new();
    current
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err(invalid("new receipt bytes changed"));
    }
    Ok(())
}

fn rename_new(parent: &File, source: &CStr, destination: &CStr) -> io::Result<()> {
    let directory = parent.as_raw_fd();
    // SAFETY: both NUL-terminated names are borrowed for the syscall and
    // both refer to the same held directory. The flag prohibits overwrite.
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            directory,
            source.as_ptr(),
            directory,
            destination.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    // SAFETY: both NUL-terminated names and the held directory are valid.
    // Direct syscall preserves NOREPLACE on static musl without a C symbol.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory,
            source.as_ptr(),
            directory,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_noreplace_syscall_reports_collision_and_missing_source() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("receipt-rename-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        fs::write(root.join("source"), b"new")?;
        fs::write(root.join("destination"), b"old")?;
        let parent = File::open(&root)?;
        assert_eq!(
            rename_new(&parent, c"source", c"destination")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EEXIST)
        );
        assert_eq!(fs::read(root.join("source"))?, b"new");
        assert_eq!(fs::read(root.join("destination"))?, b"old");
        rename_new(&parent, c"source", c"fresh")?;
        assert_eq!(fs::read(root.join("fresh"))?, b"new");
        assert_eq!(
            rename_new(&parent, c"source", c"absent")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
        fs::remove_dir_all(root)
    }

    #[test]
    fn new_receipt_refuses_existing_bytes_and_sync_failure_never_backfills() {
        let root = std::env::temp_dir().join(format!("receipt-exclusive-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let namespace = root.join("receipts");
        let scope = namespace.join("demo");
        let store = ReceiptStore::open(&root, &namespace, &scope).unwrap();
        let receipt = scope.join("attempt.json");
        let failed = store.publish_new_with(
            ReceiptArtifact::Stop,
            &receipt,
            b"original",
            |file, path| {
                if path == scope.as_path() {
                    Err(io::Error::other("sync fixture"))
                } else {
                    file.sync_all()
                }
            },
        );
        assert!(failed.is_err());
        assert_eq!(fs::read(&receipt).unwrap(), b"original");
        assert!(
            store
                .publish_new(ReceiptArtifact::Stop, &receipt, b"replacement")
                .is_err()
        );
        assert_eq!(fs::read(&receipt).unwrap(), b"original");
        let another = scope.join("other.json");
        store
            .publish_new(ReceiptArtifact::Stop, &another, b"exact")
            .unwrap();
        assert_eq!(fs::read(another).unwrap(), b"exact");
        fs::remove_dir_all(root).unwrap();
    }
}
