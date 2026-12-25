//! Held directory custody for the authenticated VZ stop-control namespace.
//!
//! Only the same invocation which authenticated the helper and observed its
//! exact requested death may remove this empty directory. The name itself
//! is never authority. No historical or pathname-only repair exists.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const DIRECTORY_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)] // exact stop witness only
pub(super) struct ScopeIdentity {
    instance: DirectoryIdentity,
    control: DirectoryIdentity,
}

#[allow(clippy::redundant_pub_crate)] // authenticated control transaction only
pub(super) struct ControlScope {
    path: PathBuf,
    instance: File,
    control: File,
    identity: ScopeIdentity,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "VZ control directory identity is not exact",
    )
}

fn open_instance(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY_FLAGS)
        .open(path)
}

fn open_control(instance: &File) -> io::Result<File> {
    // SAFETY: the parent FD is held and the fixed name is NUL-terminated.
    let opened = unsafe { libc::openat(instance.as_raw_fd(), c"ctl".as_ptr(), DIRECTORY_FLAGS) };
    if opened < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returned a newly owned FD.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(opened) }))
}

fn directory_identity(file: &File, control: bool) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no arguments.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.uid() != owner
        || metadata.ino() == 0
        || if control {
            metadata.mode() & 0o777 != 0o700
        } else {
            metadata.mode() & 0o022 != 0
        }
    {
        return Err(invalid());
    }
    Ok(DirectoryIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

impl ControlScope {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let instance = open_instance(path)?;
        let parent_id = directory_identity(&instance, false)?;
        let control = open_control(&instance)?;
        let control_id = directory_identity(&control, true)?;
        if parent_id.device != control_id.device || parent_id == control_id {
            return Err(invalid());
        }
        let scope = Self {
            path: path.to_path_buf(),
            instance,
            control,
            identity: ScopeIdentity {
                instance: parent_id,
                control: control_id,
            },
        };
        scope.verify_named()?;
        Ok(scope)
    }

    pub(super) const fn identity(&self) -> ScopeIdentity {
        self.identity
    }

    fn verify_parent(&self) -> io::Result<()> {
        let named = open_instance(&self.path)?;
        if directory_identity(&self.instance, false)? != self.identity.instance
            || directory_identity(&named, false)? != self.identity.instance
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn verify_named(&self) -> io::Result<()> {
        self.verify_parent()?;
        let named = open_control(&self.instance)?;
        if directory_identity(&self.control, true)? != self.identity.control
            || directory_identity(&named, true)? != self.identity.control
        {
            return Err(invalid());
        }
        Ok(())
    }

    // Caller has independently verified terminal, exact helper death and
    // the current marker while holding its lifecycle lock. Same-account
    // cooperating callers obey that lock; no protection is claimed against
    // an adversary with arbitrary state-root write access as this UID.
    #[cfg(target_os = "macos")]
    pub(super) fn remove_empty(&self, current: &Path) -> io::Result<()> {
        self.remove_with_sync(current, File::sync_all)
    }

    fn remove_with_sync(
        &self,
        current: &Path,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        if current != self.path {
            return Err(invalid());
        }
        self.verify_named()?;
        // SAFETY: the instance FD is held, the fixed leaf has just been
        // re-verified, and AT_REMOVEDIR refuses any nonempty directory.
        // No entry inside this directory is ever unlinked by this code.
        if unsafe {
            libc::unlinkat(
                self.instance.as_raw_fd(),
                c"ctl".as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        sync(&self.instance)?;
        self.verify_parent()?;
        // Relative nofollow absence check on the still-held parent. A
        // replacement symlink, including a dangling one, is not absence.
        let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent FD is held, leaf is NUL-terminated, and status is
        // writable storage for one stat result; we never read its fields.
        if unsafe {
            libc::fstatat(
                self.instance.as_raw_fd(),
                c"ctl".as_ptr(),
                status.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Err(invalid());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests;
