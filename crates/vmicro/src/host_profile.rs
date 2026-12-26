//! Fixed root-owned enrollment namespace. Identical engine and app fence.
//! Presence never grants growth; absence is regular unenrolled behavior.
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)] // binary-internal enrollment state
pub(super) enum Presence {
    Absent,
    Configured,
}

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn verify_dir(file: &File, uid: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7022 != 0 {
        return Err(denied(
            "host authority ancestor is not an owned nonwritable directory",
        ));
    }
    Ok(())
}
fn directory(parent: &File, name: &CStr) -> io::Result<Option<File>> {
    // SAFETY: held directory and fixed NUL-terminated component; no create.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: successful openat returned a fresh owned descriptor.
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}
fn exists(parent: &File, name: &CStr) -> io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: held directory and fixed component; no symlink following.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            info.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        // Any terminal entry, even symlink/device/malformed policy, vetoes.
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error)
    }
}
fn probe_path(root: &File, uid: u32, ancestors: &[&CStr], leaf: &CStr) -> io::Result<bool> {
    verify_dir(root, uid)?;
    let mut held = root.try_clone()?;
    for part in ancestors {
        let Some(next) = directory(&held, part)? else {
            return Ok(false);
        };
        verify_dir(&next, uid)?;
        held = next;
    }
    exists(&held, leaf)
}
#[allow(clippy::redundant_pub_crate)] // binary-internal enrollment guard
pub(super) fn discover() -> io::Result<Presence> {
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    #[cfg(target_os = "macos")]
    let paths: [(&[&CStr], &CStr); 2] = [
        (&[c"private", c"etc", c"veltile-compute"], c"host-v1.json"),
        (&[c"private", c"var", c"db"], c"veltile"),
    ];
    #[cfg(not(target_os = "macos"))]
    let paths: [(&[&CStr], &CStr); 3] = [
        (&[c"etc", c"veltile-compute"], c"host-v1.json"),
        (&[c"var", c"lib"], c"veltile"),
        (&[c"run"], c"veltile"),
    ];
    for (parents, leaf) in paths {
        if probe_path(&root, 0, parents, leaf)? {
            return Ok(Presence::Configured);
        }
    }
    Ok(Presence::Absent)
}
#[allow(clippy::redundant_pub_crate)] // binary-internal enrollment guard
pub(super) fn require_unconfigured() -> io::Result<()> {
    match discover()? {
        Presence::Absent => Ok(()),
        Presence::Configured => Err(denied(
            "host authority configured; checked effect permit is not available",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{File, probe_path};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    #[test]
    fn absence_and_malformed_presence_are_distinct() {
        let root = std::env::temp_dir().join(format!(
            "ha-p1-presence-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let held = File::open(&root).unwrap();
        // SAFETY: process identity query, no arguments.
        let uid = unsafe { libc::geteuid() };
        assert!(!probe_path(&held, uid, &[c"etc"], c"host-v1.json").unwrap());
        fs::create_dir(root.join("etc")).unwrap();
        fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!probe_path(&held, uid, &[c"etc"], c"host-v1.json").unwrap());
        symlink("missing", root.join("etc/host-v1.json")).unwrap();
        assert!(probe_path(&held, uid, &[c"etc"], c"host-v1.json").unwrap());
        fs::remove_file(root.join("etc/host-v1.json")).unwrap();
        fs::remove_dir(root.join("etc")).unwrap();
        symlink("missing", root.join("etc")).unwrap();
        assert!(probe_path(&held, uid, &[c"etc"], c"host-v1.json").is_err());
        fs::remove_file(root.join("etc")).unwrap();
        fs::remove_dir(&root).unwrap();
    }
}
