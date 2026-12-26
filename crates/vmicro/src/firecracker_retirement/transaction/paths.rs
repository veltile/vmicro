//! Linux descriptor-relative primitives for typed retirement preparation. These helpers do not grant authority.

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
    pub(super) birth_seconds: i64,
    pub(super) birth_nanos: u32,
}

impl Identity {
    pub(super) const fn same_mount(self, other: Self) -> bool {
        self.device == other.device && self.mount == other.mount
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Properties {
    pub(super) identity: Identity,
    pub(super) mode: u32,
    pub(super) user: u32,
    pub(super) group: u32,
}

pub(super) struct Held {
    pub(super) file: File,
    pub(super) properties: Properties,
}

pub(super) fn invalid(reason: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(super) fn leaf(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty()
        || bytes.len() > 96
        || matches!(bytes, b"." | b"..")
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
    {
        return Err(invalid("invalid bounded cleanup leaf"));
    }
    Ok(())
}

pub(super) fn properties(file: &File) -> io::Result<Properties> {
    const FLAGS: u32 = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
    let mut value = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: live fd, empty static path with AT_EMPTY_PATH, and writable output.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            FLAGS,
            value.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statx reported success and initialized the output.
    let value = unsafe { value.assume_init() };
    if value.stx_mask & FLAGS != FLAGS
        || value.stx_ino == 0
        || value.stx_mnt_id == 0
        || value.stx_btime.tv_nsec >= 1_000_000_000
        || (value.stx_btime.tv_sec == 0 && value.stx_btime.tv_nsec == 0)
    {
        return Err(invalid(
            "cleanup identity lacks statx inode, mount or birth evidence",
        ));
    }
    Ok(Properties {
        identity: Identity {
            device: libc::makedev(value.stx_dev_major, value.stx_dev_minor),
            inode: value.stx_ino,
            mount: value.stx_mnt_id,
            birth_seconds: value.stx_btime.tv_sec,
            birth_nanos: value.stx_btime.tv_nsec,
        },
        mode: u32::from(value.stx_mode),
        user: value.stx_uid,
        group: value.stx_gid,
    })
}

pub(super) fn open_at(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: held parent, NUL-terminated leaf and mode argument valid for openat.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn no_acl(file: &File, is_directory: bool) -> io::Result<()> {
    let names = [
        Some(c"system.posix_acl_access"),
        is_directory.then_some(c"system.posix_acl_default"),
    ];
    for name in names.into_iter().flatten() {
        // SAFETY: live fd and valid NUL-terminated name; null buffer with size 0
        // only queries the existence and size of the attribute.
        let result =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if result >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(invalid(
                "cleanup entry has an ACL or ACL absence is unproven",
            ));
        }
    }
    Ok(())
}

pub(super) fn owned(properties: Properties, directory: bool) -> io::Result<()> {
    let mode_type = if directory {
        libc::S_IFDIR
    } else {
        libc::S_IFREG
    };
    // SAFETY: geteuid takes no arguments and returns the effective UID.
    let uid = unsafe { libc::geteuid() };
    if properties.user != uid
        || properties.mode & libc::S_IFMT != mode_type
        || properties.mode & 0o7022 != 0
    {
        return Err(invalid(
            "cleanup entry is not a safe owner-controlled file or directory",
        ));
    }
    Ok(())
}

pub(super) fn open_owned(parent: &File, name: &CStr, directory: bool) -> io::Result<Held> {
    leaf(name)?;
    // O_PATH observes the type without reading a FIFO/device/socket.
    let observed = properties(&open_at(parent, name, libc::O_PATH)?)?;
    owned(observed, directory)?;
    if !observed.identity.same_mount(properties(parent)?.identity) {
        return Err(invalid("cleanup entry crossed a device or mount"));
    }
    let flags = if directory { libc::O_DIRECTORY } else { 0 };
    let file = open_at(parent, name, libc::O_RDONLY | flags)?;
    if properties(&file)? != observed {
        return Err(invalid("cleanup entry changed during open"));
    }
    no_acl(&file, directory)?;
    Ok(Held {
        file,
        properties: observed,
    })
}

pub(super) fn optional(parent: &File, name: &CStr, directory: bool) -> io::Result<Option<Held>> {
    leaf(name)?;
    match open_at(parent, name, libc::O_PATH) {
        Ok(path) => {
            let held = open_owned(parent, name, directory)
                .map_err(|_| invalid("present cleanup entry could not be safely opened"))?;
            if held.properties != properties(&path)? {
                return Err(invalid("present cleanup entry changed during open"));
            }
            Ok(Some(held))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn bounded_bytes(file: &File, max: usize) -> io::Result<Vec<u8>> {
    let before = file.metadata()?;
    let size = usize::try_from(before.len()).map_err(invalid)?;
    if size > max {
        return Err(invalid("cleanup record exceeds its size limit"));
    }
    let mut bytes = vec![0; size];
    file.read_exact_at(&mut bytes, 0)?;
    let after = file.metadata()?;
    if file.read_at(&mut [0], before.len())? != 0
        || after.len() != before.len()
        || (after.ctime(), after.ctime_nsec()) != (before.ctime(), before.ctime_nsec())
        || (after.mtime(), after.mtime_nsec()) != (before.mtime(), before.mtime_nsec())
    {
        return Err(invalid("cleanup record changed while reading"));
    }
    Ok(bytes)
}

fn native_u16(bytes: &[u8]) -> io::Result<u16> {
    let word = bytes.try_into().map_err(invalid)?;
    Ok(u16::from_ne_bytes(word))
}

fn collect_dirents(data: &[u8], out: &mut BTreeSet<Vec<u8>>, limit: usize) -> io::Result<()> {
    // linux_dirent64 uses 8-byte inode, 8-byte offset, 2-byte record length,
    // 1-byte type then the NUL-terminated name and padding.
    let mut cursor = 0;
    while cursor < data.len() {
        let remaining = &data[cursor..];
        let record_size = remaining
            .get(16..18)
            .map(native_u16)
            .transpose()?
            .map(usize::from)
            .ok_or_else(|| invalid("short directory record"))?;
        let name = remaining
            .get(19..record_size)
            .and_then(|part| part.split_inclusive(|&byte| byte == 0).next())
            .and_then(|part| CStr::from_bytes_with_nul(part).ok())
            .ok_or_else(|| invalid("invalid directory record length or name"))?;
        if !matches!(name.to_bytes(), b"." | b"..") {
            leaf(name)?;
            if out.len() >= limit || !out.insert(name.to_bytes().to_vec()) {
                return Err(invalid(
                    "cleanup inventory is ambiguous or exceeds its bound",
                ));
            }
        }
        cursor += record_size;
    }
    Ok(())
}

pub(super) fn names(parent: &File, limit: usize) -> io::Result<BTreeSet<Vec<u8>>> {
    // Use a fresh directory open file description, not dup's shared cursor.
    let scan = open_at(parent, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    if properties(&scan)? != properties(parent)? {
        return Err(invalid(
            "cleanup directory changed while opening its inventory",
        ));
    }
    let mut result = BTreeSet::new();
    let mut buffer = [0u8; 4096];
    loop {
        // SAFETY: fresh live directory fd and bounded writable buffer.
        let read = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                scan.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            return Ok(result);
        }
        let length = usize::try_from(read).map_err(invalid)?;
        let data = buffer
            .get(..length)
            .ok_or_else(|| invalid("directory read exceeded buffer"))?;
        collect_dirents(data, &mut result, limit)?;
    }
}

pub(super) fn mkdir(parent: &File, name: &CStr) -> io::Result<()> {
    leaf(name)?;
    // SAFETY: live parent fd and valid NUL-terminated leaf.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn rename_noreplace(
    original: &File,
    old: &CStr,
    destination: &File,
    new: &CStr,
) -> io::Result<()> {
    leaf(old)?;
    leaf(new)?;
    // SAFETY: both dirfds and NUL-terminated single-component names are live.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            original.as_raw_fd(),
            old.as_ptr(),
            destination.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
