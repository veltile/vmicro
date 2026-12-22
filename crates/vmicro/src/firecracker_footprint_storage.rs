//! Held-directory storage for the Firecracker provider footprint.
//!
//! The caller holds the instance lifecycle lock from open through admission
//! and publication. The selected state path and its ancestors are trusted
//! configuration; the state and instance leaves are held and revalidated.
//! Inode and byte comparison protects against stale updates, not a writer
//! bypassing the lock with the same UID. Use a local filesystem with atomic
//! rename and directory fsync. This adapter does not interpret or adopt any
//! document: transition and version validation are the caller's responsibility.

use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

const DOCUMENT: &CStr = c"provider.json";
const STAGING: &CStr = c".provider.json.pending";
const MAX_BYTES: usize = 512 * 1024;

type Identity = (u64, u64, u32);

/// An observation is not itself proof of persistence. Holding the descriptor
/// also keeps this inode from being recycled while the observation is used.
#[derive(Debug)]
pub(crate) struct FootprintSnapshot {
    file: File,
    identity: Identity,
    bytes: Vec<u8>,
}

impl FootprintSnapshot {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Both cases are refusals. Uncertain outcomes must be reconciled, not
/// retried or cleaned up by name.
#[derive(Debug)]
pub(crate) enum PublishError {
    BeforeEffect(io::Error),
    Uncertain(io::Error),
}

impl fmt::Display for PublishError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeEffect(error) => {
                write!(
                    out,
                    "provider footprint publication refused before commit: {error}"
                )
            }
            Self::Uncertain(error) => {
                write!(
                    out,
                    "provider footprint publication uncertain; reconcile before retry: {error}"
                )
            }
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BeforeEffect(error) | Self::Uncertain(error) => Some(error),
        }
    }
}

pub(crate) struct FootprintStore {
    state_path: PathBuf,
    name: CString,
    state: File,
    instance: File,
    state_id: Identity,
    instance_id: Identity,
}

#[derive(Clone, Copy)]
enum SyncPoint {
    Payload,
    Instance,
    State,
}

impl FootprintStore {
    /// Open existing private directories only. The caller must durably
    /// provision the state root and hold the instance lifecycle lock.
    pub(crate) fn open(state: &Path, name: &str) -> io::Result<Self> {
        crate::validate_name(name).map_err(invalid)?;
        let name = CString::new(name).map_err(|_| invalid("invalid instance name"))?;
        let state_path = std::path::absolute(state)?;
        let state = open_root(&state_path)?;
        let state_id = private_dir(&state)?;
        let instance = directory_at(&state, &name)?;
        let instance_id = private_dir(&instance)?;
        if instance_id.0 != state_id.0 {
            return Err(invalid("provider footprint instance crosses filesystems"));
        }
        let store = Self {
            state_path,
            name,
            state,
            instance,
            state_id,
            instance_id,
        };
        store.check_attachment()?;
        Ok(store)
    }

    pub(crate) fn state_identity(&self) -> (u64, u64, u32) {
        self.state_id
    }

    pub(crate) fn instance_identity(&self) -> (u64, u64, u32) {
        self.instance_id
    }

    pub(crate) fn read(&self) -> io::Result<Option<FootprintSnapshot>> {
        self.check_attachment()?;
        self.require_no_stage()?;
        let snapshot = self.observe_document(DOCUMENT)?;
        self.require_no_stage()?;
        self.check_attachment()?;
        Ok(snapshot)
    }

    /// After independently checking the recorded provider facts, establish
    /// that this exact visible snapshot is still present and durable before
    /// deriving any provider authority from it.
    pub(crate) fn confirm_durable(&self, snapshot: &FootprintSnapshot) -> io::Result<()> {
        compare(Some(snapshot), self.read()?.as_ref())?;
        snapshot.file.sync_all()?;
        self.instance.sync_all()?;
        self.state.sync_all()?;
        compare(Some(snapshot), self.read()?.as_ref())
    }

    pub(crate) fn publish(
        &self,
        expected: Option<&FootprintSnapshot>,
        bytes: &[u8],
    ) -> Result<FootprintSnapshot, PublishError> {
        self.publish_with(expected, bytes, |file, _| file.sync_all())
    }

    fn publish_with(
        &self,
        expected: Option<&FootprintSnapshot>,
        bytes: &[u8],
        mut sync: impl FnMut(&File, SyncPoint) -> io::Result<()>,
    ) -> Result<FootprintSnapshot, PublishError> {
        check_size(bytes.len()).map_err(PublishError::BeforeEffect)?;
        compare(
            expected,
            self.read().map_err(PublishError::BeforeEffect)?.as_ref(),
        )
        .map_err(PublishError::BeforeEffect)?;
        let mut staging = open_at(
            &self.instance,
            STAGING,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )
        .map_err(PublishError::BeforeEffect)?;
        let prepare = self.prepare(&mut staging, expected, bytes, &mut sync);
        if let Err(error) = prepare {
            // Only unlink our still-observed staging inode. Otherwise leave
            // all entries for reconciliation; never infer cleanup authority.
            return match self.remove_uncommitted_stage(&staging) {
                Ok(()) => Err(PublishError::BeforeEffect(error)),
                Err(cleanup) => Err(PublishError::Uncertain(invalid(format!(
                    "{error}; cannot confirm staging cleanup: {cleanup}"
                )))),
            };
        }
        let staged = private_document(
            &staging.metadata().map_err(PublishError::Uncertain)?,
            self.instance_id.0,
        )
        .map_err(PublishError::Uncertain)?;
        rename_stage(&self.instance, expected.is_none()).map_err(PublishError::Uncertain)?;
        sync(&self.instance, SyncPoint::Instance).map_err(PublishError::Uncertain)?;
        sync(&self.state, SyncPoint::State).map_err(PublishError::Uncertain)?;
        let published = self
            .read()
            .map_err(PublishError::Uncertain)?
            .filter(|snapshot| snapshot.identity == staged && snapshot.bytes == bytes)
            .ok_or_else(|| PublishError::Uncertain(invalid("published footprint changed")))?;
        Ok(published)
    }

    fn prepare(
        &self,
        staging: &mut File,
        expected: Option<&FootprintSnapshot>,
        bytes: &[u8],
        sync: &mut impl FnMut(&File, SyncPoint) -> io::Result<()>,
    ) -> io::Result<()> {
        private_document(&staging.metadata()?, self.instance_id.0)?;
        staging.write_all(bytes)?;
        sync(staging, SyncPoint::Payload)?;
        self.check_attachment()?;
        compare(expected, self.observe_document(DOCUMENT)?.as_ref())?;
        require_attached_file(&self.instance, STAGING, staging)
    }

    fn remove_uncommitted_stage(&self, staging: &File) -> io::Result<()> {
        self.check_attachment()?;
        require_attached_file(&self.instance, STAGING, staging)?;
        // SAFETY: the held directory and fixed C string are live. Under
        // the caller's lock this name still refers to our staging inode.
        if unsafe { libc::unlinkat(self.instance.as_raw_fd(), STAGING.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.instance.sync_all()
    }

    fn check_attachment(&self) -> io::Result<()> {
        let state = open_root(&self.state_path)?;
        let instance = directory_at(&state, &self.name)?;
        if private_dir(&state)? != self.state_id
            || private_dir(&self.state)? != self.state_id
            || private_dir(&instance)? != self.instance_id
            || private_dir(&self.instance)? != self.instance_id
        {
            return Err(invalid("provider footprint directory binding changed"));
        }
        Ok(())
    }

    fn require_no_stage(&self) -> io::Result<()> {
        if stat_at(&self.instance, STAGING)?.is_some() {
            return Err(invalid(
                "provider footprint has an unresolved staging entry",
            ));
        }
        Ok(())
    }

    fn observe_document(&self, leaf: &CStr) -> io::Result<Option<FootprintSnapshot>> {
        let Some(entry) = stat_at(&self.instance, leaf)? else {
            return Ok(None);
        };
        check_regular_entry(&entry)?;
        let file = open_at(&self.instance, leaf, libc::O_RDONLY)?;
        let before = file.metadata()?;
        let identity = private_document(&before, self.instance_id.0)?;
        require_same_inode(&entry, &stat_file(&file)?)?;
        let mut bytes = Vec::new();
        (&file)
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        check_size(bytes.len())?;
        let after = file.metadata()?;
        if private_document(&after, self.instance_id.0)? != identity
            || before.len() != after.len()
            || after.len() != bytes.len() as u64
            || change_stamp(&before) != change_stamp(&after)
        {
            return Err(invalid("provider footprint changed during read"));
        }
        require_attached_file(&self.instance, leaf, &file)?;
        Ok(Some(FootprintSnapshot {
            file,
            identity,
            bytes,
        }))
    }
}

fn compare(
    expected: Option<&FootprintSnapshot>,
    current: Option<&FootprintSnapshot>,
) -> io::Result<()> {
    match (expected, current) {
        (None, None) => Ok(()),
        (Some(expected), Some(current))
            if current.identity == expected.identity && current.bytes == expected.bytes =>
        {
            Ok(())
        }
        _ => Err(invalid("provider footprint changed since observation")),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn check_size(length: usize) -> io::Result<()> {
    if length == 0 || length > MAX_BYTES {
        return Err(invalid(
            "provider footprint is empty or exceeds its size limit",
        ));
    }
    Ok(())
}

fn identity(metadata: &Metadata) -> Identity {
    (metadata.dev(), metadata.ino(), metadata.uid())
}

fn change_stamp(m: &Metadata) -> (i64, i64, i64, i64) {
    (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no parameters and does not mutate process state.
    unsafe { libc::geteuid() }
}

fn private_dir(file: &File) -> io::Result<Identity> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 || metadata.uid() != effective_uid()
    {
        return Err(invalid(
            "provider footprint directory must be owned and mode 0700",
        ));
    }
    Ok(identity(&metadata))
}

fn private_document(metadata: &Metadata, device: u64) -> io::Result<Identity> {
    if !metadata.is_file()
        || metadata.dev() != device
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(invalid(
            "provider footprint must be a private single-link regular file on the instance filesystem",
        ));
    }
    Ok(identity(metadata))
}

fn open_root(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn directory_at(parent: &File, leaf: &CStr) -> io::Result<File> {
    open_at(parent, leaf, libc::O_RDONLY | libc::O_DIRECTORY)
}

fn open_at(parent: &File, leaf: &CStr, flags: libc::c_int) -> io::Result<File> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: parent is open, leaf is a live NUL-terminated component,
    // mode is supplied for the only O_CREAT call.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags, 0o600_i32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returns a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn stat_at(parent: &File, leaf: &CStr) -> io::Result<Option<libc::stat>> {
    let mut info = MaybeUninit::uninit();
    // SAFETY: valid open parent and NUL-terminated leaf; output storage is
    // initialized only on success and never read on error.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            info.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        // SAFETY: successful fstatat initialized the stat struct.
        Ok(Some(unsafe { info.assume_init() }))
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(error)
        }
    }
}

fn stat_file(file: &File) -> io::Result<libc::stat> {
    let mut info = MaybeUninit::uninit();
    // SAFETY: valid open descriptor and writable output storage.
    if unsafe { libc::fstat(file.as_raw_fd(), info.as_mut_ptr()) } == 0 {
        // SAFETY: successful fstat initialized the stat struct.
        Ok(unsafe { info.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

fn check_regular_entry(entry: &libc::stat) -> io::Result<()> {
    if entry.st_mode & libc::S_IFMT != libc::S_IFREG
        || entry.st_uid != effective_uid()
        || entry.st_mode & 0o7777 != 0o600
        || entry.st_nlink != 1
    {
        return Err(invalid(
            "provider footprint entry is not a private single-link file",
        ));
    }
    Ok(())
}

fn require_same_inode(entry: &libc::stat, file: &libc::stat) -> io::Result<()> {
    if entry.st_dev != file.st_dev || entry.st_ino != file.st_ino || entry.st_uid != file.st_uid {
        return Err(invalid("provider footprint inode changed"));
    }
    Ok(())
}

fn require_attached_file(parent: &File, leaf: &CStr, file: &File) -> io::Result<()> {
    let visible =
        stat_at(parent, leaf)?.ok_or_else(|| invalid("provider footprint entry disappeared"))?;
    check_regular_entry(&visible)?;
    let held = stat_file(file)?;
    check_regular_entry(&held)?;
    require_same_inode(&visible, &held)
}

fn rename_stage(parent: &File, new_only: bool) -> io::Result<()> {
    let fd = parent.as_raw_fd();
    // SAFETY: both pathnames are fixed C strings relative to a live,
    // validated directory descriptor. The held lifecycle lock serializes
    // replacements after the exact-byte and inode check.
    let result = unsafe {
        if new_only {
            #[cfg(target_os = "linux")]
            {
                // The self-contained Rust musl libc does not export
                // renameat2 on every target. Keep the same kernel contract
                // without introducing a libc symbol dependency.
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::c_long::from(fd),
                    STAGING.as_ptr(),
                    libc::c_long::from(fd),
                    DOCUMENT.as_ptr(),
                    libc::c_long::from(libc::RENAME_NOREPLACE),
                ) as libc::c_int
            }
            #[cfg(target_os = "macos")]
            {
                libc::renameatx_np(
                    fd,
                    STAGING.as_ptr(),
                    fd,
                    DOCUMENT.as_ptr(),
                    libc::RENAME_EXCL,
                )
            }
        } else {
            libc::renameat(fd, STAGING.as_ptr(), fd, DOCUMENT.as_ptr())
        }
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
