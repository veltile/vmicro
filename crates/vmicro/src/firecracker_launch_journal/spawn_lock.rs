//! Linux managed Spawn bootstrap under a held, private filesystem parent.
//! Bootstrap may create only the fixed root, lock directory and lock leaves.
//! It does not adopt a foreign object or grant launch authorization.

use super::component;
use super::open_root;
use crate::purge_history::open_at;
use crate::purge_history::open_directory_at;
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    mount: u64,
}

impl Identity {
    fn of(file: &File) -> io::Result<Self> {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
        // SAFETY: live file descriptor, static empty path and writable result.
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
                stat.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful statx initialized the returned fields.
        let stat = unsafe { stat.assume_init() };
        if stat.stx_mask & (libc::STATX_MNT_ID | libc::STATX_INO)
            != libc::STATX_MNT_ID | libc::STATX_INO
            || stat.stx_ino == 0
            || stat.stx_mnt_id == 0
        {
            return Err(hold("filesystem identity is incomplete"));
        }
        Ok(Self {
            device: libc::makedev(stat.stx_dev_major, stat.stx_dev_minor),
            inode: stat.stx_ino,
            mount: stat.stx_mnt_id,
        })
    }

    const fn same_mount(self, other: Self) -> bool {
        self.device == other.device && self.mount == other.mount
    }
}

fn hold(message: &str) -> io::Error {
    io::Error::other(format!("HOLD: Firecracker spawn {message}"))
}

fn no_acl(file: &File, directory: bool) -> io::Result<()> {
    for name in [
        Some(c"system.posix_acl_access"),
        directory.then_some(c"system.posix_acl_default"),
    ]
    .into_iter()
    .flatten()
    {
        // SAFETY: live descriptor and a static NUL-terminated attribute;
        // null output and zero length query existence only.
        let result =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if result >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(hold("ACL absence is unverified"));
        }
    }
    Ok(())
}

fn private_directory(file: &File) -> io::Result<Identity> {
    let meta = file.metadata()?;
    // SAFETY: geteuid takes no arguments and reads the current identity.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
        return Err(hold("directory must be owned and mode 0700"));
    }
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live directory descriptor and writable statfs result.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized the result.
    if i128::from(unsafe { fs.assume_init() }.f_type) != 0xef53 {
        return Err(hold(
            "directory is not on the supported ext-family filesystem",
        ));
    }
    no_acl(file, true)?;
    Identity::of(file)
}

fn private_lock(file: &File, parent: &File, check_acl: bool) -> io::Result<Identity> {
    let meta = file.metadata()?;
    // SAFETY: geteuid reads current effective identity.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() != 0
    {
        return Err(hold("lock is not a private empty single-link regular file"));
    }
    let id = Identity::of(file)?;
    if !id.same_mount(Identity::of(parent)?) {
        return Err(hold("lock crossed a mount"));
    }
    if check_acl {
        no_acl(file, false)?;
    }
    Ok(id)
}

/// Inspect an inventory leaf without opening a special file or following aliases.
pub(super) fn inspect_entry(parent: &File, leaf: &CStr) -> io::Result<std::fs::Metadata> {
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    let metadata = observed.metadata()?;
    if metadata.file_type().is_symlink()
        || !Identity::of(&observed)?.same_mount(Identity::of(parent)?)
    {
        return Err(hold("inventory object crossed mount or is a symlink"));
    }
    Ok(metadata)
}

/// Runtime provider directories may be owner-searchable (0755) below
/// private state; unlike lifecycle locks they are not claimed as 0700.
pub(super) fn open_runtime_directory(parent: &File, leaf: &CStr) -> io::Result<File> {
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    let meta = observed.metadata()?;
    // SAFETY: geteuid has no arguments and reads effective identity.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7022 != 0 {
        return Err(hold("runtime directory custody is unverified"));
    }
    let id = Identity::of(&observed)?;
    let file = open_directory_at(parent, leaf)?;
    if !id.same_mount(Identity::of(parent)?) || Identity::of(&file)? != id {
        return Err(hold("runtime directory changed or crossed mount"));
    }
    no_acl(&file, true)?;
    Ok(file)
}

pub(super) fn open_cache_file(parent: &File, leaf: &CStr) -> io::Result<File> {
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    let metadata = observed.metadata()?;
    // SAFETY: geteuid reads current effective identity.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o644
        || metadata.nlink() == 0
    {
        return Err(hold("immutable cache asset custody is unverified"));
    }
    let id = Identity::of(&observed)?;
    let file = open_at(parent, leaf, libc::O_RDONLY, 0)?;
    if !id.same_mount(Identity::of(parent)?) || Identity::of(&file)? != id {
        return Err(hold("cache asset changed or crossed mount"));
    }
    no_acl(&file, false)?;
    Ok(file)
}

pub(super) fn open_runtime_record(parent: &File, leaf: &CStr) -> io::Result<File> {
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    super::file_identity(&observed)?;
    let id = Identity::of(&observed)?;
    let file = open_at(parent, leaf, libc::O_RDONLY, 0)?;
    super::file_identity(&file)?;
    if !id.same_mount(Identity::of(parent)?) || Identity::of(&file)? != id {
        return Err(hold("runtime record changed or crossed mount"));
    }
    no_acl(&file, false)?;
    Ok(file)
}

/// Create a fixed runtime child exclusively below a held, checked parent.
/// Only the newly created descriptor may be normalized for the caller's umask.
pub(super) fn make_runtime_child(parent: &File, leaf: &CStr, mode: u32) -> io::Result<File> {
    crate::purge_history::owned_lock_directory(parent)?;
    no_acl(parent, true)?;
    // SAFETY: held parent directory, fixed NUL-terminated component, valid mode.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let child = open_runtime_directory(parent, leaf)?;
    // SAFETY: newly created, verified child descriptor; no existing path chmod.
    if unsafe { libc::fchmod(child.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    child.sync_all()?;
    parent.sync_all()?;
    if Identity::of(&child)? != Identity::of(&open_runtime_directory(parent, leaf)?)?
        || child.metadata()?.mode() & 0o7777 != mode
    {
        return Err(hold("new runtime directory failed exact readback"));
    }
    Ok(child)
}

pub(super) fn ensure_runtime_child(parent: &File, leaf: &CStr, mode: u32) -> io::Result<File> {
    match open_runtime_directory(parent, leaf) {
        Ok(child) => Ok(child),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            make_runtime_child(parent, leaf, mode)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn verify_runtime_child(parent: &File, leaf: &CStr, held: &File) -> io::Result<()> {
    if Identity::of(held)? != Identity::of(&open_runtime_directory(parent, leaf)?)? {
        return Err(hold("held runtime directory was rebound"));
    }
    Ok(())
}

pub(super) fn open_private_child(parent: &File, leaf: &CStr) -> io::Result<File> {
    let child = open_directory_at(parent, leaf)?;
    if !private_directory(&child)?.same_mount(private_directory(parent)?) {
        return Err(hold("directory crossed a mount"));
    }
    Ok(child)
}

fn make_child(parent: &File, leaf: &CStr) -> io::Result<File> {
    private_directory(parent)?;
    // SAFETY: held parent descriptor and bounded NUL-terminated leaf. mkdirat
    // is exclusive; EEXIST is an error, never authority to adopt a raced name.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let child = open_private_child(parent, leaf)?;
    child.sync_all()?;
    parent.sync_all()?;
    if private_directory(&child)? != private_directory(&open_private_child(parent, leaf)?)? {
        return Err(hold("new directory changed before readback"));
    }
    Ok(child)
}

fn read_private_lock(parent: &File, leaf: &CStr) -> io::Result<File> {
    // Observe without opening a device/FIFO as a read-write handle.
    let observed = open_at(parent, leaf, libc::O_PATH, 0)?;
    let identity = private_lock(&observed, parent, false)?;
    let file = open_at(parent, leaf, libc::O_RDWR, 0)?;
    if private_lock(&file, parent, true)? != identity {
        return Err(hold("lock changed during open"));
    }
    Ok(file)
}

fn create_private_lock(parent: &File, leaf: &CStr) -> io::Result<File> {
    private_directory(parent)?;
    let file = open_at(
        parent,
        leaf,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let id = private_lock(&file, parent, true)?;
    file.sync_all()?;
    parent.sync_all()?;
    if private_lock(&read_private_lock(parent, leaf)?, parent, true)? != id {
        return Err(hold("new lock changed before readback"));
    }
    Ok(file)
}

fn try_lock(file: &File, budget: Duration) -> io::Result<()> {
    let deadline = Instant::now() + budget;
    loop {
        // SAFETY: caller owns and retains the exact verified descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn entries(directory: &File) -> io::Result<std::fs::ReadDir> {
    std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

fn require_no_intents(locks: &File) -> io::Result<()> {
    for entry in entries(locks)? {
        if entry?
            .file_name()
            .to_str()
            .is_none_or(|name| name.ends_with(super::INTENT_SUFFIX))
        {
            return Err(hold("retained intents lack the CID lock"));
        }
    }
    Ok(())
}

fn require_no_runtime(directory: &File) -> io::Result<()> {
    for entry in entries(directory)? {
        match entry?.file_name().to_str() {
            // Image import may precede the first managed Create. The cache
            // stays unrelated to runtime authority; it is never adopted as a VM.
            Some("images") => {
                open_runtime_directory(directory, c"images")?;
            }
            Some("vmicro.log") => {
                open_runtime_record(directory, c"vmicro.log")?;
            }
            _ => return Err(hold("existing runtime object lacks its lock namespace")),
        }
    }
    Ok(())
}

fn require_absent_leaf(parent: &File, leaf: &CStr) -> io::Result<()> {
    match open_at(parent, leaf, libc::O_PATH, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(hold("existing machine evidence lacks its lifecycle lock")),
    }
}

fn require_new_lock(root: &File, locks: &File, name: &str) -> io::Result<()> {
    require_absent_leaf(root, &component(name)?)?;
    let workspace_prefix = format!("workspace-{name}-");
    for entry in entries(root)? {
        if entry?
            .file_name()
            .to_str()
            .is_none_or(|leaf| leaf.starts_with(&workspace_prefix))
        {
            return Err(hold("retained workspace lacks its lifecycle lock"));
        }
    }
    for namespace in [c"receipts", c"terminals", c"vz-stop", c"reservations"] {
        match open_private_child(root, namespace) {
            Ok(directory) => {
                require_absent_leaf(&directory, &component(name)?)?;
                require_absent_leaf(&directory, &component(&format!("{name}.json"))?)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    let prefix = format!("{name}.");
    for entry in entries(locks)? {
        if entry?
            .file_name()
            .to_str()
            .is_none_or(|leaf| leaf.starts_with(&prefix))
        {
            return Err(hold("retained evidence lacks its lifecycle lock"));
        }
    }
    Ok(())
}

/// Stable read-only namespace observation. Absence is possible only below
/// the exact existing private canonical parent, never from a foreign alias.
pub(super) fn observe_root(
    state: &Path,
    inspect: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let parent_path = state.parent().ok_or_else(|| hold("missing state parent"))?;
    let leaf = CString::new(
        state
            .file_name()
            .ok_or_else(|| hold("missing state leaf"))?
            .as_bytes(),
    )?;
    let parent = open_root(parent_path)?;
    let parent_identity = private_directory(&parent)?;
    if parent_path.canonicalize()? != parent_path {
        return Err(hold("state parent is not canonical"));
    }
    match open_private_child(&parent, &leaf) {
        Ok(root) => {
            let root_identity = private_directory(&root)?;
            inspect(&root)?;
            if private_directory(&open_private_child(&parent, &leaf)?)? != root_identity
                || state.canonicalize()? != state
            {
                return Err(hold("observed state root changed"));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            require_absent_leaf(&parent, &leaf)?;
        }
        Err(error) => return Err(error),
    }
    if private_directory(&open_root(parent_path)?)? != parent_identity
        || parent_path.canonicalize()? != parent_path
    {
        return Err(hold("observed state parent changed"));
    }
    Ok(())
}

/// A bootstrap guard owns all original descriptors and the exclusive lease.
/// The named path is reverified against the same held objects before effects.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private guard constructed by the binary Spawn entry point"
)]
pub(crate) struct LifecycleGuard<'a> {
    state: &'a Path,
    parent: File,
    root: File,
    locks: File,
    file: File,
    root_leaf: CString,
    lock_leaf: CString,
}

impl<'a> LifecycleGuard<'a> {
    pub(crate) fn acquire(state: &'a Path, name: &str, resume: bool) -> io::Result<Self> {
        crate::validate_name(name).map_err(io::Error::other)?;
        let parent_path = state.parent().ok_or_else(|| hold("missing state parent"))?;
        let root_leaf = CString::new(
            state
                .file_name()
                .ok_or_else(|| hold("missing state leaf"))?
                .as_bytes(),
        )?;
        let parent = open_root(parent_path)?;
        private_directory(&parent)?;
        if parent_path.canonicalize()? != parent_path {
            return Err(hold("state parent has a noncanonical ancestor"));
        }
        let root = match open_private_child(&parent, &root_leaf) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && !resume => {
                make_child(&parent, &root_leaf)?
            }
            result => result?,
        };
        let locks = match open_private_child(&root, c"locks") {
            Err(error) if error.kind() == io::ErrorKind::NotFound && !resume => {
                require_no_runtime(&root)?;
                make_child(&root, c"locks")?
            }
            result => result?,
        };
        let lock_leaf = component(&format!("{name}.lifecycle"))?;
        let file = match read_private_lock(&locks, &lock_leaf) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && !resume => {
                require_new_lock(&root, &locks, name)?;
                create_private_lock(&locks, &lock_leaf)?
            }
            result => result?,
        };
        try_lock(&file, Duration::ZERO)?;
        let guard = Self {
            state,
            parent,
            root,
            locks,
            file,
            root_leaf,
            lock_leaf,
        };
        guard.verify()?;
        Ok(guard)
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let parent_path = self
            .state
            .parent()
            .ok_or_else(|| hold("missing state parent"))?;
        let parent = private_directory(&self.parent)?;
        let root = private_directory(&self.root)?;
        let locks = private_directory(&self.locks)?;
        if parent_path.canonicalize()? != parent_path
            || self.state.canonicalize()? != self.state
            || !parent.same_mount(root)
            || !root.same_mount(locks)
            || private_directory(&open_root(parent_path)?)? != parent
            || private_directory(&open_private_child(&self.parent, &self.root_leaf)?)? != root
            || private_directory(&open_private_child(&self.root, c"locks")?)? != locks
            || private_lock(
                &read_private_lock(&self.locks, &self.lock_leaf)?,
                &self.locks,
                true,
            )? != private_lock(&self.file, &self.locks, true)?
        {
            return Err(hold("lifecycle namespace changed"));
        }
        Ok(())
    }

    pub(super) fn descriptors(&self) -> io::Result<(File, File, &File)> {
        self.verify()?;
        Ok((self.root.try_clone()?, self.locks.try_clone()?, &self.file))
    }

    pub(super) fn lock_cid(&self, create: bool) -> io::Result<CidGuard<'_>> {
        self.verify()?;
        let leaf = c"vsock-cid.lock";
        let file = match read_private_lock(&self.locks, leaf) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
                require_no_intents(&self.locks)?;
                create_private_lock(&self.locks, leaf)?
            }
            result => result?,
        };
        try_lock(&file, Duration::from_secs(10))?;
        let guard = CidGuard {
            lifecycle: self,
            file,
        };
        guard.verify()?;
        Ok(guard)
    }
}

#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private CID lock used by Linux Spawn and Purge"
)]
pub(crate) struct CidGuard<'a> {
    lifecycle: &'a LifecycleGuard<'a>,
    file: File,
}

impl CidGuard<'_> {
    #[allow(
        clippy::redundant_pub_crate,
        reason = "Effect-time CID lock readback by CLI"
    )]
    pub(crate) fn verify(&self) -> io::Result<()> {
        self.lifecycle.verify()?;
        let locks = &self.lifecycle.locks;
        if private_lock(&self.file, locks, true)?
            != private_lock(&read_private_lock(locks, c"vsock-cid.lock")?, locks, true)?
        {
            return Err(hold("CID lock changed before allocation or release"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

pub(crate) mod route_fence;
pub(crate) mod route_pair;
