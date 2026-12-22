//! Durable cleanup of one independently verified Firecracker history.
//!
//! The caller holds the same per-machine lifecycle file from receipt
//! verification through publication of the retirement record. The caller must
//! refuse other lifecycle actions while this transaction is pending. The
//! private state root is a cooperative trust boundary, not protection from
//! another writer running as the state owner or as root.
use super::{jail_short_id, purge_history, sha256_hex};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_JOURNAL: usize = 2 * 1024 * 1024;
const MAX_NODES: usize = 4096;
const MAX_ATTEMPTS: usize = 256;
const MAX_DEPTH: usize = 12;
const BEGIN: &str = "begin.json";
const DISPOSING: &str = "disposing";
const DONE: &str = "done";
const RETIRED: &str = "retired";
const SCHEMA: &str = "veltile.dev/firecracker-purge/v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileIdentity {
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
}

impl FileIdentity {
    pub fn from_file(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
        })
    }

    fn key(self) -> (u64, u64) {
        (self.device, self.inode)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgeBinding {
    pub name: String,
    pub owner: String,
    pub generation: String,
    pub disk: String,
    pub current_attempt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessIdentity {
    pub pid: u32,
    pub start_ticks: u64,
    pub pid_namespace_device: u64,
    pub pid_namespace_inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JailTarget {
    pub attempt: String,
    pub executable_basename: String,
    pub short_attempt_id: String,
    pub attempt_directory: FileIdentity,
    pub root_directory: FileIdentity,
    pub receipt_digest: String,
    pub process: ProcessIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PurgePlan {
    pub binding: PurgeBinding,
    pub state: FileIdentity,
    pub instance: FileIdentity,
    pub workspace: FileIdentity,
    pub manifest_digest: String,
    pub disk_record_digest: String,
    pub instance_registry_digest: Option<String>,
    pub latest_receipt_digest: String,
    pub jails: Vec<JailTarget>,
}

pub(super) struct HeldJail<'a> {
    pub target: &'a JailTarget,
    pub root: &'a File,
    pub api_directory_may_be_gone: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Kind {
    Directory,
    Regular,
    Socket,
    Character,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    identity: FileIdentity,
    kind: Kind,
    special_device: u64,
}

type Inventory = BTreeMap<String, Entry>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    schema: String,
    stage: FileIdentity,
    plan: PurgePlan,
    slots: Vec<Inventory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    Live,
    Staged,
    Gone,
}

struct Slot<'a> {
    parent: &'a File,
    live: &'a str,
    staged: String,
    entry: Entry,
    jail: Option<&'a JailTarget>,
    manifest: Option<(&'a str, &'a str, Option<&'a str>)>,
}

struct Scope<'a> {
    state: File,
    locks: File,
    held: &'a File,
    state_mount: u64,
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    purge_history::invalid_journal(message)
}

fn component(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn object_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_key(name: &str, generation: &str) -> io::Result<()> {
    if super::validate_name(name).is_err()
        || generation.is_empty()
        || generation.len() > 64
        || !generation.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("invalid Firecracker cleanup key"));
    }
    Ok(())
}

fn validate_plan(plan: &PurgePlan) -> io::Result<()> {
    let binding = &plan.binding;
    validate_key(&binding.name, &binding.generation)?;
    if binding.owner.is_empty()
        || binding.owner.len() > 256
        || binding.owner.trim() != binding.owner
        || binding.owner.chars().any(char::is_control)
        || !object_id(&binding.disk)
        || !object_id(&binding.current_attempt)
        || !hex(&plan.manifest_digest, 64)
        || !hex(&plan.disk_record_digest, 64)
        || plan
            .instance_registry_digest
            .as_ref()
            .is_some_and(|digest| !hex(digest, 64))
        || !hex(&plan.latest_receipt_digest, 64)
        || plan.jails.is_empty()
        || plan.jails.len() > MAX_ATTEMPTS
        || !plan
            .jails
            .last()
            .is_some_and(|jail| jail.attempt == binding.current_attempt)
    {
        return Err(invalid("incomplete Firecracker cleanup proof"));
    }
    let mut attempts = HashSet::new();
    let mut paths = HashSet::new();
    let mut ids = HashSet::new();
    for object in [plan.state, plan.workspace, plan.instance]
        .into_iter()
        .chain(
            plan.jails
                .iter()
                .flat_map(|jail| [jail.attempt_directory, jail.root_directory]),
        )
    {
        if object.inode == 0 || object.device != plan.state.device || !ids.insert(object.key()) {
            return Err(invalid(
                "unexpected or overlapping Firecracker cleanup object",
            ));
        }
    }
    for jail in &plan.jails {
        if !object_id(&jail.attempt)
            || !hex(&jail.receipt_digest, 64)
            || jail.process.pid <= 1
            || i32::try_from(jail.process.pid).is_err()
            || jail.process.start_ticks == 0
            || jail.process.pid_namespace_inode == 0
            || !component(&jail.executable_basename)
            || matches!(
                jail.executable_basename.as_str(),
                "locks" | "receipts" | "reservations" | "images" | "terminals"
            )
            || jail.executable_basename == binding.name
            || jail_short_id(&jail.attempt) != jail.short_attempt_id
            || !paths.insert((&jail.executable_basename, &jail.short_attempt_id))
            || !attempts.insert(&jail.attempt)
        {
            return Err(invalid("invalid or repeated Firecracker attempt"));
        }
    }
    Ok(())
}

fn c(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|_| invalid("NUL in Firecracker cleanup name"))
}

fn open_directory(parent: &File, name: &str) -> io::Result<File> {
    purge_history::open_directory_at(parent, &c(name)?)
}

fn absent<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn mount_at(parent: &File, name: &CStr) -> io::Result<u64> {
    let mut info = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the C string and descriptor live for the call, and statx writes
    // the supplied C struct on success.
    let result = unsafe {
        libc::statx(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_MNT_ID,
            info.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    if info.stx_mask & libc::STATX_MNT_ID == 0 || info.stx_mnt_id == 0 {
        return Err(invalid(
            "mount identity unavailable for Firecracker cleanup",
        ));
    }
    Ok(info.stx_mnt_id)
}

#[cfg(not(target_os = "linux"))]
fn mount_at(parent: &File, _name: &CStr) -> io::Result<u64> {
    // Portable filesystem fixtures only. Production requires Linux statx.
    Ok(parent.metadata()?.dev())
}

fn info_at(parent: &File, name: &str, mount: u64) -> io::Result<Entry> {
    let name = c(name)?;
    let mut info = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: name and parent are valid, info is initialized on success.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            info.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    if mount_at(parent, &name)? != mount {
        return Err(invalid("refusing Firecracker cleanup across a mount"));
    }
    let kind = match info.st_mode & libc::S_IFMT {
        libc::S_IFDIR => Kind::Directory,
        libc::S_IFREG => Kind::Regular,
        libc::S_IFSOCK => Kind::Socket,
        libc::S_IFCHR => Kind::Character,
        _ => return Err(invalid("unexpected Firecracker cleanup file type")),
    };
    #[cfg(target_os = "linux")]
    let (device, special_device) = (info.st_dev, info.st_rdev);
    #[cfg(target_os = "macos")]
    let (device, special_device) = (info.st_dev as u64, info.st_rdev as u64);
    let special_device = if kind == Kind::Character {
        special_device
    } else {
        0
    };
    Ok(Entry {
        identity: FileIdentity {
            device,
            inode: info.st_ino,
            uid: info.st_uid,
        },
        kind,
        special_device,
    })
}

fn exact_open(parent: &File, name: &str, expected: Entry, mount: u64) -> io::Result<File> {
    let file = open_directory(parent, name)?;
    if expected.kind != Kind::Directory
        || FileIdentity::from_file(&file)? != expected.identity
        || mount_at(&file, c"")? != mount
        || info_at(parent, name, mount)? != expected
    {
        return Err(invalid("Firecracker cleanup directory identity changed"));
    }
    Ok(file)
}

impl<'a> Scope<'a> {
    fn open(state: &Path, name: &str, held: &'a File) -> io::Result<Self> {
        let state = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(state)?;
        purge_history::private_directory(&state)?;
        let state_mount = mount_at(&state, c"")?;
        let locks_entry = info_at(&state, "locks", state_mount)?;
        let locks = exact_open(&state, "locks", locks_entry, state_mount)?;
        purge_history::owned_lock_directory(&locks)?;
        let lock_name = format!("{name}.lifecycle");
        let lock_entry = info_at(&locks, &lock_name, state_mount)?;
        if lock_entry.kind != Kind::Regular {
            return Err(invalid("Firecracker lifecycle lock is not a regular file"));
        }
        let named_lock = purge_history::open_at(&locks, &c(&lock_name)?, libc::O_RDONLY, 0)?;
        let metadata = named_lock.metadata()?;
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || mount_at(&named_lock, c"")? != state_mount
            || FileIdentity::from_file(&named_lock)? != FileIdentity::from_file(held)?
        {
            return Err(invalid("held lock does not own this Firecracker lifecycle"));
        }
        // SAFETY: flock checks/upgrades the caller's explicitly supplied open
        // lock description without blocking. The caller retains it on return.
        if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            state,
            locks,
            held,
            state_mount,
        })
    }

    fn stage(&self, name: &str, generation: &str) -> io::Result<Option<File>> {
        let slot = stage_name(name, generation);
        let Some(entry) = absent(info_at(&self.locks, &slot, self.state_mount))? else {
            return Ok(None);
        };
        let stage = exact_open(&self.locks, &slot, entry, self.state_mount)?;
        purge_history::private_directory(&stage)?;
        Ok(Some(stage))
    }

    fn create_stage(&self, name: &str, generation: &str) -> io::Result<File> {
        let slot = c(&stage_name(name, generation))?;
        // SAFETY: mkdirat is restricted to one validated child of held locks dir.
        if unsafe { libc::mkdirat(self.locks.as_raw_fd(), slot.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.locks.sync_all()?;
        self.stage(name, generation)?
            .ok_or_else(|| invalid("new cleanup stage disappeared"))
    }

    fn recheck(&self, plan: &PurgePlan, stage: &File) -> io::Result<()> {
        if FileIdentity::from_file(&self.state)? != plan.state
            || info_at(&self.state, "locks", self.state_mount)?.identity
                != FileIdentity::from_file(&self.locks)?
            || info_at(
                &self.locks,
                &format!("{}.lifecycle", plan.binding.name),
                self.state_mount,
            )?
            .identity
                != FileIdentity::from_file(self.held)?
            || self
                .stage(&plan.binding.name, &plan.binding.generation)?
                .as_ref()
                .map(FileIdentity::from_file)
                .transpose()?
                != Some(FileIdentity::from_file(stage)?)
        {
            return Err(invalid("Firecracker cleanup scope changed"));
        }
        Ok(())
    }
}

fn stage_prefix(name: &str) -> String {
    format!(".firecracker-purge-{}-", sha256_hex(name.as_bytes()))
}

fn stage_name(name: &str, generation: &str) -> String {
    format!("{}{generation}", stage_prefix(name))
}

fn read_private(parent: &File, name: &str, mount: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(entry) = absent(info_at(parent, name, mount))? else {
        return Ok(None);
    };
    if entry.kind != Kind::Regular {
        return Err(invalid("Firecracker cleanup proof is not a regular file"));
    }
    let Some(file) = absent(purge_history::open_at(parent, &c(name)?, libc::O_RDONLY, 0))? else {
        return Ok(None);
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() > MAX_JOURNAL as u64
        || entry.identity != FileIdentity::from_file(&file)?
        || info_at(parent, name, mount)? != entry
    {
        return Err(invalid("invalid Firecracker cleanup proof file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_JOURNAL as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_JOURNAL {
        return Err(invalid("Firecracker cleanup proof is too large"));
    }
    Ok(Some(bytes))
}

fn publish(stage: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_JOURNAL {
        return Err(invalid("Firecracker cleanup journal is too large"));
    }
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let mut temporary;
    let mut file;
    loop {
        temporary = format!(
            ".tmp-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        match purge_history::open_at(
            stage,
            &c(&temporary)?,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        ) {
            Ok(opened) => {
                file = opened;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    rename_no_replace(stage, &temporary, stage, name)?;
    stage.sync_all()
}

fn rename_no_replace(from: &File, source: &str, to: &File, target: &str) -> io::Result<()> {
    let source = c(source)?;
    let target = c(target)?;
    // SAFETY: both FDs and one-component C names remain live for the syscall.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            source.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            from.as_raw_fd(),
            source.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = {
        let _ = (from, source, to, target);
        return Err(io::ErrorKind::Unsupported.into());
    };
    if result != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn unlink(parent: &File, name: &str, kind: Kind) -> io::Result<()> {
    let name = c(name)?;
    let flags = if kind == Kind::Directory {
        libc::AT_REMOVEDIR
    } else {
        0
    };
    // SAFETY: unlink is restricted to one component of the held parent.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()
}

struct DirectoryStream(*mut libc::DIR);

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        // SAFETY: stream was created by fdopendir and is closed only here.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(target_os = "linux")]
fn errno_pointer() -> *mut libc::c_int {
    // SAFETY: this returns the current thread's errno cell.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
fn errno_pointer() -> *mut libc::c_int {
    // SAFETY: this returns the current thread's errno cell.
    unsafe { libc::__error() }
}

fn children(parent: &File) -> io::Result<Vec<String>> {
    use std::os::fd::IntoRawFd;
    // Opening "." creates an independent file position; dup would share it.
    let directory = open_directory(parent, ".")?.into_raw_fd();
    // SAFETY: fdopendir takes ownership of this valid directory on success.
    let stream = unsafe { libc::fdopendir(directory) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(directory) };
        return Err(error);
    }
    let stream = DirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        // SAFETY: owned stream and this thread's errno remain live; d_name
        // is a NUL-terminated member of the returned dirent until next call.
        unsafe {
            *errno_pointer() = 0;
        }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let errno = unsafe { *errno_pointer() };
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return Ok(names);
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let name = name
            .to_str()
            .map_err(|_| invalid("non-UTF8 Firecracker cleanup entry"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if !component(name) || names.len() == MAX_NODES {
            return Err(invalid("invalid or excessive Firecracker cleanup entries"));
        }
        names.push(name.to_owned());
    }
}

fn validate_stage(stage: &File, mount: u64, allowed_slots: usize) -> io::Result<()> {
    for name in children(stage)? {
        if matches!(name.as_str(), BEGIN | DISPOSING | DONE | RETIRED) {
            // The control file reader verifies exact bytes and private identity.
            continue;
        }
        if let Some(suffix) = name.strip_prefix(".tmp-")
            && let Some((pid, sequence)) = suffix.split_once('-')
            && !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
            && !sequence.is_empty()
            && sequence.bytes().all(|b| b.is_ascii_digit())
        {
            // A process may die before publishing this file. Never use its
            // bytes as proof; reclaim only a checked private temporary file.
            if read_private(stage, &name, mount)?.is_none() {
                return Err(invalid("Firecracker cleanup temporary file disappeared"));
            }
            unlink(stage, &name, Kind::Regular)?;
            continue;
        }
        if let Some(number) = name
            .strip_prefix("slot-")
            .and_then(|n| n.parse::<usize>().ok())
            && number < allowed_slots
            && name == format!("slot-{number}")
        {
            continue;
        }
        return Err(invalid("unexpected file in Firecracker cleanup stage"));
    }
    Ok(())
}

struct InventoryScan<'a> {
    mount: u64,
    remaining: &'a mut usize,
    found: Inventory,
}

fn child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

impl InventoryScan<'_> {
    fn scan(&mut self, parent: &File, name: &str, prefix: String, entry: Entry) -> io::Result<()> {
        if *self.remaining == 0
            || prefix.bytes().filter(|byte| *byte == b'/').count() >= MAX_DEPTH
            || info_at(parent, name, self.mount)? != entry
        {
            return Err(invalid(
                "Firecracker cleanup inventory changed or exceeded its bound",
            ));
        }
        *self.remaining -= 1;
        if self.found.insert(prefix.clone(), entry).is_some() {
            return Err(invalid("duplicate Firecracker cleanup inventory entry"));
        }
        if entry.kind != Kind::Directory {
            return Ok(());
        }
        let directory = exact_open(parent, name, entry, self.mount)?;
        for child in children(&directory)? {
            let child_entry = info_at(&directory, &child, self.mount)?;
            let path = child_path(&prefix, &child);
            self.scan(&directory, &child, path, child_entry)?;
        }
        Ok(())
    }
}

fn inventory(
    parent: &File,
    name: &str,
    start: Entry,
    mount: u64,
    remaining: &mut usize,
) -> io::Result<Inventory> {
    let mut scan = InventoryScan {
        mount,
        remaining,
        found: Inventory::new(),
    };
    scan.scan(parent, name, String::new(), start)?;
    Ok(scan.found)
}

fn valid_jail_entry(relative: &str, entry: &Entry) -> bool {
    match relative {
        "" | "root" => entry.kind == Kind::Directory,
        "jailer.log" | "managed-vmm-identity.json" => entry.kind == Kind::Regular,
        "root/dev/kvm" => entry.kind == Kind::Character && is_device(entry.special_device, 10, 232),
        "root/dev/net/tun" => {
            entry.kind == Kind::Character && is_device(entry.special_device, 10, 200)
        }
        path if path.starts_with("root/") => entry.kind != Kind::Character,
        _ => false,
    }
}

impl Slot<'_> {
    fn location(
        &self,
        stage: Option<&File>,
        mount: u64,
        may_be_gone: bool,
    ) -> io::Result<Location> {
        let live = absent(info_at(self.parent, self.live, mount))?;
        let staged = if let Some(stage) = stage {
            absent(info_at(stage, &self.staged, mount))?
        } else {
            None
        };
        match (live, staged) {
            (Some(live), None) if live == self.entry && !may_be_gone => Ok(Location::Live),
            (None, Some(staged)) if staged == self.entry => Ok(Location::Staged),
            (None, None) if may_be_gone => Ok(Location::Gone),
            _ => Err(invalid(
                "missing, duplicate, or replaced Firecracker cleanup object",
            )),
        }
    }

    fn verify_inventory(&self, found: &Inventory, workspace: FileIdentity) -> io::Result<()> {
        if found.get("") != Some(&self.entry) {
            return Err(invalid("Firecracker cleanup slot identity changed"));
        }
        if let Some(jail) = self.jail {
            let root = Entry {
                identity: jail.root_directory,
                kind: Kind::Directory,
                special_device: 0,
            };
            if found.get("root") != Some(&root)
                || !found.get("root/workspace.img").is_some_and(|object| {
                    object.identity == workspace && object.kind == Kind::Regular
                })
            {
                return Err(invalid("Firecracker jail root or linked workspace changed"));
            }
            if found
                .iter()
                .any(|(path, entry)| !valid_jail_entry(path, entry))
            {
                return Err(invalid("unrecognized object in Firecracker attempt"));
            }
        } else if let Some((_, _, registry)) = self.manifest {
            if !found
                .get("provider.json")
                .is_some_and(|object| object.kind == Kind::Regular)
                || !found
                    .get("disk.json")
                    .is_some_and(|object| object.kind == Kind::Regular)
                || (registry.is_some()
                    != found
                        .get("instance.conf")
                        .is_some_and(|object| object.kind == Kind::Regular))
                || found.len() != 3 + usize::from(registry.is_some())
            {
                return Err(invalid("unexpected file in stopped Firecracker instance"));
            }
        } else if found.len() != 1 || self.entry.kind != Kind::Regular {
            return Err(invalid("unexpected Firecracker workspace structure"));
        }
        Ok(())
    }

    fn verify_manifest(
        &self,
        contents: &File,
        inventory: &Inventory,
        mount: u64,
    ) -> io::Result<()> {
        let Some((manifest, disk, registry)) = self.manifest else {
            return Ok(());
        };
        purge_history::private_directory(contents)?;
        for (name, digest) in [
            ("provider.json", Some(manifest)),
            ("disk.json", Some(disk)),
            ("instance.conf", registry),
        ] {
            if !inventory.contains_key(name) {
                continue;
            }
            let bytes = read_private(contents, name, mount)?
                .ok_or_else(|| invalid("expected private Firecracker metadata record"))?;
            if digest != Some(sha256_hex(&bytes).as_str()) {
                return Err(invalid(format!(
                    "Firecracker cleanup metadata changed: {name}"
                )));
            }
        }
        Ok(())
    }
}

fn is_device(device: u64, major: u32, minor: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        libc::major(device) == major && libc::minor(device) == minor
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (device, major, minor);
        false
    }
}

fn load_begin(stage: &File, mount: u64) -> io::Result<Option<(Begin, Vec<u8>)>> {
    let Some(bytes) = read_private(stage, BEGIN, mount)? else {
        return Ok(None);
    };
    let begin: Begin = serde_json::from_slice(&bytes).map_err(invalid)?;
    validate_plan(&begin.plan)?;
    if begin.schema != SCHEMA
        || serde_json::to_vec(&begin).map_err(invalid)? != bytes
        || begin.stage != FileIdentity::from_file(stage)?
        || begin.slots.len() != begin.plan.jails.len() + 2
        || begin.slots.iter().map(Inventory::len).sum::<usize>() > MAX_NODES
    {
        return Err(invalid("invalid Firecracker cleanup journal"));
    }
    Ok(Some((begin, bytes)))
}

/// A pending journal is a lookup hint only. After recovering the binding
/// from this record, independently verify every terminal receipt (including
/// process identity and namespace) before invoking purge again.
pub(super) fn pending_plan(
    state: &Path,
    held: &File,
    name: &str,
    generation: &str,
) -> io::Result<Option<PurgePlan>> {
    Ok(recorded_plan(state, held, name, generation)?
        .and_then(|(plan, retired)| (!retired).then_some(plan)))
}

pub(super) fn completed_plan(
    state: &Path,
    held: &File,
    name: &str,
    generation: &str,
) -> io::Result<Option<PurgePlan>> {
    Ok(recorded_plan(state, held, name, generation)?
        .and_then(|(plan, retired)| retired.then_some(plan)))
}

fn recorded_plan(
    state: &Path,
    held: &File,
    name: &str,
    generation: &str,
) -> io::Result<Option<(PurgePlan, bool)>> {
    validate_key(name, generation)?;
    let scope = Scope::open(state, name, held)?;
    let Some(stage) = scope.stage(name, generation)? else {
        return Ok(None);
    };
    let Some((begin, bytes)) = load_begin(&stage, scope.state_mount)? else {
        return Ok(None);
    };
    if begin.plan.binding.name != name
        || begin.plan.binding.generation != generation
        || begin.plan.state != FileIdentity::from_file(&scope.state)?
    {
        return Err(invalid("Firecracker cleanup journal binding changed"));
    }
    let digest = sha256_hex(&bytes);
    if check_phase(&stage, RETIRED, &digest, scope.state_mount)? {
        if !check_phase(&stage, DISPOSING, &digest, scope.state_mount)?
            || !check_phase(&stage, DONE, &digest, scope.state_mount)?
        {
            return Err(invalid(
                "Firecracker cleanup retirement precedes completion",
            ));
        }
        stage.sync_all()?;
        return Ok(Some((begin.plan, true)));
    }
    Ok(Some((begin.plan, false)))
}

fn check_phase(stage: &File, name: &str, digest: &str, mount: u64) -> io::Result<bool> {
    match read_private(stage, name, mount)? {
        Some(bytes) if bytes == digest.as_bytes() => Ok(true),
        Some(_) => Err(invalid("wrong Firecracker cleanup checkpoint digest")),
        None => Ok(false),
    }
}

fn dispose(
    parent: &File,
    name: &str,
    prefix: &str,
    expected: &Inventory,
    mount: u64,
) -> io::Result<()> {
    let object = expected
        .get(prefix)
        .copied()
        .ok_or_else(|| invalid("unknown cleanup entry"))?;
    if info_at(parent, name, mount)? != object {
        return Err(invalid(
            "Firecracker cleanup identity changed before disposal",
        ));
    }
    if object.kind == Kind::Directory {
        let directory = exact_open(parent, name, object, mount)?;
        for child in children(&directory)? {
            let path = child_path(prefix, &child);
            dispose(&directory, &child, &path, expected, mount)?;
        }
        directory.sync_all()?;
    }
    if info_at(parent, name, mount)? != object {
        return Err(invalid(
            "Firecracker cleanup identity changed during disposal",
        ));
    }
    unlink(parent, name, object.kind)
}

fn describe_object(identity: FileIdentity, kind: Kind) -> Entry {
    Entry {
        identity,
        kind,
        special_device: 0,
    }
}

/// Refuse every new lifecycle operation while any generation for this exact
/// machine has unresolved cleanup. A missing begin after creating a stage is
/// also pending, until the same scoped purge can preflight it again.
pub(super) fn require_no_pending(state: &Path, held: &File, name: &str) -> io::Result<()> {
    validate_key(name, "0")?;
    let scope = Scope::open(state, name, held)?;
    let prefix = stage_prefix(name);
    for stage_name in children(&scope.locks)? {
        let Some(generation) = stage_name.strip_prefix(&prefix) else {
            continue;
        };
        validate_key(name, generation)?;
        let stage = scope
            .stage(name, generation)?
            .ok_or_else(|| invalid("pending Firecracker stage disappeared"))?;
        let Some((begin, bytes)) = load_begin(&stage, scope.state_mount)? else {
            return Err(invalid(
                "Firecracker cleanup pending without a committed begin",
            ));
        };
        if begin.plan.binding.name != name
            || begin.plan.binding.generation != generation
            || begin.plan.state != FileIdentity::from_file(&scope.state)?
        {
            return Err(invalid("Firecracker cleanup journal binding mismatch"));
        }
        let digest = sha256_hex(&bytes);
        for phase in [DISPOSING, DONE, RETIRED] {
            if !check_phase(&stage, phase, &digest, scope.state_mount)? {
                return Err(invalid("Firecracker cleanup has not been retired"));
            }
        }
        stage.sync_all()?;
    }
    Ok(())
}

/// After the caller independently verifies or publishes the scoped
/// retirement receipt and makes the reservation release durable, complete
/// the lifecycle fence. Retain the immutable journal and retirement phase.
pub(super) fn finish_after_retirement(
    state: &Path,
    held: &File,
    plan: &PurgePlan,
) -> io::Result<()> {
    validate_plan(plan)?;
    let scope = Scope::open(state, &plan.binding.name, held)?;
    let stage = scope
        .stage(&plan.binding.name, &plan.binding.generation)?
        .ok_or_else(|| invalid("Firecracker cleanup journal missing"))?;
    scope.recheck(plan, &stage)?;
    let (begin, bytes) = load_begin(&stage, scope.state_mount)?
        .ok_or_else(|| invalid("Firecracker cleanup begin missing"))?;
    let digest = sha256_hex(&bytes);
    if &begin.plan != plan
        || !check_phase(&stage, DISPOSING, &digest, scope.state_mount)?
        || !check_phase(&stage, DONE, &digest, scope.state_mount)?
    {
        return Err(invalid("cannot retire an incomplete Firecracker cleanup"));
    }
    validate_stage(&stage, scope.state_mount, 0)?;
    if check_phase(&stage, RETIRED, &digest, scope.state_mount)? {
        stage.sync_all()
    } else {
        publish(&stage, RETIRED, digest.as_bytes())
    }
}

/// Preflight every object and call the independent process verifier before
/// moving any source. An error after the durable begin retains all evidence
/// and must not release the reservation. On success the caller still needs
/// to publish the scoped retirement record before releasing the reservation.
pub(super) fn purge(
    state: &Path,
    held: &File,
    plan: &PurgePlan,
    verify_quiet: impl FnMut(&[HeldJail<'_>]) -> io::Result<()>,
) -> io::Result<()> {
    purge_with(state, held, plan, verify_quiet, |_| Ok(()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Checkpoint {
    Begin,
    Renamed(usize),
    Move(usize),
    Disposing,
    Dispose(usize),
    Done,
}

fn purge_with(
    state: &Path,
    held: &File,
    plan: &PurgePlan,
    mut verify_quiet: impl FnMut(&[HeldJail<'_>]) -> io::Result<()>,
    mut checkpoint: impl FnMut(Checkpoint) -> io::Result<()>,
) -> io::Result<()> {
    validate_plan(plan)?;
    let scope = Scope::open(state, &plan.binding.name, held)?;
    let mount = scope.state_mount;
    if FileIdentity::from_file(&scope.state)? != plan.state {
        return Err(invalid("Firecracker state identity changed"));
    }
    let mut stage = scope.stage(&plan.binding.name, &plan.binding.generation)?;
    let journal = stage
        .as_ref()
        .map(|s| load_begin(s, mount))
        .transpose()?
        .flatten();
    let digest = journal.as_ref().map(|(_, bytes)| sha256_hex(bytes));
    let (disposing, done) = if let Some(stage) = &stage {
        let phase_digest = digest.as_deref().unwrap_or("no valid begin");
        let disposing = check_phase(stage, DISPOSING, phase_digest, mount)?;
        let done = check_phase(stage, DONE, phase_digest, mount)?;
        let retired = check_phase(stage, RETIRED, phase_digest, mount)?;
        if (disposing && journal.is_none()) || (done && !disposing) || (retired && !done) {
            return Err(invalid("out-of-order Firecracker cleanup phase"));
        }
        (disposing, done)
    } else {
        (false, false)
    };

    if let Some((begin, _)) = &journal
        && &begin.plan != plan
    {
        return Err(invalid(
            "Firecracker cleanup journal does not match independently verified plan",
        ));
    }

    let mut parents = Vec::with_capacity(plan.jails.len());
    for jail in &plan.jails {
        let entry = info_at(&scope.state, &jail.executable_basename, mount)?;
        let parent = exact_open(&scope.state, &jail.executable_basename, entry, mount)?;
        purge_history::owned_lock_directory(&parent)?;
        parents.push(parent);
    }
    let workspace = format!(
        "workspace-{}-{}.ext4",
        plan.binding.name, plan.binding.generation
    );
    let mut slots: Vec<_> = plan
        .jails
        .iter()
        .zip(&parents)
        .enumerate()
        .map(|(index, (jail, parent))| Slot {
            parent,
            live: &jail.short_attempt_id,
            staged: format!("slot-{index}"),
            entry: describe_object(jail.attempt_directory, Kind::Directory),
            jail: Some(jail),
            manifest: None,
        })
        .collect();
    slots.push(Slot {
        parent: &scope.state,
        live: &workspace,
        staged: format!("slot-{}", slots.len()),
        entry: describe_object(plan.workspace, Kind::Regular),
        jail: None,
        manifest: None,
    });
    slots.push(Slot {
        parent: &scope.state,
        live: &plan.binding.name,
        staged: format!("slot-{}", slots.len()),
        entry: describe_object(plan.instance, Kind::Directory),
        jail: None,
        manifest: Some((
            &plan.manifest_digest,
            &plan.disk_record_digest,
            plan.instance_registry_digest.as_deref(),
        )),
    });

    if let Some((begin, _)) = &journal {
        for (slot, expected) in slots.iter().zip(&begin.slots) {
            slot.verify_inventory(expected, plan.workspace)?;
        }
    }
    let mut roots = Vec::new();
    let mut inventories = Vec::with_capacity(slots.len());
    let mut budget = MAX_NODES;
    for (index, slot) in slots.iter().enumerate() {
        let (parent, name) = match slot.location(stage.as_ref(), mount, disposing)? {
            Location::Live => (slot.parent, slot.live),
            Location::Staged if journal.is_some() => {
                (stage.as_ref().unwrap(), slot.staged.as_str())
            }
            Location::Gone => {
                inventories.push(Inventory::new());
                continue;
            }
            Location::Staged => {
                return Err(invalid("staged object without durable Firecracker begin"));
            }
        };
        if done {
            return Err(invalid("Firecracker cleanup completion retains an object"));
        }
        let observed = inventory(parent, name, slot.entry, mount, &mut budget)?;
        if let Some((begin, _)) = &journal {
            let expected = &begin.slots[index];
            if (!disposing && &observed != expected)
                || (disposing
                    && observed
                        .iter()
                        .any(|(key, entry)| expected.get(key) != Some(entry)))
            {
                return Err(invalid("staged Firecracker cleanup inventory changed"));
            }
        } else {
            slot.verify_inventory(&observed, plan.workspace)?;
        }
        if let Some(jail) = slot.jail
            && let Some(root_entry) = observed.get("root").copied()
        {
            let attempt = exact_open(parent, name, slot.entry, mount)?;
            roots.push((jail, exact_open(&attempt, "root", root_entry, mount)?));
        }
        if slot.manifest.is_some() {
            slot.verify_manifest(
                &exact_open(parent, name, slot.entry, mount)?,
                &observed,
                mount,
            )?;
        }
        inventories.push(observed);
    }
    let held_jails: Vec<_> = roots
        .iter()
        .map(|(target, root)| HeldJail {
            target,
            root,
            api_directory_may_be_gone: disposing,
        })
        .collect();
    verify_quiet(&held_jails)?;

    // Only this point and below may mutate the private journal/stage.
    if stage.is_none() {
        stage = Some(scope.create_stage(&plan.binding.name, &plan.binding.generation)?);
    }
    let stage = stage.as_ref().unwrap();
    scope.recheck(plan, stage)?;
    validate_stage(
        stage,
        mount,
        if journal.is_some() { slots.len() } else { 0 },
    )?;
    if done {
        return stage.sync_all();
    }

    let (expected, digest) = if let Some((begin, bytes)) = journal {
        // A checkpoint visible after a failed directory fsync is not yet
        // durable. Re-sync before making any further external effects.
        stage.sync_all()?;
        (begin.slots, sha256_hex(&bytes))
    } else {
        let begin = Begin {
            schema: SCHEMA.to_owned(),
            stage: FileIdentity::from_file(stage)?,
            plan: plan.clone(),
            slots: inventories,
        };
        let bytes = serde_json::to_vec(&begin).map_err(invalid)?;
        publish(stage, BEGIN, &bytes)?;
        checkpoint(Checkpoint::Begin)?;
        (begin.slots, sha256_hex(&bytes))
    };
    if !disposing {
        for (index, slot) in slots.iter().enumerate() {
            scope.recheck(plan, stage)?;
            if slot.location(Some(stage), mount, false)? == Location::Live {
                rename_no_replace(slot.parent, slot.live, stage, &slot.staged)?;
                checkpoint(Checkpoint::Renamed(index))?;
            }
            // May be recovering from either parent sync failing after rename.
            slot.parent.sync_all()?;
            stage.sync_all()?;
            let mut remaining = MAX_NODES;
            if slot.location(Some(stage), mount, false)? != Location::Staged
                || inventory(stage, &slot.staged, slot.entry, mount, &mut remaining)?
                    != expected[index]
            {
                return Err(invalid("Firecracker cleanup slot changed during staging"));
            }
            if slot.manifest.is_some() {
                slot.verify_manifest(
                    &exact_open(stage, &slot.staged, slot.entry, mount)?,
                    &expected[index],
                    mount,
                )?;
            }
            checkpoint(Checkpoint::Move(index))?;
        }
        publish(stage, DISPOSING, digest.as_bytes())?;
        checkpoint(Checkpoint::Disposing)?;
    }
    for (index, slot) in slots.iter().enumerate() {
        scope.recheck(plan, stage)?;
        if slot.location(Some(stage), mount, true)? == Location::Staged {
            dispose(stage, &slot.staged, "", &expected[index], mount)?;
        }
        stage.sync_all()?;
        checkpoint(Checkpoint::Dispose(index))?;
    }
    for slot in &slots {
        if slot.location(Some(stage), mount, true)? != Location::Gone {
            return Err(invalid("Firecracker cleanup slot remains after disposal"));
        }
    }
    publish(stage, DONE, digest.as_bytes())?;
    checkpoint(Checkpoint::Done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
        path::PathBuf,
    };

    struct Fixture {
        root: PathBuf,
        plan: PurgePlan,
        lock: File,
    }

    impl Fixture {
        fn create() -> Self {
            static SERIAL: AtomicU64 = AtomicU64::new(0);
            let root = loop {
                let root = std::env::temp_dir().join(format!(
                    "vmicro-fc-purge-fixture-{}-{}",
                    std::process::id(),
                    SERIAL.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&root) {
                    Ok(()) => break root,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("{error}"),
                }
            };
            let binding = PurgeBinding {
                name: "demo".into(),
                owner: "test-owner".into(),
                generation: "ab12".into(),
                disk: "a".repeat(32),
                current_attempt: "2".repeat(32),
            };
            let instance = root.join(&binding.name);
            fs::DirBuilder::new().mode(0o700).create(&instance).unwrap();
            fs::create_dir(root.join("receipts")).unwrap();
            fs::write(root.join("receipts/a1"), b"first receipt").unwrap();
            fs::write(root.join("receipts/a2"), b"second receipt").unwrap();
            fs::create_dir(root.join("reservations")).unwrap();
            fs::write(root.join("reservations/demo"), b"unreleased").unwrap();
            let manifest = b"example exact manifest";
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(instance.join("provider.json"))
                .unwrap()
                .write_all(manifest)
                .unwrap();
            let disk_record = b"managed disk";
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(instance.join("disk.json"))
                .unwrap()
                .write_all(disk_record)
                .unwrap();
            let workspace = root.join("workspace-demo-ab12.ext4");
            fs::write(&workspace, b"owned workspace").unwrap();
            let executable = "firecracker";
            fs::create_dir(root.join(executable)).unwrap();
            let mut jails = Vec::new();
            for index in 1..=2 {
                let attempt = index.to_string().repeat(32);
                let short_attempt_id = jail_short_id(&attempt);
                let directory = root.join(executable).join(&short_attempt_id);
                let jail_root = directory.join("root");
                fs::create_dir_all(jail_root.join("run")).unwrap();
                fs::hard_link(&workspace, jail_root.join("workspace.img")).unwrap();
                fs::write(directory.join("jailer.log"), b"initial launch log").unwrap();
                fs::write(jail_root.join("vmlinux"), b"kernel").unwrap();
                jails.push(JailTarget {
                    attempt,
                    executable_basename: executable.into(),
                    short_attempt_id,
                    attempt_directory: identity(&directory),
                    root_directory: identity(&jail_root),
                    receipt_digest: sha256_hex(format!("proof {index}").as_bytes()),
                    process: ProcessIdentity {
                        pid: 100 + index,
                        start_ticks: 123,
                        pid_namespace_device: 1,
                        pid_namespace_inode: 2,
                    },
                });
            }
            fs::write(root.join(executable).join("unrelated"), b"never mutate").unwrap();
            let lock = super::super::lock_instance_lifecycle(&root, "demo").unwrap();
            let plan = PurgePlan {
                binding,
                state: identity(&root),
                workspace: identity(&workspace),
                instance: identity(&instance),
                manifest_digest: sha256_hex(manifest),
                disk_record_digest: sha256_hex(disk_record),
                instance_registry_digest: None,
                latest_receipt_digest: "c".repeat(64),
                jails,
            };
            Self { root, plan, lock }
        }

        fn workspace(&self) -> PathBuf {
            self.root.join("workspace-demo-ab12.ext4")
        }

        fn jail(&self, index: usize) -> PathBuf {
            let jail = &self.plan.jails[index];
            self.root
                .join(&jail.executable_basename)
                .join(&jail.short_attempt_id)
        }

        fn stage(&self) -> PathBuf {
            self.root.join("locks").join(stage_name("demo", "ab12"))
        }

        fn purge(&self) -> io::Result<()> {
            purge(&self.root, &self.lock, &self.plan, verify_held_roots)
        }

        fn pending(&self) -> io::Result<Option<PurgePlan>> {
            pending_plan(&self.root, &self.lock, "demo", "ab12")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn identity(path: &Path) -> FileIdentity {
        FileIdentity::from_file(&File::open(path).unwrap()).unwrap()
    }

    fn verify_held_roots(jails: &[HeldJail<'_>]) -> io::Result<()> {
        for jail in jails {
            assert_eq!(
                FileIdentity::from_file(jail.root)?,
                jail.target.root_directory
            );
        }
        Ok(())
    }

    #[test]
    fn removes_every_exact_attempt_and_preserves_evidence_and_unrelated_files() {
        let fixture = Fixture::create();
        require_no_pending(&fixture.root, &fixture.lock, "demo").unwrap();
        fixture.purge().unwrap();
        assert!(!fixture.workspace().exists());
        assert!(!fixture.jail(0).exists() && !fixture.jail(1).exists());
        assert!(!fixture.root.join("demo").exists());
        assert_eq!(
            fs::read(fixture.root.join("firecracker/unrelated")).unwrap(),
            b"never mutate"
        );
        assert_eq!(
            fs::read(fixture.root.join("receipts/a1")).unwrap(),
            b"first receipt"
        );
        assert_eq!(
            fs::read(fixture.root.join("receipts/a2")).unwrap(),
            b"second receipt"
        );
        assert_eq!(
            fs::read(fixture.root.join("reservations/demo")).unwrap(),
            b"unreleased"
        );
        assert_eq!(fixture.pending().unwrap(), Some(fixture.plan.clone()));
        assert!(require_no_pending(&fixture.root, &fixture.lock, "demo").is_err());
        fixture.purge().unwrap();
        // Represent the caller's verified independent receipt and release.
        fs::write(
            fixture.root.join("receipts/retired"),
            b"independent retirement",
        )
        .unwrap();
        fs::remove_file(fixture.root.join("reservations/demo")).unwrap();
        finish_after_retirement(&fixture.root, &fixture.lock, &fixture.plan).unwrap();
        assert!(fixture.pending().unwrap().is_none());
        require_no_pending(&fixture.root, &fixture.lock, "demo").unwrap();
    }

    #[test]
    fn older_invalid_or_missing_jail_does_not_mutate_other_objects() {
        for replace in [false, true] {
            let fixture = Fixture::create();
            let older = fixture.jail(0);
            fs::rename(&older, fixture.root.join("retained-older")).unwrap();
            if replace {
                symlink(fixture.root.join("retained-older"), &older).unwrap();
            }
            assert!(fixture.purge().is_err());
            assert!(fixture.jail(1).exists() && fixture.workspace().exists());
            assert!(fixture.root.join("demo/provider.json").exists());
            assert!(fixture.root.join("reservations/demo").exists());
            assert!(!fixture.stage().exists());
        }
    }

    #[test]
    fn process_visibility_and_manifest_must_pass_before_any_effect() {
        let fixture = Fixture::create();
        let error = purge(&fixture.root, &fixture.lock, &fixture.plan, |jails| {
            assert_eq!(jails.len(), 2);
            Err(invalid("fixture proc visibility refused"))
        })
        .unwrap_err();
        assert!(error.to_string().contains("proc visibility"));
        assert!(
            fixture.workspace().exists() && fixture.jail(0).exists() && fixture.jail(1).exists()
        );
        assert!(!fixture.stage().exists());
        fs::write(
            fixture.root.join("demo/provider.json"),
            b"wrong exact manifest",
        )
        .unwrap();
        assert!(
            fixture
                .purge()
                .unwrap_err()
                .to_string()
                .contains("metadata changed: provider.json")
        );
        assert!(!fixture.stage().exists());
    }

    #[test]
    fn recovers_from_each_begin_rename_sync_and_disposal_checkpoint() {
        for at in [
            Checkpoint::Begin,
            Checkpoint::Renamed(0),
            Checkpoint::Move(0),
            Checkpoint::Move(3),
            Checkpoint::Disposing,
            Checkpoint::Dispose(0),
            Checkpoint::Dispose(3),
            Checkpoint::Done,
        ] {
            let fixture = Fixture::create();
            let error = purge_with(
                &fixture.root,
                &fixture.lock,
                &fixture.plan,
                verify_held_roots,
                |point| {
                    (point != at)
                        .then_some(())
                        .ok_or_else(|| io::Error::other("fixture interrupted"))
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "fixture interrupted");
            assert_eq!(fixture.pending().unwrap(), Some(fixture.plan.clone()));
            assert!(require_no_pending(&fixture.root, &fixture.lock, "demo").is_err());
            fixture.purge().unwrap();
            assert!(
                !fixture.workspace().exists()
                    && !fixture.jail(0).exists()
                    && !fixture.jail(1).exists()
            );
            assert!(fixture.stage().join(DONE).exists());
        }
    }

    #[test]
    fn absence_without_disposal_checkpoint_is_not_proof_of_completion() {
        let fixture = Fixture::create();
        purge_with(
            &fixture.root,
            &fixture.lock,
            &fixture.plan,
            verify_held_roots,
            |point| {
                if point == Checkpoint::Move(0) {
                    Err(io::Error::other("fixture interrupted"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        fs::rename(
            fixture.stage().join("slot-0"),
            fixture.root.join("unexpected"),
        )
        .unwrap();
        assert!(fixture.purge().is_err());
        assert!(fixture.jail(1).exists() && fixture.workspace().exists());
        assert!(!fixture.stage().join(DISPOSING).exists());
    }

    #[test]
    fn partial_disposal_accepts_only_matching_remainder() {
        let fixture = Fixture::create();
        purge_with(
            &fixture.root,
            &fixture.lock,
            &fixture.plan,
            verify_held_roots,
            |point| {
                if point == Checkpoint::Disposing {
                    Err(io::Error::other("fixture interrupted"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        let stage = fixture.stage();
        fs::remove_file(stage.join("slot-0/root/vmlinux")).unwrap();
        fs::write(stage.join("slot-1/root/unrelated"), b"preserve").unwrap();
        assert!(fixture.purge().is_err());
        assert_eq!(
            fs::read(stage.join("slot-1/root/unrelated")).unwrap(),
            b"preserve"
        );
        assert!(stage.join("slot-2").exists());
        fs::remove_file(stage.join("slot-1/root/unrelated")).unwrap();
        fixture.purge().unwrap();
        assert!(stage.join(DONE).exists());
    }

    #[test]
    fn wrong_lock_or_unexpected_instance_payload_never_stages() {
        let fixture = Fixture::create();
        let wrong_lock = super::super::lock_instance_lifecycle(&fixture.root, "another").unwrap();
        assert!(purge(&fixture.root, &wrong_lock, &fixture.plan, verify_held_roots).is_err());
        let unknown = fixture.root.join("demo/operator-file");
        fs::write(&unknown, b"operator data").unwrap();
        assert!(fixture.purge().is_err());
        assert_eq!(fs::read(&unknown).unwrap(), b"operator data");
        assert!(!fixture.stage().exists());
    }
    #[test]
    fn disk_record_drift_refuses_without_moving_any_objects() {
        let fixture = Fixture::create();
        let disk = fixture.root.join("demo/disk.json");
        fs::write(&disk, b"other disk on same inode").unwrap();
        assert!(fixture.purge().is_err());
        assert!(!fixture.stage().exists());
        assert_eq!(fs::read(disk).unwrap(), b"other disk on same inode");
        assert!(fixture.workspace().exists());
        assert!(fixture.jail(0).exists() && fixture.jail(1).exists());
    }

    #[test]
    fn completed_plan_is_available_after_retirement_without_reopening_live_slots() {
        let fixture = Fixture::create();
        fixture.purge().unwrap();
        assert!(
            completed_plan(&fixture.root, &fixture.lock, "demo", "ab12")
                .unwrap()
                .is_none()
        );
        finish_after_retirement(&fixture.root, &fixture.lock, &fixture.plan).unwrap();
        let before = fs::read(fixture.stage().join(RETIRED)).unwrap();
        assert_eq!(
            completed_plan(&fixture.root, &fixture.lock, "demo", "ab12").unwrap(),
            Some(fixture.plan.clone())
        );
        assert!(fixture.pending().unwrap().is_none());
        fixture.purge().unwrap();
        assert_eq!(fs::read(fixture.stage().join(RETIRED)).unwrap(), before);
        assert!(!fixture.root.join("demo").exists());
    }

    #[test]
    fn optional_vmcrate_registry_requires_private_exact_bytes() {
        let mut fixture = Fixture::create();
        let registry = fixture.root.join("demo/instance.conf");
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&registry)
            .unwrap()
            .write_all(b"exact vmcrate registry")
            .unwrap();
        assert!(fixture.purge().is_err());
        assert!(!fixture.stage().exists());
        fixture.plan.instance_registry_digest = Some(sha256_hex(b"wrong registry"));
        assert!(fixture.purge().is_err());
        assert!(!fixture.stage().exists());
        fixture.plan.instance_registry_digest = Some(sha256_hex(b"exact vmcrate registry"));
        fixture.purge().unwrap();
        assert!(!registry.exists());
    }
}
