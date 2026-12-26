//! Held native entrance and revalidation prerequisites.
//! The root worker replays the independently held v3 enrollment and journal.

use super::{anchor, wire};
#[path = "authority/admin.rs"]
pub(super) mod admin;
#[path = "authority/transport.rs"]
pub(super) mod transport;
use super::{resources, semantic};
use crate::Sha256State;
use crate::firecracker::{HeldProviderCgroup, ProviderLifetime, WorkerParentProof};
use crate::firecracker_launch_journal::boot_id;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const DISPATCH_FD: RawFd = 3;
const READY_FD: RawFd = 4;
const MAX_JOURNAL: u64 = 16 * 1024 * 1024;
const MAX_ANCHOR: u64 = 24 + 108 * 65_537;
// Keep exact shared A1 manifest bound separate from smaller worker records.
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_RECORD: u64 = 64 * 1024;

fn hold() -> io::Error {
    io::Error::other("HOLD: native worker authority unconfirmed")
}

fn inherited(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: duplicate a fixed inherited descriptor; no ownership of an
    // arbitrary caller-selected number or path is accepted.
    let copied = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5) };
    if copied < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful F_DUPFD_CLOEXEC returned a newly owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(copied) })
}

fn close_on_exec(fd: RawFd) -> io::Result<()> {
    // SAFETY: fixed, verified inherited descriptor only. Future subprocesses
    // must not inherit either worker authority or broker Ready channel.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn verify_ready_pipe(ready: &File) -> io::Result<()> {
    // SAFETY: inspect the exact held descriptor's status flags.
    let flags = unsafe { libc::fcntl(ready.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || flags & libc::O_ACCMODE != libc::O_WRONLY
        || !ready.metadata()?.file_type().is_fifo()
    {
        return Err(hold());
    }
    Ok(())
}

pub(super) struct Entrance {
    stream: UnixStream,
    parent: WorkerParentProof,
    ready: File,
}
impl Entrance {
    pub(super) fn open() -> io::Result<Self> {
        let stream = UnixStream::from(inherited(DISPATCH_FD)?);
        let parent = WorkerParentProof::observe(&stream)?;
        let ready = File::from(inherited(READY_FD)?);
        verify_ready_pipe(&ready)?;
        close_on_exec(DISPATCH_FD)?;
        close_on_exec(READY_FD)?;
        // SAFETY: the two original fixed descriptors were verified and
        // duplicated above; only the private owned duplicates remain open.
        unsafe {
            libc::close(DISPATCH_FD);
            libc::close(READY_FD);
        }
        parent.verify(&stream)?;
        Ok(Self {
            stream,
            parent,
            ready,
        })
    }

    pub(super) fn into_parts(self) -> io::Result<(UnixStream, WorkerParentProof, File)> {
        self.verify()?;
        Ok((self.stream, self.parent, self.ready))
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.parent.verify(&self.stream)?;
        verify_ready_pipe(&self.ready)
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Seal {
    device: u64,
    inode: u64,
    mount: u64,
    born_sec: i64,
    born_nsec: u32,
    size: u64,
    mode: u32,
    changed: (i64, i64),
    modified: (i64, i64),
}
impl Seal {
    const fn wire(&self) -> wire::FileSeal {
        wire::FileSeal {
            device: self.device,
            inode: self.inode,
            mount: self.mount,
            birth_seconds: self.born_sec,
            birth_nanos: self.born_nsec,
        }
    }
}
fn no_acl(file: &File, directory: bool) -> io::Result<()> {
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"]
        .iter()
        .take(if directory { 2 } else { 1 })
    {
        // SAFETY: exact held fd and fixed xattr name; zero-size read query.
        if unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err(hold());
        }
    }
    Ok(())
}
fn observe(file: &File, mode: u32, directory: bool) -> io::Result<Seal> {
    let meta = file.metadata()?;
    if meta.uid() != 0
        || meta.mode() & 0o7777 != mode
        || (if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.nlink() != 1
        })
    {
        return Err(hold());
    }
    no_acl(file, directory)?;
    let mut info = MaybeUninit::<libc::statx>::uninit();
    let mask = libc::STATX_BTIME | libc::STATX_MNT_ID | libc::STATX_INO;
    // SAFETY: held fd and initialized output space; no pathname resolution.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            mask,
            info.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx initialized the structure.
    let info = unsafe { info.assume_init() };
    if info.stx_mask & mask != mask
        || info.stx_ino != meta.ino()
        || libc::makedev(info.stx_dev_major, info.stx_dev_minor) != meta.dev()
        || info.stx_mnt_id == 0
        || info.stx_btime.tv_sec <= 0
        || info.stx_btime.tv_nsec >= 1_000_000_000
    {
        return Err(hold());
    }
    Ok(Seal {
        device: meta.dev(),
        inode: meta.ino(),
        mount: info.stx_mnt_id,
        born_sec: info.stx_btime.tv_sec,
        born_nsec: info.stx_btime.tv_nsec,
        size: if directory { 0 } else { meta.len() },
        mode: meta.mode(),
        changed: if directory {
            (0, 0)
        } else {
            (meta.ctime(), meta.ctime_nsec())
        },
        modified: if directory {
            (0, 0)
        } else {
            (meta.mtime(), meta.mtime_nsec())
        },
    })
}

#[derive(Debug)]
pub(super) struct NamedHold {
    path: PathBuf,
    file: File,
    expected: Seal,
    mode: u32,
    directory: bool,
}
impl NamedHold {
    pub(in crate::host_worker) fn path(&self) -> &Path {
        &self.path
    }
    pub(in crate::host_worker) const fn file(&self) -> &File {
        &self.file
    }
    pub(in crate::host_worker) const fn wire_seal(&self) -> wire::FileSeal {
        self.expected.wire()
    }
    pub(in crate::host_worker) fn open_fixed(
        path: &Path,
        mode: u32,
        directory: bool,
    ) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(
                libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK
                    | if directory { libc::O_DIRECTORY } else { 0 },
            )
            .open(path)?;
        let expected = observe(&file, mode, directory)?;
        let held = Self {
            path: path.into(),
            file,
            expected,
            mode,
            directory,
        };
        held.verify()?;
        Ok(held)
    }
    pub(in crate::host_worker) fn from_received(
        path: &Path,
        file: File,
        mode: u32,
        directory: bool,
    ) -> io::Result<Self> {
        let expected = observe(&file, mode, directory)?;
        let held = Self {
            path: path.into(),
            file,
            expected,
            mode,
            directory,
        };
        held.verify()?;
        Ok(held)
    }
    fn require_process_executable(
        &self,
        pid: u32,
        expected: [u8; 32],
        deadline: u64,
    ) -> io::Result<()> {
        self.verify()?;
        let executable = File::open(format!("/proc/{pid}/exe"))?;
        let actual = observe(&executable, self.mode, false)?;
        if actual != self.expected || self.digest(128 << 20, deadline)? != expected {
            return Err(hold());
        }
        let again = File::open(format!("/proc/{pid}/exe"))?;
        if observe(&again, self.mode, false)? != self.expected {
            return Err(hold());
        }
        self.verify()
    }
    pub(in crate::host_worker) fn verify(&self) -> io::Result<()> {
        // Independently re-walk fixed root ancestors without accepting
        // aliases. The named root tree itself is administrator controlled.
        if self.path.canonicalize()? != self.path {
            return Err(hold());
        }
        for parent in self.path.ancestors().skip(1) {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(parent)?;
            let meta = dir.metadata()?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o7022 != 0 {
                return Err(hold());
            }
            no_acl(&dir, true)?;
        }
        let named = OpenOptions::new()
            .read(true)
            .custom_flags(
                libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK
                    | if self.directory { libc::O_DIRECTORY } else { 0 },
            )
            .open(&self.path)?;
        if observe(&self.file, self.mode, self.directory)? != self.expected
            || observe(&named, self.mode, self.directory)? != self.expected
        {
            return Err(hold());
        }
        Ok(())
    }
    pub(in crate::host_worker) fn digest(
        &self,
        max: u64,
        deadline_ms: u64,
    ) -> io::Result<[u8; 32]> {
        self.verify()?;
        let size = self.file.metadata()?.len();
        if self.directory || size == 0 || size > max {
            return Err(hold());
        }
        let mut state = Sha256State::new();
        let mut offset = 0_u64;
        let mut buffer = vec![0; 128 * 1024];
        while offset < size {
            if boottime_ms()? >= deadline_ms {
                return Err(hold());
            }
            let count = usize::try_from((size - offset).min(buffer.len() as u64))
                .map_err(io::Error::other)?;
            self.file.read_exact_at(&mut buffer[..count], offset)?;
            state.update(&buffer[..count]);
            offset += count as u64;
        }
        self.verify()?;
        if boottime_ms()? >= deadline_ms {
            return Err(hold());
        }
        Ok(state.finish_bytes())
    }
    pub(in crate::host_worker) fn read(&self, max: u64) -> io::Result<Vec<u8>> {
        self.verify()?;
        if self.directory {
            return Err(hold());
        }
        let bytes = read_bounded(&self.file, max)?;
        self.verify()?;
        Ok(bytes)
    }
}

// Pure byte-limit helper. Root names, modes and incarnations must still be
// independently checked by NamedHold on both sides of this read.
fn read_bounded(file: &File, max: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    let size = meta.len();
    if !meta.is_file() || size == 0 || size > max {
        return Err(hold());
    }
    let mut bytes = vec![0_u8; usize::try_from(size).map_err(io::Error::other)?];
    file.read_exact_at(&mut bytes, 0)?;
    if file.metadata()?.len() != size {
        return Err(hold());
    }
    Ok(bytes)
}

fn require_receipt_stamp(original: &Seal, observed: &Seal) -> io::Result<()> {
    if original != observed {
        return Err(hold());
    }
    Ok(())
}

pub(super) fn publish_pending(
    parent: &NamedHold,
    leaf: &std::ffi::CStr,
    bytes: &[u8],
) -> io::Result<NamedHold> {
    use crate::purge_history::open_at;
    let name = leaf.to_str().map_err(io::Error::other)?;
    if bytes.is_empty()
        || bytes.len() as u64 > MAX_RECORD
        || name.is_empty()
        || name.contains('/')
        || matches!(name, "." | "..")
    {
        return Err(hold());
    }
    parent.verify()?;
    let mut output = open_at(
        parent.file(),
        leaf,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    output.write_all(bytes)?;
    output.sync_all()?;
    // SAFETY: exact new exclusively created output, never an existing record.
    if unsafe { libc::fchmod(output.as_raw_fd(), 0o400) } != 0 {
        return Err(io::Error::last_os_error());
    }
    output.sync_all()?;
    let stamp = observe(&output, 0o400, false)?;
    parent.file().sync_all()?;
    let named = open_at(parent.file(), leaf, libc::O_RDONLY, 0)?;
    let held = NamedHold::from_received(&parent.path().join(name), named, 0o400, false)?;
    require_receipt_stamp(&stamp, &held.expected)?;
    require_receipt_stamp(&stamp, &observe(&output, 0o400, false)?)?;
    if held.read(MAX_RECORD)? != bytes {
        return Err(hold());
    }
    parent.verify()?;
    held.verify()?;
    require_receipt_stamp(&stamp, &observe(&output, 0o400, false)?)?;
    // Return this exact named read descriptor, never re-open by name at
    // the caller. Original writer remains held through every check above.
    Ok(held)
}

pub(super) fn boottime_ms() -> io::Result<u64> {
    let mut stamp = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: valid writable timespec output, monotonic boot clock read.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, stamp.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: syscall initialized the result.
    let stamp = unsafe { stamp.assume_init() };
    let secs = u64::try_from(stamp.tv_sec).map_err(io::Error::other)?;
    let nanos = u64::try_from(stamp.tv_nsec).map_err(io::Error::other)?;
    if nanos >= 1_000_000_000 {
        return Err(hold());
    }
    secs.checked_mul(1000)
        .and_then(|v| v.checked_add(nanos / 1_000_000))
        .ok_or_else(hold)
}

struct WorkerPeer {
    parent: WorkerParentProof,
    worker: ProviderLifetime,
    worker_pidfd: OwnedFd,
    stream: UnixStream,
    handshake: wire::Handshake,
}

#[derive(Debug)]
struct HeldBase {
    admin: admin::Admin,
    parent: WorkerParentProof,
    worker: ProviderLifetime,
    worker_pidfd: OwnedFd,
    stream: UnixStream,
    handshake: wire::Handshake,
    scope: NamedHold,
    engine: NamedHold,
    runtime_parent: NamedHold,
    dispatch_dir: NamedHold,
    store: NamedHold,
    manifest: NamedHold,
    kernel: NamedHold,
    rootfs: NamedHold,
    journal: NamedHold,
    anchor: NamedHold,
    dispatch: NamedHold,
    prefix: anchor::Tip,
    envelope: Vec<u8>,
    dispatch_sha256: [u8; 32],
}

#[derive(Debug)]
pub(super) struct HeldAuthority {
    base: HeldBase,
    consumed: NamedHold,
    consumed_sha256: [u8; 32],
    resources: resources::WorkerResources,
}

struct Received {
    scope: NamedHold,
    manifest: NamedHold,
    kernel: NamedHold,
    rootfs: NamedHold,
    store: NamedHold,
    journal: NamedHold,
    anchor: NamedHold,
}
impl Received {
    fn bind(files: [OwnedFd; 7], scope: &Path) -> io::Result<Self> {
        let [
            scope_fd,
            manifest_fd,
            kernel_fd,
            rootfs_fd,
            store_fd,
            journal_fd,
            anchor_fd,
        ] = files.map(File::from);
        let store = Path::new("/var/lib/veltile/host-v3");
        Ok(Self {
            scope: NamedHold::from_received(scope, scope_fd, 0o700, true)?,
            manifest: NamedHold::from_received(&scope.join("manifest"), manifest_fd, 0o600, false)?,
            kernel: NamedHold::from_received(&scope.join("vmlinux"), kernel_fd, 0o600, false)?,
            rootfs: NamedHold::from_received(&scope.join("rootfs.ext4"), rootfs_fd, 0o600, false)?,
            store: NamedHold::from_received(store, store_fd, 0o700, true)?,
            journal: NamedHold::from_received(&store.join("journal"), journal_fd, 0o600, false)?,
            anchor: NamedHold::from_received(&store.join("ledger-tip"), anchor_fd, 0o600, false)?,
        })
    }
}
/// Identity-only stamp for the original live append-only output pair. File
/// bytes and size may change; owner, mode, ACL, link and native birth/mount
/// identity must remain fixed. Audit is empty until final writer publication.
pub(super) fn live_output_seals(log: &File, audit: &File) -> io::Result<[wire::FileSeal; 2]> {
    let audit = observe(audit, 0o600, false)?;
    if audit.size != 0 {
        return Err(hold());
    }
    Ok([observe(log, 0o600, false)?.wire(), audit.wire()])
}

pub(super) fn require_ext_store(held: &NamedHold) -> io::Result<()> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: exact held descriptor and writable fstatfs buffer.
    if unsafe { libc::fstatfs(held.file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if i128::from(unsafe { raw.assume_init() }.f_type) != 0xef53 {
        return Err(hold());
    }
    Ok(())
}

impl Entrance {
    /// No caller-provided enrollment, path, policy or permit. Native root
    /// handshake precedes the one permitted descriptor envelope.
    pub(super) fn authorize(self) -> io::Result<super::VerifiedDispatch> {
        let (stream, parent_proof, ready) = self.into_parts()?;
        let admin = admin::Admin::open()?;
        let start = boottime_ms()?;
        let challenge = transport::challenge(&stream, start.checked_add(20_000).ok_or_else(hold)?)?;
        let handshake = wire::Handshake::parse_challenge(&challenge, boottime_ms()?)?;
        let (worker, worker_pidfd) = WorkerParentProof::self_lifetime()?;
        let parent = parent_proof.original_lifetime();
        handshake.require_root(&admin, &boot_id()?, parent, worker)?;
        admin.verify_executables(parent.pid, handshake.deadline_ms)?;
        parent_proof.verify(&stream)?;
        WorkerParentProof::verify_self_lifetime(&worker_pidfd, worker)?;
        transport::hello(&stream, &handshake.hello()?, handshake.deadline_ms)?;
        let (envelope, files) = transport::envelope(&stream, handshake.deadline_ms)?;
        let peer = WorkerPeer {
            parent: parent_proof,
            worker,
            worker_pidfd,
            stream,
            handshake,
        };
        let held = HeldBase::from_received(peer, admin, envelope, files)?;
        crate::firecracker::require_atomic_provider_launch().map_err(io::Error::other)?;
        let (record, snapshot) = held.verify()?;
        held.verify_assets(&record)?;
        let cgroup = HeldProviderCgroup::open(
            record.worker_spec()?.binding().generation.as_str(),
            &held.store.file,
            record.cgroup_enrollment(),
        )?;
        cgroup.verify_prelaunch()?;
        let resource = held.open_resources(&record, &cgroup)?;
        held.sample_resources(&resource, &cgroup, snapshot.charged)?;
        held.consume(ready, &record, cgroup, resource)
    }
}

impl HeldBase {
    fn from_received(
        peer: WorkerPeer,
        admin: admin::Admin,
        envelope: Vec<u8>,
        files: [OwnedFd; 7],
    ) -> io::Result<Self> {
        let WorkerPeer {
            parent,
            worker,
            worker_pidfd,
            stream,
            handshake,
        } = peer;
        let scope_path = Path::new("/var/lib/veltile/scopes").join(&admin.catalog.scope_key);
        let runtime_parent = NamedHold::open_fixed(Path::new("/var/lib/veltile/r"), 0o700, true)?;
        let engine = NamedHold::open_fixed(
            &runtime_parent.path.join(&admin.catalog.runtime_id),
            0o700,
            true,
        )?;
        let dispatch_dir = NamedHold::open_fixed(&scope_path.join("dispatch"), 0o700, true)?;
        let dispatch = NamedHold::open_fixed(
            &dispatch_dir
                .path
                .join(format!("{}.json", wire::hex(handshake.dispatch_id))),
            0o400,
            false,
        )?;
        let received = Received::bind(files, &scope_path)?;
        let raw = dispatch.read(MAX_RECORD)?;
        let record = wire::Record::parse(&raw, boottime_ms()?)?;
        let dispatch_sha256 = wire::hash(&raw);
        let journal = received.journal.read(MAX_JOURNAL)?;
        let anchor = received.anchor.read(MAX_ANCHOR)?;
        let prefix = anchor::verify(&journal, &anchor, record.installation)?;
        Ok(Self {
            admin,
            parent,
            worker,
            worker_pidfd,
            stream,
            handshake,
            scope: received.scope,
            engine,
            runtime_parent,
            dispatch_dir,
            store: received.store,
            manifest: received.manifest,
            kernel: received.kernel,
            rootfs: received.rootfs,
            journal: received.journal,
            anchor: received.anchor,
            dispatch,
            prefix,
            envelope,
            dispatch_sha256,
        })
    }

    fn verify_native_peer(&self) -> io::Result<()> {
        self.parent.verify(&self.stream)?;
        WorkerParentProof::verify_self_lifetime(&self.worker_pidfd, self.worker)?;
        self.admin.verify_documents()?;
        if boot_id()? != self.handshake.boot() || boottime_ms()? >= self.handshake.deadline_ms {
            return Err(hold());
        }
        Ok(())
    }

    fn verify_record(&self) -> io::Result<(wire::Record, semantic::SemanticSnapshot)> {
        self.verify_native_peer()?;
        self.verify_all_named()?;
        let journal = self.journal.read(MAX_JOURNAL)?;
        let anchor = self.anchor.read(MAX_ANCHOR)?;
        if anchor::verify(&journal, &anchor, self.admin.document.policy.installation)?
            != self.prefix
        {
            return Err(hold());
        }
        let raw = self.dispatch.read(MAX_RECORD)?;
        if wire::hash(&raw) != self.dispatch_sha256 {
            return Err(hold());
        }
        let now = boottime_ms()?;
        let record = wire::Record::parse(&raw, now)?;
        wire::Envelope::parse(&self.envelope, now)?.verify_record(&raw, &record, now)?;
        record.require_handshake(&self.handshake)?;
        record.require_admin(&self.admin)?;
        record.verify_anchored_last_event(&journal, &self.prefix)?;
        let snapshot = semantic::independently_replay(
            &journal,
            &anchor,
            &self.admin.document.policy,
            &record.native_target_bytes()?,
            record.event_digest(),
        )?;
        self.verify_snapshot(&snapshot, &record)?;
        self.require_record_custody(&record)?;
        self.verify_native_peer()?;
        Ok((record, snapshot))
    }

    fn verify_all_named(&self) -> io::Result<()> {
        for held in [
            &self.scope,
            &self.engine,
            &self.runtime_parent,
            &self.dispatch_dir,
            &self.store,
            &self.manifest,
            &self.kernel,
            &self.rootfs,
            &self.journal,
            &self.anchor,
            &self.dispatch,
        ] {
            held.verify()?;
            require_ext_store(held)?;
            if held.expected.device != self.store.expected.device
                || held.expected.mount != self.store.expected.mount
            {
                return Err(hold());
            }
        }
        Ok(())
    }
    fn verify_snapshot(
        &self,
        snapshot: &semantic::SemanticSnapshot,
        record: &wire::Record,
    ) -> io::Result<()> {
        if snapshot.index != record.journal_index()
            || snapshot.frame_tip_sha256 != record.ledger_digest()
            || snapshot.journal_sha256 != self.prefix.journal_sha256
            || snapshot.anchor_sha256 != self.prefix.anchor_sha256
            || snapshot.event_sha256 != record.event_digest()
            || snapshot.active_leases != 1
            || snapshot.stopped_leases != 0
            || serde_json::to_vec(&snapshot.current_target).map_err(io::Error::other)?
                != record.native_target_bytes()?
            || snapshot.charged != snapshot.current_target.binding.compute
            || self
                .admin
                .document
                .policy
                .limit
                .vcpu
                .checked_sub(snapshot.charged.vcpu)
                != Some(snapshot.remaining_quota.vcpu)
            || self
                .admin
                .document
                .policy
                .limit
                .memory_mib
                .checked_sub(snapshot.charged.memory_mib)
                != Some(snapshot.remaining_quota.memory_mib)
            || self
                .admin
                .document
                .policy
                .limit
                .disk_bytes
                .checked_sub(snapshot.charged.disk_bytes)
                != Some(snapshot.remaining_quota.disk_bytes)
        {
            return Err(hold());
        }
        Ok(())
    }

    fn require_record_custody(&self, record: &wire::Record) -> io::Result<()> {
        let source = record.worker_spec()?;
        let (kernel_bytes, rootfs_bytes, _) = record.asset_sizes();
        if source.scope() != self.scope.path
            || source.engine() != self.engine.path
            || self.kernel.file.metadata()?.len() != kernel_bytes
            || self.rootfs.file.metadata()?.len() != rootfs_bytes
            || self.manifest.file.metadata()?.len() != self.admin.catalog.manifest_bytes
            || record.engine_seal != self.engine.expected.wire()
            || record.runtime_parent_seal != self.runtime_parent.expected.wire()
            || record.dispatch_dir_seal != self.dispatch_dir.expected.wire()
            || record.seals
                != [
                    self.scope.expected.wire(),
                    self.manifest.expected.wire(),
                    self.kernel.expected.wire(),
                    self.rootfs.expected.wire(),
                    self.store.expected.wire(),
                    self.journal.expected.wire(),
                    self.anchor.expected.wire(),
                ]
        {
            return Err(hold());
        }
        Ok(())
    }

    fn verify(&self) -> io::Result<(wire::Record, semantic::SemanticSnapshot)> {
        let pair = self.verify_record()?;
        if wire::hash(&self.manifest.read(MAX_MANIFEST)?) != pair.0.manifest_sha256() {
            return Err(hold());
        }
        Ok(pair)
    }
    fn verify_assets(&self, record: &wire::Record) -> io::Result<()> {
        let (kernel, rootfs, _) = record.asset_sizes();
        let mut aggregate = Sha256State::new();
        aggregate.update(b"vmicro-image-v1");
        for (held, length, expected) in [
            (&self.kernel, kernel, record.kernel_sha256),
            (&self.rootfs, rootfs, record.rootfs_sha256),
        ] {
            verify_bundle_asset(
                held,
                length,
                expected,
                self.handshake.deadline_ms,
                &mut aggregate,
            )?;
        }
        if aggregate.finish_bytes() != self.admin.catalog.image_sha256 {
            return Err(hold());
        }
        self.verify().map(drop)
    }

    fn open_resources(
        &self,
        record: &wire::Record,
        cgroup: &HeldProviderCgroup,
    ) -> io::Result<resources::WorkerResources> {
        let enroll = record.cgroup_enrollment();
        resources::WorkerResources::open(
            self.store.file.try_clone()?,
            cgroup.allocation_file(),
            enroll.allocation_cgroup_seal,
            enroll.resource_scope_sha256,
            &record.boot_id,
        )
    }
    fn sample_resources(
        &self,
        resources: &resources::WorkerResources,
        cgroup: &HeldProviderCgroup,
        charged: semantic::Budget,
    ) -> io::Result<()> {
        self.verify_native_peer()?;
        cgroup.verify_management(self.parent.original_lifetime().pid, self.worker.pid)?;
        self.verify_native_peer()?;
        let enrolled = self.admin.document.floor;
        let floor = resources::ResourceCapacity {
            cpu_milli: enrolled.cpu_milli,
            memory_bytes: enrolled.memory_bytes,
            disk_bytes: enrolled.disk_bytes,
        };
        let sample = resources.sample_and_check(self.engine.file(), charged, floor)?;
        cgroup.verify_management(self.parent.original_lifetime().pid, self.worker.pid)?;
        self.verify_native_peer()?;
        // These samples surround only the immediate held peer/cgroup check.
        // No stale observation crosses bundle staging, hashing or formatting.
        resources.revalidate(&sample, self.engine.file(), charged, floor)?;
        self.verify_native_peer()
    }

    fn consume(
        self,
        ready: File,
        record: &wire::Record,
        cgroup: HeldProviderCgroup,
        resources: resources::WorkerResources,
    ) -> io::Result<super::VerifiedDispatch> {
        // Validate whole fresh replay/resource state once more before the
        // one-shot O_EXCL. Never adopt a partial or already consumed ticket.
        let (current, snapshot) = self.verify()?;
        if current.event_digest() != record.event_digest() {
            return Err(hold());
        }
        cgroup.verify_prelaunch()?;
        self.sample_resources(&resources, &cgroup, snapshot.charged)?;
        let bytes = record.consume_bytes(self.dispatch_sha256)?;
        let (dispatch_id, _, _) = record.ready_identity();
        let leaf = std::ffi::CString::new(format!("{}.consumed.json", wire::hex(dispatch_id)))
            .map_err(io::Error::other)?;
        self.dispatch_dir.verify()?;
        let consumed = publish_pending(&self.dispatch_dir, &leaf, &bytes)?;
        self.dispatch_dir.verify()?;
        if consumed.read(MAX_RECORD)? != bytes {
            return Err(hold());
        }
        let consumed_sha256 = wire::hash(&bytes);
        let authority = HeldAuthority {
            base: self,
            consumed,
            consumed_sha256,
            resources,
        };
        Self::build_dispatch(authority, ready, record, cgroup)
    }
    fn build_dispatch(
        authority: HeldAuthority,
        ready: File,
        record: &wire::Record,
        cgroup: HeldProviderCgroup,
    ) -> io::Result<super::VerifiedDispatch> {
        let (dispatch_id, event_sha256, challenge) = record.ready_identity();
        let spec = record.worker_spec()?;
        let doc = &authority.base.admin.document;
        let paths = crate::ResolvedPaths {
            state_dir: spec.engine().to_path_buf(),
            config: doc.resolved_config(),
        };
        let [firecracker, jailer, mkfs] = doc.tool_sha256.map(wire::hex);
        let seals =
            authority
                .base
                .admin
                .tool_seals()
                .map(|seal| crate::firecracker::EnrolledToolSeal {
                    device: seal.device,
                    inode: seal.inode,
                    mount: seal.mount,
                    birth_seconds: seal.birth_seconds,
                    birth_nanos: seal.birth_nanos,
                });
        let tools = super::EnrolledTools {
            firecracker,
            jailer,
            mkfs,
            version: doc.firecracker_version.clone(),
            seals,
            uid: doc.jail_uid,
            gid: doc.jail_gid,
        };
        let consumed_sha256 = authority.consumed_digest();
        let exec_allowed = authority.exec_allowed();
        let worker = super::VerifiedDispatch {
            spec,
            paths,
            tools,
            authority,
            provider_cgroup: cgroup,
            ready: Some(ready),
            ready_identity: super::ReadyIdentity {
                dispatch_id,
                event_sha256,
                challenge,
                consumed_sha256,
                exec_allowed,
            },
        };
        worker.verify().map_err(io::Error::other)?;
        Ok(worker)
    }
}

fn verify_bundle_asset(
    held: &NamedHold,
    length: u64,
    expected: [u8; 32],
    deadline: u64,
    aggregate: &mut Sha256State,
) -> io::Result<()> {
    held.verify()?;
    if held.file.metadata()?.len() != length {
        return Err(hold());
    }
    aggregate.update(&length.to_le_bytes());
    let mut local = Sha256State::new();
    let mut offset = 0_u64;
    let mut bytes = vec![0_u8; 128 * 1024];
    while offset < length {
        if boottime_ms()? >= deadline {
            return Err(hold());
        }
        let count =
            usize::try_from((length - offset).min(bytes.len() as u64)).map_err(io::Error::other)?;
        held.file.read_exact_at(&mut bytes[..count], offset)?;
        local.update(&bytes[..count]);
        aggregate.update(&bytes[..count]);
        offset += count as u64;
    }
    held.verify()?;
    if local.finish_bytes() != expected {
        return Err(hold());
    }
    Ok(())
}

impl HeldAuthority {
    fn verify_with_snapshot(&self) -> io::Result<(wire::Record, semantic::SemanticSnapshot)> {
        let pair = self.base.verify()?;
        if self.consumed.read(MAX_RECORD)? != pair.0.consume_bytes(self.base.dispatch_sha256)?
            || wire::hash(&self.consumed.read(MAX_RECORD)?) != self.consumed_sha256
        {
            return Err(hold());
        }
        self.base.verify_native_peer()?;
        Ok(pair)
    }
    pub(super) fn verify(&self) -> io::Result<wire::Record> {
        self.verify_with_snapshot().map(|pair| pair.0)
    }
    pub(super) fn verify_provider_admission(&self, cgroup: &HeldProviderCgroup) -> io::Result<()> {
        let (_, snapshot) = self.verify_with_snapshot()?;
        cgroup.verify()?;
        self.base
            .sample_resources(&self.resources, cgroup, snapshot.charged)
    }

    pub(super) fn observe_provider_outputs(outputs: [&File; 2]) -> io::Result<[wire::FileSeal; 2]> {
        let pair = [
            observe(outputs[0], 0o600, false)?,
            observe(outputs[1], 0o600, false)?,
        ];
        if pair.iter().any(|stamp| stamp.size != 0) {
            return Err(hold());
        }
        Ok(pair.map(|stamp| stamp.wire()))
    }

    pub(super) fn persist_pending_provider(
        &self,
        input: wire::PendingProviderInput<'_>,
        outputs: [&File; 2],
    ) -> io::Result<()> {
        let record = self.verify()?;
        let (dispatch_id, _, _) = record.ready_identity();
        let leaf =
            std::ffi::CString::new(format!("{}.provider-pending.json", wire::hex(dispatch_id)))
                .map_err(io::Error::other)?;
        let expected = input.logs;
        if Self::observe_provider_outputs(outputs)? != expected {
            return Err(hold());
        }
        let bytes =
            record.pending_provider(input, self.base.dispatch_sha256, self.consumed_sha256)?;
        self.base.dispatch_dir.verify()?;
        let pending = publish_pending(&self.base.dispatch_dir, &leaf, &bytes)?;
        self.base.dispatch_dir.verify()?;
        if Self::observe_provider_outputs(outputs)? != expected {
            return Err(hold());
        }
        self.verify()?;
        pending.verify()
    }
    pub(super) const fn consumed_digest(&self) -> [u8; 32] {
        self.consumed_sha256
    }
    pub(super) const fn exec_allowed(&self) -> bool {
        self.base.admin.catalog.exec_allowed
    }
    pub(super) fn verify_assets(&self) -> io::Result<()> {
        let record = self.verify()?;
        self.base.verify_assets(&record)
    }
    pub(super) fn scope(&self) -> &Path {
        &self.base.scope.path
    }
    pub(super) fn engine(&self) -> &Path {
        &self.base.engine.path
    }
    pub(super) const fn kernel(&self) -> &File {
        &self.base.kernel.file
    }
    pub(super) const fn rootfs(&self) -> &File {
        &self.base.rootfs.file
    }
}

#[cfg(test)]
mod tests {
    use super::{File, OwnedFd, inherited, verify_ready_pipe};
    use std::os::fd::FromRawFd as _;
    use std::os::unix::net::UnixStream;

    #[test]
    fn immutable_receipt_reobservation_refuses_equal_bytes_in_replacement_inode() {
        let original = super::Seal {
            device: 1,
            inode: 2,
            mount: 3,
            born_sec: 4,
            born_nsec: 5,
            size: 32,
            mode: 0o100_400,
            changed: (6, 7),
            modified: (8, 9),
        };
        // Same payload length, mode and timestamps do not prove original custody.
        let replacement = super::Seal {
            inode: 20,
            ..original
        };
        assert!(super::require_receipt_stamp(&original, &original).is_ok());
        assert!(super::require_receipt_stamp(&original, &replacement).is_err());
        let replaced_birth = super::Seal {
            born_nsec: 50,
            ..original
        };
        assert!(super::require_receipt_stamp(&original, &replaced_birth).is_err());
    }

    #[test]
    fn worker_ready_requires_actual_write_pipe_and_valid_descriptor() -> std::io::Result<()> {
        let (stream, _peer) = UnixStream::pair()?;
        let socket = File::from(OwnedFd::from(stream));
        assert!(verify_ready_pipe(&socket).is_err());
        assert!(inherited(-1).is_err());
        let mut fds = [-1; 2];
        // SAFETY: initialized two-descriptor output for a new test pipe.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: successful pipe2 transferred both newly owned descriptors.
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        assert!(verify_ready_pipe(&reader).is_err());
        verify_ready_pipe(&writer)
    }
}

// The test exercises the byte witness bound, not semantic YAML parsing or
// root authority. Shared valid A1 manifest bytes receive only comment
// padding; raw digests cover the padding as required by the declaration.
#[cfg(test)]
mod manifest_witness_tests {
    use super::{MAX_MANIFEST, MAX_RECORD, read_bounded};
    use std::fs::OpenOptions;
    use std::io::{self, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::PathBuf;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn padded_manifest(size: usize) -> Vec<u8> {
        let mut bytes = include_bytes!("golden/manifest.yaml").to_vec();
        while bytes.len() + 3 <= size {
            bytes.extend(b"#x\n");
        }
        bytes.resize(size, b' ');
        bytes
    }

    #[test]
    fn worker_manifest_witness_accepts_a1_one_mib_not_oversize_or_record_limit() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!(
            "worker-manifest-bound-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let _cleanup = Scratch(path);
        let expected = padded_manifest(usize::try_from(MAX_MANIFEST).map_err(io::Error::other)?);
        file.write_all(&expected)?;
        let actual = read_bounded(&file, MAX_MANIFEST)?;
        assert_eq!(crate::sha256_hex(&actual), crate::sha256_hex(&expected));
        assert_eq!(actual, expected);
        assert!(read_bounded(&file, MAX_RECORD).is_err());
        file.write_all(b" ")?;
        assert!(read_bounded(&file, MAX_MANIFEST).is_err());
        Ok(())
    }
}
