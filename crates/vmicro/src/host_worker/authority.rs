//! Held native entrance and revalidation prerequisites.
//! The separate v3 semantic replay/ticket/enrollment verifier is not installed.

use super::{anchor, wire};
use crate::Sha256State;
use crate::firecracker::WorkerParentProof;
use crate::firecracker_launch_journal::boot_id;
use std::fs::{File, OpenOptions};
use std::io;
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
struct NamedHold {
    path: PathBuf,
    file: File,
    expected: Seal,
    mode: u32,
    directory: bool,
}
impl NamedHold {
    fn verify(&self) -> io::Result<()> {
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
    fn digest(&self, max: u64, deadline_ms: u64) -> io::Result<[u8; 32]> {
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
    fn read(&self, max: u64) -> io::Result<Vec<u8>> {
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

fn boottime_ms() -> io::Result<u64> {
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

#[derive(Debug)]
pub(super) struct HeldAuthority {
    parent: WorkerParentProof,
    stream: UnixStream,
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
    consumed: NamedHold,
    boot_id: String,
    installation: [u8; 16],
    deadline_ms: u64,
    prefix: anchor::Tip,
    envelope: Vec<u8>,
    manifest_sha256: [u8; 32],
    dispatch_sha256: [u8; 32],
    consumed_sha256: [u8; 32],
}
impl HeldAuthority {
    // No production constructor exists until the native v3 semantic replay,
    // enrolled worker/broker executable pins and challenge/PIDFD-bound O_EXCL
    // consumption are independently available. Prefix hash equality alone
    // must never construct this value.
    fn verify_record(&self) -> io::Result<wire::Record> {
        self.parent.verify(&self.stream)?;
        if boot_id()? != self.boot_id || boottime_ms()? >= self.deadline_ms {
            return Err(hold());
        }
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
            &self.consumed,
        ] {
            held.verify()?;
        }
        let journal = self.journal.read(MAX_JOURNAL)?;
        let anchor = self.anchor.read(MAX_ANCHOR)?;
        if anchor::verify(&journal, &anchor, self.installation)? != self.prefix {
            return Err(hold());
        }
        let record_bytes = self.dispatch.read(MAX_RECORD)?;
        let now = boottime_ms()?;
        let record = wire::Record::parse(&record_bytes, now)?;
        let envelope = wire::Envelope::parse(&self.envelope, now)?;
        envelope.verify_record(&record_bytes, &record, now)?;
        record.verify_anchored_last_event(&journal, &self.prefix)?;
        let source = record.worker_spec()?;
        if record.installation != self.installation
            || record.boot_id != self.boot_id
            || record.deadline_ms != self.deadline_ms
            || source.scope() != self.scope.path
            || source.engine() != self.engine.path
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
        Ok(record)
    }

    pub(super) fn verify(&self) -> io::Result<wire::Record> {
        let record = self.verify_record()?;
        if record.manifest_sha256() != self.manifest_sha256 {
            return Err(hold());
        }
        for (held, expected, max) in [
            (&self.manifest, self.manifest_sha256, MAX_MANIFEST),
            (&self.dispatch, self.dispatch_sha256, MAX_RECORD),
            (&self.consumed, self.consumed_sha256, MAX_RECORD),
        ] {
            let mut state = Sha256State::new();
            state.update(&held.read(max)?);
            if state.finish_bytes() != expected {
                return Err(hold());
            }
        }
        self.parent.verify(&self.stream)?;
        if boot_id()? != self.boot_id || boottime_ms()? >= self.deadline_ms {
            return Err(hold());
        }
        Ok(record)
    }

    // Stream the large immutable staged bytes once before state effects.
    // Later checks retain and re-observe the exact stamped descriptors;
    // the actual cache copy separately verifies the canonical aggregate.
    pub(super) fn verify_assets(&self) -> io::Result<()> {
        let record = self.verify()?;
        if self.kernel.digest(128 * 1024 * 1024, self.deadline_ms)? != record.kernel_sha256
            || self
                .rootfs
                .digest(128_u64 * 1024 * 1024 * 1024, self.deadline_ms)?
                != record.rootfs_sha256
        {
            return Err(hold());
        }
        self.verify().map(drop)
    }
    pub(super) fn scope(&self) -> &Path {
        &self.scope.path
    }
    pub(super) fn engine(&self) -> &Path {
        &self.engine.path
    }
    pub(super) const fn kernel(&self) -> &File {
        &self.kernel.file
    }
    pub(super) const fn rootfs(&self) -> &File {
        &self.rootfs.file
    }
}

#[cfg(test)]
mod tests {
    use super::{File, OwnedFd, inherited, verify_ready_pipe};
    use std::os::fd::FromRawFd as _;
    use std::os::unix::net::UnixStream;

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
