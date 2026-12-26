//! Authenticated, read-only guest journal for an exact managed VZ instance.
//! The existing lifecycle lock, held records and native peer stay bound around
//! one bounded stream exchange; no startup, repair, or legacy socket fallback.

use crate::guest_journal::{Query, Target};
use crate::purge_history::{
    DirectoryIdentity, ExistingExclusiveLifecycleGuard, open_at, owned_lock_directory,
};
use crate::{Instance, ResolvedPaths, Transport};
use micro_rpc::guest_logs::{LogError, LogPage};
use micro_rpc::{ByteStreamDialer as _, UnixSocketDialer};
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_RECORD: usize = 64 * 1024;
const SOCKET: &str = "rpc.sock";

fn hold() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "exact managed VZ guest binding unavailable",
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    device: libc::dev_t,
    inode: libc::ino_t,
    mode: libc::mode_t,
    owner: libc::uid_t,
    links: libc::nlink_t,
    size: libc::off_t,
    birth: (libc::time_t, libc::c_long),
    changed: (libc::time_t, libc::c_long),
    modified: (libc::time_t, libc::c_long),
}
impl Stamp {
    fn validate(info: libc::stat, kind: libc::mode_t) -> io::Result<Self> {
        // The helper writes some metadata with owner-readable default
        // modes beneath a private state root; never admit another writer.
        if info.st_mode & libc::S_IFMT != kind
            || info.st_mode & 0o022 != 0
            || info.st_uid != unsafe { libc::geteuid() }
            || info.st_nlink != 1
            || info.st_ino == 0
            || info.st_birthtime <= 0
            || !(0..1_000_000_000).contains(&info.st_birthtime_nsec)
        {
            return Err(hold());
        }
        Ok(Self {
            device: info.st_dev,
            inode: info.st_ino,
            mode: info.st_mode,
            owner: info.st_uid,
            links: info.st_nlink,
            size: info.st_size,
            birth: (info.st_birthtime, info.st_birthtime_nsec),
            changed: (info.st_ctime, info.st_ctime_nsec),
            modified: (info.st_mtime, info.st_mtime_nsec),
        })
    }
    fn file(file: &File) -> io::Result<Self> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the held descriptor and writable stat are live.
        if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Self::validate(unsafe { stat.assume_init() }, libc::S_IFREG)
    }
    fn named(dir: &File, leaf: &CStr, kind: libc::mode_t) -> io::Result<Self> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: held directory, NUL-terminated leaf, writable stat.
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                leaf.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Self::validate(unsafe { stat.assume_init() }, kind)
    }
    fn require_device(self, dir: &File) -> io::Result<()> {
        if u64::try_from(self.device).map_err(io::Error::other)? != dir.metadata()?.dev() {
            return Err(hold());
        }
        Ok(())
    }
}

struct HeldRecord {
    file: File,
    stamp: Stamp,
    bytes: Vec<u8>,
}
fn read_record(file: &File, stamp: Stamp) -> io::Result<Vec<u8>> {
    let count = usize::try_from(stamp.size).map_err(io::Error::other)?;
    if count == 0 || count > MAX_RECORD || Stamp::file(file)? != stamp {
        return Err(hold());
    }
    let mut bytes = vec![0; count];
    file.read_exact_at(&mut bytes, 0)?;
    if Stamp::file(file)? != stamp {
        return Err(hold());
    }
    Ok(bytes)
}
impl HeldRecord {
    fn open(dir: &File, leaf: &CStr) -> io::Result<Self> {
        let file = open_at(dir, leaf, libc::O_RDONLY, 0)?;
        let stamp = Stamp::file(&file)?;
        stamp.require_device(dir)?;
        let bytes = read_record(&file, stamp)?;
        let held = Self { file, stamp, bytes };
        held.verify(dir, leaf)?;
        Ok(held)
    }
    fn verify(&self, dir: &File, leaf: &CStr) -> io::Result<()> {
        let named = open_at(dir, leaf, libc::O_RDONLY, 0)?;
        if Stamp::named(dir, leaf, libc::S_IFREG)? != self.stamp
            || read_record(&named, self.stamp)? != self.bytes
            || read_record(&self.file, self.stamp)? != self.bytes
            || Stamp::named(dir, leaf, libc::S_IFREG)? != self.stamp
        {
            return Err(hold());
        }
        Ok(())
    }
}

fn validate_target(target: Target<'_>, instance: &Instance) -> io::Result<()> {
    if instance.owner_run_id.as_deref() != Some(target.owner)
        || instance.generation.as_deref() != Some(target.generation)
        || instance.attempt_id.as_deref() != Some(target.attempt)
        || !instance
            .spawn_claim_id
            .as_deref()
            .is_some_and(crate::is_valid_attempt_id)
        || !instance
            .disk_id
            .as_deref()
            .is_some_and(crate::is_valid_attempt_id)
        || instance.proc_start.is_none_or(|birth| birth == 0)
        || instance.pid <= 1
        || instance.pid > i32::MAX as u32
        || instance.pid == std::process::id()
        || instance
            .transport
            .is_some_and(|transport| transport != Transport::Unix)
    {
        return Err(hold());
    }
    // The current Swift InstanceRecord omits the transport field. Its
    // modern claim/disk binding and exact managed rpc.sock are mandatory.
    Ok(())
}
fn validate_operands(target: Target<'_>, paths: &ResolvedPaths) -> io::Result<()> {
    crate::validate_name(target.name).map_err(io::Error::other)?;
    crate::validate_name(target.owner).map_err(io::Error::other)?;
    if !crate::is_valid_generation(target.generation)
        || !crate::is_valid_attempt_id(target.attempt)
        || !paths.state_dir.is_absolute()
    {
        return Err(hold());
    }
    Ok(())
}
fn validate_disk(bytes: &[u8], instance: &Instance) -> io::Result<()> {
    #[derive(serde::Deserialize)]
    struct Disk {
        disk_id: String,
    }
    let disk: Disk = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    if instance.disk_id.as_deref() != Some(disk.disk_id.as_str()) {
        return Err(hold());
    }
    Ok(())
}
fn socket_path(
    instance: &Instance,
    dir: &File,
    expected_dir: &Path,
    stamp: Stamp,
) -> io::Result<PathBuf> {
    let canonical = expected_dir.canonicalize()?;
    if !instance.socket_path.is_absolute()
        || instance.socket_path.file_name() != Some(std::ffi::OsStr::new(SOCKET))
        || instance
            .socket_path
            .parent()
            .ok_or_else(hold)?
            .canonicalize()?
            != canonical
    {
        return Err(hold());
    }
    let metadata = canonical.metadata()?;
    let held = dir.metadata()?;
    if (metadata.dev(), metadata.ino()) != (held.dev(), held.ino()) {
        return Err(hold());
    }
    let path = expected_dir.join(SOCKET);
    let observed = path.symlink_metadata()?;
    if !observed.file_type().is_socket()
        || observed.ino() != stamp.inode
        || observed.dev() != u64::try_from(stamp.device).map_err(io::Error::other)?
        || observed.uid() != stamp.owner
    {
        return Err(hold());
    }
    Ok(path)
}

struct HeldSlot<'a> {
    target: Target<'a>,
    paths: &'a ResolvedPaths,
    guard: ExistingExclusiveLifecycleGuard,
    directory: File,
    directory_id: DirectoryIdentity,
    marker: HeldRecord,
    disk: HeldRecord,
    instance: Instance,
    socket: Stamp,
    path: PathBuf,
}
impl<'a> HeldSlot<'a> {
    fn open(target: Target<'a>, paths: &'a ResolvedPaths) -> io::Result<Self> {
        validate_operands(target, paths)?;
        let guard = ExistingExclusiveLifecycleGuard::acquire(&paths.state_dir, target.name)?;
        let directory = guard.open_guest_slot(&paths.state_dir, target.name)?;
        let directory_id = owned_lock_directory(&directory)?;
        let marker = HeldRecord::open(&directory, c"instance.json")?;
        let instance = serde_json::from_slice(&marker.bytes).map_err(io::Error::other)?;
        validate_target(target, &instance)?;
        let disk = HeldRecord::open(&directory, c"disk.json")?;
        validate_disk(&disk.bytes, &instance)?;
        let socket = Stamp::named(&directory, c"rpc.sock", libc::S_IFSOCK)?;
        socket.require_device(&directory)?;
        let path = socket_path(
            &instance,
            &directory,
            &paths.state_dir.join(target.name),
            socket,
        )?;
        let slot = Self {
            target,
            paths,
            guard,
            directory,
            directory_id,
            marker,
            disk,
            instance,
            socket,
            path,
        };
        slot.verify()?;
        Ok(slot)
    }
    fn verify(&self) -> io::Result<()> {
        let named = self
            .guard
            .open_guest_slot(&self.paths.state_dir, self.target.name)?;
        if owned_lock_directory(&named)? != self.directory_id
            || owned_lock_directory(&self.directory)? != self.directory_id
        {
            return Err(hold());
        }
        self.marker.verify(&self.directory, c"instance.json")?;
        self.disk.verify(&self.directory, c"disk.json")?;
        if Stamp::named(&self.directory, c"rpc.sock", libc::S_IFSOCK)? != self.socket
            || socket_path(
                &self.instance,
                &self.directory,
                &self.paths.state_dir.join(self.target.name),
                self.socket,
            )? != self.path
        {
            return Err(hold());
        }
        let final_slot = self
            .guard
            .open_guest_slot(&self.paths.state_dir, self.target.name)?;
        if owned_lock_directory(&final_slot)? != self.directory_id {
            return Err(hold());
        }
        Ok(())
    }
    fn page(&self, cursor: u64, deadline: Instant) -> Result<LogPage, LogError> {
        let transport = |_| LogError::Transport;
        let birth = self.instance.proc_start.ok_or(LogError::Transport)?;
        self.verify().map_err(transport)?;
        crate::vz_peer_identity::verify_helper(self.instance.pid, birth).map_err(transport)?;
        let dialer = UnixSocketDialer::new(self.path.clone()).map_err(|_| LogError::Transport)?;
        let mut stream = dialer.dial(deadline).map_err(transport)?;
        self.verify().map_err(transport)?;
        let page = crate::vz_peer_identity::read_logs_exact(
            &mut stream,
            self.instance.pid,
            birth,
            cursor,
            deadline,
        );
        self.verify().map_err(transport)?;
        crate::vz_peer_identity::verify_helper(self.instance.pid, birth).map_err(transport)?;
        if Instant::now() >= deadline {
            return Err(LogError::Transport);
        }
        page
    }
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only VZ entry; public visibility violates unreachable_pub"
)]
pub(super) fn logs(target: Target<'_>, query: Query, paths: &ResolvedPaths) -> u8 {
    let deadline = Instant::now() + Duration::from_secs(2);
    let Ok(slot) = HeldSlot::open(target, paths) else {
        return crate::guest_journal::report(target, Err(LogError::Transport), query);
    };
    let page = slot.page(query.cursor, deadline);
    // Keep the existing lifecycle authority until the final bounded reply
    // has been emitted, not merely until the guest's bytes were received.
    let code = crate::guest_journal::report(target, page, query);
    drop(slot);
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    const OWNER: &str = "paaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ATTEMPT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const DISK: &str = "cccccccccccccccccccccccccccccccc";
    const CLAIM: &str = "dddddddddddddddddddddddddddddddd";
    const NAME: &str = "builder";
    fn target() -> Target<'static> {
        Target {
            name: NAME,
            owner: OWNER,
            generation: GENERATION,
            attempt: ATTEMPT,
        }
    }
    fn put(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)
    }
    struct Fixture {
        paths: ResolvedPaths,
        listener: UnixListener,
    }
    impl Fixture {
        fn new() -> io::Result<Self> {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = PathBuf::from("/private/tmp").join(format!(
                "vzlg-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            DirBuilder::new().mode(0o700).create(&root)?;
            for name in ["locks", "reservations", NAME] {
                DirBuilder::new().mode(0o700).create(root.join(name))?;
            }
            put(&root.join("locks").join(format!("{NAME}.lifecycle")), b"")?;
            let directory = root.join(NAME);
            let socket = directory.join(SOCKET);
            let listener = UnixListener::bind(&socket)?;
            // Match the current Swift record: modern claim and disk but no transport field.
            let marker = json!({"pid":4242,"socket_path":socket,"image":"overlay.img","created_unix":1,"generation":GENERATION,"owner_run_id":OWNER,"attempt_id":ATTEMPT,"disk_id":DISK,"spawn_claim_id":CLAIM,"proc_start":1});
            put(
                &directory.join("instance.json"),
                marker.to_string().as_bytes(),
            )?;
            put(
                &directory.join("disk.json"),
                json!({"disk_id":DISK,"image_digest":"sha256:fixture"})
                    .to_string()
                    .as_bytes(),
            )?;
            Ok(Self {
                paths: ResolvedPaths {
                    config_path: root.join("config.toml"),
                    config: crate::Config::default(),
                    state_dir: root,
                },
                listener,
            })
        }
        fn record(&self) -> PathBuf {
            self.paths.state_dir.join(NAME).join("instance.json")
        }
        fn lock(&self) -> PathBuf {
            self.paths
                .state_dir
                .join("locks")
                .join(format!("{NAME}.lifecycle"))
        }
        fn no_connection(&self) -> io::Result<()> {
            self.listener.set_nonblocking(true)?;
            assert!(
                self.listener
                    .accept()
                    .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
            );
            Ok(())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.paths.state_dir);
        }
    }

    #[test]
    fn mac_journal_modern_swift_record_binds_exact_owner_generation_attempt() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let slot = HeldSlot::open(target(), &fixture.paths)?;
        assert_eq!(slot.path, fixture.paths.state_dir.join(NAME).join(SOCKET));
        slot.verify()?;
        drop(slot);
        for rejected in [
            Target {
                owner: "other",
                ..target()
            },
            Target {
                generation: "eeee",
                ..target()
            },
            Target {
                attempt: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ..target()
            },
        ] {
            assert!(HeldSlot::open(rejected, &fixture.paths).is_err());
        }
        fixture.no_connection()
    }
    #[test]
    fn mac_journal_refuses_legacy_or_external_transport_before_dial() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let mut record: Instance =
            serde_json::from_slice(&fs::read(fixture.record())?).map_err(io::Error::other)?;
        record.spawn_claim_id = None;
        assert!(validate_target(target(), &record).is_err());
        record.spawn_claim_id = Some(CLAIM.into());
        record.transport = Some(Transport::Vsock);
        assert!(validate_target(target(), &record).is_err());
        record.transport = None;
        record.socket_path = fixture.paths.state_dir.join(SOCKET);
        fs::remove_file(fixture.record())?;
        put(
            &fixture.record(),
            &serde_json::to_vec(&record).map_err(io::Error::other)?,
        )?;
        assert!(HeldSlot::open(target(), &fixture.paths).is_err());
        fixture.no_connection()
    }
    #[test]
    fn mac_journal_same_byte_marker_or_socket_replacement_invalidates_held_slot() -> io::Result<()>
    {
        let fixture = Fixture::new()?;
        let slot = HeldSlot::open(target(), &fixture.paths)?;
        let raw = fs::read(fixture.record())?;
        let old = fixture.record().with_extension("old");
        fs::rename(fixture.record(), &old)?;
        put(&fixture.record(), &raw)?;
        assert!(slot.verify().is_err());
        drop(slot);
        let slot = HeldSlot::open(target(), &fixture.paths)?;
        let old_socket = slot.path.with_extension("old");
        fs::rename(&slot.path, old_socket)?;
        let _replacement = UnixListener::bind(&slot.path)?;
        assert!(slot.verify().is_err());
        fixture.no_connection()
    }
    #[test]
    fn mac_journal_missing_lock_pending_reservation_or_purge_refuses_without_writes()
    -> io::Result<()> {
        let fixture = Fixture::new()?;
        let pending = fixture
            .paths
            .state_dir
            .join("reservations")
            .join(format!("{NAME}.json"));
        put(&pending, b"claim")?;
        assert!(HeldSlot::open(target(), &fixture.paths).is_err());
        assert_eq!(fs::read(&pending)?, b"claim");
        fs::remove_file(pending)?;
        let pending = fixture
            .paths
            .state_dir
            .join("locks")
            .join(format!("{NAME}.purge-pending"));
        put(&pending, b"purge")?;
        assert!(HeldSlot::open(target(), &fixture.paths).is_err());
        assert_eq!(fs::read(&pending)?, b"purge");
        fs::remove_file(pending)?;
        fs::remove_file(fixture.lock())?;
        assert!(HeldSlot::open(target(), &fixture.paths).is_err());
        assert!(!fixture.lock().exists());
        fixture.no_connection()
    }
}
