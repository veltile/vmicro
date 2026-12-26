//! Kernel identity for the very stream that receives a provider request.

use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use super::ApiRequest;
use super::ApiResponse;
use super::DirectoryId;
use super::VmmIdentity;

// asm-generic UAPI on the supported Linux aarch64 and x86_64 profiles.
// See Linux include/uapi/asm-generic/socket.h and include/uapi/linux/magic.h.
const SO_PEERPIDFD: libc::c_int = 77;

#[derive(Debug)]
pub(super) struct HeldProvider {
    stream: UnixStream,
    peer: OwnedFd,
    jail: File,
    identity: VmmIdentity,
}

/// Positive process exit obtained by polling the still-held provider
/// descriptor after its own committed stop request.
#[derive(Debug)]
pub(crate) struct ObservedProviderExit {
    witness: super::ProviderLifetime,
    peer: OwnedFd,
}

impl ObservedProviderExit {
    pub(crate) fn witness(&self) -> io::Result<super::ProviderLifetime> {
        wait_for_exit(
            &self.peer,
            std::time::Instant::now() + std::time::Duration::from_millis(100),
        )?;
        Ok(self.witness)
    }
}

impl HeldProvider {
    pub(super) fn open(socket: &Path, jail: &Path, uid: u32, gid: u32) -> Result<Self, String> {
        let jail = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(jail)
            .map_err(|error| unconfirmed(&error))?;
        let stream = UnixStream::connect(socket).map_err(|error| unconfirmed(&error))?;
        let credentials =
            super::proc_identity::peer_credentials(&stream).map_err(|error| unconfirmed(&error))?;
        let peer = peer_pidfd(&stream).map_err(|error| unconfirmed(&error))?;
        let identity = bind_live_process(&peer, &jail, credentials, uid, gid)?;
        Ok(Self {
            stream,
            peer,
            jail,
            identity,
        })
    }

    pub(super) fn identity(&self) -> Result<VmmIdentity, String> {
        require_running(&self.peer).map_err(|error| unconfirmed(&error))?;
        let metadata = self.jail.metadata().map_err(|error| unconfirmed(&error))?;
        let jail = DirectoryId {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        if super::proc_root_id(self.identity.pid).ok() != Some(jail)
            || current_birth(self.identity.pid) != Some(self.identity.proc_start)
        {
            return Err("held provider birth or jail identity changed".into());
        }
        require_running(&self.peer).map_err(|error| unconfirmed(&error))?;
        Ok(self.identity)
    }

    pub(super) fn witness(&self) -> Result<super::ProviderLifetime, String> {
        let identity = self.identity()?;
        let file = File::from(self.peer.try_clone().map_err(|error| unconfirmed(&error))?);
        let meta = file.metadata().map_err(|error| unconfirmed(&error))?;
        if meta.ino() == 0 {
            return Err("provider pidfs inode is unavailable".into());
        }
        self.identity()?;
        Ok(super::ProviderLifetime {
            pid: identity.pid,
            birth: identity.proc_start,
            pidfs_device: meta.dev(),
            pidfs_inode: meta.ino(),
        })
    }

    /// Verify the jailed executable is the actual executable inode of
    /// the same still-held provider, with the reviewed pinned source bytes.
    /// The private jail and trusted-account scope keep the named copy
    /// stable; neither a version string nor a PID alone authorizes effect.
    pub(super) fn verify_executable(
        &self,
        named: &Path,
        expected: &str,
        digest: &dyn Fn(&Path) -> Result<String, String>,
    ) -> Result<(), String> {
        let identity = self.identity()?;
        let process_exe = format!("/proc/{}/exe", identity.pid);
        let executable = File::open(&process_exe).map_err(|e| unconfirmed(&e))?;
        let actual = executable.metadata().map_err(|e| unconfirmed(&e))?;
        let before = std::fs::symlink_metadata(named).map_err(|e| unconfirmed(&e))?;
        if !same_executable_copy(&actual, &before) || digest(named)? != expected {
            return Err("held provider executable does not match pinned jailed bytes".into());
        }
        let after = std::fs::symlink_metadata(named).map_err(|e| unconfirmed(&e))?;
        let live = std::fs::metadata(process_exe).map_err(|e| unconfirmed(&e))?;
        if !same_executable_copy(&actual, &after) || !same_executable_copy(&actual, &live) {
            return Err("held provider executable changed during observation".into());
        }
        self.identity()?;
        Ok(())
    }

    /// The caller already bound the live pidfd before sending the guest
    /// request. The guest may exit before its ACK reaches the host.
    pub(super) fn observe_guest_poweroff(
        self,
        expected: super::ProviderLifetime,
        deadline: std::time::Instant,
    ) -> Result<ObservedProviderExit, String> {
        let file = File::from(self.peer.try_clone().map_err(|error| unconfirmed(&error))?);
        let meta = file.metadata().map_err(|error| unconfirmed(&error))?;
        if expected.pid != self.identity.pid
            || expected.birth != self.identity.proc_start
            || expected.pidfs_inode != meta.ino()
            || expected.pidfs_device != meta.dev()
        {
            return Err("HOLD: provider lifetime no longer matches".into());
        }
        wait_for_exit(&self.peer, deadline).map_err(|error| unconfirmed(&error))?;
        Ok(ObservedProviderExit {
            witness: expected,
            peer: self.peer,
        })
    }

    pub(super) fn request(
        &mut self,
        path: &str,
        request: &ApiRequest<'_>,
    ) -> Result<ApiResponse, String> {
        self.identity()?;
        let response = super::api_call(&mut self.stream, path, request)?;
        self.identity()?;
        Ok(response)
    }
}

fn same_executable_copy(first: &std::fs::Metadata, second: &std::fs::Metadata) -> bool {
    first.is_file()
        && second.is_file()
        && (
            first.dev(),
            first.ino(),
            first.len(),
            first.ctime(),
            first.ctime_nsec(),
            first.mtime(),
            first.mtime_nsec(),
        ) == (
            second.dev(),
            second.ino(),
            second.len(),
            second.ctime(),
            second.ctime_nsec(),
            second.mtime(),
            second.mtime_nsec(),
        )
}

fn bind_live_process(
    peer: &OwnedFd,
    jail: &File,
    credentials: super::PeerCred,
    uid: u32,
    gid: u32,
) -> Result<VmmIdentity, String> {
    require_running(peer).map_err(|error| unconfirmed(&error))?;
    let metadata = jail.metadata().map_err(|error| unconfirmed(&error))?;
    let jail_id = DirectoryId {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    let root = super::classify_root(super::proc_root_id(credentials.pid), jail_id);
    let birth = current_birth(credentials.pid);
    let identity =
        super::identity_verdict(Ok(credentials), birth, root, uid, gid).map_err(str::to_string)?;
    // While the exact process survives, /proc cannot refer to a recycled
    // process with that numeric pid. Races during the checks are refusals.
    require_running(peer).map_err(|error| unconfirmed(&error))?;
    Ok(identity)
}

fn current_birth(pid: u32) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|record| super::start_ticks_from_stat(&record))
        .filter(|&value| value != 0)
}

fn unconfirmed(error: &io::Error) -> String {
    format!("firecracker-vmm-identity-unknown: {error}")
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported PIDFD ABI",
        ));
    }
    let mut descriptor: libc::c_int = -1;
    let length = libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(io::Error::other)?;
    let mut actual_length = length;
    // SAFETY: the socket is still open and both output buffers are valid;
    // the kernel initializes a new process descriptor on success.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut descriptor).cast(),
            &raw mut actual_length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if descriptor < 0 {
        return Err(io::Error::other("SO_PEERPIDFD returned no descriptor"));
    }
    // SAFETY: successful SO_PEERPIDFD returned a new owned descriptor.
    let peer = unsafe { OwnedFd::from_raw_fd(descriptor) };
    if actual_length != length {
        return Err(io::Error::other("SO_PEERPIDFD output size mismatch"));
    }
    require_pidfs(&peer)?;
    Ok(peer)
}

/// No pathname or provider side effect: prove this kernel can identify
/// the process at the other end of a real Unix stream using PIDFS.
pub(super) fn probe_kernel_peer_identity() -> io::Result<()> {
    let (stream, _other) = UnixStream::pair()?;
    let cred = super::proc_identity::peer_credentials(&stream)?;
    if cred.pid != std::process::id() {
        return Err(io::Error::other("socketpair peer identity differs"));
    }
    let peer = peer_pidfd(&stream)?;
    // SAFETY: query the current process, which cannot disappear or recycle
    // its PID while it executes this call. An fd is transferred on success.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0_u32) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw = i32::try_from(raw).map_err(io::Error::other)?;
    // SAFETY: successful pidfd_open returned an owned descriptor.
    let own = unsafe { OwnedFd::from_raw_fd(raw) };
    require_pidfs(&own)?;
    require_running(&own)?;
    require_running(&peer)?;
    let expected = File::from(own).metadata()?;
    let observed = File::from(peer).metadata()?;
    if observed.ino() == 0 || (expected.dev(), expected.ino()) != (observed.dev(), observed.ino()) {
        return Err(io::Error::other(
            "SO_PEERPIDFD did not bind the same PIDFS identity",
        ));
    }
    Ok(())
}

pub(super) fn require_pidfs(peer: &OwnedFd) -> io::Result<()> {
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: info points to a writable statfs buffer; peer is held.
    if unsafe { libc::fstatfs(peer.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs fully initialized the structure.
    // libc exposes a signed or unsigned f_type depending on the Linux ABI.
    if unsafe { info.assume_init() }.f_type != 0x5049_4446 {
        return Err(io::Error::other("provider identity is not backed by pidfs"));
    }
    Ok(())
}

pub(super) fn verify_guest_peer(
    stream: &UnixStream,
    expected: super::ProviderLifetime,
) -> io::Result<()> {
    let credentials = super::proc_identity::peer_credentials(stream)?;
    let descriptor = peer_pidfd(stream)?;
    require_running(&descriptor)?;
    let file = File::from(descriptor.try_clone()?);
    let inode = file.metadata()?;
    if credentials.pid != expected.pid
        || inode.dev() != expected.pidfs_device
        || inode.ino() != expected.pidfs_inode
        || current_birth(credentials.pid) != Some(expected.birth)
    {
        return Err(io::Error::other(
            "guest endpoint process does not match held provider",
        ));
    }
    require_running(&descriptor)
}

pub(super) fn wait_for_exit(peer: &OwnedFd, deadline: std::time::Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "provider Stop unconfirmed",
            ));
        }
        let milliseconds =
            i32::try_from(remaining.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
        let mut event = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: event is one initialized pollfd and its descriptor is held.
        match unsafe { libc::poll(&raw mut event, 1, milliseconds) } {
            0 => {}
            1 if event.revents & libc::POLLIN != 0
                && event.revents & (libc::POLLERR | libc::POLLNVAL) == 0
                && std::time::Instant::now() < deadline =>
            {
                return Ok(());
            }
            n if n < 0 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            _ => return Err(io::Error::other("pidfd did not prove provider exit")),
        }
    }
}

fn require_running(peer: &OwnedFd) -> io::Result<()> {
    let mut event = libc::pollfd {
        fd: peer.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: event is one initialized pollfd and its descriptor is held.
    match unsafe { libc::poll(&raw mut event, 1, 0) } {
        0 => Ok(()),
        n if n < 0 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("provider is no longer proven live")),
    }
}

/// Independently retained direct child and executable pin, for the dormant
/// private host transaction. A caller-supplied numeric PID or an inherited
/// socketpair does not construct this proof. A separate coordinator still
/// must authenticate itself to the engine and hold real admission authority.
#[allow(dead_code, reason = "Private same-account coordinator not admitted")]
pub(crate) struct PinnedHostChild<'a> {
    child: &'a std::process::Child,
    descriptor: OwnedFd,
    executable: &'a File,
    digest: &'a str,
    hash_executable: fn(&File) -> io::Result<String>,
    birth: u64,
}

#[cfg(test)]
#[allow(dead_code, reason = "Private same-account coordinator not admitted")]
impl<'a> PinnedHostChild<'a> {
    // Fixture-only until the real launcher owns the direct Child from spawn
    // through all observations. A previously waited Child must never be
    // accepted by a production authority constructor.
    #[cfg(test)]
    pub(crate) fn capture(
        child: &'a std::process::Child,
        executable: &'a File,
        digest: &'a str,
        hash_executable: fn(&File) -> io::Result<String>,
    ) -> io::Result<Self> {
        // A held, unreaped direct Child keeps its PID from recycling, even
        // when it exits before observation. Dead child is refused below.
        // SAFETY: syscall transfers an owned pidfd on success.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0_u32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pidfd_open produced a new fd.
        let descriptor =
            unsafe { OwnedFd::from_raw_fd(i32::try_from(raw).map_err(io::Error::other)?) };
        require_pidfs(&descriptor)?;
        require_running(&descriptor)?;
        let birth = current_birth(child.id())
            .ok_or_else(|| io::Error::other("private host child birth unavailable"))?;
        let pinned = Self {
            child,
            descriptor,
            executable,
            digest,
            hash_executable,
            birth,
        };
        pinned.verify_live()?;
        Ok(pinned)
    }
}
#[allow(dead_code, reason = "Private same-account coordinator not admitted")]
impl PinnedHostChild<'_> {
    fn verify_live(&self) -> io::Result<()> {
        require_running(&self.descriptor)?;
        let exe = File::open(format!("/proc/{}/exe", self.child.id()))?;
        if current_birth(self.child.id()) != Some(self.birth)
            || !same_executable_copy(&exe.metadata()?, &self.executable.metadata()?)
            || (self.hash_executable)(self.executable)? != self.digest
            || !same_executable_copy(
                &File::open(format!("/proc/{}/exe", self.child.id()))?.metadata()?,
                &self.executable.metadata()?,
            )
        {
            return Err(io::Error::other(
                "private host child executable or birth differs",
            ));
        }
        require_running(&self.descriptor)
    }

    pub(crate) fn verify_stream(&self, stream: &UnixStream) -> io::Result<()> {
        let cred = super::proc_identity::peer_credentials(stream)?;
        let observed = peer_pidfd(stream)?;
        require_running(&observed)?;
        let given = File::from(observed.try_clone()?).metadata()?;
        let own = File::from(self.descriptor.try_clone()?).metadata()?;
        // SAFETY: geteuid reads current identity and takes no arguments.
        if cred.uid != unsafe { libc::geteuid() }
            || cred.pid != self.child.id()
            || (given.dev(), given.ino()) != (own.dev(), own.ino())
            || given.ino() == 0
        {
            return Err(io::Error::other(
                "private host socket peer is not the held exact child",
            ));
        }
        self.verify_live()?;
        require_running(&observed)
    }
}

/// Test-only parent-side counterpart for the actual pathname listener
/// fixture. The directly spawning parent intentionally passes its own
/// freshly opened PIDFS descriptor; never trusts a PID from argv.
#[cfg(test)]
#[allow(dead_code, reason = "Actual listener fixture is binary-test only")]
pub(crate) fn verify_fixture_parent(
    stream: &UnixStream,
    inherited: &OwnedFd,
    executable: &File,
    digest: &str,
    hash_executable: fn(&File) -> io::Result<String>,
) -> io::Result<()> {
    require_pidfs(inherited)?;
    require_running(inherited)?;
    let observed = peer_pidfd(stream)?;
    require_running(&observed)?;
    let given = File::from(observed.try_clone()?).metadata()?;
    let own = File::from(inherited.try_clone()?).metadata()?;
    let cred = super::proc_identity::peer_credentials(stream)?;
    // SAFETY: geteuid/getppid read kernel process metadata, no arguments.
    let (uid, parent) = unsafe { (libc::geteuid(), libc::getppid()) };
    if cred.uid != uid
        || cred.pid != u32::try_from(parent).map_err(io::Error::other)?
        || (given.dev(), given.ino()) != (own.dev(), own.ino())
        || given.ino() == 0
    {
        return Err(io::Error::other(
            "private fixture peer is not the inherited actual parent",
        ));
    }
    let birth =
        current_birth(cred.pid).ok_or_else(|| io::Error::other("parent birth unavailable"))?;
    let actual = File::open(format!("/proc/{}/exe", cred.pid))?;
    if !same_executable_copy(&actual.metadata()?, &executable.metadata()?)
        || hash_executable(executable)? != digest
        || current_birth(cred.pid) != Some(birth)
        || !same_executable_copy(
            &File::open(format!("/proc/{}/exe", cred.pid))?.metadata()?,
            &executable.metadata()?,
        )
    {
        return Err(io::Error::other(
            "private fixture parent executable/birth mismatch",
        ));
    }
    require_running(inherited)?;
    require_running(&observed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_binds_peer_pidfd_to_its_stream_without_sending_signals() -> io::Result<()> {
        let (client, _server) = UnixStream::pair()?;
        let peer = peer_pidfd(&client)?;
        require_running(&peer)?;
        let credentials = super::super::proc_identity::peer_credentials(&client)?;
        assert_eq!(credentials.pid, std::process::id());
        let jail = File::open("/proc/self/root")?;
        let identity =
            bind_live_process(&peer, &jail, credentials, credentials.uid, credentials.gid)
                .map_err(io::Error::other)?;
        assert_eq!(identity.pid, credentials.pid);
        assert_ne!(identity.proc_start, 0);
        assert!(
            bind_live_process(
                &peer,
                &jail,
                credentials,
                credentials.uid.wrapping_add(1),
                credentials.gid
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn live_pidfd_does_not_confirm_terminal_exit() -> io::Result<()> {
        let (stream, _peer) = UnixStream::pair()?;
        let descriptor = peer_pidfd(&stream)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(5);
        assert_eq!(
            wait_for_exit(&descriptor, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    fn a_regular_file_is_not_provider_identity() -> io::Result<()> {
        let file: OwnedFd = File::open("/proc/self/stat")?.into();
        assert!(require_pidfs(&file).is_err());
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn executable_copy_identity_never_accepts_equal_bytes_in_another_inode() -> io::Result<()> {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let root = std::env::temp_dir().join(format!("fc-provider-executable-{}", std::process::id()));
    std::fs::create_dir(&root)?;
    let _cleanup = Cleanup(root.clone());
    let first = root.join("first");
    let second = root.join("second");
    std::fs::write(&first, b"same bytes")?;
    std::fs::write(&second, b"same bytes")?;
    let held = File::open(&first)?.metadata()?;
    assert!(same_executable_copy(&held, &std::fs::metadata(&first)?));
    assert!(!same_executable_copy(&held, &std::fs::metadata(second)?));
    Ok(())
}
