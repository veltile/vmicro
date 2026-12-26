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

/// Same-stream root broker parent observation; not executable enrollment or
/// dispatch authority. The worker independently retains this PIDFD.
#[derive(Debug)]
pub(crate) struct WorkerParentProof {
    peer: OwnedFd,
    lifetime: super::ProviderLifetime,
    gid: u32,
}

impl WorkerParentProof {
    pub(crate) fn observe(stream: &UnixStream) -> io::Result<Self> {
        if !stream.local_addr()?.is_unnamed() || !stream.peer_addr()?.is_unnamed() {
            return Err(io::Error::other(
                "worker requires a broker-owned unnamed socketpair",
            ));
        }
        let cred = super::proc_identity::peer_credentials(stream)?;
        // SAFETY: process identity reads only; no signal or privilege change.
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || cred.uid != 0
            || i64::from(cred.pid) != i64::from(unsafe { libc::getppid() })
        {
            return Err(io::Error::other(
                "worker requires its exact direct root broker parent",
            ));
        }
        let peer = peer_pidfd(stream)?;
        require_running(&peer)?;
        let inode = File::from(peer.try_clone()?).metadata()?;
        let lifetime = super::ProviderLifetime {
            pid: cred.pid,
            birth: current_birth(cred.pid)
                .ok_or_else(|| io::Error::other("broker birth missing"))?,
            pidfs_device: inode.dev(),
            pidfs_inode: inode.ino(),
        };
        let proof = Self {
            peer,
            lifetime,
            gid: cred.gid,
        };
        proof.verify(stream)?;
        Ok(proof)
    }

    pub(crate) const fn original_lifetime(&self) -> super::ProviderLifetime {
        self.lifetime
    }

    /// The worker may observe its own live PIDFD only; never reconstruct
    /// authority from a stored or caller-controlled PID.
    pub(crate) fn self_lifetime() -> io::Result<(super::ProviderLifetime, OwnedFd)> {
        let pid = std::process::id();
        // SAFETY: process PID is the current worker itself.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(raw).map_err(io::Error::other)?) };
        require_pidfs(&fd)?;
        require_running(&fd)?;
        let meta = File::from(fd.try_clone()?).metadata()?;
        let birth = current_birth(pid).ok_or_else(|| io::Error::other("worker birth missing"))?;
        require_running(&fd)?;
        Ok((
            super::ProviderLifetime {
                pid,
                birth,
                pidfs_device: meta.dev(),
                pidfs_inode: meta.ino(),
            },
            fd,
        ))
    }

    pub(crate) fn verify_self_lifetime(
        fd: &OwnedFd,
        expected: super::ProviderLifetime,
    ) -> io::Result<()> {
        require_pidfs(fd)?;
        require_running(fd)?;
        let meta = File::from(fd.try_clone()?).metadata()?;
        if expected.pid != std::process::id()
            || current_birth(expected.pid) != Some(expected.birth)
            || meta.dev() != expected.pidfs_device
            || meta.ino() != expected.pidfs_inode
        {
            return Err(io::Error::other("worker self PIDFD changed"));
        }
        require_running(fd)
    }

    pub(crate) fn verify(&self, stream: &UnixStream) -> io::Result<()> {
        let cred = super::proc_identity::peer_credentials(stream)?;
        // SAFETY: observe the actual current parent and local credentials.
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || cred.uid != 0
            || cred.gid != self.gid
            || i64::from(self.lifetime.pid) != i64::from(unsafe { libc::getppid() })
        {
            return Err(io::Error::other("worker broker parent changed"));
        }
        require_running(&self.peer)?;
        verify_guest_peer(stream, self.lifetime)?;
        require_running(&self.peer)
    }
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
    fn retained_guest_stream_rechecks_exact_provider_after_bytes() -> io::Result<()> {
        use std::io::{Read as _, Write as _};
        let (socket, mut peer) = UnixStream::pair()?;
        let credentials = super::super::proc_identity::peer_credentials(&socket)?;
        let peer_inode = File::from(peer_pidfd(&socket)?).metadata()?;
        let expected = super::super::ProviderLifetime {
            pid: credentials.pid,
            birth: current_birth(credentials.pid)
                .ok_or_else(|| io::Error::other("peer birth missing"))?,
            pidfs_device: peer_inode.dev(),
            pidfs_inode: peer_inode.ino(),
        };
        let mut stream = super::super::VsockStream { socket };
        stream.verify_owned_peer(expected)?;
        peer.write_all(b"reply")?;
        let mut reply = [0; 5];
        stream.read_exact(&mut reply)?;
        assert_eq!(&reply, b"reply");
        stream.verify_owned_peer(expected)?;
        for wrong in [
            super::super::ProviderLifetime {
                birth: expected.birth.wrapping_add(1),
                ..expected
            },
            super::super::ProviderLifetime {
                pidfs_inode: expected.pidfs_inode.wrapping_add(1),
                ..expected
            },
        ] {
            assert!(stream.verify_owned_peer(wrong).is_err());
        }
        Ok(())
    }

    #[test]
    fn worker_parent_rejects_same_process_socketpair() -> io::Result<()> {
        use crate::firecracker::WorkerParentProof as ReexportedWorkerParentProof;
        let (receiver, _sender) = UnixStream::pair()?;
        assert!(ReexportedWorkerParentProof::observe(&receiver).is_err());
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
