//! Linux P2 protected root endpoint. Administrator/root is the trust
//! boundary: no cross-UID `/proc/<broker>/exe` measurement is claimed here.
//! No provider admission is obtainable from this transport.
#![allow(dead_code, reason = "Private non-authorizing P2 client not wired")]
use serde::Deserialize;
use std::{
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read as _, Write as _},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd as _, OwnedFd},
        unix::{fs::MetadataExt as _, net::UnixStream},
    },
    time::{Duration, Instant},
};
const SOCKET: &str = "/run/veltile/host-effect-v2.sock";
const FRAME_MAX: usize = 64 * 1024;
const SO_PEERPIDFD: libc::c_int = 77;
const PIDFS_MAGIC: i128 = 0x5049_4446;

fn hold() -> io::Error {
    io::Error::other("HOLD: P2 root endpoint authority unconfirmed")
}
#[derive(Debug, Eq, PartialEq)]
struct Pin {
    dev: u64,
    inode: u64,
    mount: u64,
    birth: (i64, u32),
}
fn pin(file: &File) -> io::Result<Pin> {
    const MASK: u32 = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_BTIME;
    let mut result = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held descriptor, initialized pointer to writable output.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            MASK,
            result.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: syscall succeeded.
    let result = unsafe { result.assume_init() };
    if result.stx_mask & MASK != MASK
        || result.stx_ino == 0
        || result.stx_mnt_id == 0
        || result.stx_btime.tv_sec <= 0
        || result.stx_btime.tv_nsec >= 1_000_000_000
    {
        return Err(hold());
    }
    Ok(Pin {
        dev: libc::makedev(result.stx_dev_major, result.stx_dev_minor),
        inode: result.stx_ino,
        mount: result.stx_mnt_id,
        birth: (result.stx_btime.tv_sec, result.stx_btime.tv_nsec),
    })
}
fn no_acl(file: &File, directory: bool) -> io::Result<()> {
    for attr in [c"system.posix_acl_access", c"system.posix_acl_default"]
        .iter()
        .take(if directory { 2 } else { 1 })
    {
        // SAFETY: held descriptor, fixed attr, zero-length query.
        if unsafe { libc::fgetxattr(file.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err(hold());
        }
    }
    Ok(())
}
fn open_at(parent: &File, leaf: &CStr, directory: bool) -> io::Result<File> {
    let flags = libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory {
            libc::O_DIRECTORY | libc::O_RDONLY
        } else {
            libc::O_PATH
        };
    // SAFETY: retained parent, fixed single leaf, no create.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn root_dir(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o7022 != 0 {
        return Err(hold());
    }
    no_acl(file, true)?;
    pin(file)?;
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    vcpu: u32,
    memory_mib: u64,
    disk_bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    installation: [u8; 16],
    authorized_uids: Vec<u32>,
    certified_fresh: bool,
    enabled: bool,
    coordinator_sha256: [u8; 32],
    engine_sha256: [u8; 32],
    broker_sha256: [u8; 32],
    provider: String,
    limit: Limit,
}
impl Policy {
    fn parse(raw: &[u8], uid: u32) -> io::Result<Self> {
        let p: Self = serde_json::from_slice(raw).map_err(io::Error::other)?;
        if p.schema != "veltile.dev/host-generation-lease/v2"
            || p.provider != "linux_firecracker"
            || !p.enabled
            || !p.certified_fresh
            || p.installation == [0; 16]
            || p.coordinator_sha256 == [0; 32]
            || p.engine_sha256 == [0; 32]
            || p.broker_sha256 == [0; 32]
            || p.coordinator_sha256 == p.engine_sha256
            || p.coordinator_sha256 == p.broker_sha256
            || p.engine_sha256 == p.broker_sha256
            || uid == 0
            || p.authorized_uids.is_empty()
            || p.authorized_uids.len() > 128
            || p.authorized_uids.contains(&0)
            || p.authorized_uids.windows(2).any(|w| w[0] >= w[1])
            || p.authorized_uids.binary_search(&uid).is_err()
            || !(1..=4096).contains(&p.limit.vcpu)
            || !(1..=16_777_216).contains(&p.limit.memory_mib)
            || !(1..=1_u64 << 50).contains(&p.limit.disk_bytes)
        {
            return Err(hold());
        }
        Ok(p)
    }
}
fn read_policy(file: &File) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o7022 != 0
        || meta.len() == 0
        || meta.len() > FRAME_MAX as u64
    {
        return Err(hold());
    }
    no_acl(file, false)?;
    let mut bytes = Vec::new();
    (&File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
        .take((FRAME_MAX + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > FRAME_MAX || bytes.len() as u64 != meta.len() {
        return Err(hold());
    }
    let after = file.metadata()?;
    if (
        meta.len(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.mtime(),
        meta.mtime_nsec(),
    ) != (
        after.len(),
        after.ctime(),
        after.ctime_nsec(),
        after.mtime(),
        after.mtime_nsec(),
    ) {
        return Err(hold());
    }
    Ok(bytes)
}
struct Namespace {
    root: File,
    etc: File,
    config: File,
    run: File,
    service: File,
    policy: File,
    socket: File,
    policy_bytes: Vec<u8>,
    installation: [u8; 16],
}
impl Namespace {
    fn open() -> io::Result<Self> {
        let root = File::open("/")?;
        let etc = open_at(&root, c"etc", true)?;
        let config = open_at(&etc, c"veltile-compute", true)?;
        let run = open_at(&root, c"run", true)?;
        let service = open_at(&run, c"veltile", true)?;
        for d in [&root, &etc, &config, &run, &service] {
            root_dir(d)?;
        }
        let selected = open_at(&config, c"host-v2.json", false)?;
        let m = selected.metadata()?;
        if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o7022 != 0 {
            return Err(hold());
        }
        let policy = OpenOptions::new()
            .read(true)
            .open(format!("/proc/self/fd/{}", selected.as_raw_fd()))?;
        if pin(&policy)? != pin(&selected)? {
            return Err(hold());
        }
        let policy_bytes = read_policy(&policy)?;
        // SAFETY: native process getter.
        let installation = Policy::parse(&policy_bytes, unsafe { libc::geteuid() })?.installation;
        let socket = open_at(&service, c"host-effect-v2.sock", false)?;
        let value = Self {
            root,
            etc,
            config,
            run,
            service,
            policy,
            socket,
            policy_bytes,
            installation,
        };
        value.verify()?;
        Ok(value)
    }
    fn verify(&self) -> io::Result<()> {
        use std::os::unix::fs::FileTypeExt as _;
        for d in [
            &self.root,
            &self.etc,
            &self.config,
            &self.run,
            &self.service,
        ] {
            root_dir(d)?;
        }
        for (held, named) in [
            (&self.root, File::open("/")?),
            (&self.etc, open_at(&self.root, c"etc", true)?),
            (&self.config, open_at(&self.etc, c"veltile-compute", true)?),
            (&self.run, open_at(&self.root, c"run", true)?),
            (&self.service, open_at(&self.run, c"veltile", true)?),
            (&self.policy, open_at(&self.config, c"host-v2.json", false)?),
            (
                &self.socket,
                open_at(&self.service, c"host-effect-v2.sock", false)?,
            ),
        ] {
            if pin(held)? != pin(&named)? {
                return Err(hold());
            }
        }
        if read_policy(&self.policy)? != self.policy_bytes {
            return Err(hold());
        }
        let m = self.socket.metadata()?;
        if !m.file_type().is_socket()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o7777 != 0o666
        {
            return Err(hold());
        }
        Ok(())
    }
}
fn live(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: holds fd for native queries.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(hold());
    }
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: output initialized by fstatfs success.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(hold());
    }
    // SAFETY: syscall succeeded.
    if i128::from(unsafe { info.assume_init() }.f_type) != PIDFS_MAGIC {
        return Err(hold());
    }
    let mut event = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: exact live fd and bounded immediate poll.
    if unsafe { libc::poll(&raw mut event, 1, 0) } != 0 || event.revents != 0 {
        return Err(hold());
    }
    Ok(())
}
fn peer(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut cred = MaybeUninit::<libc::ucred>::uninit();
    let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>()).map_err(io::Error::other)?;
    // SAFETY: kernel credentials output for same held stream.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &raw mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
    {
        return Err(hold());
    }
    // SAFETY: exact successful output.
    let cred = unsafe { cred.assume_init() };
    if cred.uid != 0 || cred.pid <= 0 {
        return Err(hold());
    }
    let mut raw = -1_i32;
    let mut len = libc::socklen_t::try_from(size_of::<i32>()).map_err(io::Error::other)?;
    // SAFETY: kernel supplies an owned pidfd for same stream.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut raw).cast(),
            &raw mut len,
        )
    };
    if raw < 0 {
        return Err(hold());
    }
    // SAFETY: raw initialized -1; a nonnegative kernel output must be
    // adopted even if the status/length checks below subsequently refuse.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if rc != 0 || len as usize != size_of::<i32>() {
        return Err(hold());
    }
    live(&fd)?;
    Ok(fd)
}
fn same_peer(a: &OwnedFd, b: &OwnedFd) -> io::Result<bool> {
    let a = File::from(a.try_clone()?).metadata()?;
    let b = File::from(b.try_clone()?).metadata()?;
    Ok(a.ino() != 0 && (a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn connect() -> io::Result<UnixStream> {
    // SAFETY: fresh nonblocking CLOEXEC socket.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh owned socket.
    let stream = unsafe { UnixStream::from_raw_fd(raw) };
    // SAFETY: initialize full Unix sockaddr.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).map_err(io::Error::other)?;
    let path = CString::new(SOCKET).map_err(io::Error::other)?;
    for (dst, src) in addr.sun_path.iter_mut().zip(path.as_bytes_with_nul()) {
        *dst = libc::c_char::try_from(*src).map_err(io::Error::other)?;
    }
    let len =
        libc::socklen_t::try_from(size_of::<libc::sockaddr_un>()).map_err(io::Error::other)?;
    // SAFETY: initialized fixed address and owned socket.
    if unsafe { libc::connect(raw, (&raw const addr).cast(), len) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(e);
        }
        let mut poll = libc::pollfd {
            fd: raw,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: initialized bounded poll.
        if unsafe { libc::poll(&raw mut poll, 1, 2000) } != 1 || poll.revents != libc::POLLOUT {
            return Err(hold());
        }
        let mut code = 0_i32;
        let mut n = libc::socklen_t::try_from(size_of::<i32>()).map_err(io::Error::other)?;
        // SAFETY: getsockopt writable exact output.
        if unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut code).cast(),
                &raw mut n,
            )
        } != 0
            || n as usize != size_of::<i32>()
            || code != 0
        {
            return Err(hold());
        }
    }
    if stream.peer_addr()?.as_pathname() != Some(std::path::Path::new(SOCKET)) {
        return Err(hold());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}
pub(super) fn boottime_ms() -> io::Result<u64> {
    let mut t = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: writable exact timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, t.as_mut_ptr()) } != 0 {
        return Err(hold());
    }
    // SAFETY: successful clock_gettime.
    let t = unsafe { t.assume_init() };
    let seconds = u64::try_from(t.tv_sec).map_err(io::Error::other)?;
    let ns = u64::try_from(t.tv_nsec).map_err(io::Error::other)?;
    if ns >= 1_000_000_000 {
        return Err(hold());
    }
    seconds
        .checked_mul(1000)
        .and_then(|v| v.checked_add(ns / 1_000_000))
        .ok_or_else(hold)
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(hold)
}
fn bounded_read(
    stream: &mut UnixStream,
    mut target: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !target.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let mut iov = libc::iovec {
            iov_base: target.as_mut_ptr().cast(),
            iov_len: target.len(),
        };
        // SAFETY: zero control buffer causes Linux to discard unsolicited
        // rights and report MSG_CTRUNC, rather than adopt any descriptors.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: held stream and writable exact iov.
        let got =
            unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if got <= 0
            || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || msg.msg_controllen != 0
        {
            return Err(hold());
        }
        let n = usize::try_from(got).map_err(io::Error::other)?;
        if n > target.len() {
            return Err(hold());
        }
        target = &mut target[n..];
    }
    Ok(())
}
fn bounded_write(stream: &mut UnixStream, mut data: &[u8], deadline: Instant) -> io::Result<()> {
    while !data.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let n = stream.write(data)?;
        if n == 0 {
            return Err(hold());
        }
        data = &data[n..];
    }
    Ok(())
}
/// Owns the exact root stream, kernel process reference and independently read
/// policy namespace. Dropping it ends a non-authorizing session.
pub(super) struct RootStream {
    namespace: Namespace,
    stream: UnixStream,
    peer: OwnedFd,
}
impl RootStream {
    pub(super) fn open() -> io::Result<Self> {
        if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
            return Err(hold());
        }
        let namespace = Namespace::open()?;
        let stream = connect()?;
        let peer = peer(&stream)?;
        let value = Self {
            namespace,
            stream,
            peer,
        };
        value.verify()?;
        Ok(value)
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.namespace.verify()?;
        if self.stream.peer_addr()?.as_pathname() != Some(std::path::Path::new(SOCKET)) {
            return Err(hold());
        }
        live(&self.peer)?;
        if !same_peer(&self.peer, &peer(&self.stream)?)? {
            return Err(hold());
        }
        Ok(())
    }
    pub(super) const fn installation(&self) -> [u8; 16] {
        self.namespace.installation
    }
    pub(super) fn exchange_open(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        self.verify()?;
        if body.is_empty() || body.len() > FRAME_MAX {
            return Err(hold());
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        bounded_write(
            &mut self.stream,
            &u32::try_from(body.len())
                .map_err(io::Error::other)?
                .to_be_bytes(),
            deadline,
        )?;
        bounded_write(&mut self.stream, body, deadline)?;
        self.stream.shutdown(std::net::Shutdown::Write)?;
        let answer = self.receive(deadline)?;
        // Root sends exactly one reply and half-closes its write side.
        // Retaining the socket and PIDFD is not a grant or proof of app
        // liveness after disconnect: the trusted broker checks actual PIDFD.
        require_eof(&self.stream, deadline)?;
        self.verify()?;
        Ok(answer)
    }
    /// One engine request, with exactly three caller-retained RO descriptors.
    /// Does not accept lock fds, permits, or any authority from descriptor type.
    pub(super) fn exchange_prepare(
        &mut self,
        body: &[u8],
        files: [&File; 3],
    ) -> io::Result<Vec<u8>> {
        self.verify()?;
        if body.is_empty() || body.len() > FRAME_MAX {
            return Err(hold());
        }
        let pins = asset_pins(files)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let header = u32::try_from(body.len())
            .map_err(io::Error::other)?
            .to_be_bytes();
        self.stream.set_write_timeout(Some(remaining(deadline)?))?;
        let sent = send_rights_header(&self.stream, &header, files)?;
        if sent == 0 || sent > header.len() {
            return Err(hold());
        }
        bounded_write(&mut self.stream, &header[sent..], deadline)?;
        bounded_write(&mut self.stream, body, deadline)?;
        self.stream.shutdown(std::net::Shutdown::Write)?;
        let answer = self.receive(deadline)?;
        // Engine reply terminates the one-use exchange, as does the app
        // reply; the root session retains its separately held app identity.
        require_eof(&self.stream, deadline)?;
        if asset_pins(files)? != pins {
            return Err(hold());
        }
        self.verify()?;
        Ok(answer)
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        let mut header = [0; 4];
        bounded_read(&mut self.stream, &mut header, deadline)?;
        let len = u32::from_be_bytes(header) as usize;
        if !(1..=FRAME_MAX).contains(&len) {
            return Err(hold());
        }
        let mut body = vec![0; len];
        bounded_read(&mut self.stream, &mut body, deadline)?;
        self.verify()?;
        Ok(body)
    }
}

fn asset_pins(files: [&File; 3]) -> io::Result<[Pin; 3]> {
    // SAFETY: native process getter.
    let uid = unsafe { libc::geteuid() };
    for (index, file) in files.iter().enumerate() {
        // SAFETY: held fd, reads flags only.
        let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: held fd, reads flags only.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        let m = file.metadata()?;
        if uid == 0
            || status < 0
            || flags < 0
            || flags & libc::FD_CLOEXEC == 0
            || status & libc::O_ACCMODE != libc::O_RDONLY
            || status & libc::O_PATH != 0
            || m.uid() != uid
            || m.mode() & 0o7022 != 0
            || (index == 1 && (!m.is_file() || m.nlink() != 1))
            || (index != 1 && !m.is_dir())
        {
            return Err(hold());
        }
        no_acl(file, index != 1)?;
    }
    let pins = [pin(files[0])?, pin(files[1])?, pin(files[2])?];
    if pins[0] == pins[1] || pins[0] == pins[2] || pins[1] == pins[2] {
        return Err(hold());
    }
    Ok(pins)
}
fn ancillary_length<T: TryFrom<u32>>(length: u32) -> io::Result<T> {
    T::try_from(length).map_err(|_| hold())
}

fn send_rights_header(
    stream: &UnixStream,
    header: &[u8; 4],
    files: [&File; 3],
) -> io::Result<usize> {
    let rights = files.map(AsRawFd::as_raw_fd);
    let mut iov = libc::iovec {
        iov_base: header.as_ptr().cast_mut().cast(),
        iov_len: header.len(),
    };
    let mut control = [0_usize; 8];
    // SAFETY: zeroed unused fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    let length = u32::try_from(size_of_val(&rights)).map_err(io::Error::other)?;
    // SAFETY: CMSG computes lengths only.
    let control_len = unsafe { libc::CMSG_SPACE(length) };
    let space = usize::try_from(control_len).map_err(io::Error::other)?;
    if space > size_of_val(&control) {
        return Err(hold());
    }
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = ancillary_length(control_len)?;
    // SAFETY: aligned control memory sized for 3 rights.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() {
            return Err(hold());
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = ancillary_length(libc::CMSG_LEN(length))?;
        // Copy the exact native descriptor bytes without imposing typed
        // alignment on the ancillary payload returned by CMSG_DATA.
        std::ptr::copy_nonoverlapping(
            rights.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            size_of_val(&rights),
        );
    }
    // SAFETY: initializes one ancillary rights bundle attached to first header bytes.
    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(n).map_err(io::Error::other)
}
pub(super) fn kernel_boot() -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(38)
        .read_to_end(&mut bytes)?;
    if bytes.len() != 37 || bytes.pop() != Some(b'\n') {
        return Err(hold());
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}

#[cfg(test)]
#[test]
fn unsolicited_rights_are_not_adopted_by_reply_reader() -> io::Result<()> {
    let (a, mut b) = UnixStream::pair()?;
    let ordinary = File::open("/dev/null")?;
    assert!(send_rights_header(&a, &[0, 0, 0, 1], [&ordinary, &ordinary, &ordinary])? > 0);
    let mut header = [0; 4];
    assert!(bounded_read(&mut b, &mut header, Instant::now() + Duration::from_secs(1)).is_err());
    Ok(())
}

fn require_eof(stream: &UnixStream, deadline: Instant) -> io::Result<()> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut byte = 0_u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    // SAFETY: no ancillary buffer; kernel marks any rights truncated.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: exact held stream and writable one-byte iov.
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n != 0
        || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || msg.msg_controllen != 0
    {
        return Err(hold());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_reply_eof_accepts_half_close_without_closing_the_held_stream() -> io::Result<()> {
    let (a, b) = UnixStream::pair()?;
    a.shutdown(std::net::Shutdown::Write)?;
    require_eof(&b, Instant::now() + Duration::from_secs(1))?;
    // The writer's read half is still usable; EOF is framing, not proof
    // of remote process liveness or an authorization event.
    let mut b = &b;
    b.write_all(b"x")?;
    let mut byte = [0; 1];
    let mut a = &a;
    a.read_exact(&mut byte)?;
    assert_eq!(&byte, b"x");
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_reply_eof_rejects_trailing_byte_and_unsolicited_rights() -> io::Result<()> {
    let (mut a, b) = UnixStream::pair()?;
    a.write_all(b"x")?;
    a.shutdown(std::net::Shutdown::Write)?;
    assert!(require_eof(&b, Instant::now() + Duration::from_secs(1)).is_err());
    let (a, b) = UnixStream::pair()?;
    let ordinary = File::open("/dev/null")?;
    assert!(send_rights_header(&a, &[0, 0, 0, 1], [&ordinary, &ordinary, &ordinary])? > 0);
    a.shutdown(std::net::Shutdown::Write)?;
    assert!(require_eof(&b, Instant::now() + Duration::from_secs(1)).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_reply_eof_requires_bounded_terminal_frame() -> io::Result<()> {
    let (_held, b) = UnixStream::pair()?;
    let end = Instant::now() + Duration::from_millis(30);
    assert!(require_eof(&b, end).is_err());
    assert!(require_eof(&b, Instant::now()).is_err());
    Ok(())
}
