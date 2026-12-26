//! Dormant same-account host-only transaction framing. This is not a guest
//! protocol, public CLI, provider permission or independent anchor authority.
#![allow(dead_code, reason = "No admitted host coordinator channel yet")]

use std::{
    fs::File,
    io,
    mem::{MaybeUninit, size_of},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    time::{Duration, Instant},
};

const FRAME_BYTES: usize = 72;
const MAX_FDS: usize = 3;
const CONTROL_WORDS: usize = 8;
const MAGIC: &[u8; 4] = b"VTH1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Hello,
    Records,
    Receipt,
}
impl Stage {
    const fn code(self) -> u8 {
        match self {
            Self::Hello => 1,
            Self::Records => 2,
            Self::Receipt => 3,
        }
    }
    const fn count(self) -> u8 {
        match self {
            Self::Records => 3,
            _ => 0,
        }
    }
}
/// Exact expected stage, fresh channel nonce and independently pinned record
/// digest. The bytes are correlation only; they cannot confer authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Frame {
    pub(crate) stage: Stage,
    pub(crate) nonce: [u8; 32],
    pub(crate) digest: [u8; 32],
}
impl Frame {
    fn bytes(self) -> io::Result<[u8; FRAME_BYTES]> {
        if self.nonce == [0; 32] || self.digest == [0; 32] {
            return Err(hold("null route transaction identity"));
        }
        let mut out = [0; FRAME_BYTES];
        out[..4].copy_from_slice(MAGIC);
        out[4] = 1; // version
        out[5] = self.stage.code();
        out[6] = self.stage.count();
        out[8..40].copy_from_slice(&self.nonce);
        out[40..].copy_from_slice(&self.digest);
        Ok(out)
    }
}
fn hold(detail: &str) -> io::Error {
    io::Error::other(format!("HOLD: private route host channel {detail}"))
}
fn narrow_abi<T: TryFrom<usize>>(value: usize) -> io::Result<T> {
    T::try_from(value).map_err(|_| hold("ancillary ABI length overflow"))
}
fn widen_abi<T: TryInto<usize>>(value: T) -> io::Result<usize> {
    value
        .try_into()
        .map_err(|_| hold("ancillary ABI length overflow"))
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "route host frame expired",
        ));
    }
    Ok(budget)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Directory,
    Record,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
struct FileId {
    device: u64,
    inode: u64,
    mount: u64,
    birth_seconds: i64,
    birth_nanos: u32,
}
fn identity(file: &File) -> io::Result<FileId> {
    let mut data = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held descriptor, static C string and writable result.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID | libc::STATX_BTIME,
            data.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful statx initializes result.
    let data = unsafe { data.assume_init() };
    let required = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_BTIME;
    if data.stx_mask & required != required
        || data.stx_ino == 0
        || data.stx_mnt_id == 0
        || data.stx_btime.tv_sec <= 0
        || data.stx_btime.tv_nsec >= 1_000_000_000
    {
        return Err(hold("descriptor filesystem/birth identity unavailable"));
    }
    Ok(FileId {
        device: libc::makedev(data.stx_dev_major, data.stx_dev_minor),
        inode: data.stx_ino,
        mount: data.stx_mnt_id,
        birth_seconds: data.stx_btime.tv_sec,
        birth_nanos: data.stx_btime.tv_nsec,
    })
}
fn checked_file(file: &File, kind: Kind) -> io::Result<FileId> {
    let fd = file.as_raw_fd();
    // SAFETY: held descriptor, fcntl getters have no third argument.
    let (flags, fd_flags) = unsafe {
        (
            libc::fcntl(fd, libc::F_GETFL),
            libc::fcntl(fd, libc::F_GETFD),
        )
    };
    if flags < 0
        || fd_flags < 0
        || flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || fd_flags & libc::FD_CLOEXEC == 0
    {
        return Err(hold("descriptor is not close-on-exec read-only"));
    }
    let meta = file.metadata()?;
    // SAFETY: no arguments, current effective UID.
    let uid = unsafe { libc::geteuid() };
    let valid = match kind {
        Kind::Directory => meta.is_dir() && meta.mode() & 0o7777 == 0o700,
        Kind::Record => {
            meta.is_file()
                && meta.mode() & 0o7777 == 0o600
                && meta.nlink() == 1
                && meta.len() > 0
                && meta.len() <= 64 * 1024
        }
    };
    if !valid || meta.uid() != uid {
        return Err(hold("descriptor kind, mode, owner or length differs"));
    }
    for attribute in [
        Some(c"system.posix_acl_access"),
        (kind == Kind::Directory).then_some(c"system.posix_acl_default"),
    ]
    .into_iter()
    .flatten()
    {
        // SAFETY: descriptor/attribute are valid; null zero-length output queries existence.
        if unsafe { libc::fgetxattr(fd, attribute.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err(hold("descriptor ACL absence not proven"));
        }
    }
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held descriptor and writable result.
    if unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized result.
    if i128::from(unsafe { fs.assume_init() }.f_type) != 0xef53 {
        return Err(hold(
            "descriptor is not on the supported ext-family filesystem",
        ));
    }
    identity(file)
}

/// Opaque expected inventory from independently retained route checkpoint.
/// No production constructor until real held app coordinator exists.
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct ExpectedRecords {
    directory: FileId,
    source: FileId,
    destination: FileId,
    source_sha256: String,
    destination_sha256: String,
    boot: String,
}
impl ExpectedRecords {
    /// Only the journal constructs `VerifiedRecordInventory` after checking
    /// the independently retained external seal, not from received FDs.
    pub(crate) fn from_sealed_pair(
        pin: &crate::firecracker_launch_journal::route_pair::VerifiedRecordInventory,
    ) -> Self {
        let convert = |parts: (u64, u64, u64, i64, u32)| FileId {
            device: parts.0,
            inode: parts.1,
            mount: parts.2,
            birth_seconds: parts.3,
            birth_nanos: parts.4,
        };
        let (directory, source, destination) = pin.identities();
        let (source_sha256, destination_sha256, boot) = pin.digests();
        Self {
            directory: convert(directory),
            source: convert(source),
            destination: convert(destination),
            source_sha256: source_sha256.into(),
            destination_sha256: destination_sha256.into(),
            boot: boot.into(),
        }
    }
}

/// Receiver obtains only close-on-drop read-only file descriptions. No lock
/// descriptor, lease transfer or `LOCK_UN` is supported. Expected name/bytes
/// must subsequently be checked against outer anchored metadata.
pub(crate) struct Records {
    pub(crate) directory: File,
    pub(crate) source: File,
    pub(crate) destination: File,
}
impl Records {
    fn verify(&self) -> io::Result<()> {
        let d = checked_file(&self.directory, Kind::Directory)?;
        let a = checked_file(&self.source, Kind::Record)?;
        let b = checked_file(&self.destination, Kind::Record)?;
        if a.device != d.device
            || b.device != d.device
            || a.mount != d.mount
            || b.mount != d.mount
            || a == b
        {
            return Err(hold("records cross mount or are aliased"));
        }
        Ok(())
    }

    /// Reverify the exact named immutable leaves against held descriptors
    /// and independently supplied expected content hashes. No name adoption.
    pub(crate) fn verify_named(&self, expected: &ExpectedRecords) -> io::Result<()> {
        self.verify()?;
        if identity(&self.directory)? != expected.directory
            || identity(&self.source)? != expected.source
            || identity(&self.destination)? != expected.destination
            || crate::firecracker_launch_journal::boot_id()? != expected.boot
        {
            return Err(hold(
                "received descriptors do not match independent checkpoint pins",
            ));
        }
        for (name, file, expected_sha) in [
            (
                c"source-intent-v2.json",
                &self.source,
                &expected.source_sha256,
            ),
            (
                c"destination-intent-v2.json",
                &self.destination,
                &expected.destination_sha256,
            ),
        ] {
            verify_named_record(&self.directory, name, file, expected_sha)?;
        }
        self.verify()?;
        if identity(&self.directory)? != expected.directory
            || identity(&self.source)? != expected.source
            || identity(&self.destination)? != expected.destination
        {
            return Err(hold("checkpoint identities changed after record read"));
        }
        Ok(())
    }
}

fn verify_named_record(
    directory: &File,
    name: &std::ffi::CStr,
    file: &File,
    expected_sha: &str,
) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let observed = crate::purge_history::open_at(directory, name, libc::O_PATH, 0)?;
    if !observed.metadata()?.is_file() || identity(&observed)? != identity(file)? {
        return Err(hold("named record type or inode changed"));
    }
    let named = crate::purge_history::open_at(directory, name, libc::O_RDONLY, 0)?;
    if checked_file(&named, Kind::Record)? != checked_file(file, Kind::Record)? {
        return Err(hold("named record does not match held file"));
    }
    let len = file.metadata()?.len();
    let named_len = named.metadata()?.len();
    if len == 0 || len > 64 * 1024 || named_len != len {
        return Err(hold("record length changed or is outside bound"));
    }
    let mut held = vec![0; usize::try_from(len).map_err(io::Error::other)?];
    let mut observed = vec![0; usize::try_from(named_len).map_err(io::Error::other)?];
    file.read_exact_at(&mut held, 0)?;
    named.read_exact_at(&mut observed, 0)?;
    if held != observed || crate::sha256_hex(&held) != expected_sha {
        return Err(hold("named/held record bytes differ from anchored pin"));
    }
    if file.metadata()?.len() != u64::try_from(held.len()).map_err(io::Error::other)?
        || named.metadata()?.len() != u64::try_from(observed.len()).map_err(io::Error::other)?
    {
        return Err(hold("record length changed during verification"));
    }
    if checked_file(file, Kind::Record)? != checked_file(&named, Kind::Record)? {
        return Err(hold("named/held identity changed during record read"));
    }
    Ok(())
}

fn raw_send(stream: &UnixStream, bytes: &[u8], descriptors: &[RawFd]) -> io::Result<usize> {
    // Word-aligned ancillary buffer. Bound and validate length before use.
    let mut control = [0_usize; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: zero is valid for all unused msghdr fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !descriptors.is_empty() {
        let payload = u32::try_from(size_of_val(descriptors)).map_err(io::Error::other)?;
        // SAFETY: CMSG helpers are length arithmetic; aligned buffer checked below.
        let space =
            usize::try_from(unsafe { libc::CMSG_SPACE(payload) }).map_err(io::Error::other)?;
        if space > size_of_val(&control) {
            return Err(hold("too many outgoing descriptors"));
        }
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = narrow_abi(space)?;
        // SAFETY: control points to a suitably aligned buffer at least CMSG_SPACE bytes,
        // and CMSG_DATA has room for exactly descriptors.len() ints.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(hold("ancillary header unavailable"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = narrow_abi(widen_abi(libc::CMSG_LEN(payload))?)?;
            std::ptr::copy_nonoverlapping(
                descriptors.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                descriptors.len(),
            );
        }
    }
    // SAFETY: msg/iov/control live through synchronous syscall.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(sent).map_err(io::Error::other)
}

/// No descriptor transfer in Hello/Receipt, exactly three distinct read-only
/// file descriptions for Records. Caller must verify actual authenticated
/// live peer and independent anchored authority before using this transport.
pub(crate) fn send(
    stream: &UnixStream,
    frame: Frame,
    records: Option<&Records>,
    deadline: Instant,
) -> io::Result<()> {
    let result = send_once(stream, frame, records, deadline);
    if result.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    result
}

fn send_once(
    stream: &UnixStream,
    frame: Frame,
    records: Option<&Records>,
    deadline: Instant,
) -> io::Result<()> {
    let mut fds = Vec::new();
    if let Some(records) = records {
        records.verify()?;
        fds.extend([
            records.directory.as_raw_fd(),
            records.source.as_raw_fd(),
            records.destination.as_raw_fd(),
        ]);
    }
    if fds.len() != usize::from(frame.stage.count()) {
        return Err(hold("outgoing descriptor inventory differs from stage"));
    }
    let bytes = frame.bytes()?;
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let done = raw_send(
            stream,
            &bytes[offset..],
            if offset == 0 { &fds } else { &[] },
        )?;
        if done == 0 || done > bytes.len() - offset {
            return Err(hold("short or invalid host frame write"));
        }
        offset += done;
    }
    remaining(deadline)?;
    Ok(())
}

fn same_file_snapshot(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.len(),
        a.ctime(),
        a.ctime_nsec(),
        a.mtime(),
        a.mtime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.len(),
        b.ctime(),
        b.ctime_nsec(),
        b.mtime(),
        b.mtime_nsec(),
    )
}
fn hash_executable(file: &File) -> io::Result<String> {
    use std::os::unix::fs::FileExt as _;
    const LIMIT: u64 = 128 * 1024 * 1024;
    let initial = file.metadata()?;
    if !initial.is_file()
        || initial.len() == 0
        || initial.len() > LIMIT
        || initial.mode() & 0o022 != 0
        || initial.mode() & 0o111 == 0
        || initial.nlink() == 0
    {
        return Err(io::Error::other(
            "private host executable pin is not qualified",
        ));
    }
    let mut state = crate::Sha256State::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;
    while offset < initial.len() {
        let wanted = usize::try_from(
            (initial.len() - offset).min(u64::try_from(buf.len()).map_err(io::Error::other)?),
        )
        .map_err(io::Error::other)?;
        let read = file.read_at(&mut buf[..wanted], offset)?;
        if read == 0 {
            return Err(io::Error::other(
                "private host executable changed during hash",
            ));
        }
        state.update(&buf[..read]);
        offset += u64::try_from(read).map_err(io::Error::other)?;
    }
    if !same_file_snapshot(&initial, &file.metadata()?) {
        return Err(io::Error::other("private host executable pin changed"));
    }
    Ok(state.finish_hex())
}

struct Received {
    bytes: usize,
    descriptors: Vec<OwnedFd>,
}
/// Only caller is recvmsg's bounded, kernel-generated `SCM_RIGHTS/PIDFD`
/// payload parser; every complete int is a newly installed owned descriptor.
fn adopt_delivered_fds(data: &[u8], descriptors: &mut Vec<OwnedFd>) -> bool {
    let (chunks, remainder) = data.as_chunks::<{ size_of::<RawFd>() }>();
    let mut valid = !chunks.is_empty() && remainder.is_empty();
    for chunk in chunks {
        let fd = RawFd::from_ne_bytes(*chunk);
        if fd < 0 {
            valid = false;
            continue;
        }
        // SAFETY: kernel delivered a new owned descriptor in ancillary payload.
        descriptors.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    valid
}

fn raw_receive(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Received> {
    let mut control = [0_usize; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: zero is valid for unused msghdr fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let payload = u32::try_from(MAX_FDS * size_of::<RawFd>()).map_err(io::Error::other)?;
    // SAFETY: CMSG_SPACE computes required aligned control space.
    let capacity =
        usize::try_from(unsafe { libc::CMSG_SPACE(payload) }).map_err(io::Error::other)?;
    if capacity > size_of_val(&control) {
        return Err(hold("ancillary capacity mismatch"));
    }
    msg.msg_controllen = narrow_abi(capacity)?;
    // SAFETY: all buffers live through syscall; kernel returns newly owned
    // descriptors and MSG_CMSG_CLOEXEC atomically sets close-on-exec.
    let got = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptors = parse_received_control(
        &control,
        capacity,
        widen_abi(msg.msg_controllen)?,
        msg.msg_flags,
    )?;
    Ok(Received {
        bytes: usize::try_from(got).map_err(io::Error::other)?,
        descriptors,
    })
}

fn parse_received_control(
    control: &[usize; CONTROL_WORDS],
    capacity: usize,
    actual: usize,
    flags: libc::c_int,
) -> io::Result<Vec<OwnedFd>> {
    let mut descriptors = Vec::new();
    let mut invalid = actual > capacity || flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
    let end = actual.min(capacity);
    // SAFETY: arithmetic only; no dereference.
    let header = usize::try_from(unsafe { libc::CMSG_LEN(0) }).map_err(io::Error::other)?;
    let mut offset = 0_usize;
    let mut rights_seen = false;
    // Parse every complete kernel-returned SCM_RIGHTS control message even on
    // truncation; adopt immediately into RAII so all delivered descriptors
    // close on every error. Kernel discards undisclosed excess descriptors.
    while end.saturating_sub(offset) >= header {
        // SAFETY: control buffer is word-aligned; offset and header bounded.
        let cmsg = unsafe {
            &*control
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<libc::cmsghdr>()
        };
        let cmsg_len = widen_abi(cmsg.cmsg_len)?;
        if cmsg_len < header || cmsg_len > end - offset {
            invalid = true;
            break;
        }
        let len = cmsg_len - header;
        // SAFETY: the kernel-reported extent is bounded by end and the
        // backing control storage lives through parsing.
        let data = unsafe {
            std::slice::from_raw_parts(control.as_ptr().cast::<u8>().add(offset + header), len)
        };
        match (cmsg.cmsg_level, cmsg.cmsg_type) {
            (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                let valid_payload = adopt_delivered_fds(data, &mut descriptors);
                invalid |= rights_seen || !valid_payload;
                rights_seen = true;
            }
            // PASSPIDFD is not enabled here; an unexpected kernel-delivered
            // pidfd still must be closed rather than leaked.
            (libc::SOL_SOCKET, 4) => {
                invalid = true;
                let _ = adopt_delivered_fds(data, &mut descriptors);
            }
            _ => invalid = true,
        }
        let aligned = cmsg_len.next_multiple_of(size_of::<usize>());
        offset += aligned;
    }
    if invalid || descriptors.len() > MAX_FDS {
        return Err(hold("ancillary control truncated or invalid"));
    }
    Ok(descriptors)
}

/// Receive one exact frame. Any error is terminal for the caller's channel;
/// no retry or fallback to descriptor-free transfer is supported.
pub(crate) fn receive(
    stream: &UnixStream,
    expected: Frame,
    deadline: Instant,
) -> io::Result<Option<Records>> {
    let result = receive_once(stream, expected, deadline);
    if result.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    result
}

fn receive_once(
    stream: &UnixStream,
    expected: Frame,
    deadline: Instant,
) -> io::Result<Option<Records>> {
    let expected_bytes = expected.bytes()?;
    let mut bytes = [0; FRAME_BYTES];
    let mut offset = 0;
    let mut descriptors = Vec::new();
    while offset < bytes.len() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        // Read one byte separately to prove rights accompany exactly the
        // first byte; stream coalescing must not move later rights into it.
        let end = if offset == 0 { 1 } else { bytes.len() };
        let received = raw_receive(stream, &mut bytes[offset..end])?;
        if received.bytes == 0 || received.bytes > bytes.len() - offset {
            return Err(hold("host frame disconnected or incomplete"));
        }
        // Sender attaches all rights to its first byte only. A second
        // ancillary bundle is terminal ambiguity, even if count would match.
        if offset != 0 && !received.descriptors.is_empty() {
            return Err(hold("rights on a later frame fragment"));
        }
        descriptors.extend(received.descriptors);
        offset += received.bytes;
    }
    remaining(deadline)?;
    if bytes != expected_bytes || descriptors.len() != usize::from(expected.stage.count()) {
        return Err(hold(
            "frame version, stage, nonce, digest or inventory mismatch",
        ));
    }
    if descriptors.is_empty() {
        return Ok(None);
    }
    let mut files = descriptors.into_iter().map(File::from);
    let records = Records {
        directory: files.next().ok_or_else(|| hold("missing directory"))?,
        source: files.next().ok_or_else(|| hold("missing source record"))?,
        destination: files
            .next()
            .ok_or_else(|| hold("missing destination record"))?,
    };
    if files.next().is_some() {
        return Err(hold("unexpected extra record"));
    }
    records.verify()?;
    Ok(Some(records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write as _,
        os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    };
    fn frame(stage: Stage) -> Frame {
        Frame {
            stage,
            nonce: [7; 32],
            digest: [9; 32],
        }
    }
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }
    fn fixture(label: &str) -> io::Result<(std::path::PathBuf, Records)> {
        let path =
            std::env::temp_dir().join(format!("route-host-channel-{label}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        for (name, bytes) in [
            ("source-intent-v2.json", b"source".as_slice()),
            ("destination-intent-v2.json", b"destination".as_slice()),
        ] {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        let records = Records {
            directory: File::open(&path)?,
            source: File::open(path.join("source-intent-v2.json"))?,
            destination: File::open(path.join("destination-intent-v2.json"))?,
        };
        Ok((path, records))
    }
    fn fixture_expected(records: &Records) -> io::Result<ExpectedRecords> {
        Ok(ExpectedRecords {
            directory: identity(&records.directory)?,
            source: identity(&records.source)?,
            destination: identity(&records.destination)?,
            source_sha256: crate::sha256_hex(b"source"),
            destination_sha256: crate::sha256_hex(b"destination"),
            boot: crate::firecracker_launch_journal::boot_id()?,
        })
    }
    #[test]
    fn host_rights_roundtrip_and_named_pin_checks() -> io::Result<()> {
        let (path, records) = fixture("roundtrip")?;
        let expected = fixture_expected(&records)?;
        let (a, b) = UnixStream::pair()?;
        send(&a, frame(Stage::Hello), None, deadline())?;
        assert!(receive(&b, frame(Stage::Hello), deadline())?.is_none());
        send(&a, frame(Stage::Records), Some(&records), deadline())?;
        let got =
            receive(&b, frame(Stage::Records), deadline())?.ok_or_else(|| hold("no records"))?;
        got.verify_named(&expected)?;
        let mut wrong = fixture_expected(&records)?;
        wrong.source_sha256 = crate::sha256_hex(b"wrong");
        assert!(got.verify_named(&wrong).is_err());
        wrong.source_sha256 = expected.source_sha256.clone();
        wrong.directory.inode ^= 1;
        assert!(got.verify_named(&wrong).is_err());
        fs::rename(path.join("source-intent-v2.json"), path.join("old-source"))?;
        fs::copy(path.join("old-source"), path.join("source-intent-v2.json"))?;
        assert!(got.verify_named(&expected).is_err());
        drop(got);
        drop(records);
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn malformed_nonce_count_type_truncation_and_eof_refused() -> io::Result<()> {
        let (path, records) = fixture("negative")?;
        let (a, b) = UnixStream::pair()?;
        let mut wrong = frame(Stage::Hello);
        wrong.nonce[0] ^= 1;
        send(&a, wrong, None, deadline())?;
        assert!(receive(&b, frame(Stage::Hello), deadline()).is_err());
        let fds = [
            records.directory.as_raw_fd(),
            records.source.as_raw_fd(),
            records.destination.as_raw_fd(),
        ];
        for bad in [
            &fds[..1],
            &[fds[1], fds[0], fds[2]][..],
            &[fds[0], fds[1], fds[1]][..],
            &[
                fds[0], fds[1], fds[2], fds[1], fds[2], fds[1], fds[2], fds[1],
            ][..],
        ] {
            let (a, b) = UnixStream::pair()?;
            assert_eq!(
                raw_send(&a, &frame(Stage::Records).bytes()?, bad)?,
                FRAME_BYTES
            );
            assert!(receive(&b, frame(Stage::Records), deadline()).is_err());
        }
        let writable = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join("source-intent-v2.json"))?;
        let (a, b) = UnixStream::pair()?;
        assert_eq!(
            raw_send(
                &a,
                &frame(Stage::Records).bytes()?,
                &[fds[0], writable.as_raw_fd(), fds[2]]
            )?,
            FRAME_BYTES
        );
        assert!(receive(&b, frame(Stage::Records), deadline()).is_err());
        let (a, b) = UnixStream::pair()?;
        let bytes = frame(Stage::Hello).bytes()?;
        assert_eq!(raw_send(&a, &bytes[..11], &[])?, 11);
        drop(a);
        assert!(receive(&b, frame(Stage::Hello), deadline()).is_err());
        drop(records);
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn later_ancillary_bundle_refused() -> io::Result<()> {
        let (path, records) = fixture("split")?;
        let (a, b) = UnixStream::pair()?;
        let bytes = frame(Stage::Records).bytes()?;
        assert_eq!(raw_send(&a, &bytes[..1], &[])?, 1);
        assert_eq!(
            raw_send(
                &a,
                &bytes[1..],
                &[
                    records.directory.as_raw_fd(),
                    records.source.as_raw_fd(),
                    records.destination.as_raw_fd()
                ]
            )?,
            FRAME_BYTES - 1
        );
        assert!(receive(&b, frame(Stage::Records), deadline()).is_err());
        drop(records);
        fs::remove_dir_all(path)?;
        Ok(())
    }
    const CHILD_LOG_LIMIT: u64 = 64 * 1024;

    fn read_child_output(pipe: impl io::Read) -> io::Result<Vec<u8>> {
        use std::io::Read as _;
        let mut output = Vec::new();
        pipe.take(CHILD_LOG_LIMIT + 1).read_to_end(&mut output)?;
        Ok(output)
    }

    fn finish_fixture_child(
        child: &mut std::process::Child,
        exchange: &io::Result<()>,
    ) -> io::Result<()> {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| hold("missing child stdout pipe"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| hold("missing child stderr pipe"))?;
        // The exact child can finish writing while the parent waits; do not
        // let its nested harness counters escape into the workspace inventory.
        let out = std::thread::spawn(move || read_child_output(stdout));
        let err = std::thread::spawn(move || read_child_output(stderr));
        let status = child.wait();
        let out = out
            .join()
            .map_err(|_| hold("child stdout reader failed"))??;
        let err = err
            .join()
            .map_err(|_| hold("child stderr reader failed"))??;
        let status = status?;
        let bounded = u64::try_from(out.len()).map_err(io::Error::other)? <= CHILD_LOG_LIMIT
            && u64::try_from(err.len()).map_err(io::Error::other)? <= CHILD_LOG_LIMIT;
        if !bounded || !status.success() || exchange.is_err() {
            return Err(io::Error::other(format!(
                "rights fixture child status={status} bounded={bounded} exchange={exchange:?} stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err),
            )));
        }
        Ok(())
    }

    #[test]
    fn socketpair_child_rights_transport_is_not_child_authentication() -> io::Result<()> {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};
        let (path, records) = fixture("child")?;
        let (parent, child_end) = UnixStream::pair()?;
        let executable = std::env::current_exe()?;
        let image = File::open(&executable)?;
        let pin = crate::sha256_hex(&fs::read(&executable)?);
        let mut command = Command::new(&executable);
        let fd = child_end.as_raw_fd();
        command
            .args([
                "--exact",
                "firecracker_routes::host_channel::tests::child_fixture_receive_rights",
                "--nocapture",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("VELTILE_TEST_HOST_FD", fd.to_string())
            .env(
                "VELTILE_TEST_RECORD_EXPECTATION",
                serde_json::to_string(&fixture_expected(&records)?)?,
            );
        // SAFETY: pre_exec only invokes async-signal-safe fcntl on the exact
        // child endpoint. All other descriptors retain CLOEXEC.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        drop(child_end);
        let exchange = (|| -> io::Result<()> {
            // Local self-image pin is fixture-only, not app authority.
            let captured = crate::firecracker::PinnedHostChild::capture(
                &child,
                &image,
                &pin,
                hash_executable,
            )?;
            if captured.verify_stream(&parent).is_ok() {
                return Err(hold("socketpair incorrectly authenticated direct child"));
            }
            drop(captured);
            send(&parent, frame(Stage::Records), Some(&records), deadline())?;
            if receive(&parent, frame(Stage::Receipt), deadline())?.is_some() {
                return Err(hold("rights fixture receipt carried descriptors"));
            }
            Ok(())
        })();
        drop(parent);
        finish_fixture_child(&mut child, &exchange)?;
        drop(records);
        fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn child_fixture_receive_rights() -> io::Result<()> {
        let Some(fd) = std::env::var_os("VELTILE_TEST_HOST_FD") else {
            return Ok(());
        };
        let fd: RawFd = fd
            .to_str()
            .ok_or_else(|| hold("invalid child fd"))?
            .parse()
            .map_err(io::Error::other)?;
        if fd < 3 {
            return Err(hold("fixture descriptor not private"));
        }
        // SAFETY: fixture parent intentionally inherits just this descriptor
        // into this exact test subprocess and transfers its ownership.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let records = receive(
            &stream,
            frame(Stage::Records),
            Instant::now() + Duration::from_secs(30),
        )?
        .ok_or_else(|| hold("missing fixture records"))?;
        records.verify_named(&serde_json::from_str(
            &std::env::var("VELTILE_TEST_RECORD_EXPECTATION").map_err(io::Error::other)?,
        )?)?;
        send(
            &stream,
            frame(Stage::Receipt),
            None,
            Instant::now() + Duration::from_secs(30),
        )
    }
    fn fixture_nonce() -> io::Result<[u8; 32]> {
        use std::io::Read as _;
        let mut nonce = [0_u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        if nonce == [0; 32] {
            return Err(hold("fixture nonce is null"));
        }
        Ok(nonce)
    }
    fn nonce_text(value: &[u8; 32]) -> String {
        use std::fmt::Write as _;
        value
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }
    fn listener_frame(stage: Stage, nonce: [u8; 32]) -> Frame {
        Frame {
            stage,
            nonce,
            digest: [7; 32],
        }
    }
    fn fixture_accept(
        listener: &std::os::unix::net::UnixListener,
        deadline: Instant,
    ) -> io::Result<UnixStream> {
        listener.set_nonblocking(true)?;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    remaining(deadline)?;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
    }
    fn fixture_exchange(
        listener: &std::os::unix::net::UnixListener,
        child: &std::process::Child,
        executable: (&File, &str),
        nonce: [u8; 32],
        records: &Records,
    ) -> io::Result<()> {
        let (image, pin) = executable;
        let cap = Instant::now() + Duration::from_secs(120);
        let stream = fixture_accept(listener, cap)?;
        let peer =
            crate::firecracker::PinnedHostChild::capture(child, image, pin, hash_executable)?;
        peer.verify_stream(&stream)?;
        assert!(receive(&stream, listener_frame(Stage::Hello, nonce), cap)?.is_none());
        peer.verify_stream(&stream)?;
        send(
            &stream,
            listener_frame(Stage::Records, nonce),
            Some(records),
            cap,
        )?;
        assert!(receive(&stream, listener_frame(Stage::Receipt, nonce), cap)?.is_none());
        peer.verify_stream(&stream)?;
        send(&stream, listener_frame(Stage::Receipt, nonce), None, cap)?;
        Ok(())
    }
    #[test]
    #[ignore = "Requires actual fresh Linux AF_UNIX pathname listener and PIDFS; no provider"]
    fn actual_listener_mutual_child_parent_pidfs_and_rights() -> io::Result<()> {
        use std::os::unix::{net::UnixListener, process::CommandExt as _};
        use std::process::Command;
        let (path, records) = fixture("listener")?;
        let socket = path.join("listener.sock");
        let listener = UnixListener::bind(&socket)?;
        let executable = std::env::current_exe()?;
        let image = File::open(&executable)?;
        let pin = hash_executable(&image)?;
        let nonce = fixture_nonce()?;
        // SAFETY: current process is live; syscall returns owned PIDFS fd.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0_u32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pidfd_open transfers new owned descriptor.
        let parent_fd =
            unsafe { OwnedFd::from_raw_fd(i32::try_from(raw).map_err(io::Error::other)?) };
        let inherited = parent_fd.as_raw_fd();
        let mut command = Command::new(&executable);
        command
            .args([
                "--exact",
                "firecracker_routes::host_channel::tests::child_fixture_connect_listener",
                "--nocapture",
            ])
            .env("VELTILE_TEST_LISTENER", &socket)
            .env("VELTILE_TEST_LISTENER_NONCE", nonce_text(&nonce))
            .env("VELTILE_TEST_LISTENER_EXE_SHA", &pin)
            .env("VELTILE_TEST_PARENT_PIDFD", inherited.to_string())
            .env(
                "VELTILE_TEST_RECORD_EXPECTATION",
                serde_json::to_string(&fixture_expected(&records)?)?,
            );
        // SAFETY: only async-signal-safe fcntl on parent's exact PIDFS fd.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(inherited, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let result = fixture_exchange(&listener, &child, (&image, &pin), nonce, &records);
        let status = child.wait()?;
        if !status.success() {
            return Err(hold("listener child did not complete"));
        }
        result?;
        drop(listener);
        drop(records);
        fs::remove_dir_all(path)?;
        Ok(())
    }
    #[test]
    fn child_fixture_connect_listener() -> io::Result<()> {
        let Some(socket) = std::env::var_os("VELTILE_TEST_LISTENER") else {
            return Ok(());
        };
        let nonce = super::super::hex32(
            &std::env::var("VELTILE_TEST_LISTENER_NONCE").map_err(io::Error::other)?,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        let pin = std::env::var("VELTILE_TEST_LISTENER_EXE_SHA").map_err(io::Error::other)?;
        let inherited: RawFd = std::env::var("VELTILE_TEST_PARENT_PIDFD")
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        if inherited < 3 {
            return Err(hold("bad inherited fixture PIDFS descriptor"));
        }
        // SAFETY: fixture parent explicitly passed just its own pidfd.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(inherited) };
        let image = File::open(std::env::current_exe()?)?;
        let stream = UnixStream::connect(socket)?;
        let cap = Instant::now() + Duration::from_secs(120);
        crate::firecracker::verify_fixture_parent(
            &stream,
            &parent_fd,
            &image,
            &pin,
            hash_executable,
        )?;
        send(&stream, listener_frame(Stage::Hello, nonce), None, cap)?;
        let records = receive(&stream, listener_frame(Stage::Records, nonce), cap)?
            .ok_or_else(|| hold("missing listener records"))?;
        crate::firecracker::verify_fixture_parent(
            &stream,
            &parent_fd,
            &image,
            &pin,
            hash_executable,
        )?;
        records.verify_named(&serde_json::from_str(
            &std::env::var("VELTILE_TEST_RECORD_EXPECTATION").map_err(io::Error::other)?,
        )?)?;
        send(&stream, listener_frame(Stage::Receipt, nonce), None, cap)?;
        assert!(receive(&stream, listener_frame(Stage::Receipt, nonce), cap)?.is_none());
        Ok(())
    }
    #[test]
    fn host_frame_v1_golden_corpus_matches_app_spec() -> io::Result<()> {
        let corpus: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/host-frame-v1.json"))?;
        for (name, stage) in [
            ("hello", Stage::Hello),
            ("records", Stage::Records),
            ("receipt", Stage::Receipt),
        ] {
            let rendered = Frame {
                stage,
                nonce: [34; 32],
                digest: [51; 32],
            }
            .bytes()?
            .iter()
            .fold(String::new(), |mut text, byte| {
                use std::fmt::Write as _;
                let _ = write!(text, "{byte:02x}");
                text
            });
            assert_eq!(corpus[name], rendered);
        }
        Ok(())
    }

    fn direct_fixture_fd(name: &str) -> io::Result<RawFd> {
        let fd: RawFd = std::env::var(name)
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        if fd < 3 {
            return Err(hold("cross-app inherited fd outside private range"));
        }
        Ok(fd)
    }

    fn adopt_direct_fixture_fd(fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: The explicitly invoked test child has already rejected
        // aliased operands. Restore CLOEXEC before adopting each exact fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags != 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(hold("cross-app inherited fd has wrong flags"));
        }
        // SAFETY: exact live, distinct inherited fixture fd, close-on-drop only.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn verify_fixture_no_unintended_fd() -> io::Result<()> {
        let raw = std::env::var("VELTILE_TEST_ROUTE_REFUSED_FD").map_err(io::Error::other)?;
        let (dev, ino) = raw
            .split_once(':')
            .ok_or_else(|| hold("fixture sentinel identity malformed"))?;
        let expected = (
            dev.parse::<u64>().map_err(io::Error::other)?,
            ino.parse::<u64>().map_err(io::Error::other)?,
        );
        for leaf in fs::read_dir("/proc/self/fd")? {
            let path = leaf?.path();
            match fs::metadata(path) {
                Ok(meta) if (meta.dev(), meta.ino()) == expected => {
                    return Err(hold("unintended fixture descriptor survived exec"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "Only direct cross-executable vmcrate fixture invokes this test; no provider"]
    fn cross_app_fixture_connect_listener() -> io::Result<()> {
        let directory = direct_fixture_fd("VELTILE_TEST_ROUTE_DIRFD")?;
        let parent = direct_fixture_fd("VELTILE_TEST_ROUTE_PARENT_PIDFD")?;
        if directory == parent {
            return Err(hold("cross-app inherited fds are aliased"));
        }
        let directory = File::from(adopt_direct_fixture_fd(directory)?);
        let parent = adopt_direct_fixture_fd(parent)?;
        checked_file(&directory, Kind::Directory)?;
        verify_fixture_no_unintended_fd()?;
        let local = format!("/proc/self/fd/{}/control.sock", directory.as_raw_fd());
        let nonce = super::super::hex32(
            &std::env::var("VELTILE_TEST_ROUTE_NONCE").map_err(io::Error::other)?,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        let pin = std::env::var("VELTILE_TEST_ROUTE_PARENT_SHA").map_err(io::Error::other)?;
        let expectation = std::env::var("VELTILE_TEST_ROUTE_RECORDS").map_err(io::Error::other)?;
        if expectation.len() > 4096 {
            return Err(hold("cross-app fixture record expectation exceeds bound"));
        }
        let expectation: ExpectedRecords = serde_json::from_str(&expectation)?;
        // Fixture-only parent pin from the actual paired test program, never
        // a production permit. Kernel PPID and PIDFS still must match.
        // SAFETY: getppid has no arguments and reads current kernel parent.
        let image = File::open(format!("/proc/{}/exe", unsafe { libc::getppid() }))?;
        let stream = UnixStream::connect(local)?;
        let cap = Instant::now() + Duration::from_secs(120);
        crate::firecracker::verify_fixture_parent(&stream, &parent, &image, &pin, hash_executable)?;
        send(&stream, listener_frame(Stage::Hello, nonce), None, cap)?;
        let records = receive(&stream, listener_frame(Stage::Records, nonce), cap)?
            .ok_or_else(|| hold("cross-app fixture records missing"))?;
        crate::firecracker::verify_fixture_parent(&stream, &parent, &image, &pin, hash_executable)?;
        records.verify_named(&expectation)?;
        if identity(&directory)? != identity(&records.directory)? {
            return Err(hold("cross-app fixture receives a different directory"));
        }
        send(&stream, listener_frame(Stage::Receipt, nonce), None, cap)?;
        if receive(&stream, listener_frame(Stage::Receipt, nonce), cap)?.is_some() {
            return Err(hold("cross-app fixture receipt carried rights"));
        }
        records.verify_named(&expectation)?;
        Ok(())
    }
}
