//! Exact private root worker stream framing. No caller-selected descriptors,
//! unsolicited rights, trailing bytes or reusable handshakes.
use super::{boottime_ms, hold};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const MAX_FRAME: usize = 16 * 1024;
const RIGHTS: usize = 7;

fn remaining(deadline: u64) -> io::Result<Duration> {
    let left = deadline
        .checked_sub(boottime_ms()?)
        .filter(|n| *n > 0 && *n <= 20_000)
        .ok_or_else(hold)?;
    Ok(Duration::from_millis(left))
}
fn abi<S: TryInto<T>, T>(value: S) -> io::Result<T> {
    value.try_into().map_err(|_| hold())
}

fn recv_no_rights(stream: &UnixStream, bytes: &mut [u8], deadline: u64) -> io::Result<usize> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: plain writable iovec; no control buffer, Linux discards
    // unsolicited rights and signals truncation rather than adopting them.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    let count = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if msg.msg_controllen != 0 || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(hold());
    }
    usize::try_from(count).map_err(io::Error::other)
}
fn read_exact(stream: &UnixStream, mut bytes: &mut [u8], deadline: u64) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = recv_no_rights(stream, bytes, deadline)?;
        if count == 0 || count > bytes.len() {
            return Err(hold());
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}
fn body(stream: &UnixStream, header: [u8; 4], deadline: u64) -> io::Result<Vec<u8>> {
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(io::Error::other)?;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(hold());
    }
    let mut bytes = vec![0; length];
    read_exact(stream, &mut bytes, deadline)?;
    Ok(bytes)
}
pub(in crate::host_worker) fn challenge(stream: &UnixStream, deadline: u64) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    read_exact(stream, &mut header, deadline)?;
    body(stream, header, deadline)
}
fn write_all(stream: &UnixStream, mut bytes: &[u8], deadline: u64) -> io::Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        // SAFETY: held stream and readable bounded slice; no SIGPIPE.
        let count = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if count <= 0 {
            return Err(hold());
        }
        let count = usize::try_from(count).map_err(io::Error::other)?;
        if count > bytes.len() {
            return Err(hold());
        }
        bytes = &bytes[count..];
    }
    Ok(())
}
pub(in crate::host_worker) fn hello(
    stream: &UnixStream,
    bytes: &[u8],
    deadline: u64,
) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&bytes.len()) {
        return Err(hold());
    }
    write_all(
        stream,
        &u32::try_from(bytes.len())
            .map_err(io::Error::other)?
            .to_be_bytes(),
        deadline,
    )?;
    write_all(stream, bytes, deadline)?;
    stream.shutdown(std::net::Shutdown::Write)
}

#[repr(align(8))]
struct Control([u8; 128]);

/// Adopt every delivered kernel fd before testing cardinality/truncation,
/// so any malformed or extra bundle closes all accepted descriptors.
fn collect_rights(msg: &libc::msghdr, control: &Control) -> io::Result<Vec<OwnedFd>> {
    let received: usize = abi(msg.msg_controllen)?;
    let base = control.0.as_ptr() as usize;
    let end = base.checked_add(received).ok_or_else(hold)?;
    if received > control.0.len() {
        return Err(hold());
    }
    let mut files = Vec::new();
    let mut groups = 0_usize;
    let mut invalid = false;
    // SAFETY: kernel-produced control buffer retained for traversal.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        let pos = cmsg as usize;
        if pos < base
            || pos
                .checked_add(size_of::<libc::cmsghdr>())
                .ok_or_else(hold)?
                > end
        {
            return Err(hold());
        }
        // SAFETY: CMSG points at aligned kernel-generated header within the buffer.
        let header = unsafe { &*cmsg };
        let size: usize = abi(header.cmsg_len)?;
        let minimum: usize = abi(unsafe { libc::CMSG_LEN(0) })?;
        if pos < base || pos.checked_add(size).ok_or_else(hold)? > end || size < minimum {
            return Err(hold());
        }
        if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
            groups += 1;
            let data_len = size - minimum;
            let count = data_len / size_of::<RawFd>();
            invalid |= !data_len.is_multiple_of(size_of::<RawFd>());
            invalid |= !adopt_descriptors(cmsg, count, &mut files);
        } else {
            invalid = true;
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    if invalid
        || groups != 1
        || files.len() != RIGHTS
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
    {
        return Err(hold());
    }
    verify_rights(&files)?;
    Ok(files)
}
// cmsg payload has already been bounded and is kernel-delivered SCM_RIGHTS.
fn adopt_descriptors(cmsg: *mut libc::cmsghdr, count: usize, files: &mut Vec<OwnedFd>) -> bool {
    let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<RawFd>();
    let mut valid = true;
    for index in 0..count {
        let raw = unsafe { std::ptr::read_unaligned(data.add(index)) };
        if raw < 0 {
            valid = false;
            continue;
        }
        // SAFETY: delivered SCM_RIGHTS owns a new process fd.
        files.push(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    valid
}
fn verify_rights(files: &[OwnedFd]) -> io::Result<()> {
    for file in files {
        // SAFETY: held exact delivered descriptor, query flags only.
        let fd_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
            || status < 0
            || status & libc::O_ACCMODE != libc::O_RDONLY
            || status & libc::O_PATH != 0
        {
            return Err(hold());
        }
    }
    Ok(())
}
use std::os::fd::RawFd;

pub(in crate::host_worker) fn envelope(
    stream: &UnixStream,
    deadline: u64,
) -> io::Result<(Vec<u8>, [OwnedFd; RIGHTS])> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut header = [0; 4];
    let mut control = Control([0; 128]);
    let mut iov = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    // SAFETY: live initialized control/iov memory; CLOEXEC on every received fd.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr().cast();
    let space = unsafe {
        libc::CMSG_SPACE(u32::try_from(RIGHTS * size_of::<RawFd>()).map_err(io::Error::other)?)
    };
    msg.msg_controllen = abi(space)?;
    let got = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    let files = collect_rights(&msg, &control)?;
    let count = usize::try_from(got).map_err(io::Error::other)?;
    if !(1..=header.len()).contains(&count) {
        return Err(hold());
    }
    read_exact(stream, &mut header[count..], deadline)?;
    let bytes = body(stream, header, deadline)?;
    if recv_no_rights(stream, &mut [0], deadline)? != 0 {
        return Err(hold());
    }
    let exact = files.try_into().map_err(|_| hold())?;
    Ok((bytes, exact))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_bundle(
        stream: &UnixStream,
        raw: &File,
        count: usize,
        trailing: bool,
    ) -> io::Result<()> {
        let mut header = 2_u32.to_be_bytes();
        let mut iov = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        let mut control = Control([0; 128]);
        // SAFETY: valid initialized control and iovec buffers, all descriptors borrowed.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        if count > 0 {
            msg.msg_control = control.0.as_mut_ptr().cast();
            let bytes = u32::try_from(count * size_of::<RawFd>()).map_err(io::Error::other)?;
            msg.msg_controllen = abi(unsafe { libc::CMSG_SPACE(bytes) })?;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            assert!(!cmsg.is_null());
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = abi(libc::CMSG_LEN(bytes))?;
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for index in 0..count {
                    data.add(index).write_unaligned(raw.as_raw_fd());
                }
            }
        }
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
        assert_eq!(sent, 4);
        let deadline = boottime_ms()? + 5_000;
        write_all(stream, if trailing { b"{}x" } else { b"{}" }, deadline)?;
        stream.shutdown(std::net::Shutdown::Write)
    }

    use std::fs::File;
    #[test]
    fn exact_transport_adopts_seven_readonly_rights_and_refuses_extra_missing_or_trailing()
    -> io::Result<()> {
        let raw = File::open("/dev/null")?;
        for (count, trailing, accepted) in [
            (7, false, true),
            (0, false, false),
            (6, false, false),
            (8, false, false),
            (7, true, false),
        ] {
            let (sender, receiver) = UnixStream::pair()?;
            send_bundle(&sender, &raw, count, trailing)?;
            let got = envelope(&receiver, boottime_ms()? + 5_000);
            assert_eq!(got.is_ok(), accepted);
            if let Ok((bytes, files)) = got {
                assert_eq!(bytes, b"{}");
                assert_eq!(files.len(), 7);
            }
        }
        Ok(())
    }
}
