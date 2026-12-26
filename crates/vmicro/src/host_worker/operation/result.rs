//! Bounded one-frame operation receipt after durable root publication.
//! The inherited writer is authenticated and restricted by Entrance.
use crate::host_worker::authority::boottime_ms;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;

const MAX_FRAME: usize = 64 * 1024;

fn hold() -> io::Error {
    io::Error::other("HOLD: transient operation result channel unconfirmed")
}

fn frame(raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        return Err(hold());
    }
    let length = u32::try_from(raw.len()).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(raw.len() + 4);
    bytes.extend(length.to_be_bytes());
    bytes.extend(raw);
    Ok(bytes)
}

fn nonblocking(writer: &File) -> io::Result<()> {
    let fd = writer.as_raw_fd();
    // SAFETY: the owned, authenticated inherited result descriptor only.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE != libc::O_WRONLY {
        return Err(hold());
    }
    // SAFETY: modify only the result writer's status flags, not descriptor
    // identity or the distinct broker's read end.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn wait_writable(writer: &File, deadline_ms: u64) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: writer.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        let remaining = deadline_ms
            .checked_sub(boottime_ms()?)
            .filter(|ms| *ms != 0)
            .ok_or_else(hold)?;
        let timeout = i32::try_from(remaining.min(i32::MAX as u64)).map_err(io::Error::other)?;
        // SAFETY: one bounded initialized pollfd and finite timeout.
        let status = unsafe { libc::poll(&raw mut poll, 1, timeout) };
        if status < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if status != 1
            || poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
            || poll.revents & libc::POLLOUT == 0
            || boottime_ms()? >= deadline_ms
        {
            return Err(hold());
        }
        return Ok(());
    }
}

/// Exactly one bounded 4-byte big-endian size plus canonical receipt.
/// Returning drops the sole writer, producing EOF. Never retry an uncertain
/// operation because its result delivery failed.
pub(super) fn write_result(mut writer: File, raw: &[u8], deadline_ms: u64) -> io::Result<()> {
    let bytes = frame(raw)?;
    nonblocking(&writer)?;
    let mut written = 0;
    while written < bytes.len() {
        wait_writable(&writer, deadline_ms)?;
        match writer.write(&bytes[written..]) {
            Ok(0) => return Err(hold()),
            Ok(count) => written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
    if boottime_ms()? >= deadline_ms {
        return Err(hold());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_FRAME, frame};

    #[test]
    fn transient_result_frame_exact_big_endian_binary_and_bounded_size() {
        let payload = b"{\"kind\":\"observed\"}";
        let mut expected = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        expected.extend(payload);
        assert_eq!(frame(payload).unwrap(), expected);
        assert_eq!(frame(&vec![1; MAX_FRAME]).unwrap().len(), MAX_FRAME + 4);
        assert!(frame(&[]).is_err());
        assert!(frame(&vec![1; MAX_FRAME + 1]).is_err());
    }
}
