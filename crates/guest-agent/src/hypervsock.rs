//! Linux Hyper-V socket client (`hv_sock`) used by Hyper-V guests.
#[cfg(target_os = "linux")]
use std::time::Instant;
use std::{io, os::unix::net::UnixStream, time::Duration};

/// Linux `AF_HYPERV` address family number.
pub const AF_HYPERV: u16 = 43;
/// Delay between failed Hyper-V socket connection attempts.
pub const RETRY_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum time spent retrying a Hyper-V socket connection.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(30);
/// Maximum guest transport frame accepted by this planning layer.
pub const MAX_FRAME_BYTES: usize = 6 * 1024 * 1024;

/// Explicit bounds for one transport operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoBudget {
    /// Maximum accepted frame size, capped by [`MAX_FRAME_BYTES`].
    pub max_frame_bytes: usize,
    /// Timeout supplied to the eventual platform transport.
    pub timeout_ms: u64,
}
impl IoBudget {
    /// Reject zero or oversized operation limits.
    ///
    /// # Errors
    ///
    /// Returns a static rejection label when a limit is zero or the frame
    /// cap exceeds [`MAX_FRAME_BYTES`].
    pub const fn validate(self) -> Result<Self, &'static str> {
        if self.max_frame_bytes == 0
            || self.max_frame_bytes > MAX_FRAME_BYTES
            || self.timeout_ms == 0
        {
            return Err("hypervsock_io_budget_invalid");
        }
        Ok(self)
    }
}

/// Validate a complete frame against explicit bounds without performing I/O.
///
/// # Errors
///
/// Returns a static rejection label when the budget is invalid or the
/// frame exceeds the budget's cap.
pub fn decode_frame(frame: &[u8], budget: IoBudget) -> Result<&[u8], &'static str> {
    budget.validate()?;
    if frame.len() > budget.max_frame_bytes {
        return Err("hypervsock_frame_too_large");
    }
    Ok(frame)
}

/// Parse a UUID-shaped or compact hexadecimal identifier into 16 bytes.
///
/// # Errors
///
/// Returns a description when the value does not carry exactly 16 bytes of
/// hexadecimal (with or without UUID dashes) or contains non-hex
/// characters.
pub fn parse_hex_id(value: &str) -> Result<[u8; 16], String> {
    let compact = value.replace('-', "");
    if compact.len() != 32 {
        return Err("identifier must contain exactly 16 bytes of hex".into());
    }
    let mut out = [0; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
            .map_err(|_| "identifier contains non-hex characters")?;
    }
    Ok(out)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Linux guest ABI layout for an `AF_HYPERV` socket address.
pub struct SockAddrHv {
    /// Address family, set to [`AF_HYPERV`].
    pub family: u16,
    /// Reserved ABI field, which must be zero.
    pub reserved: u16,
    /// Target VM identifier in network byte order.
    pub vmid: [u8; 16],
    /// Target service identifier in network byte order.
    pub service: [u8; 16],
}

/// Build the socket address for a target VM and service.
#[must_use]
pub const fn sockaddr_hv(vmid: [u8; 16], service: [u8; 16]) -> SockAddrHv {
    SockAddrHv {
        family: AF_HYPERV,
        reserved: 0,
        vmid,
        service,
    }
}

#[cfg(target_os = "linux")]
/// Connect to the target Hyper-V socket, retrying within [`CONNECT_BUDGET`].
///
/// # Errors
///
/// Returns the OS error of a failed `socket` call, or the last connect
/// error wrapped with the retry-budget note once [`CONNECT_BUDGET`] is
/// exhausted.
pub fn connect(vmid: [u8; 16], service: [u8; 16]) -> io::Result<UnixStream> {
    use std::os::fd::FromRawFd;
    use std::ptr;
    let deadline = Instant::now() + CONNECT_BUDGET;
    let mut last;
    loop {
        // SAFETY: `socket` takes no pointers and yields a fresh descriptor
        // this loop owns until it is closed or handed to `UnixStream`.
        let fd = unsafe { libc::socket(i32::from(AF_HYPERV), libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let addr = sockaddr_hv(vmid, service);
        // The `SockAddrHv` guest ABI layout is a fixed 36-byte struct, far
        // below `socklen_t::MAX`: the announced length cannot truncate.
        #[allow(clippy::cast_possible_truncation)]
        let addr_len = size_of_val(&addr) as libc::socklen_t;
        // SAFETY: `addr` is a valid `SockAddrHv` and `addr_len` its size
        // for the duration of the connect call.
        let rc = unsafe { libc::connect(fd, ptr::addr_of!(addr).cast(), addr_len) };
        if rc == 0 {
            return Ok(unsafe { UnixStream::from_raw_fd(fd) });
        }
        last = io::Error::last_os_error();
        // SAFETY: closing the descriptor this loop owns after the failed
        // connect.
        unsafe { libc::close(fd) };
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                last.kind(),
                format!("Hyper-V socket connect retry budget expired: {last}"),
            ));
        }
        std::thread::sleep(RETRY_INTERVAL.min(deadline - Instant::now()));
    }
}

#[cfg(not(target_os = "linux"))]
/// Return an unsupported error because `AF_HYPERV` requires a Linux guest.
///
/// # Errors
///
/// Always returns `io::ErrorKind::Unsupported`.
pub fn connect(_: [u8; 16], _: [u8; 16]) -> io::Result<UnixStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "hv_sock requires Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_vm_and_service_ids() {
        assert_eq!(
            parse_hex_id("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            [
                0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(parse_hex_id("xyz").is_err());
        assert!(parse_hex_id("0011").is_err());
    }
    #[test]
    fn address_carries_ids() {
        let a = sockaddr_hv([1; 16], [2; 16]);
        assert_eq!(a.family, 43);
        assert_eq!(a.vmid, [1; 16]);
        assert_eq!(a.service, [2; 16]);
    }
    #[test]
    fn bounded_frame_fixture_rejects_oversize_and_invalid_budget() {
        let budget = IoBudget {
            max_frame_bytes: 4,
            timeout_ms: 10,
        };
        assert_eq!(decode_frame(b"data", budget), Ok(&b"data"[..]));
        assert_eq!(
            decode_frame(b"large", budget),
            Err("hypervsock_frame_too_large")
        );
        assert_eq!(
            IoBudget {
                max_frame_bytes: MAX_FRAME_BYTES + 1,
                timeout_ms: 1
            }
            .validate(),
            Err("hypervsock_io_budget_invalid")
        );
    }
}
