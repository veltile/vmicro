//! Native Windows Hyper-V listener and verified peer stream.

use std::io::{self, Read, Write};
use std::ptr;
use windows_sys::Win32::Networking::WinSock::{
    AF_HYPERV, FIONBIO, INVALID_SOCKET, SOCK_STREAM, SOCKET, WSA_FLAG_NO_HANDLE_INHERIT,
    WSACleanup, WSADATA, WSAEWOULDBLOCK, WSAGetLastError, WSASocketW, WSAStartup, accept, bind,
    closesocket, ioctlsocket, listen, recv, send,
};
use windows_sys::Win32::System::Hypervisor::{HV_GUID_CHILDREN, HV_PROTOCOL_RAW, SOCKADDR_HV};
use windows_sys::core::GUID;

use super::super::{VmId, service_id};

pub(super) struct Winsock;

impl Winsock {
    pub(super) fn start() -> io::Result<Self> {
        let mut data = WSADATA::default();
        // SAFETY: WSAStartup receives an SDK struct of the exact expected size.
        let code = unsafe { WSAStartup(0x0202, &raw mut data) };
        if code == 0 {
            Ok(Self)
        } else {
            Err(io::Error::from_raw_os_error(code))
        }
    }
}

impl Drop for Winsock {
    fn drop(&mut self) {
        // SAFETY: one successful WSAStartup is balanced by this instance's drop.
        unsafe { WSACleanup() };
    }
}

pub(super) struct HvSocket(SOCKET);

impl HvSocket {
    pub(super) fn listener(port: u16) -> io::Result<Self> {
        // SAFETY: valid SDK constants, no optional protocol-info pointer.
        let raw = unsafe {
            WSASocketW(
                i32::from(AF_HYPERV),
                SOCK_STREAM,
                i32::try_from(HV_PROTOCOL_RAW).map_err(io::Error::other)?,
                ptr::null(),
                0,
                WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        let socket = Self::from_result(raw)?;
        socket.set_nonblocking()?;
        let addr = SOCKADDR_HV {
            Family: AF_HYPERV,
            Reserved: 0,
            VmId: HV_GUID_CHILDREN,
            ServiceId: GUID::from_u128(u128::from_be_bytes(service_id(port))),
        };
        let length = i32::try_from(size_of::<SOCKADDR_HV>()).map_err(io::Error::other)?;
        // SAFETY: address pointer names the exact initialized SDK structure,
        // valid for length bytes; the socket is owned by this object.
        check(unsafe { bind(socket.0, (&raw const addr).cast(), length) })?;
        // SAFETY: bind succeeded, listener handle is owned.
        check(unsafe { listen(socket.0, 4) })?;
        Ok(socket)
    }

    pub(super) fn accept_owned(&self, expected: VmId) -> io::Result<Option<Self>> {
        let mut addr = SOCKADDR_HV::default();
        let required = i32::try_from(size_of::<SOCKADDR_HV>()).map_err(io::Error::other)?;
        let mut length = required;
        // SAFETY: accept writes up to the supplied size to a fresh local
        // SDK address struct and updates the corresponding length.
        let raw = unsafe { accept(self.0, (&raw mut addr).cast(), &raw mut length) };
        let socket = match Self::from_result(raw) {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        };
        if length != required
            || addr.Family != AF_HYPERV
            || addr.Reserved != 0
            || !matches_guid(addr.VmId, expected)
        {
            // Drop only this rejected, owned accepted socket. Never forward
            // bytes for a different VM on a shared service GUID.
            return Ok(None);
        }
        socket.set_nonblocking()?;
        Ok(Some(socket))
    }

    fn from_result(raw: SOCKET) -> io::Result<Self> {
        if raw == INVALID_SOCKET {
            Err(last_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn set_nonblocking(&self) -> io::Result<()> {
        let mut value = 1;
        // SAFETY: this is a valid socket and value is one writable u32.
        check(unsafe { ioctlsocket(self.0, FIONBIO, &raw mut value) })
    }
}

impl Drop for HvSocket {
    fn drop(&mut self) {
        // SAFETY: the live socket handle is uniquely owned by this wrapper.
        unsafe { closesocket(self.0) };
    }
}

impl Read for HvSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let len = i32::try_from(bytes.len()).map_err(io::Error::other)?;
        // SAFETY: the buffer is writable for len bytes and the live socket
        // is uniquely owned while this call runs.
        let read = unsafe { recv(self.0, bytes.as_mut_ptr(), len, 0) };
        usize::try_from(read).map_err(|_| last_error())
    }
}

impl Write for HvSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = i32::try_from(bytes.len()).map_err(io::Error::other)?;
        // SAFETY: the buffer is readable for len bytes and the live socket
        // is uniquely owned while this call runs.
        let written = unsafe { send(self.0, bytes.as_ptr(), len, 0) };
        usize::try_from(written).map_err(|_| last_error())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check(status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

fn last_error() -> io::Error {
    // SAFETY: this no-argument function reads the thread-local Winsock status.
    let error = unsafe { WSAGetLastError() };
    if error == WSAEWOULDBLOCK {
        io::Error::from(io::ErrorKind::WouldBlock)
    } else {
        io::Error::from_raw_os_error(error)
    }
}

fn matches_guid(peer: GUID, expected: VmId) -> bool {
    let expected = GUID::from_u128(u128::from_be_bytes(expected.into_bytes()));
    peer.data1 == expected.data1
        && peer.data2 == expected.data2
        && peer.data3 == expected.data3
        && peer.data4 == expected.data4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_all_native_windows_guid_fields_against_the_exact_guest() {
        let expected = VmId::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let real = GUID::from_u128(0x00112233_4455_6677_8899_aabbccddeeff);
        assert!(matches_guid(real, expected));
        assert!(!matches_guid(
            GUID {
                data4: [0; 8],
                ..real
            },
            expected
        ));
        assert!(!matches_guid(GUID { data1: 0, ..real }, expected));
    }
}
