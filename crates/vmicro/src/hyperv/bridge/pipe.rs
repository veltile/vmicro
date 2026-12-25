//! Single-instance, same-account local Windows named-pipe server.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
    ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::super::{VmId, rpc_pipe};

const BUFFER: u32 = 16 * 1024;

pub(super) struct OwnerPipe(File);

impl OwnerPipe {
    pub(super) fn reserve(id: VmId) -> io::Result<Self> {
        let path = rpc_pipe(id);
        let path = path
            .to_str()
            .ok_or_else(|| io::Error::other("invalid pipe path"))?;
        let name: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let descriptor = private_descriptor()?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: both pointers describe live, initialized objects;
        // CreateNamedPipeW copies the non-inheritable security descriptor
        // and returns an independent server handle.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                &raw const attrs,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful CreateNamedPipeW returns a unique owned handle.
        Ok(Self(unsafe { File::from_raw_handle(handle) }))
    }

    pub(super) fn admit_client(&mut self) -> io::Result<bool> {
        // SAFETY: handle is open in synchronous, nonblocking pipe mode;
        // there is no overlapped state to supply.
        let ok = unsafe { ConnectNamedPipe(self.0.as_raw_handle(), ptr::null_mut()) };
        if ok != 0 {
            return self.has_client();
        }
        let error = io::Error::last_os_error();
        match code(&error) {
            Some(ERROR_PIPE_CONNECTED) => self.has_client(),
            Some(ERROR_PIPE_LISTENING) => Ok(false),
            Some(ERROR_NO_DATA) => {
                self.release_client()?;
                Ok(false)
            }
            _ => Err(error),
        }
    }

    fn has_client(&self) -> io::Result<bool> {
        let mut pid = 0;
        // SAFETY: PID result points to a writable u32 and this owns the
        // pipe. Do not treat success of ConnectNamedPipe in PIPE_NOWAIT
        // as a connection by itself after a previous disconnect.
        let result = unsafe { GetNamedPipeClientProcessId(self.0.as_raw_handle(), &raw mut pid) };
        if result != 0 {
            return Ok(pid != 0);
        }
        let error = io::Error::last_os_error();
        if closed(&error) || code(&error) == Some(ERROR_PIPE_LISTENING) {
            return Ok(false);
        }
        Err(error)
    }

    pub(super) fn release_client(&mut self) -> io::Result<()> {
        // SAFETY: the still-open server handle is uniquely owned here.
        let ok = unsafe { DisconnectNamedPipe(self.0.as_raw_handle()) };
        if ok != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if closed(&error) { Ok(()) } else { Err(error) }
    }
}

impl Read for OwnerPipe {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut available = 0;
        // SAFETY: the pipe handle is valid; the only non-null output points
        // to a local writable u32. This is the only server read stream.
        let ok = unsafe {
            PeekNamedPipe(
                self.0.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut available,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            return if closed(&error) { Ok(0) } else { Err(error) };
        }
        if available == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = bytes.len().min(available as usize);
        self.0.read(&mut bytes[..len])
    }
}

impl Write for OwnerPipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.0.write(bytes) {
            Ok(0) => Err(io::ErrorKind::WouldBlock.into()),
            result => result,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn code(error: &io::Error) -> Option<u32> {
    error
        .raw_os_error()
        .and_then(|value| u32::try_from(value).ok())
}

fn closed(error: &io::Error) -> bool {
    matches!(
        code(error),
        Some(ERROR_PIPE_NOT_CONNECTED | ERROR_BROKEN_PIPE | ERROR_NO_DATA)
    )
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: this pointer is owned and was returned by an API whose
        // allocator contract specifically requires LocalFree.
        unsafe { LocalFree(self.0) };
    }
}

fn private_descriptor() -> io::Result<LocalAllocation> {
    let sid = token_sid()?;
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: SDDL is NUL-terminated, output points to a live pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(LocalAllocation(descriptor))
    }
}

fn token_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: use the process pseudo-handle and supply one writable token handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken supplied a new closable handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // TOKEN_USER and the maximum Windows SID fit in this aligned buffer.
    let mut info = [0usize; 32];
    let len = u32::try_from(size_of_val(&info)).map_err(io::Error::other)?;
    let mut returned = 0;
    // SAFETY: the aligned buffer is writable for len bytes and keeps the
    // returned SID storage alive until ConvertSidToStringSidW completes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            info.as_mut_ptr().cast(),
            len,
            &raw mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if (returned as usize) < size_of::<TOKEN_USER>() || returned > len {
        return Err(io::Error::other("invalid token user buffer length"));
    }
    // SAFETY: a successful TokenUser result initializes TOKEN_USER at
    // the first suitably aligned byte. It owns no separate allocation.
    let current = unsafe { &*info.as_ptr().cast::<TOKEN_USER>() };
    let mut text = ptr::null_mut();
    // SAFETY: SID points inside the still-live token-user output.
    let ok = unsafe { ConvertSidToStringSidW(current.User.Sid, &raw mut text) };
    if ok == 0 || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalAllocation(text.cast());
    for index in 0..192 {
        // SAFETY: the API returns a NUL-terminated UTF-16 SID, so no read
        // follows its terminator; 192 is also a conservative format cap.
        if unsafe { *text.add(index) } == 0 {
            // SAFETY: these index code units were read before the terminator.
            let units = unsafe { std::slice::from_raw_parts(text, index) };
            return String::from_utf16(units).map_err(io::Error::other);
        }
    }
    Err(io::Error::other("unexpectedly long account SID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_pipe_is_exclusive_and_supports_a_real_local_round_trip() {
        let stem = format!(
            "{:032x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                ^ u128::from(std::process::id())
        );
        let id = VmId::parse(&stem).unwrap();
        let mut server = OwnerPipe::reserve(id).unwrap();
        assert!(OwnerPipe::reserve(id).is_err());
        let mut client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(rpc_pipe(id))
            .unwrap();
        assert!(server.admit_client().unwrap());
        client.write_all(b"test").unwrap();
        let mut bytes = [0u8; 4];
        server.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"test");
        server.write_all(b"ack!").unwrap();
        client.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ack!");
    }
}
