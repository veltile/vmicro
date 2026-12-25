//! Deadline-bounded capture for the Hyper-V PowerShell adapter.

use std::io;
use std::io::Read;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use super::capture_powershell_flags;

#[link(name = "Kernel32")]
unsafe extern "system" {
    fn PeekNamedPipe(
        pipe: RawHandle,
        buffer: *mut std::ffi::c_void,
        buffer_size: u32,
        bytes_read: *mut u32,
        total_bytes_available: *mut u32,
        bytes_left_this_message: *mut u32,
    ) -> i32;
}

const ERROR_BROKEN_PIPE: i32 = 109;
const POLL_DELAY: Duration = Duration::from_millis(20);

/// Launch one local non-interactive PowerShell, enforcing a single
/// deadline on both child completion and a real stdout EOF. A descendant
/// retaining the write end does not make this caller wait indefinitely.
pub(super) fn capture(
    executable: &Path,
    script: &str,
    maximum: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    if Instant::now() >= deadline {
        return Err("PowerShell deadline expired before dispatch".into());
    }
    let script =
        format!("$ErrorActionPreference = 'Stop'; try {{ {script} }} catch {{ exit 1 }}; exit 0");
    let mut child = Command::new(executable)
        .args(capture_powershell_flags(&script))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot start PowerShell: {error}"))?;
    let result = collect(&mut child, maximum, deadline);
    if result.is_err() && child.try_wait().ok().flatten().is_none() {
        // This is the owned PowerShell child process handle, not a VM,
        // another process discovered by PID, or proof of provider rollback.
        let _ = child.kill();
    }
    result
}

/// Read exactly one expected readiness line through the owned child's stdout
/// pipe without waiting for that long-lived child to exit.
pub(super) fn await_ready(
    child: &mut Child,
    expected: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    let mut stdout = child.stdout.take().ok_or("missing bridge readiness pipe")?;
    let mut read = Vec::with_capacity(expected.len());
    let mut buffer = [0; 128];
    loop {
        if Instant::now() >= deadline {
            return Err("Hyper-V bridge readiness deadline expired".into());
        }
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("Hyper-V bridge exited before readiness".into());
        }
        match pipe_pending(stdout.as_raw_handle()).map_err(|error| error.to_string())? {
            PipePoll::Eof => return Err("Hyper-V bridge closed readiness pipe".into()),
            PipePoll::Pending => std::thread::sleep(
                POLL_DELAY.min(deadline.saturating_duration_since(Instant::now())),
            ),
            PipePoll::Data(available) => {
                if available > expected.len().saturating_sub(read.len()) || available > buffer.len()
                {
                    return Err("Hyper-V bridge readiness line exceeded its bound".into());
                }
                let count = stdout
                    .read(&mut buffer[..available])
                    .map_err(|error| error.to_string())?;
                if count == 0 {
                    return Err("Hyper-V bridge closed readiness pipe".into());
                }
                read.extend_from_slice(&buffer[..count]);
                if !expected.starts_with(&read) {
                    return Err("Hyper-V bridge returned the wrong readiness identity".into());
                }
                if read == expected && Instant::now() < deadline {
                    return Ok(());
                }
            }
        }
    }
}

fn collect(child: &mut Child, maximum: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or("cannot capture PowerShell stdout")?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    let mut eof = false;
    loop {
        if Instant::now() >= deadline {
            return Err(
                "PowerShell stdout and process did not complete before the deadline".into(),
            );
        }
        let status = child
            .try_wait()
            .map_err(|error| format!("cannot wait for PowerShell: {error}"))?;
        if let Some(status) = status.filter(|status| !status.success()) {
            return Err(format!("PowerShell failed: {status}"));
        }
        match if eof {
            PipePoll::Eof
        } else {
            pipe_pending(stdout.as_raw_handle())
                .map_err(|error| format!("cannot inspect PowerShell stdout: {error}"))?
        } {
            PipePoll::Eof => eof = true,
            PipePoll::Pending => {}
            PipePoll::Data(available) => {
                let limit = maximum.saturating_sub(bytes.len());
                if available > limit {
                    return Err("PowerShell stdout exceeded the capture bound".into());
                }
                let read = available.min(buffer.len());
                // This is the sole read handle, and Peek reported that
                // exactly this many bytes may be consumed without waiting.
                let count = stdout
                    .read(&mut buffer[..read])
                    .map_err(|error| format!("cannot read PowerShell stdout: {error}"))?;
                if count == 0 {
                    eof = true;
                } else {
                    bytes.extend_from_slice(&buffer[..count]);
                    continue;
                }
            }
        }
        if eof && status.is_some() {
            if Instant::now() < deadline {
                return Ok(bytes);
            }
            return Err("PowerShell completed after the deadline".into());
        }
        std::thread::sleep(POLL_DELAY.min(deadline.saturating_duration_since(Instant::now())));
    }
}

enum PipePoll {
    Eof,
    Pending,
    Data(usize),
}

fn pipe_pending(handle: RawHandle) -> io::Result<PipePoll> {
    let mut available = 0;
    // SAFETY: the caller owns the live anonymous pipe handle; there are no
    // concurrent readers. The only non-null output points to a writable u32.
    let result = unsafe {
        PeekNamedPipe(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &raw mut available,
            ptr::null_mut(),
        )
    };
    if result != 0 {
        return Ok(if available == 0 {
            PipePoll::Pending
        } else {
            PipePoll::Data(available as usize)
        });
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_BROKEN_PIPE) {
        return Ok(PipePoll::Eof);
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdout_requires_successful_process_exit_and_is_bounded() {
        // Ordinary local Windows PowerShell; these scripts never load Hyper-V.
        let executable = Path::new("powershell.exe");
        let deadline = || Instant::now() + Duration::from_secs(20);
        let output = capture(executable, "[Console]::Out.Write('test')", 4, deadline()).unwrap();
        assert_eq!(output, b"test");
        let over =
            capture(executable, "[Console]::Out.Write('exceeds')", 4, deadline()).unwrap_err();
        assert!(over.contains("capture bound"));
        assert!(
            capture(
                executable,
                "[Console]::Out.Write('test'); exit 3",
                4,
                deadline()
            )
            .is_err()
        );
        assert!(
            capture(
                executable,
                "[Console]::Out.Write('test')",
                4,
                Instant::now()
            )
            .is_err()
        );
    }
}
