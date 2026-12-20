//! Scratch-only bootstrap for the pinned VZ route acceptance fixture.

use std::{
    ffi::OsString,
    io,
    sync::atomic::{AtomicBool, Ordering},
};

const LAB_MARKER: &[u8] = b"VELTILE_PRIVATE_ROUTE_LAB_V1\n";

fn sealed_role(marker: &[u8], role: &[u8]) -> io::Result<()> {
    if marker != LAB_MARKER || !matches!(role, b"guest-a\n" | b"guest-b\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lab image seal mismatch",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct BootAttempt(AtomicBool);

impl BootAttempt {
    /// Neither a failed validation nor a failed startup permits relaunch.
    /// The runtime has exactly one call site, after PID 1 install.
    fn once<T>(
        &self,
        pid: u32,
        args: impl IntoIterator<Item = OsString>,
        verify: impl FnOnce() -> io::Result<T>,
        start: impl FnOnce(T) -> io::Result<()>,
    ) -> io::Result<()> {
        if pid != 1 || !args.into_iter().eq([OsString::from("--vsock")]) {
            return Ok(());
        }
        if self.0.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        start(verify()?)
    }
}

#[cfg(all(
    feature = "private-vz-route-lab",
    target_os = "linux",
    target_arch = "aarch64"
))]
pub(super) fn bootstrap(pid: u32, args: impl IntoIterator<Item = OsString>) -> io::Result<()> {
    static ATTEMPT: BootAttempt = BootAttempt(AtomicBool::new(false));
    ATTEMPT.once(pid, args, native::verify, native::start)
}

#[cfg(all(
    feature = "private-vz-route-lab",
    target_os = "linux",
    target_arch = "aarch64"
))]
mod native {
    use super::{LAB_MARKER, sealed_role};
    use std::{
        ffi::CStr,
        fs::{File, OpenOptions},
        io::{self, Read},
        os::{
            fd::AsRawFd as _,
            unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
        },
    };

    const SUPERVISOR: &CStr = c"/route-supervisor";
    const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601_u32 as libc::Ioctl; // Linux ARM64: _IOR('f', 1, long)
    const FS_IMMUTABLE_FL: libc::c_int = 0x10;

    fn open(path: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
    }

    fn read_seal(path: &str, len: usize) -> io::Result<Vec<u8>> {
        let mut file = open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.mode() & 0o7777 != 0o444
            || metadata.len() != len as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lab seal inode",
            ));
        }
        let mut flags: libc::c_int = 0;
        // SAFETY: the opened descriptor is retained through fstat, ioctl,
        // and one bounded read; the kernel writes a c_int out parameter.
        if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & FS_IMMUTABLE_FL == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lab seal is not immutable",
            ));
        }
        let mut bytes = Vec::with_capacity(len + 1);
        (&mut file).take((len + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() != len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lab seal size changed",
            ));
        }
        Ok(bytes)
    }

    pub(super) fn verify() -> io::Result<File> {
        sealed_role(
            &read_seal("/veltile-private-route-lab", LAB_MARKER.len())?,
            &read_seal("/veltile-private-route-role", b"guest-a\n".len())?,
        )?;
        let executable = open("/route-supervisor")?;
        let metadata = executable.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.mode() & 0o7777 != 0o555
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid supervisor executable inode",
            ));
        }
        Ok(executable)
    }

    pub(super) fn start(executable: File) -> io::Result<()> {
        let executable_fd = executable.as_raw_fd();
        let null = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open("/dev/null")?;
        let null_fd = null.as_raw_fd();
        let metadata = null.metadata()?;
        if executable_fd < 3
            || null_fd < 3
            || !metadata.file_type().is_char_device()
            || libc::major(metadata.rdev()) != 1
            || libc::minor(metadata.rdev()) != 3
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private child stdio unavailable",
            ));
        }
        let argv = [SUPERVISOR.as_ptr(), c"serve".as_ptr(), std::ptr::null()];
        let envp = [
            c"VELTILE_PRIVATE_ROUTE_LAB=1".as_ptr(),
            c"VELTILE_PRIVATE_ROUTE_SUPERVISOR=1".as_ptr(),
            std::ptr::null(),
        ];
        // SAFETY: child touches only already prepared fd/C pointers and
        // async-signal-safe operations. No allocations, Rust drops, shell,
        // independent waitpid, or management stdio in the child. Any exec
        // failure also belongs to the existing PID 1 reaper.
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                for standard in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                    if libc::dup2(null_fd, standard) < 0 {
                        libc::_exit(126);
                    }
                }
                libc::close(null_fd);
                // Execute the very inode verified above, not a second
                // path lookup. CLOEXEC rejects interpreter scripts here.
                libc::syscall(
                    libc::SYS_execveat,
                    executable_fd,
                    c"".as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
                libc::_exit(126);
            }
        }
        if child < 0 {
            return Err(io::Error::last_os_error());
        }
        // Fork is not a supervisor readiness receipt. PID 1 does not wait,
        // retry or add a second reaper; management startup continues.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn inputs_are_literal_and_both_role_images_are_supported() {
        assert!(sealed_role(LAB_MARKER, b"guest-a\n").is_ok());
        assert!(sealed_role(LAB_MARKER, b"guest-b\n").is_ok());
        for role in [
            b"guest-a".as_slice(),
            b"guest-c\n",
            b"guest-a\r\n",
            b"guest-a\n\0",
        ] {
            assert!(sealed_role(LAB_MARKER, role).is_err());
        }
        assert!(sealed_role(b"VELTILE_PRIVATE_ROUTE_LAB_V0\n", b"guest-a\n").is_err());
    }

    #[test]
    fn only_exact_pid1_vz_boot_starts_once_without_blocking_management() {
        let launch = BootAttempt::default();
        let calls = Cell::new(0);
        let start = |()| {
            calls.set(calls.get() + 1);
            Ok(())
        };
        for (pid, args) in [
            (42, vec!["--vsock"]),
            (1, vec!["--vsock", "1024"]),
            (1, vec!["--vsock-listen"]),
            (1, vec!["--vsock", "--forward"]),
        ] {
            launch
                .once(
                    pid,
                    args.into_iter().map(OsString::from),
                    || panic!("unexpected seal check"),
                    start,
                )
                .unwrap();
        }
        for _ in 0..3 {
            launch
                .once(1, ["--vsock".into()], || Ok(()), start)
                .unwrap();
        }
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn bad_seal_or_failed_start_never_allows_retry() {
        for seal_fails in [true, false] {
            let launch = BootAttempt::default();
            let failure = || Err(io::Error::other("fixture refusal"));
            let result = launch.once(
                1,
                ["--vsock".into()],
                || {
                    if seal_fails { failure() } else { Ok(()) }
                },
                |()| {
                    assert!(!seal_fails);
                    failure()
                },
            );
            assert!(result.is_err());
            launch
                .once(
                    1,
                    ["--vsock".into()],
                    || panic!("seal retry"),
                    |()| panic!("start retry"),
                )
                .unwrap();
        }
    }
}
