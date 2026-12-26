//! Atomic direct provider child creation. No `pidfd_open`, numeric placement,
//! daemonization or pathname exec fallback in the native launch route.

use super::{DirectChild, PendingChildSeal};
use crate::firecracker::held_peer::require_pidfs;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

#[path = "atomic/cgroup.rs"]
mod cgroup;
#[path = "atomic/elf.rs"]
mod elf;
#[path = "atomic/log.rs"]
mod log;
pub(super) use log::LogDrain;

pub(crate) use cgroup::{
    CgroupEnrollment, CgroupSeal, HeldProviderCgroup, ProviderBudget, ProviderLimits,
};
pub(in crate::firecracker) use elf::verify_static_aarch64;

const GATE_TOKEN: u8 = 0x71;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
const HIGH_FD: libc::c_int = 10;

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

fn hold(what: &str) -> io::Error {
    io::Error::other(format!("HOLD: atomic provider launcher {what}"))
}

/// Read-only availability probe. The actual clone and exact enrolled
/// cgroup checks are mandatory later; a probe is never a provider grant.
pub(super) fn preflight() -> io::Result<()> {
    if !cfg!(target_arch = "aarch64") {
        return Err(hold("requires Linux ARM64"));
    }
    let tasks = std::fs::read_dir("/proc/self/task")?
        .take(2)
        .collect::<io::Result<Vec<_>>>()?
        .len();
    if tasks != 1 {
        return Err(hold("requires a single exclusive direct reaper"));
    }
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: read-only signal disposition query.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sigaction initialized the disposition.
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(hold("does not own the normal SIGCHLD disposition"));
    }
    // SAFETY: a null pointer and size zero cannot create a clone.
    let result = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<CloneArgs>(), 0_usize) };
    if result != -1
        || !matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL | libc::EFAULT)
        )
    {
        return Err(hold("clone3 unavailable"));
    }
    Ok(())
}

fn duplicate_high(fd: &impl AsRawFd) -> io::Result<OwnedFd> {
    // SAFETY: valid held FD, requested new CLOEXEC descriptor.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, HIGH_FD) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: fcntl returned a new owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn pair(socket: bool) -> io::Result<[OwnedFd; 2]> {
    let mut raw = [-1; 2];
    // SAFETY: buffer holds two initialized writable descriptor slots.
    let result = if socket {
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                raw.as_mut_ptr(),
            )
        }
    } else {
        unsafe { libc::pipe2(raw.as_mut_ptr(), libc::O_CLOEXEC) }
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful syscall supplied two new owned descriptors.
    let [first, second] = raw.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    Ok([duplicate_high(&first)?, duplicate_high(&second)?])
}

#[derive(Debug)]
pub(super) struct ExecPlan {
    executable: OwnedFd,
    null: OwnedFd,
    log: File,
    audit: File,
    argv: Vec<CString>,
}

impl ExecPlan {
    pub(super) fn new(
        executable: &File,
        log: &File,
        audit: &File,
        arguments: Vec<String>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
        verify_static_aarch64(executable)?;
        let null = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/dev/null")?;
        let meta = null.metadata()?;
        if !meta.file_type().is_char_device()
            || libc::major(meta.rdev()) != 1
            || libc::minor(meta.rdev()) != 3
            || meta.uid() != 0
        {
            return Err(hold("does not have the exact null device"));
        }
        let argv = arguments
            .into_iter()
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        if argv.is_empty() || argv.len() > 32 {
            return Err(hold("argv is not bounded"));
        }
        Ok(Self {
            executable: duplicate_high(executable)?,
            null: duplicate_high(&null)?,
            log: log.try_clone()?,
            audit: audit.try_clone()?,
            argv,
        })
    }
}

/// The post-clone child branch uses only raw async-signal-safe system calls.
/// No allocation, Rust formatting, environment, pathname exec or unwind.
struct ChildFds {
    gate_read: RawFd,
    gate_write: RawFd,
    error_read: RawFd,
    error_write: RawFd,
    executable: RawFd,
    null: RawFd,
    stderr_read: RawFd,
    stderr_write: RawFd,
}

unsafe fn fail_child(fd: RawFd, stage: u8) -> ! {
    // SAFETY: write one prebuilt byte to inherited private error pipe.
    unsafe { libc::write(fd, (&raw const stage).cast(), 1) };
    unsafe { libc::_exit(127) }
}

unsafe fn run_child(fds: &ChildFds, argv: *const *const libc::c_char) -> ! {
    // SAFETY: all descriptors are high, owned in the copied child table.
    unsafe {
        libc::close(fds.gate_write);
        libc::close(fds.error_read);
        libc::close(fds.stderr_read);
    }
    let mut token = [0_u8; 1];
    // Require one authorization byte and EOF. Bare EOF/extra byte or
    // failed receive exits before exec, including parent crash before grant.
    if unsafe { libc::recv(fds.gate_read, token.as_mut_ptr().cast(), 1, 0) } != 1
        || token[0] != GATE_TOKEN
        || unsafe { libc::recv(fds.gate_read, token.as_mut_ptr().cast(), 1, 0) } != 0
    {
        unsafe { fail_child(fds.error_write, 1) };
    }
    unsafe { libc::close(fds.gate_read) };
    if unsafe { libc::dup2(fds.null, libc::STDIN_FILENO) } != libc::STDIN_FILENO
        || unsafe { libc::dup2(fds.null, libc::STDOUT_FILENO) } != libc::STDOUT_FILENO
        || unsafe { libc::dup2(fds.stderr_write, libc::STDERR_FILENO) } != libc::STDERR_FILENO
    {
        unsafe { fail_child(fds.error_write, 2) };
    }
    // All other inherited descriptors, including broker control and Ready,
    // are closed atomically on exec. The held executable is used by fd.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } != 0
    {
        unsafe { fail_child(fds.error_write, 3) };
    }
    let env = [std::ptr::null::<libc::c_char>()];
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            fds.executable,
            c"".as_ptr(),
            argv,
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    unsafe { fail_child(fds.error_write, 4) }
}

#[derive(Debug)]
pub(in crate::firecracker) enum LaunchError {
    Before(io::Error),
    After {
        child: DirectChild,
        error: io::Error,
    },
}

impl From<io::Error> for LaunchError {
    fn from(error: io::Error) -> Self {
        Self::Before(error)
    }
}

struct PendingDirectChild {
    child: DirectChild,
    release: OwnedFd,
    errors: OwnedFd,
}

enum Placement<'a> {
    Enrolled(&'a HeldProviderCgroup),
    #[cfg(test)]
    Fixture,
}

impl Placement<'_> {
    fn flags_and_fd(&self) -> io::Result<(u64, u64)> {
        let flags = u64::try_from(libc::CLONE_PIDFD).map_err(io::Error::other)?;
        match self {
            Self::Enrolled(cgroup) => {
                cgroup.verify_prelaunch()?;
                Ok((
                    flags | CLONE_INTO_CGROUP,
                    u64::try_from(cgroup.as_raw_fd()).map_err(io::Error::other)?,
                ))
            }
            #[cfg(test)]
            Self::Fixture => Ok((flags, 0)),
        }
    }
}

fn clone_gated(
    plan: &ExecPlan,
    placement: &Placement<'_>,
) -> Result<PendingDirectChild, LaunchError> {
    let [gate_read, gate_write] = pair(true)?;
    let [error_read, error_write] = pair(false)?;
    let [stderr_read, stderr_write] = pair(false)?;
    let log = plan.log.try_clone()?;
    let audit = plan.audit.try_clone()?;
    let fds = ChildFds {
        gate_read: gate_read.as_raw_fd(),
        gate_write: gate_write.as_raw_fd(),
        error_read: error_read.as_raw_fd(),
        error_write: error_write.as_raw_fd(),
        executable: plan.executable.as_raw_fd(),
        null: plan.null.as_raw_fd(),
        stderr_read: stderr_read.as_raw_fd(),
        stderr_write: stderr_write.as_raw_fd(),
    };
    let mut pointers: Vec<_> = plan.argv.iter().map(|arg| arg.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let (flags, cgroup) = placement.flags_and_fd()?;
    let mut pidfd = -1_i32;
    let args = CloneArgs {
        flags,
        pidfd: u64::try_from((&raw mut pidfd) as usize).map_err(io::Error::other)?,
        exit_signal: u64::try_from(libc::SIGCHLD).map_err(io::Error::other)?,
        cgroup,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 has fork-like COW semantics, no CLONE_VM/FILES.
    // Its child only executes the syscall-only branch above.
    let result =
        unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of::<CloneArgs>()) };
    if result < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if result == 0 {
        unsafe { run_child(&fds, pointers.as_ptr()) };
    }
    drop(gate_read);
    drop(error_write);
    drop(stderr_write);
    // A successful CLONE_PIDFD must supply exactly this new descriptor.
    // Fail closed on a kernel invariant breach: close gate, never execute
    // the provider, keep this worker/charge on HOLD. No pidfd_open fallback.
    let Ok(pid) = u32::try_from(result) else {
        retain_unknown(gate_write)
    };
    if pid == 0 || pidfd < 0 {
        retain_unknown(gate_write);
    }
    // SAFETY: successful clone3 CLONE_PIDFD supplied an owned descriptor.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    let child = DirectChild {
        pid,
        pidfd,
        log: None,
    };
    finish_gated_child(child, [stderr_read, gate_write, error_read], log, audit)
}

fn finish_gated_child(
    mut child: DirectChild,
    fds: [OwnedFd; 3],
    log: File,
    audit: File,
) -> Result<PendingDirectChild, LaunchError> {
    let [stderr_read, gate_write, error_read] = fds;
    match LogDrain::start(stderr_read, log, audit) {
        Ok(drain) => child.log = Some(drain),
        Err(error) => {
            drop(gate_write);
            return Err(LaunchError::After { child, error });
        }
    }
    Ok(PendingDirectChild {
        child,
        release: gate_write,
        errors: error_read,
    })
}

fn retain_unknown(release: OwnedFd) -> ! {
    drop(release);
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn read_exec_error(pipe: &OwnedFd, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(hold("exec status deadline"));
        }
        let timeout = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid held descriptor and writable pollfd.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        if ready <= 0 {
            continue;
        }
        if pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
            || pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0
        {
            return Err(hold("exec error channel invalid"));
        }
        let mut byte = [0_u8; 1];
        // SAFETY: one-byte buffer and held error pipe, polled readable/HUP.
        let count = unsafe { libc::read(pipe.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        match count {
            0 => return Ok(()),
            1 => {
                return Err(hold(match byte[0] {
                    1 => "gate refused",
                    2 => "stdio setup failed",
                    3 => "descriptor containment failed",
                    4 => "execveat failed",
                    _ => "unknown child setup failure",
                }));
            }
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return Err(io::Error::last_os_error()),
        }
    }
}

fn release_gate(gate: &OwnedFd) -> io::Result<()> {
    let byte = [GATE_TOKEN];
    // SAFETY: fixed byte on private held socket; MSG_NOSIGNAL on failure.
    if unsafe {
        libc::send(
            gate.as_raw_fd(),
            byte.as_ptr().cast(),
            1,
            libc::MSG_NOSIGNAL,
        )
    } != 1
    {
        return Err(hold("cannot deliver single release token"));
    }
    // SAFETY: this stream direction is no longer used.
    if unsafe { libc::shutdown(gate.as_raw_fd(), libc::SHUT_WR) } != 0 {
        return Err(hold("cannot close authorization frame"));
    }
    Ok(())
}

impl PendingDirectChild {
    fn activate(
        self,
        verify_and_persist: impl FnOnce(&DirectChild, PendingChildSeal) -> io::Result<()>,
    ) -> Result<DirectChild, LaunchError> {
        let Self {
            child,
            release,
            errors,
        } = self;
        let result = (|| {
            require_pidfs(&child.pidfd)?;
            let seal = child.pending_seal()?;
            verify_and_persist(&child, seal)?;
            if child.pending_seal()? != seal {
                return Err(hold("child changed before release"));
            }
            child
                .log
                .as_ref()
                .ok_or_else(|| hold("stderr drain absent"))?
                .healthy_before_release()?;
            release_gate(&release)?;
            read_exec_error(&errors, Instant::now() + Duration::from_secs(5))?;
            // EOF alone is not a live provider observation.
            child.ensure_running()
        })();
        drop(release);
        match result {
            Ok(()) => Ok(child),
            Err(error) => Err(LaunchError::After { child, error }),
        }
    }
}

/// Caller supplies exact root-enrolled cgroup and a durable pending-record
/// callback that independently revalidates resource/dispatch authority.
pub(super) fn launch(
    plan: &ExecPlan,
    cgroup: &HeldProviderCgroup,
    admit: impl FnOnce(PendingChildSeal) -> io::Result<()>,
) -> Result<DirectChild, LaunchError> {
    preflight()?;
    clone_gated(plan, &Placement::Enrolled(cgroup))?.activate(|child, seal| {
        child.ensure_running()?;
        cgroup.verify_membership(child.pid)?;
        child.ensure_running()?;
        admit(seal)?;
        cgroup.verify_membership(child.pid)?;
        child.ensure_running()
    })
}

#[cfg(test)]
#[path = "atomic/tests.rs"]
mod tests;
