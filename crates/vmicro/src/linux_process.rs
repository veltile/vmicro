//! Read-only evidence for a complete Linux process group. A zombie thread
//! group leader may still have live worker threads; its stat state is not
//! a substitute for a process-level pidfd becoming readable.
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A handle bound to the recorded pid and kernel birth tick, or two matching
/// absence observations with an intervening kernel ESRCH. Neither form signals
/// or reaps a process. An unrelated, reused number is never adopted.
pub(super) struct RecordedProcess {
    pid: i32,
    birth: u64,
    handle: Option<OwnedFd>,
}

impl RecordedProcess {
    pub(super) fn bind(pid: u32, birth: Option<u64>) -> io::Result<Self> {
        let pid = i32::try_from(pid)
            .ok()
            .filter(|pid| *pid > 1)
            .ok_or_else(|| io::Error::other("invalid recorded process id"))?;
        let birth = birth
            .filter(|&tick| tick != 0)
            .ok_or_else(|| io::Error::other("missing recorded process birth tick"))?;
        Self::bind_with(pid, birth, read_birth, open_process)
    }

    fn bind_with(
        pid: i32,
        birth: u64,
        mut read_tick: impl FnMut(i32) -> io::Result<Option<u64>>,
        open: impl FnOnce(i32) -> io::Result<OwnedFd>,
    ) -> io::Result<Self> {
        let before = read_tick(pid)?;
        if before.is_some_and(|tick| tick != birth) {
            return Err(io::Error::other("recorded process id was reused"));
        }
        let handle = match open(pid) {
            Ok(fd) if before == Some(birth) && read_tick(pid)? == Some(birth) => Some(fd),
            Ok(_) => {
                return Err(io::Error::other(
                    "process identity changed while opening pidfd",
                ));
            }
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) && read_tick(pid)?.is_none() => None,
            Err(e) => return Err(e),
        };
        Ok(Self { pid, birth, handle })
    }

    pub(super) fn identifies(&self, pid: u32, birth: Option<u64>) -> bool {
        u32::try_from(self.pid) == Ok(pid) && birth == Some(self.birth)
    }

    pub(super) fn exited(&self) -> io::Result<bool> {
        let current = read_birth(self.pid)?;
        if current.is_some_and(|tick| tick != self.birth) {
            return Err(io::Error::other("recorded process id was reused"));
        }
        let Some(fd) = &self.handle else {
            return if current.is_none() {
                Ok(true)
            } else {
                Err(io::Error::other("process appeared after confirmed absence"))
            };
        };
        let mut event = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: event is one initialized pollfd and its pidfd stays owned for the call.
        let status = unsafe { libc::poll(&mut event, 1, 0) };
        if status == -1 {
            return Err(io::Error::last_os_error());
        }
        if event.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("process descriptor poll failed"));
        }
        // A process pidfd reports POLLIN only after the last thread exits.
        // HUP alone, an empty poll, or a leader's Z state is not evidence.
        Ok(status == 1 && event.revents & libc::POLLIN != 0)
    }
}

/// A host unable to observe whole-process exit must not spawn a provider
/// that it then cannot stop safely. Probe only the caller, with no effects.
pub(super) fn require_pidfd_support() -> io::Result<()> {
    let pid = std::process::id();
    require_live_probe(|| {
        let os_pid = i32::try_from(pid).map_err(io::Error::other)?;
        let record = RecordedProcess::bind(pid, read_birth(os_pid)?)?;
        record.exited()
    })
}

fn require_live_probe(observe_exit: impl FnOnce() -> io::Result<bool>) -> io::Result<()> {
    if observe_exit()? {
        return Err(io::Error::other(
            "pidfd unexpectedly reported the live supervisor as exited",
        ));
    }
    Ok(())
}

/// A terminal receipt already proves the old process finished. During later
/// cleanup, an observed different birth tick is independent evidence that
/// this PID no longer denotes the old process. We never open/adopt its new
/// owner as the historical VMM; an unchanged birth needs whole-group exit.
pub(super) fn history_process_exited(pid: u32, birth: u64) -> io::Result<bool> {
    let os_pid = i32::try_from(pid)
        .ok()
        .filter(|&pid| pid > 1 && birth != 0)
        .ok_or_else(|| io::Error::other("invalid historical Firecracker process identity"))?;
    if read_birth(os_pid)?.is_some_and(|current| current != birth) {
        return Ok(true);
    }
    RecordedProcess::bind(pid, Some(birth))?.exited()
}

fn read_birth(pid: i32) -> io::Result<Option<u64>> {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let Some((_, fields)) = stat.rsplit_once(')') else {
        return Err(io::Error::other("malformed process stat"));
    };
    fields
        .split_ascii_whitespace()
        .nth(19)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|&tick| tick > 0)
        .map(Some)
        .ok_or_else(|| io::Error::other("missing process birth tick"))
}

fn open_process(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes an integer PID and flags. Zero intentionally
    // excludes PIDFD_THREAD: this is a handle for the whole thread group.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful pidfd_open returns a fresh, owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Inspect task roots, not just thread-group leaders. Linux can expose
/// ENOENT for a leader that no longer has an fs while another task in the
/// same group still owns the jail root. Kernel threads and dead individual
/// tasks cannot own a user-space chroot; other missing roots are unknown.
pub(super) fn require_no_resident_tasks(
    targets: &std::collections::HashSet<(u64, u64)>,
) -> io::Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    for process in fs::read_dir("/proc")? {
        let process = process?;
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
        else {
            continue;
        };
        let path = process.path().join("task");
        let tasks = match fs::read_dir(&path) {
            Ok(tasks) => tasks,
            Err(error) if error.kind() == io::ErrorKind::NotFound && read_birth(pid)?.is_none() => {
                continue;
            }
            Err(error) => {
                return Err(io::Error::other(format!(
                    "incomplete process inventory at {}: {error}",
                    path.display()
                )));
            }
        };
        let mut inspected = false;
        for task in tasks {
            let task = task?;
            inspected = true;
            require_task_root_outside(&task.path(), targets)?;
        }
        if !inspected && read_birth(pid)?.is_some() {
            return Err(io::Error::other(format!(
                "empty task inventory for visible PID {pid}"
            )));
        }
    }
    Ok(())
}

fn require_task_root_outside(
    task: &std::path::Path,
    targets: &std::collections::HashSet<(u64, u64)>,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let root = task.join("root");
    match fs::metadata(&root) {
        Ok(metadata)
            if metadata.is_dir() && !targets.contains(&(metadata.dev(), metadata.ino())) =>
        {
            Ok(())
        }
        Ok(metadata) if metadata.is_dir() => Err(io::Error::other(format!(
            "firecracker_jail_still_in_use: {}",
            task.display()
        ))),
        Ok(_) => Err(io::Error::other(format!(
            "process root is not a directory: {}",
            task.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match fs::read_to_string(task.join("stat")) {
                Ok(stat) if task_without_user_root(&stat) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                _ => Err(io::Error::other(format!(
                    "unknown root for visible task {}",
                    task.display()
                ))),
            }
        }
        Err(error) => Err(io::Error::other(format!(
            "cannot inspect {}: {error}",
            root.display()
        ))),
    }
}

fn task_without_user_root(stat: &str) -> bool {
    // Linux include/linux/sched.h: PF_KTHREAD. Field 9 of proc_pid_stat
    // carries task flags; its second field may contain embedded ')'.
    const PF_KTHREAD: u64 = 0x0020_0000;
    let Some((_, fields)) = stat.rsplit_once(')') else {
        return false;
    };
    let mut fields = fields.split_ascii_whitespace();
    let Some(state) = fields.next() else {
        return false;
    };
    matches!(state, "Z" | "X")
        || fields
            .nth(5)
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|flags| flags & PF_KTHREAD != 0)
}

#[cfg(test)]
mod tests;
