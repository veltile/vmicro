//! Direct parent/reaper for the next scoped Linux supervision path.
//!
//! The process owning this type must remain the child parent across CLI
//! requests. PIDFD readability alone carries no exit status, and another
//! process may not adopt the child. The production capability stays closed.

use super::ProviderLifetime;
use super::held_peer::{HeldProvider, require_pidfs, wait_for_exit};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

/// This object belongs to the process that actually created the child.
/// Nothing opens a pidfd for a stored or previously observed process ID.
#[derive(Debug)]
pub(super) struct DirectChild {
    child: Child,
    pidfd: OwnedFd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WaitOutcome {
    Exited { status: u8 },
    Signaled { signal: i32, core_dump: bool },
}

#[derive(Debug)]
pub(crate) struct ChildExit {
    provider: ProviderLifetime,
    outcome: WaitOutcome,
}

impl ChildExit {
    pub(crate) const fn provider(&self) -> ProviderLifetime {
        self.provider
    }
    pub(crate) const fn outcome(&self) -> WaitOutcome {
        self.outcome
    }
}

impl DirectChild {
    /// The provider command is built only by the held launch authority.
    /// Stop must never be implemented via the numeric child ID.
    fn launch(command: &mut Command) -> io::Result<Self> {
        let child = command.stdin(Stdio::null()).spawn()?;
        Self::hold_new_child(child)
    }

    /// Build the reviewed non-daemonizing argv only after an immutable
    /// launch owner proves the exact staged footprint. No public helper
    /// endpoint is exposed before persistent handoff is implemented.
    pub(super) fn launch_jailer(
        launch: &dyn super::DirectLaunchGuard,
        command: &super::SupervisedJailer<'_>,
    ) -> io::Result<Self> {
        let log = launch.open_supervised_jailer_log(command.state, command.name, command.fc)?;
        let args = super::supervised_jailer_argv(
            command.name,
            command.fc,
            command.state,
            command.uid,
            command.gid,
        );
        let mut child = Command::new(command.executable);
        child
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        // After all expensive staging, at the actual child creation boundary.
        // A stale deadline or missing fresh resource witness is a hard HOLD.
        launch.verify_provider_admission()?;
        Self::launch(&mut child)
    }

    fn hold_new_child(child: Child) -> io::Result<Self> {
        // The introducing process must have normal SIGCHLD disposition,
        // exclusive child-reaping ownership, and no other waiter. The
        // unreaped child cannot be reused while making the kernel lookup.
        // SAFETY: pidfd_open accepts a PID of the just-created child.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0_u32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = i32::try_from(raw).map_err(io::Error::other)?;
        // SAFETY: successful pidfd_open returns a new owned fd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
        require_pidfs(&pidfd)?;
        let held = Self { child, pidfd };
        // waitid verifies that this descriptor names our actual child,
        // not a nonchild after loss of wait ownership.
        held.read_wait(libc::WNOWAIT | libc::WNOHANG)?;
        Ok(held)
    }

    pub(super) fn ensure_running(&self) -> io::Result<()> {
        if self.read_wait(libc::WNOWAIT | libc::WNOHANG)?.is_some() {
            return Err(io::Error::other(
                "HOLD: direct jailer child exited before API binding",
            ));
        }
        Ok(())
    }

    fn identity(&self) -> io::Result<(u64, u64)> {
        let file = File::from(self.pidfd.try_clone()?);
        let meta = file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }

    /// Authenticate the original API stream's exact process against the
    /// launched child before configuration. A forking jailer must refuse.
    pub(super) fn bind(self, provider: &HeldProvider) -> Result<BoundChild, String> {
        let witness = provider.witness()?;
        self.bind_witness(witness)
            .map_err(|error| error.to_string())
    }

    fn bind_witness(self, witness: ProviderLifetime) -> io::Result<BoundChild> {
        if witness.pid != self.child.id()
            || witness.birth == 0
            || self.identity()? != (witness.pidfs_device, witness.pidfs_inode)
            || self.read_wait(libc::WNOWAIT | libc::WNOHANG)?.is_some()
        {
            return Err(io::Error::other(
                "HOLD: API peer is not the directly launched live child",
            ));
        }
        Ok(BoundChild {
            child: self,
            witness,
            completed: false,
        })
    }

    fn read_wait(&self, flags: libc::c_int) -> io::Result<Option<WaitOutcome>> {
        let fd = u32::try_from(self.pidfd.as_raw_fd()).map_err(io::Error::other)?;
        let mut raw = MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: live process-level pidfd and writable siginfo_t; WEXITED
        // requests terminal status for the caller's own child only.
        let result =
            unsafe { libc::waitid(libc::P_PIDFD, fd, raw.as_mut_ptr(), libc::WEXITED | flags) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: waitid succeeded; WNOHANG leaves zeroed si_pid if no exit.
        let raw = unsafe { raw.assume_init() };
        let pid = unsafe { raw.si_pid() };
        if pid == 0 {
            return if flags & libc::WNOHANG != 0 {
                Ok(None)
            } else {
                Err(io::Error::other("HOLD: wait supplied no child observation"))
            };
        }
        if u32::try_from(pid).ok() != Some(self.child.id()) || raw.si_signo != libc::SIGCHLD {
            return Err(io::Error::other(
                "HOLD: wait status did not name the exact child",
            ));
        }
        // SAFETY: successful WEXITED supplied the SIGCHLD variant.
        let status = unsafe { raw.si_status() };
        let outcome = match raw.si_code {
            libc::CLD_EXITED => WaitOutcome::Exited {
                status: u8::try_from(status).map_err(io::Error::other)?,
            },
            libc::CLD_KILLED | libc::CLD_DUMPED if status > 0 && status < 128 => {
                WaitOutcome::Signaled {
                    signal: status,
                    core_dump: raw.si_code == libc::CLD_DUMPED,
                }
            }
            _ => {
                return Err(io::Error::other(
                    "HOLD: wait supplied no terminal child status",
                ));
            }
        };
        Ok(Some(outcome))
    }
}

#[derive(Debug)]
pub(crate) struct BoundChild {
    child: DirectChild,
    witness: ProviderLifetime,
    completed: bool,
}

impl BoundChild {
    /// The original bound identity for uncertainty diagnostics only.
    /// This projection does not assert that the process is still live.
    pub(crate) const fn original_provider(&self) -> ProviderLifetime {
        self.witness
    }

    /// First observe status without reaping, persist exactly that observation,
    /// and reap only when the persistence callback succeeds. A persistence
    /// error never turns an observed exit into manufactured success.
    pub(crate) fn observe_and_reap(
        &mut self,
        deadline: Instant,
        publish: impl FnOnce(&ChildExit) -> io::Result<()>,
    ) -> io::Result<ChildExit> {
        if self.completed {
            return Err(io::Error::other("HOLD: child status already consumed"));
        }
        wait_for_exit(&self.child.pidfd, deadline)?;
        let outcome = self
            .child
            .read_wait(libc::WNOWAIT | libc::WNOHANG)?
            .ok_or_else(|| io::Error::other("HOLD: kernel supplied no terminal wait status"))?;
        let observed = ChildExit {
            provider: self.witness,
            outcome,
        };
        publish(&observed)?;
        if self.child.read_wait(0)? != Some(outcome) {
            return Err(io::Error::other(
                "HOLD: child wait outcome changed while reaping",
            ));
        }
        self.completed = true;
        Ok(observed)
    }
}

#[cfg(test)]
#[path = "supervisor/tests.rs"]
mod tests;

/// Local pure fixture generates a real wait observation, not a DTO. Used
/// only by the immutable journal tests.
#[cfg(test)]
pub(crate) fn fixture_observation(status: u8) -> io::Result<ChildExit> {
    use std::io::Write;
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            "read ignored; exit \"$1\"",
            "fixture",
            &status.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut start = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing fixture pipe"))?;
    let held = DirectChild::hold_new_child(child)?;
    let (pidfs_device, pidfs_inode) = held.identity()?;
    let pid = held.child.id();
    let proc_stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let birth = super::start_ticks_from_stat(&proc_stat)
        .ok_or_else(|| io::Error::other("missing fixture birth"))?;
    let mut bound = held.bind_witness(ProviderLifetime {
        pid,
        birth,
        pidfs_device,
        pidfs_inode,
    })?;
    start.write_all(b"go\n")?;
    bound.observe_and_reap(Instant::now() + std::time::Duration::from_secs(3), |_| {
        Ok(())
    })
}
