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
#[cfg(test)]
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
#[cfg(test)]
use std::process::{Child, Command, Stdio};
use std::time::Instant;

#[path = "supervisor/atomic.rs"]
mod atomic;
pub(crate) use atomic::{
    CgroupEnrollment, CgroupSeal, HeldProviderCgroup, ProviderBudget, ProviderLimits,
};
pub(super) use atomic::{LaunchError as AtomicLaunchError, verify_static_aarch64};

/// This object belongs to the process that actually created the child.
/// Nothing opens a pidfd for a stored or previously observed process ID.
#[derive(Debug)]
pub(super) struct DirectChild {
    pid: u32,
    pidfd: OwnedFd,
    log: Option<atomic::LogDrain>,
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
    /// Ordinary shell fixture only. Never a production provider spawn.
    #[cfg(test)]
    fn launch(command: &mut Command) -> io::Result<Self> {
        let child = command.stdin(Stdio::null()).spawn()?;
        Self::hold_new_child(child)
    }

    /// Native provider creation must atomically return a direct-child
    /// PIDFD. The old spawn-then-pidfd_open route is fixture-only.
    pub(super) fn require_atomic_launch() -> io::Result<()> {
        atomic::preflight()
    }

    pub(super) fn launch_jailer(
        launch: &dyn super::DirectLaunchGuard,
        command: &super::SupervisedJailer<'_>,
        prepared: &super::LaunchPreflight,
        digest: &dyn Fn(&std::path::Path) -> Result<String, String>,
    ) -> Result<Self, atomic::LaunchError> {
        launch.verify_provider_admission()?;
        Self::require_atomic_launch()?;
        let cgroup = launch.provider_cgroup()?;
        let executable = prepared
            .held_static_jailer(digest)
            .map_err(io::Error::other)?;
        let log = launch.open_supervised_jailer_log(command.state, command.name, command.fc)?;
        let mut args = vec![command.executable.display().to_string()];
        args.extend(super::supervised_jailer_argv(
            command.name,
            command.fc,
            command.state,
            command.uid,
            command.gid,
        ));
        let audit = launch.open_supervised_jailer_audit(command.state, command.name, command.fc)?;
        let plan = atomic::ExecPlan::new(executable, &log, &audit, args)?;
        atomic::launch(&plan, cgroup, |child| {
            // Recheck exact held installed binaries, immutable root grant,
            // and typed resource witness before and after durable pending.
            prepared
                .verify_provider_tools(digest)
                .map_err(io::Error::other)?;
            launch.verify_effect_scope(command.state, command.name)?;
            launch.verify_supervised_jailer_outputs(
                command.state,
                command.name,
                command.fc,
                [&log, &audit],
            )?;
            launch.verify_provider_admission()?;
            launch.persist_pending_provider(child, cgroup.seal(), [&log, &audit])?;
            launch.verify_supervised_jailer_outputs(
                command.state,
                command.name,
                command.fc,
                [&log, &audit],
            )?;
            launch.verify_provider_admission()
        })
    }

    pub(super) fn pending_seal(&self) -> io::Result<PendingChildSeal> {
        require_pidfs(&self.pidfd)?;
        self.ensure_running()?;
        let (device, inode) = self.identity()?;
        let raw = std::fs::read_to_string(format!("/proc/{}/stat", self.pid))?;
        let birth = super::start_ticks_from_stat(&raw)
            .filter(|value| *value != 0)
            .ok_or_else(|| io::Error::other("HOLD: direct child birth unavailable"))?;
        self.ensure_running()?;
        if inode == 0 || self.identity()? != (device, inode) {
            return Err(io::Error::other(
                "HOLD: direct child PIDFD identity changed",
            ));
        }
        Ok(PendingChildSeal {
            pid: self.pid,
            birth,
            pidfs_device: device,
            pidfs_inode: inode,
        })
    }

    #[cfg(test)]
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
        let held = Self {
            pid: child.id(),
            pidfd,
            log: None,
        };
        // waitid verifies that this descriptor names our actual child,
        // not a nonchild after loss of wait ownership.
        held.read_wait(libc::WNOWAIT | libc::WNOHANG)?;
        // std::process::Child does not reap on drop. The exact PIDFD
        // is now the only wait handle carried by this fixture.
        drop(child);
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

    /// Authenticate the same API stream without consuming custody.
    pub(super) fn authenticate(&self, provider: &HeldProvider) -> Result<ProviderLifetime, String> {
        let witness = provider.witness()?;
        self.check_witness(witness)
            .map_err(|error| error.to_string())?;
        Ok(witness)
    }

    fn check_witness(&self, witness: ProviderLifetime) -> io::Result<()> {
        if witness.pid != self.pid
            || witness.birth == 0
            || self.identity()? != (witness.pidfs_device, witness.pidfs_inode)
            || self.read_wait(libc::WNOWAIT | libc::WNOHANG)?.is_some()
        {
            return Err(io::Error::other(
                "HOLD: API peer is not the directly launched live child",
            ));
        }
        Ok(())
    }

    /// Only after all launch operations succeed can the explicit checked
    /// witness be used to form the ordinary committed-child reaper.
    pub(super) fn finish_binding(
        self,
        witness: ProviderLifetime,
    ) -> Result<BoundChild, (Self, io::Error)> {
        if let Err(error) = self.check_witness(witness) {
            return Err((self, error));
        }
        Ok(BoundChild {
            child: self,
            witness,
            completed: false,
        })
    }

    #[cfg(test)]
    fn bind_witness(self, witness: ProviderLifetime) -> io::Result<BoundChild> {
        self.finish_binding(witness)
            .map_err(|(_fixture, error)| error)
    }

    pub(super) const fn retain_uncommitted(self) -> UncommittedChild {
        UncommittedChild {
            child: self,
            completed: false,
        }
    }

    fn finish_log(&mut self) -> io::Result<()> {
        match &mut self.log {
            Some(log) => log.finish(),
            None => Ok(()),
        }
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
        if u32::try_from(pid).ok() != Some(self.pid) || raw.si_signo != libc::SIGCHLD {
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

/// Exact still-live direct child gated before provider exec. This is
/// pending host dispatch evidence only, not an authenticated API provider.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub(crate) struct PendingChildSeal {
    pub pid: u32,
    pub birth: u64,
    pub pidfs_device: u64,
    pub pidfs_inode: u64,
}

/// Exact directly created child PIDFD identity, for uncertainty only.
/// No API authentication, process start time, or provider commitment is
/// implied. It must never be converted into ProviderLifetime.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub(crate) struct DirectChildIdentity {
    pid: u32,
    pidfs_device: u64,
    pidfs_inode: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EarlyFailureStage {
    ProviderClone,
    ApiReadiness,
    ApiIdentity,
    ApiConfiguration,
}

#[derive(Debug)]
pub(crate) struct UncommittedChild {
    child: DirectChild,
    completed: bool,
}

#[derive(Debug)]
pub(crate) struct UncommittedExit {
    identity: DirectChildIdentity,
    outcome: WaitOutcome,
}

impl UncommittedExit {
    pub(crate) const fn identity(&self) -> DirectChildIdentity {
        self.identity
    }
    pub(crate) const fn outcome(&self) -> WaitOutcome {
        self.outcome
    }
}

impl UncommittedChild {
    /// The held PIDFD is authoritative only for our directly waitable
    /// child, including a still-unreaped zombie. No lookup by stored PID.
    pub(crate) fn identity(&self) -> io::Result<DirectChildIdentity> {
        if self.completed {
            return Err(io::Error::other("HOLD: uncommitted child already reaped"));
        }
        require_pidfs(&self.child.pidfd)?;
        self.child.read_wait(libc::WNOWAIT | libc::WNOHANG)?;
        let (pidfs_device, pidfs_inode) = self.child.identity()?;
        if self.child.pid == 0 || pidfs_inode == 0 {
            return Err(io::Error::other("HOLD: incomplete direct child identity"));
        }
        self.child.read_wait(libc::WNOWAIT | libc::WNOHANG)?;
        Ok(DirectChildIdentity {
            pid: self.child.pid,
            pidfs_device,
            pidfs_inode,
        })
    }

    /// Preserve the actual child and its kernel-reported outcome until
    /// the distinct uncertainty diagnostic has been durably published.
    pub(crate) fn observe_and_reap(
        &mut self,
        expected: DirectChildIdentity,
        deadline: Instant,
        publish: impl FnOnce(&UncommittedExit) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.identity()? != expected {
            return Err(io::Error::other("HOLD: direct child identity changed"));
        }
        wait_for_exit(&self.child.pidfd, deadline)?;
        let outcome = self
            .child
            .read_wait(libc::WNOWAIT | libc::WNOHANG)?
            .ok_or_else(|| io::Error::other("HOLD: incomplete direct child exit"))?;
        if self.identity()? != expected {
            return Err(io::Error::other(
                "HOLD: direct child identity changed at exit",
            ));
        }
        self.child.finish_log()?;
        publish(&UncommittedExit {
            identity: expected,
            outcome,
        })?;
        if self.child.read_wait(0)? != Some(outcome) {
            return Err(io::Error::other(
                "HOLD: direct child outcome changed while reaping",
            ));
        }
        self.completed = true;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn fixture_uncommitted(
    status: u8,
) -> io::Result<(UncommittedChild, std::process::ChildStdin)> {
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
    let start = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing fixture pipe"))?;
    Ok((
        DirectChild::hold_new_child(child)?.retain_uncommitted(),
        start,
    ))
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
        self.child.finish_log()?;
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
    let pid = held.pid;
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
