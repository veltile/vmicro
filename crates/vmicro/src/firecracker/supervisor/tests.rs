//! Kernel direct-child tests; no VM, jailer, mount or provider.

use super::*;
use std::io::Write;
use std::process::Stdio;
use std::time::{Duration, Instant};

fn paused_child(exit_code: &str) -> (BoundChild, std::process::ChildStdin) {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "read ignored; exit \"$1\"", "fixture", exit_code])
        .stdin(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let held = DirectChild::hold_new_child(child).unwrap();
    let (pidfs_device, pidfs_inode) = held.identity().unwrap();
    let witness = ProviderLifetime {
        pid: held.pid,
        birth: 1,
        pidfs_device,
        pidfs_inode,
    };
    (held.bind_witness(witness).unwrap(), stdin)
}

#[test]
fn child_wait_reports_real_exit_status_and_persists_before_reap() {
    for status in [0, 7, 125] {
        let (mut child, mut start) = paused_child(&status.to_string());
        start.write_all(b"go\n").unwrap();
        let expected = WaitOutcome::Exited { status };
        let observed = child
            .observe_and_reap(Instant::now() + Duration::from_secs(3), |record| {
                assert_eq!(record.outcome(), expected);
                assert_ne!(record.provider().pidfs_inode, 0);
                Ok(())
            })
            .unwrap();
        assert_eq!(observed.outcome(), expected);
    }
}

#[test]
fn persistence_failure_never_returns_positive_reap_result() {
    let (mut child, mut start) = paused_child("0");
    start.write_all(b"go\n").unwrap();
    let result = child.observe_and_reap(Instant::now() + Duration::from_secs(3), |_| {
        Err(io::Error::other("injected durable write failure"))
    });
    assert!(result.is_err());
    let recovered = child
        .observe_and_reap(Instant::now() + Duration::from_secs(3), |_| Ok(()))
        .unwrap();
    assert_eq!(recovered.outcome(), WaitOutcome::Exited { status: 0 });
    assert!(
        child
            .observe_and_reap(Instant::now() + Duration::from_secs(3), |_| Err(
                io::Error::other("unexpected replay")
            ))
            .is_err()
    );
}

#[test]
fn distinct_children_produce_distinct_wait_outcomes() {
    let (mut one, mut start) = paused_child("0");
    let (mut other, mut other_start) = paused_child("7");
    assert_ne!(one.witness.pidfs_inode, other.witness.pidfs_inode);
    assert_ne!(one.witness.pid, other.witness.pid);
    start.write_all(b"go\n").unwrap();
    other_start.write_all(b"go\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    assert_eq!(
        one.observe_and_reap(deadline, |_| Ok(()))
            .unwrap()
            .outcome(),
        WaitOutcome::Exited { status: 0 }
    );
    assert_eq!(
        other
            .observe_and_reap(deadline, |_| Ok(()))
            .unwrap()
            .outcome(),
        WaitOutcome::Exited { status: 7 }
    );
}

#[test]
fn nonchild_pidfd_cannot_yield_a_success_status() {
    let (mut child, mut start) = paused_child("0");
    // Observe this test process itself, deliberately not a waitable child.
    // SAFETY: getpid obtains this process; pidfd_open returns a held fd.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0_u32) };
    assert!(raw >= 0);
    let own = unsafe { OwnedFd::from_raw_fd(i32::try_from(raw).unwrap()) };
    let mut status = MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: live nonchild descriptor and writable output; WNOHANG cannot block.
    let result = unsafe {
        libc::waitid(
            libc::P_PIDFD,
            u32::try_from(own.as_raw_fd()).unwrap(),
            status.as_mut_ptr(),
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    start.write_all(b"go\n").unwrap();
    child
        .observe_and_reap(Instant::now() + Duration::from_secs(3), |_| Ok(()))
        .unwrap();
}

#[test]
fn direct_launch_argv_never_daemonizes() {
    let args = super::super::supervised_jailer_argv(
        "0123456789abcdef",
        std::path::Path::new("/fc"),
        std::path::Path::new("/jail"),
        1000,
        1000,
    );
    assert!(!args.iter().any(|arg| arg == "--daemonize"));
    assert_eq!(args.last().map(String::as_str), Some("/run/api.sock"));
}

#[test]
fn persistent_fixture_worker_entry() {
    let Some(root) = std::env::var_os("VMICRO_DIRECT_REAPER_FIXTURE") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let mut command = Command::new("/bin/sh");
    command.args(["-c","n=0; while [ ! -f \"$1\" ] && [ \"$n\" -lt 100 ]; do sleep .05; n=$((n+1)); done; [ -f \"$1\" ] || exit 9; exit 7","fixture"])
        .arg(root.join("release")).stdout(Stdio::null()).stderr(Stdio::null());
    let direct = DirectChild::launch(&mut command).unwrap();
    let (pidfs_device, pidfs_inode) = direct.identity().unwrap();
    let pid = direct.pid;
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let birth = super::super::start_ticks_from_stat(&text).unwrap();
    let mut bound = direct
        .bind_witness(ProviderLifetime {
            pid,
            birth,
            pidfs_device,
            pidfs_inode,
        })
        .unwrap();
    std::fs::write(
        root.join("ready"),
        serde_json::to_vec(&bound.witness).unwrap(),
    )
    .unwrap();
    bound
        .observe_and_reap(Instant::now() + Duration::from_secs(8), |observed| {
            let bytes = serde_json::to_vec(&observed.outcome()).map_err(io::Error::other)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join("wait"))?;
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .unwrap();
}

#[test]
fn actual_worker_retains_parent_across_ready_boundary() {
    let root = std::env::temp_dir().join(format!(
        "vmicro-reaper-worker-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let mut worker = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "firecracker::supervisor::tests::persistent_fixture_worker_entry",
        ])
        .env("VMICRO_DIRECT_REAPER_FIXTURE", &root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while !root.join("ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Provider is still running after independent acknowledgement.
    let ready = std::fs::read(root.join("ready"));
    let alive = worker.try_wait().unwrap().is_none();
    let no_wait = !root.join("wait").exists();
    // Always release only the test-owned child before evaluating assertions.
    std::fs::write(root.join("release"), b"go").unwrap();
    let status = worker.wait().unwrap();
    let outcome = std::fs::read(root.join("wait"));
    let _ = std::fs::remove_dir_all(root);
    assert!(alive && no_wait);
    assert!(status.success());
    let ready: ProviderLifetime = serde_json::from_slice(&ready.unwrap()).unwrap();
    assert_ne!(ready.pidfs_inode, 0);
    assert_ne!(ready.pid, worker.id());
    assert_eq!(
        serde_json::from_slice::<WaitOutcome>(&outcome.unwrap()).unwrap(),
        WaitOutcome::Exited { status: 7 }
    );
}

#[test]
fn early_spawn_failure_retains_exact_child_at_each_api_boundary() -> io::Result<()> {
    use super::super::{SpawnFailure, retain_spawn_attempt_failure};
    for stage in [
        EarlyFailureStage::ApiReadiness,
        EarlyFailureStage::ApiIdentity,
        EarlyFailureStage::ApiConfiguration,
    ] {
        let (uncommitted, mut release) = fixture_uncommitted(7)?;
        let identity = uncommitted.identity()?;
        let SpawnFailure::AfterChild {
            error,
            stage: actual,
            mut child,
        } = retain_spawn_attempt_failure("fixture failure", Some(uncommitted.child), stage)
        else {
            return Err(io::Error::other("failure discarded direct child"));
        };
        assert_eq!(actual, stage);
        assert!(error.contains("HOLD"));
        assert_eq!(child.identity()?, identity);
        release.write_all(b"go\n")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        assert!(
            child
                .observe_and_reap(identity, deadline, |_| Err(io::Error::other(
                    "durable write failed"
                )))
                .is_err()
        );
        child.observe_and_reap(identity, deadline, |exit| {
            assert_eq!(exit.identity(), identity);
            assert_eq!(exit.outcome(), WaitOutcome::Exited { status: 7 });
            Ok(())
        })?;
        assert!(child.identity().is_err());
    }
    assert!(matches!(
        retain_spawn_attempt_failure("before child", None, EarlyFailureStage::ApiReadiness),
        SpawnFailure::BeforeChild(_)
    ));
    assert!(DirectChild::require_atomic_launch().is_err());
    Ok(())
}

#[test]
fn final_api_binding_refusal_returns_direct_child_without_reaping() -> io::Result<()> {
    let (one, mut release) = fixture_uncommitted(11)?;
    let (mut other, mut release_other) = fixture_uncommitted(12)?;
    let own = one.identity()?;
    let foreign = other.identity()?;
    let bad = ProviderLifetime {
        pid: foreign.pid,
        birth: 1,
        pidfs_device: foreign.pidfs_device,
        pidfs_inode: foreign.pidfs_inode,
    };
    let (direct, _error) = one
        .child
        .finish_binding(bad)
        .expect_err("foreign binding accepted");
    let mut child = direct.retain_uncommitted();
    assert_eq!(child.identity()?, own);
    assert_ne!(own, foreign);
    release.write_all(b"go\n")?;
    release_other.write_all(b"go\n")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut observed_foreign = false;
    assert!(
        child
            .observe_and_reap(foreign, deadline, |_| {
                observed_foreign = true;
                Err(io::Error::other("foreign child observation"))
            })
            .is_err()
    );
    assert!(!observed_foreign);
    child.observe_and_reap(own, deadline, |exit| {
        assert_eq!(exit.outcome(), WaitOutcome::Exited { status: 11 });
        Ok(())
    })?;
    other.observe_and_reap(foreign, deadline, |exit| {
        assert_eq!(exit.outcome(), WaitOutcome::Exited { status: 12 });
        Ok(())
    })?;
    Ok(())
}
