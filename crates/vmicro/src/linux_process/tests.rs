use super::*;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out observing process");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn spawn_preflight_requires_a_live_process_wide_pidfd() {
    assert!(require_live_probe(|| Ok(false)).is_ok());
    assert!(require_live_probe(|| Ok(true)).is_err());
    for errno in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
        let denied = require_live_probe(|| Err(io::Error::from_raw_os_error(errno))).unwrap_err();
        assert_eq!(denied.raw_os_error(), Some(errno));
    }
    require_pidfd_support().expect("native Linux must expose the process-level pidfd probe");
}

#[test]
fn malformed_changed_denied_and_unsupported_identity_never_prove_exit() {
    assert!(RecordedProcess::bind(1, Some(8)).is_err());
    assert!(RecordedProcess::bind(42, None).is_err());
    assert!(RecordedProcess::bind(42, Some(0)).is_err());
    for errno in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
        assert!(
            RecordedProcess::bind_with(
                42,
                8,
                |_| Ok(Some(8)),
                |_| { Err(io::Error::from_raw_os_error(errno)) }
            )
            .is_err()
        );
    }
    assert!(RecordedProcess::bind_with(42, 8, |_| Ok(Some(9)), |_| panic!("wrong birth")).is_err());
    for after in [None, Some(9)] {
        let mut ticks = [Some(8), after].into_iter();
        assert!(
            RecordedProcess::bind_with(
                42,
                8,
                |_| Ok(ticks.next().unwrap()),
                |_| { Ok(fs::File::open("/dev/null")?.into()) }
            )
            .is_err()
        );
    }
    let mut ticks = [None, Some(8)].into_iter();
    assert!(
        RecordedProcess::bind_with(
            42,
            8,
            |_| Ok(ticks.next().unwrap()),
            |_| { Err(io::Error::from_raw_os_error(libc::ESRCH)) }
        )
        .is_err()
    );
}

#[test]
fn pidfd_observes_normal_exit_before_and_after_parent_reaping() {
    let mut child = Command::new("sh")
        .args(["-c", "read -r line; exit 0"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let birth = read_birth(pid as i32).unwrap().unwrap();
    let held = RecordedProcess::bind(pid, Some(birth)).unwrap();
    assert!(held.identifies(pid, Some(birth)));
    assert!(!held.exited().unwrap());
    assert!(RecordedProcess::bind(pid, Some(birth + 1)).is_err());
    drop(child.stdin.take());
    wait_for(|| held.exited().unwrap());
    let pending_reap = RecordedProcess::bind(pid, Some(birth)).unwrap();
    assert!(pending_reap.exited().unwrap());
    assert!(child.wait().unwrap().success());
    assert!(held.exited().unwrap());
    assert!(
        RecordedProcess::bind(pid, Some(birth))
            .unwrap()
            .exited()
            .unwrap()
    );
}

#[test]
fn dead_leader_with_a_live_worker_is_not_a_completed_process() {
    let path = std::env::temp_dir().join(format!("vmicro-process-group-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let binary = path.join("leader-exit");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/linux_process/tests/leader_exit.c");
    let build = Command::new("cc")
        .args(["-pthread", "-o"])
        .arg(&binary)
        .arg(source)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut child = Command::new(&binary).stdin(Stdio::piped()).spawn().unwrap();
    let pid = child.id();
    let birth = read_birth(pid as i32).unwrap().unwrap();
    let held = RecordedProcess::bind(pid, Some(birth)).unwrap();
    wait_for(|| {
        let line = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        line.rsplit_once(')')
            .is_some_and(|(_, tail)| tail.split_ascii_whitespace().next() == Some("Z"))
    });
    assert!(
        !held.exited().unwrap(),
        "the group's last worker still runs"
    );
    assert!(
        !RecordedProcess::bind(pid, Some(birth))
            .unwrap()
            .exited()
            .unwrap()
    );
    drop(child.stdin.take());
    wait_for(|| held.exited().unwrap());
    assert!(child.wait().unwrap().success());
    fs::remove_file(binary).unwrap();
    fs::remove_dir(path).unwrap();
}

#[test]
fn empty_thread_root_is_not_generally_proof_of_absence() {
    assert!(task_without_user_root(
        "8 (kworker ) special) S 1 8 8 0 0 2097152"
    ));
    assert!(task_without_user_root("8 (leader exited) Z 1 8 8 0 0 0"));
    assert!(!task_without_user_root("8 (live user task) S 1 8 8 0 0 0"));
    assert!(!task_without_user_root("8 (unknown) S"));
    assert!(!task_without_user_root("unparseable thread state"));
}
