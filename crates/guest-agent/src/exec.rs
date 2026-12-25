//! EXEC/EXEC2 child management: spawn argv directly (no shell), drain the
//! child's pipes under the capture cap, and enforce EXEC2 deadlines.
//!
//! The global process-group registry backs CANCEL and the PID-1 SIGTERM
//! handler.
//!
//! Mirrors `run_exec`/`drain_output` in `guest/agent-linux-x86_64/
//! serial_relay.py` (the reference peer): fixed minimal child environment,
//! cwd `/`, fresh process group, and nonblocking stdin/stdout/stderr.
//! The child cannot stall the caller on a pipe, and output over the single
//! frame cap is refused rather than silently truncated.

use crate::{OUTPUT_CAP_BYTES, Rejection};
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Read chunk for draining child output (mirrors the relay's `READ_CHUNK`).
const READ_CHUNK: usize = 64 * 1024;
/// Poll cadence for the exit/deadline wait loop.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// How long to keep polling the reaper-registered exit status / pipe EOF
/// after the child group should already be gone, before failing closed.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Fixed minimal child environment: deterministic; nothing from the agent
/// session leaks into guests (mirrors the relay's `CHILD_ENV` exactly).
const CHILD_ENV: [(&str, &str); 3] = [
    ("HOME", "/root"),
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("TMPDIR", "/tmp"),
];

// ---------------------------------------------------------------------------
// Process-group registry
//
// Slots are a fixed const-init array of atomics so the SIGTERM handler can
// walk and kill registered groups using only async-signal-safe calls (kill,
// _exit) without taking a lock. EXEC registers the child before draining and
// unregisters in a finally-equivalent position; CANCEL looks groups up here.
// ---------------------------------------------------------------------------

const MAX_TRACKED_GROUPS: usize = 64;
const STATUS_PENDING: i32 = -1;

struct Slot {
    /// Process-group id (== the child pid); 0 = free slot.
    pgid: AtomicI32,
    /// Raw waitpid status once the group leader is reaped; -1 = pending.
    status: AtomicI32,
}

impl Slot {
    const fn empty() -> Self {
        Self {
            pgid: AtomicI32::new(0),
            status: AtomicI32::new(STATUS_PENDING),
        }
    }
}

static SLOTS: [Slot; MAX_TRACKED_GROUPS] = [const { Slot::empty() }; MAX_TRACKED_GROUPS];

// Serializes spawn/publication with waitpid(-1) and prevents racing a
// cancellation against reaping. The signal handler never takes this lock.
static CHILD_HANDOFF: Mutex<()> = Mutex::new(());
static REAPER_READY: AtomicBool = AtomicBool::new(false);
const STATUS_UNKNOWN: i32 = -2;

fn lock_handoff() -> Result<std::sync::MutexGuard<'static, ()>, Rejection> {
    CHILD_HANDOFF.lock().map_err(|_| {
        Rejection::Refused("agent internal error: child tracking is unavailable".into())
    })
}

fn spawn_tracked(
    spawn: impl FnOnce() -> std::io::Result<Child>,
) -> Result<(Child, usize), Rejection> {
    let _handoff = lock_handoff()?;
    if reaper_mode() && !REAPER_READY.load(Ordering::Acquire) {
        return Err(Rejection::Refused("agent reaper is unavailable".into()));
    }
    // While holding the lock, this reservation is exclusive and no reaper
    // can collect the new child, even if it exits before spawn returns.
    let Some((index, slot)) = SLOTS
        .iter()
        .enumerate()
        .find(|(_, slot)| slot.pgid.load(Ordering::Acquire) == 0)
    else {
        return Err(Rejection::Refused(
            "agent has too many active child process groups".into(),
        ));
    };
    slot.status.store(STATUS_PENDING, Ordering::Release);
    let child = spawn().map_err(|e| Rejection::Refused(format!("cannot exec argv[0]: {e}")))?;
    // Kernel pids are positive and far below i32::MAX; waitpid takes i32.
    #[allow(clippy::cast_possible_wrap)]
    let pgid = child.id() as i32;
    slot.pgid.store(pgid, Ordering::Release);
    Ok((child, index))
}

fn unregister(index: usize) {
    // The active command has observed its final result or failed closed.
    // Taking the lock prevents a concurrent waitpid/store or CANCEL from
    // observing one half of an unregister -> reuse sequence.
    if let Ok(_handoff) = lock_handoff() {
        SLOTS[index].pgid.store(0, Ordering::Release);
    }
}

fn slot_status(slot: &Slot) -> Result<Option<i32>, Rejection> {
    match slot.status.load(Ordering::Acquire) {
        STATUS_PENDING => Ok(None),
        STATUS_UNKNOWN => Err(unknown_exit()),
        status => Ok(Some(status)),
    }
}

fn unknown_exit() -> Rejection {
    Rejection::Refused("agent internal error: child exit status unavailable".into())
}

/// Enable EXEC in PID 1 only after the dedicated reaper thread exists.
pub fn reaper_ready() {
    REAPER_READY.store(true, Ordering::Release);
}

/// Reap one child and deliver a tracked leader's status before leaving the
/// handoff boundary. Untracked adopted descendants require no retained state.
pub fn reap_child() {
    reap_pid(-1);
}

fn reap_pid(target: i32) {
    let Ok(_handoff) = lock_handoff() else { return };
    let mut status: libc::c_int = 0;
    // SAFETY: status is a writable stack integer and WNOHANG makes this
    // wait nonblocking; waitpid(-1) belongs to the dedicated PID-1 reaper.
    let pid = unsafe { libc::waitpid(target, std::ptr::addr_of_mut!(status), libc::WNOHANG) };
    if pid > 0
        && let Some(slot) = SLOTS
            .iter()
            .find(|slot| slot.pgid.load(Ordering::Acquire) == pid)
    {
        slot.status.store(status, Ordering::Release);
    }
}

/// Kill every registered process group (SIGKILL). Async-signal-safe: only
/// `kill` and atomic loads — this is the SIGTERM handler body for PID 1.
pub fn kill_tracked_groups() {
    for slot in &SLOTS {
        let pgid = slot.pgid.load(Ordering::Acquire);
        if pgid > 0 && slot.status.load(Ordering::Acquire) == STATUS_PENDING {
            // Errors are meaningless in the exit path; the process is dying.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}

fn kill_group(pgid: i32) -> Result<bool, Rejection> {
    let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if rc == 0 {
        return Ok(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH | libc::EPERM) => Ok(false),
        Some(_) => Err(Rejection::Refused(format!(
            "agent internal error: kill of process group {pgid} failed"
        ))),
        None => Err(Rejection::Refused(
            "agent internal error: kill failed".into(),
        )),
    }
}

/// CANCEL: kill the registered process group `group_id` and report whether
/// it was killed (true) or absent (false) — the u8 status of the
/// acknowledgement frame.
///
/// # Errors
///
/// Returns a `Rejection::Refused` when the kernel reports an unexpected
/// error for the group kill — anything other than a group that is already
/// gone or one this process may not signal.
pub fn cancel(group_id: u32) -> Result<bool, Rejection> {
    let Ok(pgid) = i32::try_from(group_id) else {
        // Not a representable positive pgid; no registered group can match.
        return Ok(false);
    };
    if pgid <= 0 {
        return Ok(false);
    }
    let _handoff = lock_handoff()?;
    if SLOTS.iter().any(|slot| {
        slot.pgid.load(Ordering::Acquire) == pgid
            && slot.status.load(Ordering::Acquire) == STATUS_PENDING
    }) {
        return kill_group(pgid);
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Child execution
// ---------------------------------------------------------------------------

struct OutputPipe<P> {
    pipe: Option<P>,
    bytes: Vec<u8>,
}

impl<P: AsFd + Read> OutputPipe<P> {
    fn new(pipe: Option<P>) -> std::io::Result<Self> {
        if let Some(pipe) = &pipe {
            nonblocking(pipe)?;
        }
        Ok(Self {
            pipe,
            bytes: Vec::new(),
        })
    }

    fn advance(&mut self, room: usize) -> Result<bool, Rejection> {
        let Some(pipe) = self.pipe.as_mut() else {
            return Ok(false);
        };
        // One chunk per pipe per iteration; neither stream can starve the
        // other. Probe at most one byte beyond the remaining frame budget.
        #[allow(clippy::large_stack_arrays)]
        let mut buffer = [0_u8; READ_CHUNK];
        let limit = buffer.len().min(room.saturating_add(1));
        match pipe.read(&mut buffer[..limit]) {
            Ok(0) => {
                self.pipe = None;
                Ok(true)
            }
            Ok(count) if count <= room => {
                self.bytes.extend_from_slice(&buffer[..count]);
                Ok(true)
            }
            Ok(_) => Err(Rejection::Refused(format!(
                "child output exceeded the {OUTPUT_CAP_BYTES}-byte agent capture cap"
            ))),
            Err(err) if transient_pipe_error(&err) => Ok(false),
            Err(err) => Err(pipe_error(&err)),
        }
    }
}

fn nonblocking(pipe: &impl AsFd) -> std::io::Result<()> {
    let fd = pipe.as_fd().as_raw_fd();
    // SAFETY: fd is borrowed from an exclusively held parent pipe end.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl does not transfer fd ownership; the pipe remains open.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn transient_pipe_error(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

fn pipe_error(error: &std::io::Error) -> Rejection {
    Rejection::Refused(format!("agent cannot exchange child output: {error}"))
}

fn advance_input(
    pipe: &mut Option<std::process::ChildStdin>,
    remaining: &mut &[u8],
) -> Result<bool, Rejection> {
    if remaining.is_empty() {
        *pipe = None;
        return Ok(false);
    }
    let Some(writer) = pipe.as_mut() else {
        return Ok(false);
    };
    match writer.write(remaining) {
        Ok(count) => {
            *remaining = &remaining[count..];
            Ok(count > 0)
        }
        Err(err) if err.kind() == ErrorKind::BrokenPipe => {
            *pipe = None;
            Ok(true)
        }
        Err(err) if transient_pipe_error(&err) => Ok(false),
        Err(err) => Err(pipe_error(&err)),
    }
}

/// Monotonic-ish wall clock in milliseconds, 0 before the epoch. The
/// truncating cast cannot truncate: u128 milliseconds exceed `u64::MAX`
/// only ~584 million years after the epoch.
#[allow(clippy::cast_possible_truncation)]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The workload exit code of a raw waitpid status: 0..=255, with the 128 +
/// N shell convention for signals. Exit statuses and signal numbers are
/// non-negative, and both paths mask to the low 8 bits, so the casts
/// cannot lose a sign or truncate.
#[allow(clippy::cast_sign_loss)]
const fn exit_code_of(raw: i32) -> Option<u32> {
    if libc::WIFSIGNALED(raw) {
        // Shell convention: killed by signal N is reported as 128 + N.
        Some(((128 + libc::WTERMSIG(raw)) as u32) & 0xFF)
    } else if libc::WIFEXITED(raw) {
        Some((libc::WEXITSTATUS(raw) & 0xFF) as u32)
    } else {
        None
    }
}

/// Who reaps the child: as PID 1 a dedicated reaper thread owns `waitpid`
/// ( grandchildren reparent to us, and only one owner may call waitpid(-1)
/// — the reaper stores tracked leaders' statuses in the registry); as a
/// normal process the wait loop itself reaps its child synchronously.
fn reaper_mode() -> bool {
    std::process::id() == 1
}

fn poll_status(pid: i32, index: usize, pid1: bool) -> Result<Option<i32>, Rejection> {
    let slot = &SLOTS[index];
    if pid1 {
        return slot_status(slot);
    }
    let _handoff = lock_handoff()?;
    if let Some(status) = slot_status(slot)? {
        return Ok(Some(status));
    }
    let mut status: libc::c_int = 0;
    // SAFETY: status is writable; this nonblocking wait targets the child
    // assigned to this request. PID 1 never calls this second wait path.
    let rc = unsafe { libc::waitpid(pid, std::ptr::addr_of_mut!(status), libc::WNOHANG) };
    if rc == pid {
        slot.status.store(status, Ordering::Release);
        Ok(Some(status))
    } else if rc == 0 || std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
        Ok(None)
    } else {
        slot.status.store(STATUS_UNKNOWN, Ordering::Release);
        Err(unknown_exit())
    }
}

fn wait_status_after_kill(pid: i32, slot: usize) {
    // After SIGKILL the group should exit promptly; give the reaper (or our
    // own waitpid) a bounded window so no zombie survives the request.
    let began = Instant::now();
    loop {
        if !matches!(poll_status(pid, slot, reaper_mode()), Ok(None)) {
            return;
        }
        if began.elapsed() >= DRAIN_TIMEOUT {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

type CapturedOutput = (i32, Vec<u8>, Vec<u8>);

fn drain_and_wait(
    child: &mut Child,
    pid: i32,
    slot: usize,
    mut remaining: &[u8],
    deadline: Option<Instant>,
) -> Result<CapturedOutput, Rejection> {
    let mut input = child.stdin.take();
    if let Some(input) = &input {
        nonblocking(input).map_err(|err| pipe_error(&err))?;
    }
    let mut stdout = OutputPipe::new(child.stdout.take()).map_err(|err| pipe_error(&err))?;
    let mut stderr = OutputPipe::new(child.stderr.take()).map_err(|err| pipe_error(&err))?;
    let mut terminal = None;
    loop {
        let now = Instant::now();
        if deadline.is_some_and(|end| now >= end) {
            return Err(deadline_error());
        }
        if terminal.is_none()
            && let Some(status) = poll_status(pid, slot, reaper_mode())?
        {
            terminal = Some((status, now));
            input = None;
        }
        if let Some((status, stopped)) = terminal {
            if stdout.pipe.is_none() && stderr.pipe.is_none() {
                return Ok((status, stdout.bytes, stderr.bytes));
            }
            if now.duration_since(stopped) >= DRAIN_TIMEOUT {
                return Err(Rejection::Refused(
                    "agent internal error: child pipes did not close".into(),
                ));
            }
        }
        let room = OUTPUT_CAP_BYTES - stdout.bytes.len() - stderr.bytes.len();
        let out = stdout.advance(room)?;
        let room = OUTPUT_CAP_BYTES - stdout.bytes.len() - stderr.bytes.len();
        let err = stderr.advance(room)?;
        let wrote_input = advance_input(&mut input, &mut remaining)?;
        if !out && !err && !wrote_input {
            let pause = deadline.map_or(POLL_INTERVAL, |end| {
                end.saturating_duration_since(Instant::now())
                    .min(POLL_INTERVAL)
            });
            thread::sleep(pause);
        }
    }
}

fn deadline_error() -> Rejection {
    Rejection::Refused("EXEC2 deadline exceeded; no complete child result".into())
}

fn monotonic_deadline(deadline_ms: Option<u64>) -> Result<Option<Instant>, Rejection> {
    let Some(deadline_ms) = deadline_ms else {
        return Ok(None);
    };
    let remaining = deadline_ms
        .checked_sub(now_ms())
        .filter(|remaining| *remaining > 0)
        .ok_or_else(deadline_error)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(remaining))
        .ok_or_else(|| Rejection::Refused("EXEC2 deadline is out of range".into()))?;
    Ok(Some(deadline))
}

/// Run one EXEC/EXEC2 request: spawn argv (execvp semantics — no shell)
/// with the fixed child environment and a fresh process group.
///
/// Drain the pipes, enforce the absolute deadline when present, and build
/// the reply payload (`reply_opcode` + u32 exit code + stdout + stderr).
///
/// # Errors
///
/// Returns a `Rejection::Refused` when the child cannot spawn, when the
/// process-group registry is exhausted, when the EXEC2 deadline fires, or
/// when the captured output overflowed the agent capture cap.
pub fn run(
    argv: Vec<Vec<u8>>,
    stdin_bytes: &[u8],
    deadline_ms: Option<u64>,
    reply_opcode: u8,
) -> Result<Vec<u8>, Rejection> {
    let deadline = monotonic_deadline(deadline_ms)?;
    let os_argv: Vec<OsString> = argv.into_iter().map(OsString::from_vec).collect();
    let mut command = Command::new(&os_argv[0]);
    command.args(&os_argv[1..]);
    command.env_clear();
    for (key, value) in CHILD_ENV {
        command.env(key, value);
    }
    command.current_dir("/");
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    // Fresh process group like the relay's start_new_session: setsid makes
    // pgid == child pid, so kill(-pid) addresses exactly this child's group.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let (mut child, slot) = spawn_tracked(|| command.spawn())?;
    let pid = SLOTS[slot].pgid.load(Ordering::Acquire);
    let outcome = drain_and_wait(&mut child, pid, slot, stdin_bytes, deadline);
    if outcome.is_err()
        && let Ok(group) = u32::try_from(pid)
    {
        // Cancellation is serialized with reaping and refuses to signal
        // a child whose terminal status became known in the meantime.
        let _ = cancel(group);
        if !reaper_mode() {
            wait_status_after_kill(pid, slot);
        }
    }
    unregister(slot);
    let (status, stdout, stderr) = outcome?;
    drop(child);
    let code = if reply_opcode == micro_rpc::OP_EXEC_RESULT && libc::WIFSIGNALED(status) {
        let signal = u32::try_from(libc::WTERMSIG(status)).map_err(|_| unknown_exit())?;
        if !(1..=127).contains(&signal) {
            return Err(unknown_exit());
        }
        256 + signal
    } else {
        exit_code_of(status).ok_or_else(unknown_exit)?
    };
    // Captured output is capped at OUTPUT_CAP_BYTES, far below u32::MAX:
    // the announced reply lengths cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let stdout_len = stdout.len() as u32;
    #[allow(clippy::cast_possible_truncation)]
    let stderr_len = stderr.len() as u32;
    let mut reply = vec![reply_opcode];
    reply.extend_from_slice(&code.to_be_bytes());
    reply.extend_from_slice(&stdout_len.to_be_bytes());
    reply.extend_from_slice(&stdout);
    reply.extend_from_slice(&stderr_len.to_be_bytes());
    reply.extend_from_slice(&stderr);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn spawn_publication_and_reap_have_one_owner() {
        let (child_known, reaper_pid) = mpsc::sync_channel(0);
        let (handoff_held, spawn_can_return) = mpsc::sync_channel(0);
        let reaper = thread::spawn(move || {
            let pid = reaper_pid.recv().unwrap();
            // Force the reaper to try exactly between the kernel creating
            // the child and the command publishing the PID in its slot.
            assert!(matches!(
                CHILD_HANDOFF.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            handoff_held.send(()).unwrap();
            reap_pid(pid);
        });
        let (child, slot) = spawn_tracked(|| {
            let child = Command::new("/bin/sh").args(["-c", "exit 200"]).spawn()?;
            child_known
                .send(i32::try_from(child.id()).unwrap())
                .unwrap();
            spawn_can_return.recv().unwrap();
            Ok(child)
        })
        .unwrap();
        reaper.join().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = slot_status(&SLOTS[slot]).unwrap() {
                break status;
            }
            assert!(Instant::now() < end, "registered child was never reaped");
            reap_pid(pid);
            thread::sleep(POLL_INTERVAL);
        };
        assert_eq!(exit_code_of(status), Some(200));
        unregister(slot);
    }

    #[test]
    fn typed_guest_result_distinguishes_signal_from_exit() {
        let invoke = |script: &[u8]| {
            let response = run(
                vec![b"/bin/sh".to_vec(), b"-c".to_vec(), script.to_vec()],
                &[],
                Some(now_ms() + 2000),
                micro_rpc::OP_EXEC_RESULT,
            )
            .unwrap();
            micro_rpc::framing::parse_exec_result_reply(
                &response,
                &micro_rpc::ExecLimits {
                    timeout: Duration::from_secs(2),
                    max_stdin_bytes: 0,
                    max_stdout_bytes: 100,
                    max_stderr_bytes: 100,
                },
            )
            .unwrap()
        };
        let code = invoke(br"printf '\377\000'; exit 143");
        assert_eq!(code.exit_code, 143);
        assert_eq!(code.signal, None);
        assert_eq!(code.stdout, [255, 0]);
        let signal = invoke(b"kill -TERM $$");
        assert_eq!(signal.exit_code, 143);
        assert_eq!(signal.signal, Some(15));
    }

    #[test]
    fn missing_child_status_is_not_success() {
        let (mut child, slot) =
            spawn_tracked(|| Command::new("/bin/sh").args(["-c", "exit 42"]).spawn()).unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(42));
        assert!(poll_status(pid, slot, false).is_err());
        assert!(slot_status(&SLOTS[slot]).is_err());
        unregister(slot);
    }
}
