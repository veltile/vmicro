//! EXEC/EXEC2 child management: spawn argv directly (no shell), drain the
//! child's pipes under the capture cap, and enforce EXEC2 deadlines.
//!
//! The global process-group registry backs CANCEL and the PID-1 SIGTERM
//! handler.
//!
//! Mirrors `run_exec`/`drain_output` in `guest/agent-linux-x86_64/
//! serial_relay.py` (the reference peer): fixed minimal child environment,
//! cwd `/`, fresh process group, stdin fed from a helper thread while both
//! output pipes drain concurrently (a child that writes while it consumes —
//! or exits without reading all stdin — can never deadlock the agent),
//! pipes drained to EOF even past the cap, and exit codes 0..=255 with the
//! 128 + N shell convention for signals.

use crate::{OUTPUT_CAP_BYTES, Rejection};
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
        Slot {
            pgid: AtomicI32::new(0),
            status: AtomicI32::new(STATUS_PENDING),
        }
    }
}

static SLOTS: [Slot; MAX_TRACKED_GROUPS] = [const { Slot::empty() }; MAX_TRACKED_GROUPS];

fn register(pgid: i32) -> Option<usize> {
    for (index, slot) in SLOTS.iter().enumerate() {
        if slot
            .pgid
            .compare_exchange(0, pgid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.status.store(STATUS_PENDING, Ordering::Release);
            return Some(index);
        }
    }
    None
}

fn unregister(slot: usize) {
    SLOTS[slot].pgid.store(0, Ordering::Release);
}

fn slot_status(slot: usize) -> Option<i32> {
    let status = SLOTS[slot].status.load(Ordering::Acquire);
    (status != STATUS_PENDING).then_some(status)
}

/// Record a reaped exit status if the pid is one of the tracked group
/// leaders. Called by the PID-1 reaper for every reparented child it reaps.
pub fn store_if_tracked(pid: i32, status: i32) {
    for slot in &SLOTS {
        if slot.pgid.load(Ordering::Acquire) == pid {
            slot.status.store(status, Ordering::Release);
        }
    }
}

/// Kill every registered process group (SIGKILL). Async-signal-safe: only
/// `kill` and atomic loads — this is the SIGTERM handler body for PID 1.
pub fn kill_tracked_groups() {
    for slot in &SLOTS {
        let pgid = slot.pgid.load(Ordering::Acquire);
        if pgid > 0 {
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
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(false),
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
    for slot in &SLOTS {
        if slot.pgid.load(Ordering::Acquire) == pgid {
            return kill_group(pgid);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Child execution
// ---------------------------------------------------------------------------

struct Pipes {
    stdout: Mutex<Vec<u8>>,
    stderr: Mutex<Vec<u8>>,
    overflow: AtomicBool,
    stdout_done: AtomicBool,
    stderr_done: AtomicBool,
}

impl Pipes {
    fn new() -> Arc<Self> {
        Arc::new(Pipes {
            stdout: Mutex::new(Vec::new()),
            stderr: Mutex::new(Vec::new()),
            overflow: AtomicBool::new(false),
            stdout_done: AtomicBool::new(false),
            stderr_done: AtomicBool::new(false),
        })
    }

    fn take_output(&self) -> (Vec<u8>, Vec<u8>, bool) {
        let mut stdout_guard = self.stdout.lock().expect("stdout buffer lock");
        let mut stderr_guard = self.stderr.lock().expect("stderr buffer lock");
        let stdout = std::mem::take(&mut *stdout_guard);
        let stderr = std::mem::take(&mut *stderr_guard);
        let overflow = self.overflow.load(Ordering::Acquire);
        (stdout, stderr, overflow)
    }
}

fn spawn_reader(pipe: impl Read + Send + 'static, key: u8, pipes: Arc<Pipes>) {
    thread::spawn(move || {
        let mut pipe = pipe;
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut buffer = match key {
                        0 => pipes.stdout.lock().expect("stdout buffer lock"),
                        _ => pipes.stderr.lock().expect("stderr buffer lock"),
                    };
                    let space = OUTPUT_CAP_BYTES.saturating_sub(buffer.len());
                    if space == 0 {
                        // Drained but discarded: the child must never block
                        // on a full pipe, yet output is never returned
                        // silently truncated.
                        pipes.overflow.store(true, Ordering::Release);
                    } else if n <= space {
                        buffer.extend_from_slice(&chunk[..n]);
                    } else {
                        buffer.extend_from_slice(&chunk[..space]);
                        pipes.overflow.store(true, Ordering::Release);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // A read error after the group is killed behaves like EOF;
                // the exit status or the deadline verdict carries the result.
                Err(_) => break,
            }
        }
        let done = match key {
            0 => &pipes.stdout_done,
            _ => &pipes.stderr_done,
        };
        done.store(true, Ordering::Release);
    });
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn exit_code_of(raw: i32) -> u32 {
    if libc::WIFSIGNALED(raw) {
        // Shell convention: killed by signal N is reported as 128 + N.
        ((128 + libc::WTERMSIG(raw)) as u32) & 0xFF
    } else if libc::WIFEXITED(raw) {
        (libc::WEXITSTATUS(raw) & 0xFF) as u32
    } else {
        0
    }
}

/// Who reaps the child: as PID 1 a dedicated reaper thread owns `waitpid`
/// ( grandchildren reparent to us, and only one owner may call waitpid(-1)
/// — the reaper stores tracked leaders' statuses in the registry); as a
/// normal process the wait loop itself reaps its child synchronously.
fn reaper_mode() -> bool {
    std::process::id() == 1
}

fn poll_status(pid: i32, slot: usize) -> Option<i32> {
    if reaper_mode() {
        return slot_status(slot);
    }
    let mut status: libc::c_int = 0;
    let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if rc == pid {
        Some(status)
    } else if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
        // Already reaped (cannot normally happen — this thread is the sole
        // reaper here); treat as an unknown exit.
        Some(0)
    } else {
        None
    }
}

fn wait_pipes(pipes: &Pipes) -> Result<(), Rejection> {
    let began = SystemTime::now();
    loop {
        if pipes.stdout_done.load(Ordering::Acquire) && pipes.stderr_done.load(Ordering::Acquire) {
            return Ok(());
        }
        if began.elapsed().unwrap_or_default() > DRAIN_TIMEOUT {
            // Fail closed rather than answer with truncated output.
            return Err(Rejection::Refused(
                "agent internal error: child pipes did not close".into(),
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn wait_status_after_kill(pid: i32, slot: usize) {
    // After SIGKILL the group should exit promptly; give the reaper (or our
    // own waitpid) a bounded window so no zombie survives the request.
    let began = SystemTime::now();
    loop {
        if poll_status(pid, slot).is_some() {
            return;
        }
        if began.elapsed().unwrap_or_default() > DRAIN_TIMEOUT {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn drain_and_wait(
    child: &mut Child,
    pid: i32,
    slot: usize,
    stdin_bytes: Vec<u8>,
    deadline_ms: Option<u64>,
) -> Result<(i32, Vec<u8>, Vec<u8>, bool), Rejection> {
    // Feed stdin from a helper thread while both output pipes are drained
    // concurrently; the child exiting without reading all stdin is fine.
    if let Some(mut child_stdin) = child.stdin.take() {
        thread::spawn(move || {
            let _ = child_stdin.write_all(&stdin_bytes);
            let _ = child_stdin.flush();
            // Dropping closes the pipe; a child that already exited is fine.
        });
    }
    let pipes = Pipes::new();
    if let Some(stdout) = child.stdout.take() {
        spawn_reader(stdout, 0, Arc::clone(&pipes));
    } else {
        pipes.stdout_done.store(true, Ordering::Release);
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_reader(stderr, 1, pipes.clone());
    } else {
        pipes.stderr_done.store(true, Ordering::Release);
    }

    loop {
        if deadline_ms.is_some_and(|deadline| now_ms() >= deadline) {
            // Deadline hit: SIGKILL the whole group, then refuse.
            let _ = kill_group(pid);
            wait_status_after_kill(pid, slot);
            return Err(Rejection::Refused(
                "EXEC2 deadline exceeded; child process group killed".into(),
            ));
        }
        if let Some(status) = poll_status(pid, slot) {
            wait_pipes(&pipes)?;
            let (stdout, stderr, overflow) = pipes.take_output();
            return Ok((status, stdout, stderr, overflow));
        }
        thread::sleep(POLL_INTERVAL);
    }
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
    stdin_bytes: Vec<u8>,
    deadline_ms: Option<u64>,
    reply_opcode: u8,
) -> Result<Vec<u8>, Rejection> {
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
    let mut child = command
        .spawn()
        .map_err(|e| Rejection::Refused(format!("cannot exec argv[0]: {e}")))?;
    let pid = child.id() as i32;
    let Some(slot) = register(pid) else {
        let _ = kill_group(pid);
        return Err(Rejection::Refused(
            "agent has too many active child process groups".into(),
        ));
    };
    let outcome = drain_and_wait(&mut child, pid, slot, stdin_bytes, deadline_ms);
    unregister(slot);
    let (status, stdout, stderr, overflow) = outcome?;
    if overflow {
        return Err(Rejection::Refused(format!(
            "child output exceeded the {OUTPUT_CAP_BYTES}-byte agent capture cap"
        )));
    }
    drop(child);
    let code = exit_code_of(status);
    let mut reply = vec![reply_opcode];
    reply.extend_from_slice(&code.to_be_bytes());
    reply.extend_from_slice(&(stdout.len() as u32).to_be_bytes());
    reply.extend_from_slice(&stdout);
    reply.extend_from_slice(&(stderr.len() as u32).to_be_bytes());
    reply.extend_from_slice(&stderr);
    Ok(reply)
}
