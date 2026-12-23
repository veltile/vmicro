//! PID-1 hardening. The agent is exec'd by the kernel as PID 1
//! (`init=/vmagent`) — there is no init script and no shell in the image.
//!
//! It takes over the minimal runtime setup the retired `/init` script
//! performed, plus process supervision duties:
//!
//! - SIGTERM: kill every registered child process group, then exit 0
//!   (async-signal-safe handler body: atomic registry walk + kill + _exit).
//! - Zombie reaping: a dedicated reaper thread owns `waitpid(-1, WNOHANG)`,
//!   storing tracked leaders' exit statuses for the EXEC wait loops and
//!   reaping reparented grandchildren so no zombies accumulate. Owning all
//!   reaping in one thread is what makes the synchronous EXEC waits
//!   race-free (they poll the registry instead of calling waitpid).
//! - Console: a tty console is put into raw mode so framing bytes survive
//!   (best-effort, mirrors the relay's `set_console_raw` and the retired
//!   init's `stty raw -echo`).
//! - Mounts (Linux only, best-effort, failures logged not fatal): `/proc`,
//!   `/sys`, `/dev` (devtmpfs, devpts fallback) when not already present,
//!   then the conservative `pids.max = 256` cgroup clamp the retired init
//!   applied.
//! - Diagnostics: every PID-1 log line goes through a panic-free logger
//!   ([`log_line`]) that ignores stderr write failures (a PID 1 without a
//!   console has no working stderr — `eprintln!` panics exactly there) and
//!   additionally mirrors the line to `/dev/kmsg` when that device can be
//!   opened — the open retried on every line until the first success, so
//!   the first line's failure (it runs before the agent mounts devtmpfs)
//!   does not silence the mirror: the kernel console carries the record to
//!   the host's `console.log` even when the agent's own stdio is lost.
//!   Every main-thread diagnostic of a PID-1 agent is panic-free: all
//!   main-thread `eprintln!`/`println!` sites report through [`log_line`]
//!   or [`log_start_failure`]; prints inside spawned threads may stay —
//!   a panic there cannot kill PID 1.
//!
//! None of this runs when the agent is not PID 1 (host builds, tests): the
//! platform init already reaps orphans, and mounts would be hostile.
//!
//! Nor does a PID-1 agent ever exit because a transport ended or could not
//! start: every end of every serving mode goes through
//! [`transport_end_decision`], which parks the process ([`park`]) instead
//! of returning an exit code — the kernel kills the whole VM when init
//! exits, so only the SIGTERM handler may end a PID-1 agent.

use crate::exec;
use std::fmt;
use std::io::{IsTerminal, Write as _};
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// [`CGROUP_ROOT`] as the C string [`libc::mount`] takes — the same path,
/// which `std::fs` and the diagnostics use through the string constant.
#[cfg(target_os = "linux")]
const CGROUP_ROOT_C: &std::ffi::CStr = c"/sys/fs/cgroup";
#[cfg(any(target_os = "linux", test))]
const AGENT_CGROUP: &str = "/sys/fs/cgroup/agent";
#[cfg(test)]
const fn pids_setup_plan() -> [&'static str; 5] {
    [
        "mount-cgroup2",
        "create-agent-cgroup",
        "move-pid1",
        "enable-pids",
        "write-pids-max",
    ]
}

/// Reaper cadence: bounded zombie backlog with negligible idle cost.
const REAP_INTERVAL: Duration = Duration::from_millis(50);

/// The kernel console ring buffer: writable by PID 1 even when the agent's
/// own stdio is gone, and carried to the host's `console.log` by the
/// kernel console.
#[cfg(target_os = "linux")]
const KMSG_PATH: &str = "/dev/kmsg";

/// The state of the process-wide `/dev/kmsg` sink: the open file is kept
/// for the process lifetime once opened; until the first success every
/// [`log_line`] retries (a failed open is never remembered — see
/// [`kmsg_sink_state`]).
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KmsgSinkState {
    /// No file is held: the next [`log_line`] attempts the open again.
    Retry,
    /// The file is open and kept for the process lifetime.
    Held,
}

/// The `/dev/kmsg` retry decision of one [`log_line`] (pure, unit-tested
/// on every host; the open itself is OS behaviour): `opened` says whether
/// this line's open attempt succeeded. Until the first success the sink
/// stays [`KmsgSinkState::Retry`] — a failed open is never remembered,
/// because the first [`log_line`] runs before the agent mounts devtmpfs
/// and on an image whose `/dev` starts as an empty directory every early
/// attempt fails; after the first success the sink is
/// [`KmsgSinkState::Held`] and no later line opens again.
#[cfg(any(target_os = "linux", test))]
fn kmsg_sink_state(state: KmsgSinkState, opened: bool) -> KmsgSinkState {
    if state == KmsgSinkState::Held || opened {
        KmsgSinkState::Held
    } else {
        KmsgSinkState::Retry
    }
}

/// The process-wide `/dev/kmsg` sink, retried on every [`log_line`] until
/// the first success ([`kmsg_sink_state`]) and then kept for the process
/// lifetime.
#[cfg(target_os = "linux")]
static KMSG: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

/// The process-wide `/dev/kmsg` sink, if it is open (Linux only).
#[cfg(target_os = "linux")]
fn kmsg_sink() -> Option<&'static std::fs::File> {
    if let Some(kmsg) = KMSG.get() {
        return Some(kmsg);
    }
    // Best effort: the open of a device path does not block, a failure is
    // not logged (the logger cannot report its own failure) and never
    // panics — it is simply not remembered.
    let opened = std::fs::OpenOptions::new().write(true).open(KMSG_PATH).ok();
    if kmsg_sink_state(KmsgSinkState::Retry, opened.is_some()) == KmsgSinkState::Held {
        // Racing lines each open their own descriptor; one wins the slot
        // and the losers' duplicates close when they drop here.
        if let Some(opened) = opened {
            let _ = KMSG.set(opened);
        }
    }
    KMSG.get()
}

/// Whether this process was exec'd by the kernel as init (PID 1): the gate
/// for every PID-1-only behaviour ([`install`], the panic-free [`log_line`]
/// sink, the transport-end park decision).
#[must_use]
pub fn is_pid1() -> bool {
    std::process::id() == 1
}

/// Render one diagnostic as a complete log line (message + one trailing
/// newline) — the pure, host-independent half of [`log_line`], factored
/// out for the unit test; the writes themselves are OS behaviour.
fn format_log_line(args: fmt::Arguments<'_>) -> String {
    let mut line = args.to_string();
    line.push('\n');
    line
}

/// Write one diagnostic line with no possibility of panicking.
///
/// The line goes to stderr ignoring every write error, and additionally
/// to `/dev/kmsg` when that device can be opened for writing (Linux only,
/// best effort — the open is retried on every line until the first
/// success, then the file is kept for the process lifetime). Unlike
/// `eprintln!`, a lost or broken stderr only drops the message —
/// `eprintln!` panics ("failed printing to stderr") exactly in the
/// PID-1-without-a-console situation this logger exists for.
pub fn log_line(args: fmt::Arguments<'_>) {
    let line = format_log_line(args);
    let _ = std::io::stderr().write_all(line.as_bytes());
    #[cfg(target_os = "linux")]
    if let Some(mut kmsg) = kmsg_sink() {
        let _ = kmsg.write_all(line.as_bytes());
    }
}

/// Report one diagnostic from a transport path (a start failure or a
/// main-thread serving diagnostic).
///
/// As PID 1 it goes through the panic-free [`log_line`] (the console may
/// already be lost); in every other process the ordinary `eprintln!`
/// behaviour, unchanged.
// The non-PID-1 diagnostic contract is that ordinary `eprintln!`
// behaviour (see the module documentation): the narrow allow keeps the
// historical console path.
#[allow(clippy::print_stderr)]
pub fn log_start_failure(args: fmt::Arguments<'_>) {
    if is_pid1() {
        log_line(args);
    } else {
        eprintln!("{args}");
    }
}

/// What the agent does when a transport ends (or could not start): exit
/// with the serving code, or — as PID 1 — park forever.
///
/// A PID-1 agent never exits because a transport ended: the kernel kills
/// the whole VM when its init exits, so one broken stream must not decide
/// over the machine. A PID-1 agent ends only through its SIGTERM handler
/// (kill every tracked child process group, exit 0) — never through a
/// transport return code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportEnd {
    /// Not PID 1: the transport may end the process; propagate the code
    /// the serving loop returned.
    Exit(i32),
    /// PID 1: log one line and park ([`park`]) — the zombie reaper thread
    /// keeps running and only the SIGTERM handler ends the process.
    Park,
}

/// The pure end-of-transport decision applied at every end of every
/// serving mode: as PID 1 the agent parks whatever the transport reported.
///
/// Any other process propagates the serving code. See [`TransportEnd`],
/// [`park`], and the SIGTERM note there.
#[must_use]
pub const fn transport_end_decision(is_pid1: bool, code: i32) -> TransportEnd {
    if is_pid1 {
        TransportEnd::Park
    } else {
        TransportEnd::Exit(code)
    }
}

/// The pure end-of-usage decision: the ends of argument parsing follow the
/// same rule as a transport end.
///
/// A usage error carries its historical exit 2, `-h`/`--help` its exit 0;
/// as PID 1 the agent parks (the usage text was written through the
/// panic-free [`log_line`], never `println!`: its own argument parsing
/// must not end it any more than a transport may — a cmdline typo must not
/// kill the VM), and every other process propagates the historical code
/// unchanged. At parse time the PID-1 hardening is not installed yet, so
/// this park is a plain sleep loop; the host stopping the VM reclaims it.
/// See [`TransportEnd`] and [`transport_end_decision`].
#[must_use]
pub const fn usage_end_decision(is_pid1: bool, code: i32) -> TransportEnd {
    transport_end_decision(is_pid1, code)
}

/// The park tick of [`park`]: one-second sleeps keep the loop cheap while
/// a signal between ticks still reaches the handlers immediately.
const PARK_TICK: Duration = Duration::from_secs(1);

/// Park the PID-1 agent forever: a sleep loop with one-second ticks.
///
/// Never returns — a PID-1 agent only ends by its SIGTERM handler (which
/// kills every tracked child process group and exits 0) — while the zombie
/// reaper thread keeps reaping in the background and the host decides the
/// VM's fate (its readiness timeout, its stop request).
pub fn park() -> ! {
    loop {
        std::thread::sleep(PARK_TICK);
    }
}

/// Install PID-1 signal handling, reaping, mounts, limits, and console setup.
pub fn install() {
    install_sigterm_handler();
    spawn_reaper();
    mount_guest_filesystems();
    clamp_pids();
    set_console_raw();
}

fn install_sigterm_handler() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(std::ptr::addr_of_mut!(action.sa_mask));
        action.sa_sigaction = on_sigterm as extern "C" fn(libc::c_int) as usize;
        action.sa_flags = 0;
        if libc::sigaction(
            libc::SIGTERM,
            std::ptr::addr_of!(action),
            std::ptr::null_mut(),
        ) != 0
        {
            log_line(format_args!(
                "vmagent: cannot install the SIGTERM handler: {} (continuing)",
                std::io::Error::last_os_error()
            ));
        }
    }
}

extern "C" fn on_sigterm(_signal: libc::c_int) {
    // Async-signal-safe only: registry walk (atomics), kill, _exit.
    exec::kill_tracked_groups();
    unsafe { libc::_exit(0) }
}

fn spawn_reaper() {
    let spawned = std::thread::Builder::new()
        .name("vmagent-reaper".into())
        .spawn(|| {
            loop {
                let mut status: libc::c_int = 0;
                let rc =
                    unsafe { libc::waitpid(-1, std::ptr::addr_of_mut!(status), libc::WNOHANG) };
                if rc > 0 {
                    exec::store_if_tracked(rc, status);
                }
                std::thread::sleep(REAP_INTERVAL);
            }
        });
    if let Err(error) = spawned {
        log_line(format_args!(
            "vmagent: cannot start the zombie reaper: {error} (continuing)"
        ));
    }
}

fn set_console_raw() {
    if !std::io::stdin().is_terminal() {
        return;
    }
    unsafe {
        let mut termios: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, std::ptr::addr_of_mut!(termios)) != 0 {
            log_line(format_args!(
                "vmagent: cannot read console attributes: {} (continuing)",
                std::io::Error::last_os_error()
            ));
            return;
        }
        libc::cfmakeraw(std::ptr::addr_of_mut!(termios));
        if libc::tcsetattr(0, libc::TCSANOW, std::ptr::addr_of!(termios)) != 0 {
            log_line(format_args!(
                "vmagent: cannot set raw console mode: {} (continuing)",
                std::io::Error::last_os_error()
            ));
        }
    }
}

// Mounts are Linux-only: the guest kernel is Linux, and libc::mount's
// signature/flags differ on other platforms, so non-Linux hosts log and
// continue instead of attempting anything.

#[cfg(target_os = "linux")]
fn mount_guest_filesystems() {
    for (dir, source, fstype) in [
        (c"/proc", c"proc", c"proc"),
        (c"/sys", c"sysfs", c"sysfs"),
        (c"/dev", c"devtmpfs", c"devtmpfs"),
    ] {
        if let Err(error) = std::fs::create_dir_all(path_of(dir)) {
            log_line(format_args!(
                "vmagent: cannot create {}: {error} (continuing)",
                dir.to_string_lossy()
            ));
        }
        if !mount_once(source, dir, fstype, 0, std::ptr::null()) && dir == c"/dev" {
            // devtmpfs unavailable: fall back to devpts on /dev/pts like
            // the retired init script did.
            let _ = std::fs::create_dir_all(path_of(c"/dev/pts"));
            mount_once(c"devpts", c"/dev/pts", c"devpts", 0, std::ptr::null());
        }
    }
    mount_workspace();
}

/// The filesystem path of a mount-path constant: every mount path in this
/// module is an ASCII C-string literal, so the byte-for-byte conversion
/// into an `OsStr` is exact and cannot fail.
#[cfg(target_os = "linux")]
fn path_of(value: &std::ffi::CStr) -> &std::path::Path {
    use std::os::unix::ffi::OsStrExt as _;
    std::path::Path::new(std::ffi::OsStr::from_bytes(value.to_bytes()))
}

#[cfg(target_os = "linux")]
fn mount_workspace() {
    if !std::path::Path::new("/dev/vdb").exists() {
        return;
    }
    if let Err(error) = std::fs::create_dir_all("/workspace") {
        log_line(format_args!(
            "vmagent: workspace disk unavailable: cannot create /workspace: {error} (continuing)"
        ));
        return;
    }
    if !mount_once(c"/dev/vdb", c"/workspace", c"ext4", 0, std::ptr::null()) {
        log_line(format_args!(
            "vmagent: workspace disk unavailable (continuing)"
        ));
    }
}

#[cfg(target_os = "linux")]
fn mount_once(
    source: &std::ffi::CStr,
    target: &std::ffi::CStr,
    fstype: &std::ffi::CStr,
    flags: libc::c_ulong,
    data: *const libc::c_void,
) -> bool {
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data,
        )
    };
    if rc == 0 {
        return true;
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EBUSY) {
        // Already mounted — the "not present" condition did not hold.
        return true;
    }
    log_line(format_args!(
        "vmagent: mount {} failed: {error} (continuing)",
        target.to_string_lossy()
    ));
    false
}

#[cfg(not(target_os = "linux"))]
fn mount_guest_filesystems() {
    log_line(format_args!(
        "vmagent: guest mounts skipped (not a linux host)"
    ));
}

/// Mount cgroup2 at [`CGROUP_ROOT`] best-effort (Linux only): whether the
/// mount is usable. A failure is logged here, never fatal — the pids clamp
/// is the conservative extra the retired init applied when cgroups work.
#[cfg(target_os = "linux")]
fn mount_cgroup2() -> bool {
    if let Err(error) = std::fs::create_dir_all(CGROUP_ROOT) {
        log_line(format_args!(
            "vmagent: pids limit unavailable: create cgroup mountpoint: {error} (continuing)"
        ));
        return false;
    }
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if !mount_once(
        c"cgroup",
        CGROUP_ROOT_C,
        c"cgroup2",
        flags,
        std::ptr::null(),
    ) {
        log_line(format_args!(
            "vmagent: pids limit unavailable: mount cgroup2 at {CGROUP_ROOT} failed (continuing)"
        ));
        return false;
    }
    true
}

/// Re-apply the retired init's conservative process limit when a cgroup
/// pids controller is usable (Linux only, best-effort).
#[cfg(target_os = "linux")]
fn clamp_pids() {
    /// The conservative process limit the retired init applied when a cgroup
    /// pids controller is usable.
    const PIDS_MAX: &str = "256";
    if !mount_cgroup2() {
        return;
    }

    let child = std::path::Path::new(AGENT_CGROUP);
    if let Err(error) = std::fs::create_dir_all(child) {
        log_line(format_args!(
            "vmagent: pids limit unavailable: create {AGENT_CGROUP}: {error} (continuing)"
        ));
        return;
    }
    // Move PID 1 out of the parent before enabling a domain controller there.
    if let Err(error) = std::fs::write(child.join("cgroup.procs"), "1") {
        log_line(format_args!(
            "vmagent: pids limit unavailable: move PID 1 to {AGENT_CGROUP}: {error} (continuing)"
        ));
        return;
    }
    match std::fs::read_to_string(std::path::Path::new(CGROUP_ROOT).join("cgroup.controllers")) {
        Ok(available) if available.split_whitespace().any(|name| name == "pids") => {}
        Ok(_) => {
            log_line(format_args!(
                "vmagent: pids limit unavailable: pids controller not available in {CGROUP_ROOT}/cgroup.controllers (continuing)"
            ));
            return;
        }
        Err(error) => {
            log_line(format_args!(
                "vmagent: pids limit unavailable: read {CGROUP_ROOT}/cgroup.controllers: {error} (continuing)"
            ));
            return;
        }
    }
    if let Err(error) = std::fs::write(
        std::path::Path::new(CGROUP_ROOT).join("cgroup.subtree_control"),
        "+pids",
    ) {
        log_line(format_args!(
            "vmagent: pids limit unavailable: enable pids in {CGROUP_ROOT}/cgroup.subtree_control: {error} (continuing)"
        ));
        return;
    }
    if let Err(error) = std::fs::write(child.join("pids.max"), PIDS_MAX) {
        log_line(format_args!(
            "vmagent: pids limit unavailable: write {AGENT_CGROUP}/pids.max: {error} (continuing)"
        ));
        return;
    }
    log_line(format_args!("vmagent: pids.max={PIDS_MAX} enforced"));
}

#[cfg(not(target_os = "linux"))]
const fn clamp_pids() {}

#[cfg(test)]
mod tests {
    use super::{
        AGENT_CGROUP, CGROUP_ROOT, KmsgSinkState, PARK_TICK, TransportEnd, format_log_line,
        kmsg_sink_state, pids_setup_plan, transport_end_decision, usage_end_decision,
    };
    use std::time::Duration;

    #[test]
    fn pids_setup_paths_and_order_are_stable() {
        assert_eq!(CGROUP_ROOT, "/sys/fs/cgroup");
        assert_eq!(AGENT_CGROUP, "/sys/fs/cgroup/agent");
        assert_eq!(
            pids_setup_plan(),
            [
                "mount-cgroup2",
                "create-agent-cgroup",
                "move-pid1",
                "enable-pids",
                "write-pids-max",
            ]
        );
    }

    /// The pure half of the panic-free logger: one diagnostic in, one
    /// complete line out (exactly one trailing newline, empty message
    /// included). The stderr/kmsg writes themselves are OS behaviour and
    /// are not unit-testable here.
    #[test]
    fn format_log_line_appends_exactly_one_newline() {
        assert_eq!(
            format_log_line(format_args!("vmagent: pids.max={} enforced", "256")),
            "vmagent: pids.max=256 enforced\n"
        );
        assert_eq!(format_log_line(format_args!("")), "\n");
        assert_eq!(format_log_line(format_args!("a\n")), "a\n\n");
    }

    /// The `/dev/kmsg` retry table: until the first success a failed open
    /// is never remembered (every later [`log_line`] retries — the first
    /// line runs before devtmpfs is mounted), and after the first success
    /// the file is held for the process lifetime with no further open.
    #[test]
    fn kmsg_sink_state_retry_table() {
        let table: &[(KmsgSinkState, bool, KmsgSinkState)] = &[
            (KmsgSinkState::Retry, false, KmsgSinkState::Retry),
            (KmsgSinkState::Retry, true, KmsgSinkState::Held),
            (KmsgSinkState::Held, false, KmsgSinkState::Held),
            (KmsgSinkState::Held, true, KmsgSinkState::Held),
        ];
        for &(state, opened, expected) in table {
            assert_eq!(
                kmsg_sink_state(state, opened),
                expected,
                "state = {state:?}, opened = {opened}"
            );
        }
    }

    /// The end-of-transport decision table: as PID 1 the agent parks
    /// whatever the transport reported (clean exit 0, protocol error 1,
    /// usage-style 2, any other code); every other process propagates the
    /// serving code unchanged. A PID-1 agent ends only by its SIGTERM
    /// handler, never by a transport return code.
    #[test]
    fn transport_end_decision_table() {
        let table: &[(bool, i32, TransportEnd)] = &[
            (true, 0, TransportEnd::Park),
            (true, 1, TransportEnd::Park),
            (true, 2, TransportEnd::Park),
            (true, 255, TransportEnd::Park),
            (true, -1, TransportEnd::Park),
            (false, 0, TransportEnd::Exit(0)),
            (false, 1, TransportEnd::Exit(1)),
            (false, 2, TransportEnd::Exit(2)),
            (false, 255, TransportEnd::Exit(255)),
            (false, -1, TransportEnd::Exit(-1)),
        ];
        for &(is_pid1, code, expected) in table {
            assert_eq!(
                transport_end_decision(is_pid1, code),
                expected,
                "is_pid1 = {is_pid1}, code = {code}"
            );
        }
    }

    /// The end-of-usage decision table: as PID 1 a usage error (2) or
    /// `-h`/`--help` (0) parks exactly like a transport end — the agent's
    /// own argument parsing must not end it (a cmdline typo must not kill
    /// the VM); every other process keeps the historical exits unchanged.
    #[test]
    fn usage_end_decision_table() {
        let table: &[(bool, i32, TransportEnd)] = &[
            (true, 2, TransportEnd::Park),
            (true, 0, TransportEnd::Park),
            (false, 2, TransportEnd::Exit(2)),
            (false, 0, TransportEnd::Exit(0)),
        ];
        for &(is_pid1, code, expected) in table {
            assert_eq!(
                usage_end_decision(is_pid1, code),
                expected,
                "is_pid1 = {is_pid1}, code = {code}"
            );
        }
    }

    #[test]
    fn park_tick_is_one_second() {
        assert_eq!(PARK_TICK, Duration::from_secs(1));
    }
}
