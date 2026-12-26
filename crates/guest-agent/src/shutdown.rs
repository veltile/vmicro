//! Managed Linux guest shutdown (Firecracker and Apple VZ). It never selects or
//! stops a host process; terminal proof remains with the host supervisor.

use crate::{Agent, DEFAULT_WORKSPACE, pid1, serve_stream_routed, vsock};
use micro_rpc::ByteStream;
use micro_rpc::shutdown::{
    SHUTDOWN_CAPABILITY, ShutdownRequest, read_shutdown_frame, write_shutdown_frame,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const HANDSHAKE_BUDGET: Duration = Duration::from_secs(2);
const DRAIN_POLL: Duration = Duration::from_millis(15);
const MAX_PROC_ENTRIES: usize = 16384;
const EXT4_SUPER_MAGIC: i128 = 0xef53;
const PF_KTHREAD: u64 = 0x0020_0000;
const AUTH_REFUSAL: &[u8] = b"!\0\0\0\x08shutdown";
const SYNC_REFUSAL: &[u8] = b"!\0\0\0\x0bguest drain";

struct BootBinding {
    attempt: [u8; 16],
    nonce: [u8; 16],
}

impl BootBinding {
    fn from_cmdline(cmdline: &str) -> Option<Self> {
        let mut attempt = None;
        let mut nonce = None;
        for item in cmdline.split_ascii_whitespace() {
            let slot = if let Some(hex) = item.strip_prefix("vmagent.shutdown_attempt=") {
                (&mut attempt, hex)
            } else if let Some(hex) = item.strip_prefix("vmagent.shutdown_nonce=") {
                (&mut nonce, hex)
            } else if item.starts_with("vmagent.shutdown_") {
                return None;
            } else {
                continue;
            };
            if slot.0.is_some() {
                return None;
            }
            *slot.0 = Some(decode_boot_id(slot.1)?);
        }
        Some(Self {
            attempt: attempt?,
            nonce: nonce?,
        })
    }

    fn authorize(&self, request: &ShutdownRequest) -> bool {
        // Do not short-circuit on nonce prefixes. The nonce is attempt
        // correlation, not a secret from root in this VM (/proc/cmdline).
        // The authenticated endpoint is the kernel-checked host vsock peer.
        let difference = self
            .attempt
            .iter()
            .chain(&self.nonce)
            .zip(request.attempt.iter().chain(&request.nonce))
            .fold(0, |difference, (expected, supplied)| {
                difference | (expected ^ supplied)
            });
        std::hint::black_box(difference) == 0
    }
}

fn decode_boot_id(text: &str) -> Option<[u8; 16]> {
    let mut out = [0; 16];
    if text.len() != 32 {
        return None;
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, hex) in out.iter_mut().zip(pairs) {
        *slot = (nibble(hex[0])? << 4) | nibble(hex[1])?;
    }
    (out != [0; 16]).then_some(out)
}

#[derive(Debug)]
enum Phase {
    Serving,
    Held,
}

/// Guest disk arrangements for the two qualified-control candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestShutdownProfile {
    /// Firecracker inbound host socket with a separate /dev/vdb workspace.
    Firecracker,
    /// Apple VZ outbound host socket with workspace on the same root disk.
    AppleVz,
}

/// The opt-in guest stop state, available only to the specified Linux
/// PID-1 vsock profiles. Other modes do not advertise shutdown.
pub struct ManagedShutdown {
    binding: BootBinding,
    profile: GuestShutdownProfile,
    filesystems: Arc<OwnedFilesystems>,
    phase: Phase,
}

impl std::fmt::Debug for ManagedShutdown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagedShutdown")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl ManagedShutdown {
    /// Inbound Linux PID 1 is a managed Firecracker guest. The old
    /// standalone service is available only to a non-PID-1 process with
    /// a readable cmdline containing no managed boot-binding fields.
    /// Any managed admission failure must stop before serving commands.
    ///
    /// # Errors
    /// Returns an error if boot evidence is missing, ambiguous or unreadable,
    /// the managed guest lacks its exact profile, or the owned disks cannot
    /// be held safely.
    pub fn firecracker_inbound(agent: &Agent, no_forwards: bool) -> io::Result<Option<Self>> {
        open_firecracker_inbound(
            read_boot_cmdline(),
            pid1::is_pid1(),
            no_forwards,
            agent.workspace() == Path::new(DEFAULT_WORKSPACE),
            |binding| {
                let profile = GuestShutdownProfile::Firecracker;
                Ok(Self {
                    binding,
                    profile,
                    filesystems: Arc::new(OwnedFilesystems::open(profile)?),
                    phase: Phase::Serving,
                })
            },
        )
    }

    /// Serve the agent's host-only physical channel. Once an authenticated
    /// shutdown is admitted, subsequent connections cannot run commands,
    /// even if synchronization, acknowledgement or poweroff fails.
    pub fn serve(&mut self, agent: &Agent, writer: UnixStream) -> i32 {
        if matches!(self.phase, Phase::Held) {
            return 1;
        }
        serve_host_only(writer, |writer| self.serve_confirmed_host(agent, writer))
    }

    fn serve_confirmed_host(&mut self, agent: &Agent, mut writer: UnixStream) -> i32 {
        let Ok(mut reader) = writer.try_clone() else {
            return 1;
        };
        // On inbound Firecracker only, an idle client must not park the
        // accept loop. On VZ a guest dials ahead and intentionally waits
        // unboundedly for a host pairing. Extension I/O itself is bounded
        // after capability discovery in either mode.
        if self.profile == GuestShutdownProfile::Firecracker
            && (reader.set_read_timeout(Some(HANDSHAKE_BUDGET)).is_err()
                || writer.set_write_timeout(Some(HANDSHAKE_BUDGET)).is_err())
        {
            return 1;
        }
        serve_stream_routed(agent, &mut reader, &mut writer, |frame, reader, writer| {
            if self.profile == GuestShutdownProfile::Firecracker
                && frame == micro_rpc::guest_logs::CAPABILITY
            {
                let mut channel = SplitSocket { reader, writer };
                let result = micro_rpc::guest_logs::serve_logs(
                    &mut channel,
                    Instant::now() + HANDSHAKE_BUDGET,
                    |cursor| agent.log_page(cursor),
                );
                // One page on this already host-admitted stream, never
                // fall through to generic commands after a log session.
                return Some(i32::from(result.is_err()));
            }
            if frame != SHUTDOWN_CAPABILITY {
                return None;
            }
            let mut channel = SplitSocket { reader, writer };
            let result = self.phase.shutdown(
                &self.binding,
                &mut channel,
                |deadline| quiesce_and_sync(&self.filesystems, deadline),
                poweroff_pid1,
            );
            if let Err(error) = result {
                pid1::log_start_failure(format_args!("vmagent: managed shutdown held: {error}"));
                return Some(1);
            }
            Some(0)
        })
    }
}

fn read_boot_cmdline() -> io::Result<String> {
    let mut cmdline = String::new();
    File::open("/proc/cmdline")?
        .take(4097)
        .read_to_string(&mut cmdline)?;
    if cmdline.len() > 4096 {
        return Err(io::Error::other("managed boot cmdline exceeds limit"));
    }
    Ok(cmdline)
}

fn open_firecracker_inbound<T>(
    cmdline: io::Result<String>,
    is_pid1: bool,
    no_forwards: bool,
    default_workspace: bool,
    initialize: impl FnOnce(BootBinding) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let cmdline = cmdline?;
    let has_managed_marker = cmdline
        .split_ascii_whitespace()
        .any(|item| item.starts_with("vmagent.shutdown_"));
    if !is_pid1 && !has_managed_marker {
        return Ok(None);
    }
    if !is_pid1 || !no_forwards || !default_workspace {
        return Err(io::Error::other(
            "managed Firecracker requires PID 1, default workspace and no forwards",
        ));
    }
    let binding = BootBinding::from_cmdline(&cmdline)
        .ok_or_else(|| io::Error::other("missing, invalid or ambiguous managed boot binding"))?;
    initialize(binding).map(Some)
}

fn serve_host_only(stream: UnixStream, serve: impl FnOnce(UnixStream) -> i32) -> i32 {
    if !vsock::is_host_peer(&stream) {
        return 1;
    }
    serve(stream)
}

struct SplitSocket<'a> {
    reader: &'a mut UnixStream,
    writer: &'a mut UnixStream,
}
impl Read for SplitSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}
impl Write for SplitSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
impl ByteStream for SplitSocket<'_> {
    fn set_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.reader.set_read_timeout(Some(timeout))?;
        self.writer.set_write_timeout(Some(timeout))
    }
}

impl Phase {
    fn shutdown(
        &mut self,
        binding: &BootBinding,
        stream: &mut impl ByteStream,
        work: impl FnOnce(Instant) -> io::Result<()>,
        poweroff: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if matches!(self, Self::Held) {
            return Err(io::Error::other("shutdown state is held"));
        }
        let negotiation = Instant::now() + HANDSHAKE_BUDGET;
        write_shutdown_frame(stream, &SHUTDOWN_CAPABILITY, negotiation).map_err(protocol)?;
        let bytes = read_shutdown_frame(stream, negotiation).map_err(protocol)?;
        let Some(request) =
            ShutdownRequest::decode(&bytes).filter(|value| binding.authorize(value))
        else {
            let _ = write_shutdown_frame(stream, AUTH_REFUSAL, negotiation);
            return Err(io::Error::other("invalid shutdown authorization"));
        };

        // Both managed vsock modes are sequential: all earlier
        // synchronous requests have already returned. Foreign detached
        // descendants are separately accounted for by the process scan.
        *self = Self::Held;
        let deadline = Instant::now() + Duration::from_millis(u64::from(request.budget_ms));
        if let Err(error) = work(deadline) {
            if error.kind() != io::ErrorKind::TimedOut {
                let _ = write_shutdown_frame(stream, SYNC_REFUSAL, deadline);
            }
            return Err(error);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        write_shutdown_frame(stream, &request.ack_bytes(), deadline).map_err(protocol)?;
        poweroff()
    }
}

fn protocol(error: micro_rpc::ShutdownError) -> io::Error {
    io::Error::other(error)
}

struct OwnedFilesystem {
    path: &'static str,
    file: File,
    device: u64,
    inode: u64,
}

impl OwnedFilesystem {
    fn open(path: &'static str, device_node: &str) -> io::Result<Self> {
        let device = fs::symlink_metadata(device_node)?;
        let file = open_directory(path)?;
        let metadata = file.metadata()?;
        if !device.file_type().is_block_device() || metadata.dev() != device.rdev() {
            return Err(io::Error::other("unexpected managed guest disk"));
        }
        // SAFETY: a valid open descriptor and writable statfs output.
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatfs populated the structure.
        if i128::from(unsafe { stat.assume_init() }.f_type) != EXT4_SUPER_MAGIC {
            return Err(io::Error::other("managed guest disk must be ext4"));
        }
        Ok(Self {
            path,
            file,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn verify(&self) -> io::Result<()> {
        let current = open_directory(self.path)?.metadata()?;
        if current.dev() != self.device || current.ino() != self.inode {
            return Err(io::Error::other("managed guest mount changed"));
        }
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        // SAFETY: the exact filesystem FD is retained for this invocation.
        if unsafe { libc::syncfs(self.file.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn open_directory(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

enum OwnedWorkspace {
    Separate(OwnedFilesystem),
    SharedRoot(WorkspacePath),
}

struct WorkspacePath {
    _directory: File,
    device: u64,
    inode: u64,
}

impl WorkspacePath {
    fn open(root_device: u64) -> io::Result<Self> {
        // Managed VZ owns a writable root disk. Create this built-in
        // directory at PID-1 startup if the pristine image lacks it.
        let file = open_directory(DEFAULT_WORKSPACE).or_else(|error| {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
            fs::create_dir(DEFAULT_WORKSPACE)?;
            open_directory(DEFAULT_WORKSPACE)
        })?;
        let metadata = file.metadata()?;
        verify_workspace_device(metadata.dev(), root_device, false)?;
        Ok(Self {
            _directory: file,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn verify(&self) -> io::Result<()> {
        let current = open_directory(DEFAULT_WORKSPACE)?.metadata()?;
        if current.dev() != self.device || current.ino() != self.inode {
            return Err(io::Error::other("managed guest workspace changed"));
        }
        Ok(())
    }
}

fn verify_workspace_device(workspace: u64, root: u64, separate: bool) -> io::Result<()> {
    if (workspace != root) != separate {
        return Err(io::Error::other("unexpected managed workspace layout"));
    }
    Ok(())
}

struct OwnedFilesystems {
    root: OwnedFilesystem,
    workspace: OwnedWorkspace,
}

impl OwnedFilesystems {
    fn open(profile: GuestShutdownProfile) -> io::Result<Self> {
        let root = OwnedFilesystem::open("/", "/dev/vda")?;
        let workspace = match profile {
            GuestShutdownProfile::Firecracker => {
                let workspace = OwnedFilesystem::open(DEFAULT_WORKSPACE, "/dev/vdb")?;
                verify_workspace_device(workspace.device, root.device, true)?;
                OwnedWorkspace::Separate(workspace)
            }
            GuestShutdownProfile::AppleVz => {
                OwnedWorkspace::SharedRoot(WorkspacePath::open(root.device)?)
            }
        };
        Ok(Self { root, workspace })
    }

    fn verify(&self) -> io::Result<()> {
        self.root.verify()?;
        match &self.workspace {
            OwnedWorkspace::Separate(filesystem) => filesystem.verify(),
            OwnedWorkspace::SharedRoot(directory) => directory.verify(),
        }
    }

    fn sync(&self) -> io::Result<()> {
        self.root.sync()?;
        if let OwnedWorkspace::Separate(workspace) = &self.workspace {
            workspace.sync()?;
        }
        Ok(())
    }
}

fn quiesce_and_sync(filesystems: &Arc<OwnedFilesystems>, deadline: Instant) -> io::Result<()> {
    // VFS sync can block in the kernel. The caller owns the only ACK and
    // waits for a bounded completion. A timed-out worker may eventually
    // finish sync, but it has no channel or poweroff authority.
    let filesystems = Arc::clone(filesystems);
    bounded_work(deadline, move || {
        while !guest_processes_drained(deadline)? {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(DRAIN_POLL.min(remaining));
        }
        filesystems.verify()?;
        filesystems.sync()?;
        filesystems.verify()?;
        if !guest_processes_drained(deadline)? {
            return Err(io::Error::other("guest processes are no longer drained"));
        }
        Ok(())
    })
}

fn bounded_work(
    deadline: Instant,
    work: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("guest-shutdown-sync".into())
        .spawn(move || {
            let _ = sender.send(work());
        })?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    receiver
        .recv_timeout(remaining)
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
            mpsc::RecvTimeoutError::Disconnected => {
                io::Error::other("guest shutdown sync worker failed")
            }
        })?
}

fn guest_processes_drained(deadline: Instant) -> io::Result<bool> {
    // PID 1 serves no more RPCs after the latch, but forked/daemonized
    // descendants of earlier Exec can outlive the request. Do not kill
    // them or infer they are gone from a process group table alone.
    for (index, entry) in fs::read_dir("/proc")?.enumerate() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if index >= MAX_PROC_ENTRIES {
            return Err(io::Error::other("guest process scan limit reached"));
        }
        let entry = entry?;
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == 1 {
            continue;
        }
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !kernel_thread(&stat)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn kernel_thread(stat: &str) -> io::Result<bool> {
    // The comm field may itself contain spaces and parentheses. The final
    // ')' is the delimiter; field 9 flags is index 6 after the delimiter.
    let flags = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(6))
        .and_then(|flags| flags.parse::<u64>().ok())
        .ok_or_else(|| io::Error::other("invalid guest process stat"))?;
    Ok(flags & PF_KTHREAD != 0)
}

fn poweroff_pid1() -> io::Result<()> {
    if !pid1::is_pid1() {
        return Err(io::Error::other("managed poweroff requires guest PID 1"));
    }
    // SAFETY: argument is the Linux poweroff operation; execution is gated
    // by the verified guest boot profile, same-stream authorization and a
    // successfully written quiescence ACK. Failure remains HOLD.
    if unsafe { libc::reboot(libc::RB_POWER_OFF) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // Linux poweroff is not expected to return to its original guest PID 1.
    Err(io::Error::other("guest poweroff unexpectedly returned"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Cursor;

    #[derive(Default)]
    struct Wire<'a> {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
        flushes: Option<&'a Cell<u8>>,
        fail_ack_flush: bool,
    }
    impl Read for Wire<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Wire<'_> {
        fn write(&mut self, body: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(body);
            Ok(body.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            let count = self.flushes.map(|flushes| {
                flushes.set(flushes.get() + 1);
                flushes.get()
            });
            if self.fail_ack_flush && count == Some(2) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(())
        }
    }
    impl ByteStream for Wire<'_> {
        fn set_deadline(&mut self, _: Instant) -> io::Result<()> {
            Ok(())
        }
    }
    fn binding() -> BootBinding {
        BootBinding {
            attempt: [1; 16],
            nonce: [2; 16],
        }
    }
    fn request_frame(nonce: u8) -> Vec<u8> {
        crate::frame(
            &[
                b"Q\x01".as_slice(),
                &[1; 16],
                &[nonce; 16],
                &[3; 16],
                &1000u32.to_be_bytes(),
            ]
            .concat(),
        )
    }

    #[test]
    fn boot_binding_is_canonical_nonzero_and_unambiguous() {
        let binding = "vmagent.shutdown_attempt=01010101010101010101010101010101 vmagent.shutdown_nonce=02020202020202020202020202020202";
        assert!(BootBinding::from_cmdline(binding).is_some());
        assert!(
            BootBinding::from_cmdline(&format!(
                "{binding} vmagent.shutdown_nonce=02020202020202020202020202020202"
            ))
            .is_none()
        );
        for invalid in [
            "00000000000000000000000000000000",
            "Aa000000000000000000000000000000",
            "1029",
            "invalid",
        ] {
            assert!(decode_boot_id(invalid).is_none());
        }
    }

    #[test]
    fn malformed_managed_boot_never_initializes_or_falls_back() {
        let initialized = Cell::new(0);
        let initialize = |_| {
            initialized.set(initialized.get() + 1);
            Ok(())
        };
        let attempt = "vmagent.shutdown_attempt=01010101010101010101010101010101";
        let nonce = "vmagent.shutdown_nonce=02020202020202020202020202020202";
        for invalid in [
            String::new(),
            attempt.into(),
            nonce.into(),
            format!("{attempt} vmagent.shutdown_nonce=bad"),
            format!("{attempt} {nonce} {nonce}"),
            format!("{attempt} {attempt} {nonce}"),
            format!("{attempt} {nonce} vmagent.shutdown_unknown=1"),
        ] {
            let result = open_firecracker_inbound(Ok(invalid), true, true, true, initialize);
            assert!(result.is_err());
        }
        let binding = format!("{attempt} {nonce}");
        for (pid1, no_forwards, workspace) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            assert!(
                open_firecracker_inbound(
                    Ok(binding.clone()),
                    pid1,
                    no_forwards,
                    workspace,
                    initialize
                )
                .is_err()
            );
        }
        assert!(
            open_firecracker_inbound(
                Err(io::ErrorKind::PermissionDenied.into()),
                true,
                true,
                true,
                initialize
            )
            .is_err()
        );
        assert_eq!(initialized.get(), 0);
    }

    #[test]
    fn managed_disk_open_failure_is_an_error_not_standalone() {
        let cmdline = "vmagent.shutdown_attempt=01010101010101010101010101010101 vmagent.shutdown_nonce=02020202020202020202020202020202";
        let denied = open_firecracker_inbound(
            Ok(cmdline.into()),
            true,
            true,
            true,
            |_| -> io::Result<()> { Err(io::ErrorKind::PermissionDenied.into()) },
        );
        assert!(matches!(denied, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
        assert!(matches!(
            open_firecracker_inbound(Ok(cmdline.into()), true, true, true, |_| Ok(7)),
            Ok(Some(7))
        ));
        assert!(matches!(
            open_firecracker_inbound(
                Ok("ordinary standalone".into()),
                false,
                false,
                false,
                |_| Ok(())
            ),
            Ok(None)
        ));
    }

    #[test]
    fn authorization_failure_does_not_latch_or_poweroff() {
        let mut state = Phase::Serving;
        let mut wire = Wire {
            input: Cursor::new(request_frame(4)),
            ..Wire::default()
        };
        let invoked = Cell::new(false);
        let action = || {
            invoked.set(true);
            Ok(())
        };
        assert!(
            state
                .shutdown(&binding(), &mut wire, |_| action(), action)
                .is_err()
        );
        assert!(!invoked.get());
        assert!(matches!(state, Phase::Serving));
        assert_eq!(
            wire.output,
            [crate::frame(b"q\x01"), crate::frame(AUTH_REFUSAL)].concat()
        );
    }

    #[test]
    fn sync_and_flushed_ack_precede_poweroff_and_replay_is_refused() -> io::Result<()> {
        let mut state = Phase::Serving;
        let flushed = Cell::new(0);
        let worked = Cell::new(false);
        let powered_off = Cell::new(false);
        let mut wire = Wire {
            input: Cursor::new(request_frame(2)),
            flushes: Some(&flushed),
            ..Wire::default()
        };
        state.shutdown(
            &binding(),
            &mut wire,
            |_| {
                assert_eq!(flushed.get(), 1);
                worked.set(true);
                Ok(())
            },
            || {
                assert_eq!(flushed.get(), 2);
                assert!(worked.get());
                powered_off.set(true);
                Ok(())
            },
        )?;
        assert!(powered_off.get());
        assert!(matches!(state, Phase::Held));
        let expected_ack = [b"Q\x01".as_slice(), &[1; 16], &[2; 16], &[3; 16]].concat();
        assert_eq!(
            wire.output,
            [crate::frame(b"q\x01"), crate::frame(&expected_ack)].concat()
        );

        let mut replay = Wire {
            input: Cursor::new(request_frame(2)),
            ..Wire::default()
        };
        assert!(
            state
                .shutdown(&binding(), &mut replay, |_| Ok(()), || Ok(()))
                .is_err()
        );
        assert_eq!(replay.output, [] as [u8; 0]);
        Ok(())
    }

    #[test]
    fn sync_failure_or_timeout_never_sends_ack_or_powers_off() {
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::TimedOut] {
            let mut state = Phase::Serving;
            let mut wire = Wire {
                input: Cursor::new(request_frame(2)),
                ..Wire::default()
            };
            let powered_off = Cell::new(false);
            assert!(
                state
                    .shutdown(
                        &binding(),
                        &mut wire,
                        |_| Err(kind.into()),
                        || {
                            powered_off.set(true);
                            Ok(())
                        }
                    )
                    .is_err()
            );
            assert!(!powered_off.get());
            assert!(matches!(state, Phase::Held));
            let mut expected = crate::frame(b"q\x01");
            if kind != io::ErrorKind::TimedOut {
                expected.extend(crate::frame(SYNC_REFUSAL));
            }
            assert_eq!(wire.output, expected);
        }
    }

    #[test]
    fn ack_transport_failure_keeps_guest_held_and_does_not_poweroff() {
        let flushed = Cell::new(0);
        let mut state = Phase::Serving;
        let mut wire = Wire {
            input: Cursor::new(request_frame(2)),
            flushes: Some(&flushed),
            fail_ack_flush: true,
            ..Wire::default()
        };
        let powered_off = Cell::new(false);
        assert!(
            state
                .shutdown(
                    &binding(),
                    &mut wire,
                    |_| Ok(()),
                    || {
                        powered_off.set(true);
                        Ok(())
                    }
                )
                .is_err()
        );
        assert!(!powered_off.get());
        assert!(matches!(state, Phase::Held));
    }

    #[test]
    fn blocked_sync_worker_cannot_hold_authority_past_deadline() -> io::Result<()> {
        let (release, parked) = mpsc::channel();
        let result = bounded_work(Instant::now() + Duration::from_millis(25), move || {
            parked.recv().map_err(io::Error::other)
        });
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
        release.send(()).map_err(io::Error::other)
    }

    #[test]
    fn shared_vz_workspace_and_separate_firecracker_workspace_cannot_substitute() {
        assert!(verify_workspace_device(1, 1, false).is_ok());
        assert!(verify_workspace_device(2, 1, false).is_err());
        assert!(verify_workspace_device(2, 1, true).is_ok());
        assert!(verify_workspace_device(1, 1, true).is_err());
    }

    #[test]
    fn process_state_only_excludes_kernel_threads() -> io::Result<()> {
        assert!(kernel_thread("43 (odd ) name) S 1 0 0 0 -1 2097152 0 0")?);
        assert!(!kernel_thread("91 (detached process) S 1 0 0 0 -1 0 0 0")?);
        assert!(kernel_thread("invalid stat").is_err());
        Ok(())
    }

    #[test]
    fn unix_socket_pair_is_not_a_kernel_authenticated_vsock_host() -> io::Result<()> {
        let (candidate, _peer) = UnixStream::pair()?;
        assert!(!vsock::is_host_peer(&candidate));
        let served = Cell::new(false);
        assert_eq!(
            serve_host_only(candidate, |_| {
                served.set(true);
                0
            }),
            1
        );
        assert!(!served.get());
        Ok(())
    }
}
