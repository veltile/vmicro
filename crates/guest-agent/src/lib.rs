//! vmagent — the in-VM guest agent (L3) and workload of the micro guest
//! image: the kernel execs it directly as PID 1 (`init=/vmagent`). It is the
//! guest peer of `crates/micro-rpc` (L1, pure protocol — this crate adds no
//! protocol bytes of its own) and replaces the python reference relay
//! (`guest/agent-linux-x86_64/serial_relay.py`) inside the image. The relay
//! stays in the repository as the reference peer for the host-side tests.
//!
//! # Modes
//!
//! - default **stdio mode**: framed requests on stdin, framed replies on
//!   stdout — byte-identical v1/v2 framing via micro-rpc. Frames are served
//!   back-to-back (the v1 console discipline: on a raw console there are no
//!   connections, only sequential frames); EOF at a frame boundary is a
//!   clean exit, so the agent stays alive as PID 1 across requests.
//! - `--listen <path>` **`AF_UNIX` mode**: the same request loop per
//!   connection, one thread per connection (mirrors the relay's
//!   `--listen`); CANCEL can therefore reach a group whose EXEC is still
//!   being drained on another connection.
//! - `--vsock [port]` **`AF_VSOCK` mode** (linux only): the same sequential
//!   loop over one connection dialed to the host CID 2 (default port 1024,
//!   the VZ helper bridge — see `vsock` and `README.md#build-and-configure`). The dial
//!   retries every 250ms for up to 30s (the helper arms its listener after
//!   the VM starts, so pre-listener refusals are expected); on exhaustion
//!   the agent logs to stderr and falls back to console stdio serving for
//!   the rest of its lifetime — as PID 1 it never exits on a dial failure.
//!   While vsock mode is active the console stdio is not served (the
//!   console stays diagnostics-out via stderr). Every clean frame-boundary
//!   EOF is followed by a fresh dial, because the host dials one request
//!   per connection; a framing violation still ends the stream non-zero
//!   (fail-closed — a single-stream mode exits the process when it is not
//!   PID 1 and parks when it is, reading no further frames;
//!   per-connection modes drop the connection).
//! - `--vsock-listen [port]` **`AF_VSOCK` listen mode** (linux only): the
//!   same loop served to HOST-initiated connections on a bound guest vsock
//!   port (default 1024, wildcard CID `VMADDR_CID_ANY` — see `vsock`) —
//!   the Firecracker transport, whose host side dials the guest over the
//!   VMM's vsock UDS. Bind or listen failures are not fatal: the agent
//!   logs to stderr and falls back to console stdio serving for the rest
//!   of its lifetime (PID 1 never exits on a transport problem).
//!   Connections are served one at a time by the same request loop; the
//!   peer closing just means the next connection is accepted, and a
//!   connection that ends with a protocol error is logged and skipped —
//!   each connection is an independent, fresh frame boundary.
//!
//! stderr is diagnostics only and never carries protocol frames.
//!
//! # Semantics (mirroring relay v2.0)
//!
//! - `PING` `0x50` -> `0x50`; versioned PING `0x50 0x02` -> `0x50 <features>`
//!   (feature mask: base v2 | CANCEL | EXEC2; STREAM is not advertised) —
//!   identical to the relay, so the feature mask is advertised by both
//!   peers.
//! - `EXEC` (v1) and `EXEC2` (v1 fields + u64 absolute epoch-ms deadline)
//!   run argv directly — no shell, no interpolation. Children get a fixed
//!   minimal environment (`HOME=/root`, canonical `PATH`, `TMPDIR=/tmp`),
//!   cwd `/`, and a fresh process group (setsid, so pgid == child pid).
//!   Exit codes are 0..=255 with the 128 + N shell convention for signals.
//!   Captured output is capped at `MAX_FRAME_BYTES - 13`; overflowing
//!   output refuses the request instead of returning silently truncated
//!   bytes. An EXEC2 deadline kills the child process group (SIGKILL) and
//!   refuses with `EXEC2 deadline exceeded; child process group killed`.
//! - `CANCEL` `0x58 u32 id` kills the registered process group `id` and
//!   acknowledges `0x58 u32 id u8 status` (1 killed, 0 absent).
//! - `COPY_IN` writes regular files under `/workspace`; `EXPORT_DIFF`
//!   answers with a full-tree `/workspace` snapshot capped at
//!   `MAX_FRAME_BYTES - 13` (oversized: `diff too large; narrow the
//!   workspace`).
//! - `STREAM` fails closed: `stream op not supported by agent v2.0`.
//! - Unknown opcodes, an announced frame above the cap, and a frame
//!   truncated by EOF each answer with one ERROR frame (where alignment
//!   still allows) and stop serving the stream with a non-zero code —
//!   fail-closed, as the relay does: single-stream modes exit the process
//!   with that code when they are not PID 1, and as PID 1 park instead
//!   (a PID-1 agent never exits because a transport ended — it stops
//!   reading, so nothing can desynchronize, and only its SIGTERM handler
//!   ends it); per-connection modes drop the connection.
//!
//! Argument parsing never ends a PID-1 agent either: a usage error or
//! `-h`/`--help` logs the usage text through the panic-free
//! `pid1::log_line` (never `println!`) and parks, exactly like a
//! transport end (`pid1::usage_end_decision`) — a cmdline typo must not
//! kill the VM. At parse time the PID-1 hardening is not installed yet,
//! so that park is a plain sleep loop; the host stopping the VM reclaims
//! it.
//!
//! # Policy deltas vs the reference relay (fail-closed)
//!
//! - The `COPY_IN` request carries no allow-hidden flag byte, so vmagent
//!   refuses hidden path components (leading-dot entries) outright; the
//!   other path refusals (absolute paths, `..`, empty/`.` components,
//!   `.git/hooks`, symlink components) mirror the relay exactly.
//! - Non-regular files encountered during `EXPORT_DIFF` (fifos, devices)
//!   are refused instead of read (the relay would attempt to open them).
//!
//! # PID-1 hardening (`pid1`)
//!
//! When running as PID 1 the agent additionally: puts a tty console into
//! raw mode (best-effort), best-effort mounts `/proc`, `/sys`, `/dev`
//! (devtmpfs, devpts fallback) and applies the image's conservative
//! `pids.max` cgroup clamp (mount failures are logged, never fatal),
//! installs a SIGTERM handler that kills all registered child process
//! groups and exits 0, and runs a zombie reaper (`waitpid` loop) so
//! reparented grandchildren do not accumulate. As a normal (non-PID-1)
//! process none of this runs; the agent's own children are waited
//! synchronously.

#[cfg(not(unix))]
compile_error!("guest-agent (vmagent) targets unix guests; build on a unix host");

mod agent_logs;
pub mod exec;
pub mod forward;
#[cfg(unix)]
pub mod hypervsock;
pub mod pid1;
#[cfg(target_os = "linux")]
pub mod routes;
#[cfg(target_os = "linux")]
pub mod shutdown;
#[cfg(any(target_os = "linux", test))]
mod stats;
pub mod transfer;
pub mod vsock;

use micro_rpc::framing::{
    self, MAX_FRAME_BYTES, OP_CANCEL, OP_COPY_IN, OP_ERROR, OP_EXEC, OP_EXEC_RESULT, OP_EXEC2,
    OP_EXPORT_DIFF, OP_FEATURE_CANCEL, OP_FEATURE_EXEC2, OP_FEATURE_V2, OP_PING, OP_STREAM,
    PROTOCOL_VERSION, parse_cancel_request,
};
use std::any::Any;
use std::io::{self, ErrorKind, Read, Write};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};

/// The versioned-PING feature mask. Linux adds optional guest stats.
pub const OP_FEATURES: u8 = OP_FEATURE_V2
    | OP_FEATURE_CANCEL
    | OP_FEATURE_EXEC2
    | framing::OP_FEATURE_EXEC_RESULT
    | if cfg!(target_os = "linux") {
        micro_rpc::stats::FEATURE_STATS | framing::OP_FEATURE_FLUSH_ROOT
    } else {
        0
    };
/// EXEC reply overhead (opcode byte + three u32 fields); child output and
/// the `EXPORT_DIFF` snapshot reply are capped so one reply always fits a
/// single frame (`cap + overhead <= MAX_FRAME_BYTES`).
pub const OUTPUT_CAP_BYTES: usize = MAX_FRAME_BYTES - 13;
/// Workspace root inside the guest. Tests override it via `--workspace`.
pub const DEFAULT_WORKSPACE: &str = "/workspace";

/// A request the agent refuses.
///
/// `Refused` answers with one ERROR frame and keeps serving (frame
/// alignment is intact); `Fatal` answers with one ERROR frame and then
/// stops serving with a non-zero exit, because the frame boundary is no
/// longer knowable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The request was refused while frame alignment remains usable.
    Refused(String),
    /// The request made the stream unsafe to continue serving.
    Fatal(String),
}

impl Rejection {
    /// Return the diagnostic sent to the peer in an ERROR frame.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Refused(message) | Self::Fatal(message) => message,
        }
    }

    /// Whether the rejection requires the serving loop to stop.
    #[must_use]
    pub const fn fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }
}

fn refused<E: std::fmt::Display>(error: E) -> Rejection {
    Rejection::Refused(error.to_string())
}

/// The writable workspace can be a different filesystem from the guest root.
#[cfg(any(target_os = "linux", test))]
fn flush_guest_filesystems(
    workspace: &Path,
    mut sync: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    sync(Path::new("/"))?;
    sync(workspace)
}

/// Flush one [`flush_guest_filesystems`] target: the guest root directly,
/// or the workspace filesystem — which must be a separate device from the
/// root, or the workspace flush is refused (the workspace-flush contract).
#[cfg(target_os = "linux")]
fn sync_flush_target(
    path: &Path,
    root: &std::fs::File,
    root_device: u64,
    sync: &impl Fn(&std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    if path == Path::new("/") {
        return sync(root);
    }
    let workspace = std::fs::File::open(path)?;
    if !workspace.metadata()?.is_dir() || workspace.metadata()?.dev() == root_device {
        return Err(io::Error::other(
            "separate workspace filesystem is not mounted",
        ));
    }
    sync(&workspace)
}

#[cfg(test)]
#[test]
fn flush_requires_the_workspace_after_the_root_and_propagates_failure() {
    let mut calls = Vec::new();
    let workspace = Path::new("/workspace");
    let error = flush_guest_filesystems(workspace, |path| {
        calls.push(path.to_path_buf());
        if path == workspace {
            Err(io::Error::other("workspace could not be flushed"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert_eq!(calls, [PathBuf::from("/"), workspace.to_path_buf()]);
    assert_eq!(error.to_string(), "workspace could not be flushed");
}

/// The agent: the request handler plus the workspace root `COPY_IN` writes
/// and `EXPORT_DIFF` reads. Immutable and shareable across connection threads.
#[derive(Debug, Clone)]
pub struct Agent {
    workspace: PathBuf,
    workspace_flush: bool,
    logs: std::sync::Arc<agent_logs::AgentLogs>,
}

impl Agent {
    /// Create a handler whose transfer operations are rooted at `workspace`.
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            workspace_flush: false,
            logs: std::sync::Arc::new(agent_logs::AgentLogs::new()),
        }
    }

    /// Require a separately mounted workspace for an acknowledged flush.
    #[must_use]
    pub const fn with_workspace_flush(mut self) -> Self {
        self.workspace_flush = true;
        self
    }

    /// Return the workspace root used for guest file transfers.
    #[must_use]
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Handle one framed request payload (the v2 opcode set). Returns the
    /// reply payload, or a [`Rejection`] describing the ERROR frame.
    ///
    /// # Errors
    ///
    /// Returns a `Rejection::Refused` for a malformed or refused request
    /// (frame alignment stays intact) and a `Rejection::Fatal` when the
    /// stream's framing can no longer be trusted, so serving must stop.
    pub fn handle(&self, payload: &[u8]) -> Result<Vec<u8>, Rejection> {
        use micro_rpc::guest_logs::EventKind;
        let Some(&opcode) = payload.first() else {
            return Err(Rejection::Refused("empty request payload".into()));
        };
        if let Some(reply) = self.log_request(payload, opcode) {
            return reply;
        }
        let result = self.handle_operation(payload, opcode);
        let event = match (opcode, result.is_ok()) {
            (OP_EXEC | OP_EXEC2 | OP_EXEC_RESULT, true) => Some(EventKind::ExecReplied),
            (OP_EXEC | OP_EXEC2 | OP_EXEC_RESULT, false) => Some(EventKind::ExecRefused),
            (OP_COPY_IN, true) => Some(EventKind::CopyCompleted),
            (OP_COPY_IN, false) => Some(EventKind::CopyRefused),
            (OP_EXPORT_DIFF, true) => Some(EventKind::ExportCompleted),
            (OP_EXPORT_DIFF, false) => Some(EventKind::ExportRefused),
            _ => None,
        };
        if let Some(event) = event {
            self.logs.record(event);
        }
        result
    }

    fn log_request(&self, payload: &[u8], opcode: u8) -> Option<Result<Vec<u8>, Rejection>> {
        use micro_rpc::guest_logs::{CAPABILITY, OP_LOGS, request_cursor};
        if payload == CAPABILITY {
            return Some(Ok(CAPABILITY.to_vec()));
        }
        if opcode != OP_LOGS[0] {
            return None;
        }
        Some(
            request_cursor(payload)
                .and_then(|cursor| self.logs.page(cursor).and_then(|page| page.encode(cursor)))
                .ok_or_else(|| {
                    Rejection::Refused("invalid agent log cursor or journal unavailable".into())
                }),
        )
    }

    fn handle_operation(&self, payload: &[u8], opcode: u8) -> Result<Vec<u8>, Rejection> {
        match opcode {
            OP_PING => self.ping_reply(payload),
            #[cfg(target_os = "linux")]
            micro_rpc::stats::OP_STATS => {
                if payload.len() != 1 {
                    return Err(Rejection::Refused("STATS carries a body".into()));
                }
                Ok(stats::collect().encode())
            }
            #[cfg(target_os = "linux")]
            framing::OP_FLUSH_ROOT => {
                if payload.len() != 1 {
                    return Err(Rejection::Refused("FLUSH_ROOT carries a body".into()));
                }
                self.flush_root_reply()
            }
            OP_EXEC => {
                let (argv, stdin_bytes) = framing::parse_exec_body(payload).map_err(refused)?;
                exec::run(argv, &stdin_bytes, None, OP_EXEC)
            }
            OP_EXEC2 => {
                let (deadline_ms, body) = framing::parse_exec2_request(payload).map_err(refused)?;
                let (argv, stdin_bytes) = framing::parse_exec_body(&body).map_err(refused)?;
                exec::run(argv, &stdin_bytes, Some(deadline_ms), OP_EXEC2)
            }
            OP_EXEC_RESULT => {
                let (deadline_ms, body) =
                    framing::parse_exec_result_request(payload).map_err(refused)?;
                let (argv, stdin_bytes) = framing::parse_exec_body(&body).map_err(refused)?;
                exec::run(argv, &stdin_bytes, Some(deadline_ms), OP_EXEC_RESULT)
            }
            OP_CANCEL => {
                let group_id = parse_cancel_request(payload).map_err(refused)?;
                let killed = exec::cancel(group_id)?;
                let mut ack = vec![OP_CANCEL];
                ack.extend_from_slice(&group_id.to_be_bytes());
                ack.push(u8::from(killed));
                Ok(ack)
            }
            OP_STREAM => Err(Rejection::Refused(
                "stream op not supported by agent v2.0".into(),
            )),
            OP_COPY_IN => {
                let entries = framing::parse_copy_in(payload).map_err(refused)?;
                transfer::copy_in(&self.workspace, &entries)
            }
            OP_EXPORT_DIFF => {
                if payload.len() != 1 {
                    return Err(Rejection::Refused("malformed EXPORT_DIFF request".into()));
                }
                transfer::export_diff(&self.workspace)
            }
            _ => Err(Rejection::Fatal(format!("unknown opcode 0x{opcode:02X}"))),
        }
    }

    /// The PING reply for a well-formed v1/v2 ping, or the refusal of a
    /// ping that carries a body. The versioned reply advertises this
    /// build's feature mask plus the workspace-flush feature when this
    /// agent requires a separately mounted workspace filesystem.
    fn ping_reply(&self, payload: &[u8]) -> Result<Vec<u8>, Rejection> {
        if payload.len() == 2 && payload[1] == PROTOCOL_VERSION {
            let workspace_feature = if cfg!(target_os = "linux") && self.workspace_flush {
                framing::OP_FEATURE_FLUSH_WORKSPACE
            } else {
                0
            };
            Ok(vec![OP_PING, OP_FEATURES | workspace_feature])
        } else if payload.len() == 1 {
            Ok(vec![OP_PING])
        } else {
            Err(Rejection::Refused("PING carries a body".into()))
        }
    }

    /// The `FLUSH_ROOT` reply: `syncfs` the guest root (and, when a separate
    /// workspace flush is required, the workspace filesystem after the
    /// root), refused when a filesystem cannot be opened or flushed or
    /// when the workspace is not actually a separate device.
    #[cfg(target_os = "linux")]
    fn flush_root_reply(&self) -> Result<Vec<u8>, Rejection> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let root = std::fs::File::open("/").map_err(refused)?;
        let root_device = root.metadata().map_err(refused)?.dev();
        let sync = |filesystem: &std::fs::File| {
            // SAFETY: the open descriptor remains valid through syncfs.
            if unsafe { libc::syncfs(filesystem.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        if self.workspace_flush {
            flush_guest_filesystems(&self.workspace, |path| {
                sync_flush_target(path, &root, root_device, &sync)
            })
            .map_err(refused)?;
        } else {
            sync(&root).map_err(refused)?;
        }
        Ok(vec![framing::OP_FLUSH_ROOT])
    }
}

/// One ERROR reply payload: `0x21` + u32 BE length + UTF-8 message (capped
/// so the frame always fits).
#[must_use]
pub fn reply_error(message: &str) -> Vec<u8> {
    let mut body = message.as_bytes();
    let cap = MAX_FRAME_BYTES - 5;
    if body.len() > cap {
        body = &body[..cap];
    }
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(OP_ERROR);
    // The body is capped at MAX_FRAME_BYTES - 5, far below u32::MAX: the
    // announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// One framed wire message: u32 BE length + payload.
///
/// # Panics
///
/// In debug builds, a payload above [`MAX_FRAME_BYTES`] is a programmer
/// error and panics here — its u32 length prefix could not be announced
/// faithfully. Release builds keep the historical cast: every caller is
/// bounded by construction (the reply, ERROR, and snapshot caps), so the
/// announced length cannot truncate.
#[must_use]
pub fn frame(payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() <= MAX_FRAME_BYTES);
    let mut out = Vec::with_capacity(4 + payload.len());
    // The cap is enforced where it is documented: `debug_assert!` rejects
    // an oversized payload in debug builds, and in release builds the
    // bounded callers keep the payload far below `u32::MAX`, so the
    // announced length cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    writer.write_all(&frame(payload))?;
    writer.flush()
}

enum ReadStop {
    /// EOF with zero bytes consumed — a clean frame boundary.
    Clean,
    /// EOF mid-block — alignment is destroyed.
    TruncatedEof,
    /// An I/O error other than EOF (treated like the relay's crash path:
    /// stop without another frame).
    Io,
}

fn read_block<R: Read>(reader: &mut R, count: usize) -> Result<Vec<u8>, ReadStop> {
    let mut buf = vec![0u8; count];
    let mut filled = 0;
    while filled < count {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Err(ReadStop::Clean)
                } else {
                    Err(ReadStop::TruncatedEof)
                };
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadStop::Io),
        }
    }
    Ok(buf)
}

fn panic_message(panic: &Box<dyn Any + Send>) -> String {
    panic.downcast_ref::<&str>().map_or_else(
        || {
            panic
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_else(|| "panic".to_string())
        },
        |text| (*text).to_string(),
    )
}

/// The sequential request loop: read one frame, write one reply.
///
/// Returns the process exit code the stdio mode should use — 0 on a clean
/// frame-boundary EOF, non-zero after a fatal framing violation, a fatal
/// request, or a failed console write. Never leaks a handler crash into
/// the frame stream (panics become ERROR frames).
///
/// # Panics
///
/// Only on an impossible state: the fixed 4-byte frame prefix was read by
/// the private `read_block` helper, so its conversion to the length array
/// cannot fail — the `expect` marks that invariant.
pub fn serve_stream<R: Read, W: Write>(agent: &Agent, reader: &mut R, writer: &mut W) -> i32 {
    serve_stream_routed(agent, reader, writer, |_, _, _| None)
}

fn serve_stream_routed<R: Read, W: Write>(
    agent: &Agent,
    reader: &mut R,
    writer: &mut W,
    mut route_after_read: impl FnMut(&[u8], &mut R, &mut W) -> Option<i32>,
) -> i32 {
    loop {
        let prefix = match read_block(reader, 4) {
            Ok(prefix) => prefix,
            // EOF with zero bytes is a clean frame boundary; a partial
            // prefix destroys alignment (the reference relay exits
            // non-zero without another frame in that case).
            Err(ReadStop::Clean) => return 0,
            Err(_) => return 1,
        };
        // read_block returned exactly 4 bytes, so the conversion cannot
        // fail; the expect is the deliberate fail-closed marker for that
        // invariant.
        #[allow(clippy::expect_used)]
        let length = u32::from_be_bytes(prefix.try_into().expect("4-byte prefix")) as usize;
        if length > MAX_FRAME_BYTES {
            let error = reply_error(&format!(
                "frame length {length} exceeds the {MAX_FRAME_BYTES}-byte protocol cap"
            ));
            let _ = write_frame(writer, &error);
            return 1;
        }
        let payload = match read_block(reader, length) {
            Ok(payload) => payload,
            Err(ReadStop::Clean) => return 0,
            Err(ReadStop::TruncatedEof) => {
                let _ = write_frame(writer, &reply_error("frame truncated by EOF"));
                return 1;
            }
            Err(ReadStop::Io) => return 1,
        };
        if let Some(code) = route_after_read(&payload, reader, writer) {
            return code;
        }
        let reply = match std::panic::catch_unwind(AssertUnwindSafe(|| agent.handle(&payload))) {
            Ok(Ok(reply)) => reply,
            Ok(Err(rejection)) => {
                if write_frame(writer, &reply_error(rejection.message())).is_err() {
                    return 1;
                }
                if rejection.fatal() {
                    return 1;
                }
                continue;
            }
            Err(panic) => reply_error(&format!("agent internal error: {}", panic_message(&panic))),
        };
        if write_frame(writer, &reply).is_err() {
            return 1;
        }
    }
}
