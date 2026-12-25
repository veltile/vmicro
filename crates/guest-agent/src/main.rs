//! vmagent — the in-VM guest agent binary. Kernel cmdline `init=/vmagent`
//! execs this with the VM serial console as stdin/stdout (no init script,
//! no shell, no python in the image); the default stdio mode serves the
//! vmcrate serial control protocol v2 (v1-compatible) frames back-to-back.
//! `--listen <path>` serves the same loop per `AF_UNIX` connection, and on
//! linux `--vsock [port]` serves it over an `AF_VSOCK` connection dialed to
//! the host (CID 2; default port 1024, the VZ helper bridge) while
//! `--vsock-listen [port]` instead binds the guest vsock port and serves
//! HOST-initiated connections (default port 1024; the Firecracker runtime,
//! whose host side dials the guest over the VMM's vsock UDS) — replacing
//! console stdio serving while active, with the console kept as
//! diagnostics-out via stderr. As PID 1 the agent installs its hardening
//! (signals, zombie reaper, mounts); every end of every mode goes through
//! the same decision (`pid1::transport_end_decision`): as PID 1 the agent
//! never exits because a transport ended or could not start — it logs one
//! line and parks, and only its SIGTERM handler ends it. argv parsing
//! never fails open: any unrecognized argument is a usage error, and a
//! usage end goes through the same decision (`pid1::usage_end_decision`)
//! — as PID 1 the usage text is logged through the panic-free logger
//! (never `println!`) and the agent parks instead of exiting, because a
//! cmdline typo must not kill the VM.

use guest_agent::{Agent, DEFAULT_WORKSPACE, forward, hypervsock, pid1, serve_stream, vsock};
use std::fmt;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "vmagent — vmcrate serial control protocol v2 guest agent (PID 1)

Usage:
  vmagent                       serve framed requests on stdin/stdout (console mode)
  vmagent --stdio               same as the default mode, stated explicitly
  vmagent --vsock [port]        serve the same loop over AF_VSOCK to the host (CID 2;
                                default port 1024, the VZ helper bridge). Replaces
                                console stdio serving; if the host listener is not
                                reachable within the retry budget (250ms interval,
                                ~30s), the console mode takes over — the agent never
                                exits on a dial failure (it is PID 1)
  vmagent --vsock-listen [port] serve the same loop to host-initiated AF_VSOCK
                                connections on <port> (default 1024; the Firecracker
                                runtime, whose host side dials the guest). Replaces
                                console stdio serving; if the bind or listen fails
                                (port in use, vsock unsupported), the console mode
                                takes over — the agent never exits (it is PID 1)
  vmagent --hypervsock --hypervsock-vmid <32-hex> --hypervsock-service <uuid>
                                serve the same loop over Linux hv_sock to the configured
                                parent partition VMID and service GUID
  vmagent --listen <path>       serve the same loop per AF_UNIX connection
  vmagent --forward <port>:<socket> repeatable vsock to guest Unix socket bridge
  vmagent --workspace <dir>     override the workspace root (default /workspace;
                                intended for host-side development and tests)
  vmagent -h | --help           print this help

stderr carries diagnostics only; the protocol never touches it.";

/// The selected transport. The default (no flag) is console stdio;
/// `--vsock` replaces console serving while it is active (see
/// [`vsock_mode`]); `--vsock-listen` binds a guest vsock port for
/// host-initiated connections instead (see [`vsock_listen_mode`]);
/// `--listen` serves per `AF_UNIX` connection. Repeating a transport flag
/// keeps the last one (as `--listen` always did); combining `--stdio`
/// with either transport flag is a usage error.
enum Transport {
    Vsock(u32),
    VsockListen(u32),
    HyperVsock([u8; 16], [u8; 16]),
    Listen(PathBuf),
}

/// The parsed agent configuration: transport selection plus overrides.
struct Options {
    transport: Option<Transport>,
    workspace: Option<PathBuf>,
    stdio: bool,
    forwards: Vec<forward::Forward>,
}

/// A usage end of argument parsing: `-h`/`--help` (exit 0) or an error
/// message carrying the usage text (exit 2). Both go through
/// `pid1::usage_end_decision` like every other end.
enum UsageEnd {
    Help,
    Error(String),
}

fn main() -> ExitCode {
    // Snapshot where parsing begins: every usage end below decides from
    // this alone ([`usage_error`]/[`usage_help`] ->
    // `pid1::usage_end_decision`) — before install(), before any
    // transport; nothing but the process's own PID.
    let is_pid1 = pid1::is_pid1();
    let options = match parse_args() {
        Ok(options) => options,
        Err(UsageEnd::Help) => return usage_help(is_pid1, format_args!("{USAGE}")),
        Err(UsageEnd::Error(message)) => {
            return usage_error(is_pid1, format_args!("{message}"));
        }
    };

    // PID-1 hardening only applies when the kernel exec'd us as init; on a
    // normal host this is a no-op (see guest_agent::pid1).
    if is_pid1 {
        pid1::install();
    }

    let agent = Agent::new(
        options
            .workspace
            .unwrap_or_else(|| PathBuf::from(DEFAULT_WORKSPACE)),
    );
    let agent = if matches!(options.transport, Some(Transport::VsockListen(_))) {
        agent.with_workspace_flush()
    } else {
        agent
    };
    match options.transport {
        Some(Transport::Listen(path)) => listen_mode(&agent, &path),
        Some(Transport::Vsock(port)) => vsock_mode(&agent, port, &options.forwards),
        Some(Transport::VsockListen(port)) => vsock_listen_mode(&agent, port, options.forwards),
        Some(Transport::HyperVsock(vmid, service)) => hypervsock_mode(&agent, vmid, service),
        None => console_mode(&agent),
    }
}

/// Parse argv into the agent configuration — the exact grammar of the
/// module documentation and `USAGE`: the last transport flag wins, and any
/// unrecognized argument, missing value, or conflicting combination is a
/// usage end.
fn parse_args() -> Result<Options, UsageEnd> {
    let mut options = Options {
        transport: None,
        workspace: None,
        stdio: false,
        forwards: Vec::new(),
    };
    let mut hyper_vmid: Option<[u8; 16]> = None;
    let mut hyper_service: Option<[u8; 16]> = None;
    let mut hyper_mode = false;
    let mut args = std::env::args_os().skip(1).peekable();
    while let Some(arg) = args.next() {
        let name = arg.to_string_lossy().into_owned();
        match name.as_str() {
            "--listen" => {
                let value = require_value(&mut args, "--listen", "a path")?;
                options.transport = Some(Transport::Listen(PathBuf::from(value)));
            }
            "--forward" => take_forward(&mut args, &mut options.forwards)?,
            "--hypervsock-vmid" | "--hypervsock-service" => {
                take_hyper_id(&mut args, &name, &mut hyper_vmid, &mut hyper_service)?;
            }
            "--hypervsock" => {
                if !cfg!(target_os = "linux") {
                    return Err(UsageEnd::Error(format!(
                        "vmagent: --hypervsock requires Linux hv_sock\n{USAGE}"
                    )));
                }
                hyper_mode = true;
            }
            "--vsock" => take_vsock_transport(&mut args, "--vsock", &mut options.transport)?,
            "--vsock-listen" => {
                take_vsock_transport(&mut args, "--vsock-listen", &mut options.transport)?;
            }
            "--workspace" => {
                let value = require_value(&mut args, "--workspace", "a directory")?;
                options.workspace = Some(PathBuf::from(value));
            }
            "--stdio" => options.stdio = true,
            "-h" | "--help" => return Err(UsageEnd::Help),
            other => {
                return Err(UsageEnd::Error(format!(
                    "vmagent: unrecognized argument {other:?}\n{USAGE}"
                )));
            }
        }
    }
    finish_options(options, hyper_vmid, hyper_service, hyper_mode)
}

/// Require the value argument of a flag, or end the usage with the flag's
/// message (the historical argv contract, unchanged).
fn require_value(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    flag: &str,
    what: &str,
) -> Result<std::ffi::OsString, UsageEnd> {
    args.next()
        .ok_or_else(|| UsageEnd::Error(format!("vmagent: {flag} requires {what}\n{USAGE}")))
}

/// Consume one `--forward <port>:<socket>` value into `forwards`, refusing
/// duplicates and more than 8 forwards.
fn take_forward(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    forwards: &mut Vec<forward::Forward>,
) -> Result<(), UsageEnd> {
    let value = require_value(args, "--forward", "<port>:<socket>")?;
    match forward::parse(&value.to_string_lossy()) {
        Ok(item)
            if !forwards
                .iter()
                .any(|f: &forward::Forward| f.port == item.port)
                && forwards.len() < 8 =>
        {
            forwards.push(item);
            Ok(())
        }
        Ok(_) => Err(UsageEnd::Error(format!(
            "vmagent: duplicate forward port or more than 8 forwards\n{USAGE}"
        ))),
        Err(message) => Err(UsageEnd::Error(format!(
            "vmagent: --forward {message}\n{USAGE}"
        ))),
    }
}

/// Consume one `--hypervsock-vmid` / `--hypervsock-service` value into its
/// identifier slot.
fn take_hyper_id(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    option: &str,
    hyper_vmid: &mut Option<[u8; 16]>,
    hyper_service: &mut Option<[u8; 16]>,
) -> Result<(), UsageEnd> {
    let Some(value) = args.next() else {
        return Err(UsageEnd::Error(format!(
            "vmagent: {option} requires a 16-byte hex identifier\n{USAGE}"
        )));
    };
    match hypervsock::parse_hex_id(&value.to_string_lossy()) {
        Ok(id) if option == "--hypervsock-vmid" => *hyper_vmid = Some(id),
        Ok(id) => *hyper_service = Some(id),
        Err(message) => {
            return Err(UsageEnd::Error(format!(
                "vmagent: {option}: {message}\n{USAGE}"
            )));
        }
    }
    Ok(())
}

/// Consume one `--vsock [port]` or `--vsock-listen [port]` option into
/// `transport`: the optional port follows the shared flag rule, and off
/// linux the mode itself is refused up front.
fn take_vsock_transport(
    args: &mut std::iter::Peekable<impl Iterator<Item = std::ffi::OsString>>,
    flag: &str,
    transport: &mut Option<Transport>,
) -> Result<(), UsageEnd> {
    if !vsock::SUPPORTED {
        return Err(UsageEnd::Error(format!(
            "vmagent: {flag} requires a linux guest (AF_VSOCK)\n{USAGE}"
        )));
    }
    // Optional port: a following non-flag argument is the port; a flag
    // (or end of argv) selects the default bridge port.
    let port_arg = args.next_if(|value| !value.as_encoded_bytes().starts_with(b"-"));
    let port = vsock::parse_optional_port(port_arg.as_deref())
        .map_err(|message| UsageEnd::Error(format!("vmagent: {flag} {message}\n{USAGE}")))?;
    *transport = Some(if flag == "--vsock-listen" {
        Transport::VsockListen(port)
    } else {
        Transport::Vsock(port)
    });
    Ok(())
}

/// Complete the parse: pair the Hyper-V identifiers with `--hypervsock`
/// (the last transport flag wins, so a Hyper-V selection overwrites an
/// earlier one) and refuse `--stdio` combined with any transport flag.
fn finish_options(
    mut options: Options,
    hyper_vmid: Option<[u8; 16]>,
    hyper_service: Option<[u8; 16]>,
    hyper_mode: bool,
) -> Result<Options, UsageEnd> {
    if hyper_mode {
        match (hyper_vmid, hyper_service) {
            (Some(vmid), Some(service)) => {
                options.transport = Some(Transport::HyperVsock(vmid, service));
            }
            _ => {
                return Err(UsageEnd::Error(format!(
                    "vmagent: --hypervsock requires --hypervsock-vmid and --hypervsock-service\n{USAGE}"
                )));
            }
        }
    }
    if options.stdio && options.transport.is_some() {
        return Err(UsageEnd::Error(format!(
            "vmagent: --stdio cannot be combined with a transport mode\n{USAGE}"
        )));
    }
    Ok(options)
}

/// The process exit code for a serving or usage end. The vmagent exit
/// contract keeps every code in 0..=255 (see `README.md#command-contract`), so the
/// narrowing cast cannot truncate or lose a sign.
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
fn exit_code(code: i32) -> ExitCode {
    ExitCode::from(code as u8)
}

/// The usage-error end of argument parsing (exit 2), decided by
/// `pid1::usage_end_decision`: any process but PID 1 prints the message on
/// stderr and exits 2 — unchanged; as PID 1 the message goes through the
/// panic-free [`pid1::log_line`] (never `eprintln!`) and the agent parks,
/// because its own argument parsing must not end it any more than a
/// transport end may.
// The non-PID-1 usage contract is the historical stderr message (and the
// `-h`/`--help` stdout text in [`usage_help`]), unchanged.
#[allow(clippy::print_stderr)]
fn usage_error(is_pid1: bool, message: fmt::Arguments<'_>) -> ExitCode {
    match pid1::usage_end_decision(is_pid1, 2) {
        pid1::TransportEnd::Exit(code) => {
            eprintln!("{message}");
            exit_code(code)
        }
        pid1::TransportEnd::Park => {
            pid1::log_line(message);
            pid1::park()
        }
    }
}

/// The `-h`/`--help` end of argument parsing (exit 0): like
/// [`usage_error`], with the historical exit 0 and the usage text on
/// stdout (stderr carries diagnostics only) — as PID 1 it parks instead,
/// since printing help must not end the machine's init.
#[allow(clippy::print_stdout)]
fn usage_help(is_pid1: bool, message: fmt::Arguments<'_>) -> ExitCode {
    match pid1::usage_end_decision(is_pid1, 0) {
        pid1::TransportEnd::Exit(code) => {
            println!("{message}");
            exit_code(code)
        }
        pid1::TransportEnd::Park => {
            pid1::log_line(message);
            pid1::park()
        }
    }
}

/// Apply the end-of-transport decision
/// ([`pid1::transport_end_decision`]) at any end of any serving mode —
/// a mode return, a mode's early return, or a console fallback's return.
/// A process that is not PID 1 exits with the serving code; as PID 1 the
/// agent logs one line — `vmagent: <transport> ended (<reason>); PID 1
/// stays up, the host decides` — and parks forever: it never exits
/// because a transport ended or could not start, and ends only by its
/// SIGTERM handler.
fn transport_end(transport: &str, reason: fmt::Arguments<'_>, code: i32) -> ExitCode {
    match pid1::transport_end_decision(pid1::is_pid1(), code) {
        pid1::TransportEnd::Exit(code) => exit_code(code),
        pid1::TransportEnd::Park => {
            pid1::log_line(format_args!(
                "vmagent: {transport} ended ({reason}); PID 1 stays up, the host decides"
            ));
            pid1::park()
        }
    }
}

fn hypervsock_mode(agent: &Agent, vmid: [u8; 16], service: [u8; 16]) -> ExitCode {
    loop {
        let stream = match hypervsock::connect(vmid, service) {
            Ok(s) => s,
            Err(error) => {
                pid1::log_start_failure(format_args!(
                    "vmagent: no Hyper-V socket peer after retry budget: {error} (serving console instead)"
                ));
                return console_mode(agent);
            }
        };
        let mut reader = match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                pid1::log_start_failure(format_args!(
                    "vmagent: cannot duplicate Hyper-V socket: {e}"
                ));
                return console_mode(agent);
            }
        };
        let mut writer = stream;
        let code = serve_stream(agent, &mut reader, &mut writer);
        if code != 0 {
            return transport_end("hypervsock", format_args!("serve code {code}"), code);
        }
    }
}

/// `--vsock` mode: dial the host control port and serve the framed protocol
/// over the connection. The console stdio is NOT served while this mode is
/// active — the console stays diagnostics-out via stderr (the VZ helper
/// mirrors it to its own stderr), so it cannot become a shadow control
/// channel; there are no parallel channels.
///
/// Each dial is bounded-retry (the helper arms its listener after the VM
/// starts, so pre-listener refusals are expected); on exhaustion the agent
/// logs to stderr and serves the console for the rest of its lifetime — as
/// PID 1 it never exits on a dial failure. Because the host dials one
/// request per connection, every clean frame-boundary EOF (`serve_stream`
/// returning 0) is followed by a fresh dial. A framing violation still
/// ends the stream fail-closed (`serve_stream` returning non-zero): the
/// process exits with that code when it is not PID 1; as PID 1 it parks
/// instead ([`transport_end`]) — it stops reading the broken stream
/// entirely, so no further frames are read or written and no
/// desynchronization can arise, and only its SIGTERM handler ends it.
/// The per-connection modes (`--listen`, `--vsock-listen`) drop the broken
/// connection and keep serving — each one is a fresh frame boundary.
fn vsock_mode(agent: &Agent, port: u32, forwards: &[forward::Forward]) -> ExitCode {
    #[cfg(target_os = "linux")]
    let mut shutdown = guest_agent::shutdown::ManagedShutdown::from_boot(
        agent,
        forwards.is_empty(),
        guest_agent::shutdown::GuestShutdownProfile::AppleVz,
    );
    let mut forwards_started = false;
    loop {
        let stream = match vsock::connect_host(port) {
            Ok(stream) => stream,
            Err(error) => {
                pid1::log_start_failure(format_args!(
                    "vmagent: no vsock peer on host port {port} after the retry budget: \
                     {error} (serving the console instead)"
                ));
                return console_mode(agent);
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(shutdown) = &mut shutdown {
            let code = shutdown.serve(agent, stream);
            if code != 0 {
                return transport_end("managed VZ vsock", format_args!("serve code {code}"), code);
            }
            continue;
        }
        if !forwards_started {
            forwards_started = true;
            for item in forwards {
                spawn_forward(item.clone());
            }
        }
        let mut reader = match stream.try_clone() {
            Ok(reader) => reader,
            Err(error) => {
                pid1::log_start_failure(format_args!(
                    "vmagent: cannot duplicate the vsock connection: {error} \
                     (serving the console instead)"
                ));
                return console_mode(agent);
            }
        };
        let mut writer = stream;
        let code = serve_stream(agent, &mut reader, &mut writer);
        if code != 0 {
            return transport_end("vsock", format_args!("serve code {code}"), code);
        }
        // Clean frame-boundary EOF: the host closed its side; dial again
        // for the next request.
    }
}

/// Start one forward bridge thread: the thread owns the forward and serves
/// it until its listener fails. A listener failure is reported on plain
/// stderr by the thread itself (a panic there cannot kill PID 1) and never
/// ends the agent.
#[allow(clippy::print_stderr)]
fn spawn_forward(item: forward::Forward) {
    let _ = std::thread::Builder::new()
        .name(format!("forward-{}", item.port))
        .spawn(move || {
            if let Err(e) = forward::serve(&item) {
                eprintln!("vmagent: forward listener failed: {e}");
            }
        });
}

/// The accepted-connection source of [`vsock_listen_mode`]: an endless
/// iterator (the listener outlives the agent) whose items are the
/// reader/writer halves of each accepted connection. Accept and clone
/// failures are logged to stderr and retried after
/// [`vsock::RETRY_INTERVAL`] (the dial mode's backoff), so a persistent
/// failure cannot spin the loop at full CPU — a transport problem never
/// ends the agent.
struct Accepted<'a> {
    listener: &'a vsock::Listener,
}

impl Iterator for Accepted<'_> {
    type Item = (UnixStream, UnixStream);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let stream = match self.listener.accept() {
                Ok(stream) => stream,
                Err(error) => {
                    pid1::log_start_failure(format_args!(
                        "vmagent: vsock accept failed: {error} (continuing)"
                    ));
                    // A persistent failure (EMFILE, a bad listener fd) must
                    // not spin the loop at full CPU and starve the workload:
                    // back off like the dial mode does between attempts.
                    std::thread::sleep(vsock::RETRY_INTERVAL);
                    continue;
                }
            };
            match stream.try_clone() {
                Ok(reader) => return Some((reader, stream)),
                Err(error) => {
                    pid1::log_start_failure(format_args!(
                        "vmagent: cannot duplicate the vsock connection: {error} (continuing)"
                    ));
                    std::thread::sleep(vsock::RETRY_INTERVAL);
                }
            }
        }
    }
}

/// `--vsock-listen` mode: bind the guest vsock control port and serve the
/// framed protocol to HOST-initiated connections — the Firecracker
/// runtime, whose host side connects to the VMM's vsock UDS and dials the
/// guest CID:port, so the guest must listen (the `--vsock` dial mode is
/// the macOS VZ helper transport, the other way round). Bind or listen
/// failures (port in use, vsock unsupported in the guest) are not fatal:
/// as PID 1 the agent logs to stderr and serves the console for the rest
/// of its lifetime — the same policy the dial mode applies when its retry
/// budget is exhausted. Each accepted connection is served by the same
/// request loop as every other mode, one connection at a time; when the
/// peer closes, the next connection is accepted, and a connection that
/// ends with a protocol error is logged without ending the agent (the
/// next connection is a fresh frame boundary).
fn vsock_listen_mode(agent: &Agent, port: u32, forwards: Vec<forward::Forward>) -> ExitCode {
    let listener = match vsock::listen_host(port) {
        Ok(listener) => listener,
        Err(error) => {
            pid1::log_start_failure(format_args!(
                "vmagent: cannot listen on vsock port {port}: {error} \
                 (serving the console instead)"
            ));
            return console_mode(agent);
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(mut shutdown) = guest_agent::shutdown::ManagedShutdown::from_boot(
        agent,
        forwards.is_empty(),
        guest_agent::shutdown::GuestShutdownProfile::Firecracker,
    ) {
        for (_, stream) in (Accepted {
            listener: &listener,
        }) {
            shutdown.serve(agent, stream);
        }
        return transport_end("managed vsock", format_args!("listener ended"), 0);
    }
    // The transport is up: start the forward listeners here, the same
    // point the dial mode reaches after its first successful connection.
    for item in forwards {
        spawn_forward(item);
    }
    // The connection source never ends (each accept blocks); if it ever
    // did return, PID 1 keeps serving the console instead of exiting.
    vsock::serve_connections(
        agent,
        Accepted {
            listener: &listener,
        },
    );
    console_mode(agent)
}

/// The console stdio mode — the default transport and the fallback of
/// every dial-out transport (`--vsock`, `--vsock-listen`,
/// `--hypervsock`; identical serving loop). Its end goes through
/// [`transport_end`] like every other mode end: non-PID-1 exits with the
/// serving code, PID 1 logs and parks.
fn console_mode(agent: &Agent) -> ExitCode {
    let code = serve_stream(agent, &mut std::io::stdin(), &mut std::io::stdout());
    transport_end("console", format_args!("serve code {code}"), code)
}

// The listen-path diagnostics below keep the quoted `Debug` rendering of
// the socket path on the console: an empty, newline-bearing, or otherwise
// invisible path must stay delimited and visible in the operator log.
#[allow(clippy::unnecessary_debug_formatting)]
fn listen_mode(agent: &Agent, path: &PathBuf) -> ExitCode {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        pid1::log_start_failure(format_args!(
            "vmagent: invalid AF_UNIX listen path {path:?}"
        ));
        return transport_end("listen", format_args!("invalid AF_UNIX listen path"), 2);
    }
    // Remove a stale socket left by a previous run (bind would fail).
    let _ = std::fs::remove_file(path);
    let listener = match UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(error) => {
            pid1::log_start_failure(format_args!("vmagent: cannot bind {path:?}: {error}"));
            return transport_end("listen", format_args!("bind failed"), 1);
        }
    };
    let permissions = std::fs::Permissions::from_mode(0o600);
    if let Err(error) = std::fs::set_permissions(path, permissions) {
        pid1::log_start_failure(format_args!(
            "vmagent: cannot chmod {path:?}: {error} (continuing)"
        ));
    }
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let mut reader = match stream.try_clone() {
                    Ok(reader) => reader,
                    Err(error) => {
                        pid1::log_start_failure(format_args!(
                            "vmagent: cannot duplicate connection: {error}"
                        ));
                        continue;
                    }
                };
                let mut writer = stream;
                let agent = agent.clone();
                std::thread::spawn(move || {
                    serve_stream(&agent, &mut reader, &mut writer);
                });
            }
            Err(error) => pid1::log_start_failure(format_args!(
                "vmagent: accept failed: {error} (continuing)"
            )),
        }
    }
    let _ = std::fs::remove_file(path);
    let _ = std::io::stderr().flush();
    transport_end("listen", format_args!("listener ended"), 0)
}
