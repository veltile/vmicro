//! Internal persistent parent handoff. Both the CLI and the worker are
//! subject to the same closed production qualification gate.

#![allow(
    clippy::redundant_pub_crate,
    reason = "Private binary supervisor entry consumed by crate root"
)]

use crate::firecracker::{BoundChild, ProviderLifetime};
use crate::firecracker_launch_journal::{Binding, LaunchScope, StopKey, lock_existing};
use crate::{ResolvedPaths, sha256_hex};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command as Process, Stdio};
use std::time::{Duration, Instant};

pub(super) const INTERNAL: &str = "__firecracker-supervisor";
const INPUT_LIMIT: u64 = 64 * 1024;
const ACK_LIMIT: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ready {
    name: String,
    generation: String,
    owner: String,
    attempt: String,
    spec_sha256: String,
    commit_sha256: String,
    provider: ProviderLifetime,
}

impl Ready {
    fn key(&self) -> StopKey<'_> {
        StopKey {
            generation: &self.generation,
            attempt: &self.attempt,
            owner: &self.owner,
        }
    }
}

fn wait_io(file: &impl AsRawFd, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "supervisor pipe deadline",
            ));
        }
        let millis = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut event = libc::pollfd {
            fd: file.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: held fd and one initialized pollfd.
        let result = unsafe { libc::poll(&raw mut event, 1, millis) };
        if result > 0 {
            if event.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::other("supervisor pipe failed"));
            }
            if event.revents & (events | libc::POLLHUP) != 0 {
                return Ok(());
            }
            return Err(io::Error::other("supervisor pipe event unknown"));
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}
pub(super) fn read_spec() -> io::Result<Vec<u8>> {
    read_input(
        io::stdin().lock(),
        Instant::now() + Duration::from_secs(120),
    )
}
fn read_input(mut input: impl Read + AsRawFd, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut part = [0u8; 8192];
    loop {
        wait_io(&input, libc::POLLIN, deadline)?;
        match input.read(&mut part) {
            Ok(0) => break,
            Ok(count) => {
                bytes.extend_from_slice(&part[..count]);
                if bytes.len() as u64 > INPUT_LIMIT {
                    return Err(io::Error::other("HOLD: input bound"));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e),
        }
    }
    if bytes.is_empty() {
        return Err(io::Error::other("HOLD: empty supervisor input"));
    }
    Ok(bytes)
}
fn write_input(mut pipe: impl Write + AsRawFd, input: &[u8], deadline: Instant) -> io::Result<()> {
    // SAFETY: private owned worker write descriptor.
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut offset = 0;
    while offset < input.len() {
        wait_io(&pipe, libc::POLLOUT, deadline)?;
        match pipe.write(&input[offset..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "supervisor input deadline",
        ));
    }
    Ok(())
}

#[allow(clippy::print_stderr)]
pub(super) fn worker_entry() -> u8 {
    // Direct invocation of the supervisor is never a bypass: it must
    // satisfy the same actual host witness and the per-attempt Spawn proof.
    if std::env::args_os().count() != 2 {
        eprintln!("firecracker_runtime_refused: invalid supervisor arguments");
        return 2;
    }
    if let Err(error) = crate::require_reviewed_linux_growth_architecture() {
        eprintln!("firecracker_runtime_refused: supervisor: {error}");
        return 2;
    }
    if let Err(error) = crate::host_profile::require_unconfigured() {
        eprintln!("firecracker_runtime_refused: supervisor: {error}");
        return 2;
    }
    let work = read_spec()
        .map_err(|error| error.to_string())
        .and_then(|input| {
            let paths = crate::resolve_paths(false)?;
            crate::admit_linux_host(&paths)?;
            Ok((input, paths))
        });
    match work {
        Ok((input, paths)) => crate::spawn_firecracker_owned(&paths, &input),
        Err(error) => {
            eprintln!("firecracker_runtime_refused: supervisor: {error}");
            2
        }
    }
}

#[allow(clippy::print_stderr)]
pub(super) fn launch(paths: &ResolvedPaths) -> u8 {
    if let Err(error) = crate::require_reviewed_linux_growth_architecture() {
        eprintln!("firecracker_runtime_refused: {error}");
        return 2;
    }
    let result = read_spec()
        .map_err(|error| error.to_string())
        .and_then(|input| begin(paths, &input));
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("spawn: HOLD: {error}");
            2
        }
    }
}

fn begin(paths: &ResolvedPaths, input: &[u8]) -> Result<(), String> {
    let spec = crate::decode_firecracker_spawn_spec(input)?;
    let binding = Binding::from_spec(&spec, input)?;
    let mut process = Process::new("/proc/self/exe");
    process
        .arg(INTERNAL)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe and performs no allocation or
    // path lookup; detaches the owned supervisor, not an existing process.
    unsafe {
        process.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut worker = process.spawn().map_err(|error| error.to_string())?;
    let input_pipe = worker.stdin.take().ok_or("missing supervisor input")?;
    write_input(input_pipe, input, deadline).map_err(|error| error.to_string())?;
    let output = worker
        .stdout
        .take()
        .ok_or("missing supervisor acknowledgement")?;
    let ready = read_ready(output, deadline).map_err(|error| error.to_string())?;
    if ready.name != binding.name
        || ready.generation != binding.generation
        || ready.owner != binding.owner
        || ready.attempt != binding.attempt
        || ready.spec_sha256 != binding.spec_sha256
    {
        return Err("supervisor acknowledgement does not bind the requested launch".into());
    }
    // The actual commitment was published under the worker's lifecycle
    // lock. It releases that lock before the acknowledgement. Verify with
    // our independent held descriptor; pipe text alone is not enough.
    verify_ready(paths, &ready).map_err(|error| error.to_string())
}

fn read_ready(mut output: impl Read + AsRawFd, deadline: Instant) -> io::Result<Ready> {
    let mut bytes = Vec::new();
    while bytes.len() <= ACK_LIMIT {
        wait_io(&output, libc::POLLIN, deadline)?;
        let mut byte = [0_u8; 1];
        if output.read(&mut byte)? != 1 {
            break;
        }
        if byte == *b"\n" {
            return serde_json::from_slice(&bytes).map_err(io::Error::other);
        }
        bytes.push(byte[0]);
    }
    Err(io::Error::other(
        "invalid or incomplete supervisor acknowledgement",
    ))
}

pub(super) fn ready_from_scope(
    scope: &LaunchScope<'_>,
    key: StopKey<'_>,
    name: &str,
    input: &[u8],
) -> Result<Ready, String> {
    let mut ready = Ready {
        name: name.into(),
        generation: key.generation.into(),
        owner: key.owner.into(),
        attempt: key.attempt.into(),
        spec_sha256: sha256_hex(input),
        commit_sha256: String::new(),
        provider: ProviderLifetime {
            pid: 0,
            birth: 0,
            pidfs_device: 0,
            pidfs_inode: 0,
        },
    };
    let launch = scope.active(key).map_err(|error| error.to_string())?;
    ready.commit_sha256 = launch.commit_digest().into();
    ready.provider = launch.wire_provider();
    Ok(ready)
}

fn verify_ready(paths: &ResolvedPaths, ready: &Ready) -> io::Result<()> {
    let held = lock_existing(&paths.state_dir, &ready.name)?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, &ready.name, &held)?;
    let launch = scope.active(ready.key())?;
    if launch.commit_digest() != ready.commit_sha256
        || launch.spec_digest() != ready.spec_sha256
        || launch.wire_provider() != ready.provider
    {
        return Err(io::Error::other(
            "supervisor acknowledgement differs from committed launch",
        ));
    }
    Ok(())
}

fn publish_wait(
    paths: &ResolvedPaths,
    ready: &Ready,
    observed: &crate::firecracker::ChildExit,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let held = loop {
        match lock_existing(&paths.state_dir, &ready.name) {
            Ok(lock) => break lock,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    };
    let scope = LaunchScope::from_held_guard(&paths.state_dir, &ready.name, &held)?;
    let launch = scope.active(ready.key())?;
    if launch.commit_digest() != ready.commit_sha256
        || launch.spec_digest() != ready.spec_sha256
        || launch.wire_provider() != ready.provider
    {
        return Err(io::Error::other("supervisor wait commit changed"));
    }
    launch.record_child_exit(observed)
}

pub(super) fn announce_and_reap(
    paths: &ResolvedPaths,
    ready: &Ready,
    mut reaper: BoundChild,
) -> u8 {
    let announced = serde_json::to_vec(ready)
        .map_err(io::Error::other)
        .and_then(|mut raw| {
            raw.push(b'\n');
            let mut out = io::stdout().lock();
            out.write_all(&raw)?;
            out.flush()
        });
    // Even if the transient CLI abandoned the handshake, keep the owned
    // child and retain its eventual actual wait record. No signal fallback.
    let _ = announced;
    let opened = std::fs::File::options().write(true).open("/dev/null");
    if let Ok(null) = opened {
        // SAFETY: duplicating a known held null file releases only this
        // worker's stdout acknowledgement pipe.
        let _ = unsafe { libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO) };
    }
    loop {
        match reaper.observe_and_reap(Instant::now() + Duration::from_secs(3600), |observed| {
            publish_wait(paths, ready, observed)
        }) {
            Ok(_) => return 0,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => return 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn exact_bounded_ready_for_original_pipe_and_no_partial_success() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let ready = Ready {
            name: "fixture".into(),
            generation: "a".repeat(32),
            owner: format!("p{}", "b".repeat(64)),
            attempt: "1".repeat(32),
            spec_sha256: "2".repeat(64),
            commit_sha256: "3".repeat(64),
            provider: ProviderLifetime {
                pid: 123,
                birth: 456,
                pidfs_device: 7,
                pidfs_inode: 8,
            },
        };
        let mut bytes = serde_json::to_vec(&ready).unwrap();
        bytes.push(b'\n');
        writer.write_all(&bytes).unwrap();
        let actual = read_ready(reader, Instant::now() + Duration::from_secs(1)).unwrap();
        assert_eq!(actual.commit_sha256, ready.commit_sha256);
        assert_eq!(actual.provider, ready.provider);
        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"{").unwrap();
        drop(writer);
        assert!(read_ready(reader, Instant::now() + Duration::from_secs(1)).is_err());
    }
    #[test]
    fn supervisor_pipe_input_deadline_refuses_unresponsive_peer() {
        let (writer, _reader) = UnixStream::pair().unwrap();
        let bytes = vec![0_u8; 4 * 1024 * 1024];
        assert_eq!(
            write_input(writer, &bytes, Instant::now() + Duration::from_millis(25))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let (_writer, reader) = UnixStream::pair().unwrap();
        assert_eq!(
            read_input(reader, Instant::now() + Duration::from_millis(25))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
