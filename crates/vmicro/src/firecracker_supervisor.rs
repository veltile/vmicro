//! Internal persistent parent handoff. Both the CLI and the worker are
//! subject to the same closed production qualification gate.

#![allow(
    clippy::redundant_pub_crate,
    reason = "Private binary supervisor entry consumed by crate root"
)]

use crate::firecracker::{
    BoundChild, DirectChildIdentity, ProviderLifetime, UncommittedChild, UncommittedExit,
};
use crate::firecracker_launch_journal::{
    LaunchScope, StopKey, UncertainLaunch, UncommittedLaunch, lock_existing,
};
use crate::{ResolvedPaths, sha256_hex};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub(super) const INTERNAL: &str = "__firecracker-supervisor";
const INPUT_LIMIT: u64 = 64 * 1024;
#[cfg(test)]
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
    // The historical argv/stdin supervisor cannot become a privileged
    // dispatch. Only the new fixed inherited broker worker may receive one.
    let detail = crate::require_reviewed_linux_growth_architecture()
        .err()
        .unwrap_or_else(|| "public growth qualification cannot authorize the legacy worker".into());
    eprintln!(
        "firecracker_runtime_refused: {detail}; HOLD: legacy Firecracker supervisor entry is disabled"
    );
    2
}

#[allow(clippy::print_stderr)]
pub(super) fn launch(_paths: &ResolvedPaths) -> u8 {
    eprintln!("HOLD: public Firecracker growth remains unqualified");
    2
}

#[cfg(test)]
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

fn publish_wait(
    paths: &ResolvedPaths,
    ready: &Ready,
    observed: &crate::firecracker::ChildExit,
) -> io::Result<()> {
    let held = wait_for_lifecycle(paths, &ready.name)?;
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

fn wait_for_lifecycle<'a>(
    paths: &'a ResolvedPaths,
    name: &str,
) -> io::Result<crate::firecracker_launch_journal::LifecycleGuard<'a>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match lock_existing(&paths.state_dir, name) {
            Ok(lock) => return Ok(lock),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    }
}

fn publish_uncertain_wait(
    paths: &ResolvedPaths,
    uncertain: &UncertainLaunch,
    observed: &crate::firecracker::ChildExit,
) -> io::Result<()> {
    let held = wait_for_lifecycle(paths, uncertain.name())?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, uncertain.name(), &held)?;
    uncertain.persist_wait(&scope, observed)
}

/// Direct child custody survives commitment or Ready failure. Retry only
/// held wait/readback persistence, never a provider effect or signal.
pub(super) fn retain_uncertain_and_reap(
    paths: &ResolvedPaths,
    uncertain: &UncertainLaunch,
    mut reaper: BoundChild,
) -> u8 {
    loop {
        match reaper.observe_and_reap(Instant::now() + Duration::from_secs(3600), |observed| {
            publish_uncertain_wait(paths, uncertain, observed)
        }) {
            Ok(_) => return 2,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

fn publish_uncommitted(
    paths: &ResolvedPaths,
    launch: &UncommittedLaunch,
    identity: DirectChildIdentity,
    observed: Option<&UncommittedExit>,
) -> io::Result<()> {
    let held = wait_for_lifecycle(paths, launch.name())?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, launch.name(), &held)?;
    match observed {
        Some(exit) => launch.persist_wait(&scope, identity, exit),
        None => launch.persist(&scope, identity),
    }
}

/// No Ready nor authenticated provider was returned. Retain direct wait
/// ownership across every failure, including inability to persist the
/// first diagnostic. Only exact PIDFD wait/readback is retried.
pub(super) fn retain_uncommitted_and_reap(
    paths: &ResolvedPaths,
    launch: &UncommittedLaunch,
    mut reaper: UncommittedChild,
) -> u8 {
    let identity = loop {
        if let Ok(identity) = reaper.identity()
            && publish_uncommitted(paths, launch, identity, None).is_ok()
        {
            break identity;
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    loop {
        match reaper.observe_and_reap(
            identity,
            Instant::now() + Duration::from_secs(3600),
            |observed| publish_uncommitted(paths, launch, identity, Some(observed)),
        ) {
            Ok(()) => return 2,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

#[derive(Serialize)]
struct WorkerReady<'a> {
    schema: &'static str,
    #[serde(flatten)]
    identity: &'a crate::host_worker::ReadyIdentity,
    ready: &'a Ready,
}

pub(super) fn announce_and_reap(
    paths: &ResolvedPaths,
    ready: &Ready,
    mut reaper: BoundChild,
    output: Option<File>,
    identity: &crate::host_worker::ReadyIdentity,
) -> u8 {
    if let Some(output) = output {
        let response = WorkerReady {
            schema: "veltile.dev/private-worker-ready/v1",
            identity,
            ready,
        };
        // Exactly one private descriptor, bounded canonical message. A
        // missing/closed pipe affects the broker verdict, never child reaping.
        let announced = serde_json::to_value(response)
            .and_then(|value| serde_json::to_vec(&value))
            .map_err(io::Error::other)
            .and_then(|mut raw| {
                if raw.len() > 4095 {
                    return Err(io::Error::other("HOLD: worker Ready frame exceeds limit"));
                }
                raw.push(b'\n');
                write_input(output, &raw, Instant::now() + Duration::from_secs(2))
            });
        let _ = announced;
    }
    loop {
        match reaper.observe_and_reap(Instant::now() + Duration::from_secs(3600), |observed| {
            publish_wait(paths, ready, observed)
        }) {
            Ok(_) => return 0,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            // Retain the directly owned child/wait even when exact
            // persistence is unavailable. No speculative completion or kill.
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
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
    fn private_worker_ready_contains_exact_ticket_and_committed_identity() {
        let identity = crate::host_worker::ready_identity_fixture();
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
        let encoded = serde_json::to_value(WorkerReady {
            schema: "veltile.dev/private-worker-ready/v1",
            identity: &identity,
            ready: &ready,
        })
        .unwrap();
        let dispatch_id = [1; 32];
        let event_sha256 = [2; 32];
        let challenge = [3; 32];
        let consumed_sha256 = [4; 32];
        assert_eq!(
            encoded,
            serde_json::json!({
                "schema":"veltile.dev/private-worker-ready/v1",
                "dispatch_id":dispatch_id,"event_sha256":event_sha256,"challenge":challenge,
                "consumed_sha256":consumed_sha256,"exec_allowed":false,"ready":ready
            })
        );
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
