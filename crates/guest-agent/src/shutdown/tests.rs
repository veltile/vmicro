use super::*;
use crate::{frame, serve_stream};
use micro_rpc::framing::{OP_ERROR, OP_EXEC, parse_error_reply};
use std::cell::Cell;
use std::io::Cursor;

fn ids() -> ShutdownRequest {
    ShutdownRequest::new([42; 16], [56; 16]).unwrap()
}

fn input(parts: &[&[u8]]) -> Cursor<Vec<u8>> {
    Cursor::new(parts.iter().flat_map(|part| frame(part)).collect())
}

fn replies(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        result.push(&bytes[4..4 + len]);
        bytes = &bytes[4 + len..];
    }
    result
}

#[test]
fn untrusted_standard_stream_does_not_advertise_or_execute_shutdown() {
    let agent = Agent::new("/unused");
    let mut inbound = input(&[
        &[OP_PING, PROTOCOL_VERSION],
        &ids().encode(ShutdownPhase::Prepare),
    ]);
    let mut outbound = Vec::new();
    assert_eq!(serve_stream(&agent, &mut inbound, &mut outbound), 1);
    let replies = replies(&outbound);
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0][1] & OP_FEATURE_SHUTDOWN, 0);
    assert_eq!(replies[1][0], OP_ERROR);
}

#[test]
fn poweroff_requires_same_stream_negotiation_matching_attempt_and_nonce() {
    let agent = Agent::new("/unused");
    let request = ids();
    let different_attempt = ShutdownRequest::new([43; 16], [56; 16]).unwrap();
    let different_nonce = ShutdownRequest::new([42; 16], [57; 16]).unwrap();
    let prepare = request.encode(ShutdownPhase::Prepare);
    let commit = request.encode(ShutdownPhase::Commit);
    let wrong_prepare = different_attempt.encode(ShutdownPhase::Prepare);
    let wrong_commit = different_nonce.encode(ShutdownPhase::Commit);

    for (parts, count) in [
        (vec![&prepare[..], &commit], 0),
        (
            vec![&[OP_PING, PROTOCOL_VERSION][..], &wrong_prepare, &commit],
            0,
        ),
        (vec![&[OP_PING, PROTOCOL_VERSION][..], &commit], 0),
        (
            vec![&[OP_PING, PROTOCOL_VERSION][..], &prepare, &wrong_commit],
            1,
        ),
        (
            vec![&[OP_PING, PROTOCOL_VERSION][..], &prepare, &[OP_EXEC]],
            1,
        ),
        (
            vec![&[OP_PING, PROTOCOL_VERSION][..], &prepare, &prepare],
            1,
        ),
    ] {
        let mut outbound = Vec::new();
        let checks = Cell::new(0);
        let mut shutdown = GuestShutdown {
            attempt: request.attempt(),
            committed: false,
        };
        let end = serve_shutdown_stream(
            &agent,
            &mut shutdown,
            &mut input(&parts),
            &mut outbound,
            || {
                checks.set(checks.get() + 1);
                Ok(())
            },
        );
        assert_eq!(end, StreamEnd::Failed);
        assert!(!shutdown.committed);
        assert_eq!(checks.get(), count);
        assert_eq!(replies(&outbound).last().unwrap()[0], OP_ERROR);
    }
}

fn mock_preparation_failure(
    expected_checks: u32,
    checks: &Cell<u32>,
    failure: &'static str,
) -> io::Result<()> {
    if expected_checks == 0 {
        return Err(io::Error::other(failure));
    }
    crate::flush_guest_filesystems(std::path::Path::new("/workspace"), |_| {
        checks.set(checks.get() + 1);
        if checks.get() == expected_checks {
            return Err(io::Error::other(failure));
        }
        Ok(())
    })
}

#[test]
fn active_process_or_filesystem_error_is_never_prepared() {
    let agent = Agent::new("/unused");
    let request = ids();
    for (failure, expected_checks) in [
        ("guest still has active or changing userspace processes", 0),
        ("root failed to flush", 1),
        ("workspace failed to flush", 2),
    ] {
        let mut outbound = Vec::new();
        let mut shutdown = GuestShutdown {
            attempt: request.attempt(),
            committed: false,
        };
        let checks = Cell::new(0);
        let end = serve_shutdown_stream(
            &agent,
            &mut shutdown,
            &mut input(&[
                &[OP_PING, PROTOCOL_VERSION],
                &request.encode(ShutdownPhase::Prepare),
                &request.encode(ShutdownPhase::Commit),
            ]),
            &mut outbound,
            || mock_preparation_failure(expected_checks, &checks, failure),
        );
        assert_eq!(end, StreamEnd::Failed);
        assert!(!shutdown.committed);
        assert_eq!(checks.get(), expected_checks);
        let replies = replies(&outbound);
        assert_eq!(replies.len(), 2);
        assert!(parse_error_reply(replies[1]).unwrap().contains(failure));
    }
}

#[test]
fn prepared_connection_closed_before_commit_has_no_poweroff_effect() {
    let agent = Agent::new("/unused");
    let request = ids();
    let mut outbound = Vec::new();
    let mut shutdown = GuestShutdown {
        attempt: request.attempt(),
        committed: false,
    };
    let end = serve_shutdown_stream(
        &agent,
        &mut shutdown,
        &mut input(&[
            &[OP_PING, PROTOCOL_VERSION],
            &request.encode(ShutdownPhase::Prepare),
        ]),
        &mut outbound,
        || Ok(()),
    );
    assert_eq!(end, StreamEnd::Closed);
    assert!(!shutdown.committed);
    assert_eq!(
        replies(&outbound)[1],
        request.encode(ShutdownPhase::Prepared)
    );
}

struct AckWriter {
    outgoing: Vec<u8>,
    flush_calls: usize,
    fail_accept_flush: bool,
}

impl Write for AckWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.outgoing.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_calls += 1;
        if self.flush_calls == 3 && self.fail_accept_flush {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock lost ACCEPTED",
            ))
        } else {
            Ok(())
        }
    }
}

#[test]
fn poweroff_is_permitted_only_after_accepted_is_written_and_flushed() {
    let agent = Agent::new("/unused");
    let request = ids();
    for fail_accept_flush in [false, true] {
        let mut writer = AckWriter {
            outgoing: Vec::new(),
            flush_calls: 0,
            fail_accept_flush,
        };
        let mut shutdown = GuestShutdown {
            attempt: request.attempt(),
            committed: false,
        };
        let mut inbound = input(&[
            &[OP_PING, PROTOCOL_VERSION],
            &request.encode(ShutdownPhase::Prepare),
            &request.encode(ShutdownPhase::Commit),
            &request.encode(ShutdownPhase::Commit),
        ]);
        let end =
            serve_shutdown_stream(&agent, &mut shutdown, &mut inbound, &mut writer, || Ok(()));
        assert_eq!(
            end,
            if fail_accept_flush {
                StreamEnd::Failed
            } else {
                StreamEnd::ShutdownAcknowledged
            }
        );
        assert!(
            shutdown.committed,
            "an attempted ACCEPTED permanently fences new work"
        );
        assert_eq!(writer.flush_calls, 3);
        let replies = replies(&writer.outgoing);
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[2], request.encode(ShutdownPhase::Accepted));
        assert_eq!(inbound.position() as usize + 38, inbound.get_ref().len());
    }
}

#[test]
fn parsing_requires_real_kernel_thread_marker_and_exact_opt_in() {
    assert_eq!(parse_boot_attempt(&"a5".repeat(16)).unwrap(), [0xa5; 16]);
    for bad in [
        "",
        "abc",
        &"00".repeat(16),
        &"👋".repeat(8),
        &"G1".repeat(16),
    ] {
        assert!(parse_boot_attempt(bad).is_err());
    }
    assert!(kernel_thread("State:\tR (running)\nKthread:\t1\n").unwrap());
    assert!(!kernel_thread("Name:\tuser-task\nKthread:\t0\n").unwrap());
    assert!(kernel_thread("Name:\tno-marker\n").is_err());
}
