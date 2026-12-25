//! Host-only boundary between the pinned engine and its caller.
//!
//! A successful management process writes exactly one frame. A guest
//! status is never encoded as the management process status in this mode.

use std::io::{self, Write};

const MAGIC: &[u8; 8] = b"VMEX\0\0\0\x01";

// Restricted to the engine entry point, not a public library API.
#[allow(clippy::redundant_pub_crate)]
pub(super) fn write(outcome: &micro_rpc::ExecOutcome, mut writer: impl Write) -> io::Result<()> {
    let (kind, status) = outcome
        .signal
        .map_or((0, outcome.exit_code), |signal| (1, signal));
    let stdout_len = length(outcome.stdout.len())?;
    let stderr_len = length(outcome.stderr.len())?;
    writer.write_all(MAGIC)?;
    writer.write_all(&<[u8; 2]>::from((kind, status)))?;
    writer.write_all(&stdout_len.to_be_bytes())?;
    writer.write_all(&stderr_len.to_be_bytes())?;
    writer.write_all(&outcome.stdout)?;
    writer.write_all(&outcome.stderr)
}

fn length(bytes: usize) -> io::Result<u32> {
    u32::try_from(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_distinguishes_signal_from_exit_and_keeps_binary_streams() {
        let mut outcome = micro_rpc::ExecOutcome {
            exit_code: 143,
            signal: None,
            stdout: vec![255, 0, 10],
            stderr: vec![128],
        };
        let mut exit = Vec::new();
        write(&outcome, &mut exit).unwrap();
        assert_eq!(
            exit,
            b"VMEX\0\0\0\x01\0\x8f\0\0\0\x03\0\0\0\x01\xff\0\n\x80"
        );
        outcome.signal = Some(15);
        let mut signaled = Vec::new();
        write(&outcome, &mut signaled).unwrap();
        assert_eq!(&signaled[8..10], &[1, 15]);
        assert_eq!(signaled[10..], exit[10..]);
    }

    #[test]
    fn framed_exec_does_not_dispatch_to_an_exec2_only_peer() {
        use std::io::{Cursor, Read};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        struct Peer(Cursor<Vec<u8>>);
        impl Read for Peer {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.0.read(out)
            }
        }
        impl Write for Peer {
            fn write(&mut self, input: &[u8]) -> io::Result<usize> {
                Ok(input.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl micro_rpc::ByteStream for Peer {
            fn set_deadline(&mut self, _: Instant) -> io::Result<()> {
                Ok(())
            }
        }

        struct Dialer<'a>(&'a AtomicUsize);
        impl micro_rpc::ByteStreamDialer for Dialer<'_> {
            type Stream = Peer;
            fn dial(&self, _: Instant) -> io::Result<Peer> {
                let features = micro_rpc::OP_FEATURE_V2 | micro_rpc::OP_FEATURE_EXEC2;
                (self.0.fetch_add(1, Ordering::Relaxed) == 0)
                    .then(|| Peer(Cursor::new(vec![0, 0, 0, 2, micro_rpc::OP_PING, features])))
                    .ok_or_else(|| io::Error::other("unexpected workload dial"))
            }
        }
        let dials = AtomicUsize::new(0);
        let client = micro_rpc::SerialRpcClient::new(Dialer(&dials));
        let result = super::super::exec_client(
            &client,
            &["unused".into()],
            b"",
            Some(Duration::from_secs(1)),
            super::super::ExecMode::BoundResult,
        );
        assert_eq!(result.unwrap_err(), super::super::TYPED_EXEC_UNAVAILABLE);
        assert_eq!(dials.load(Ordering::Relaxed), 1, "negotiation only");
    }
}
