//! Candidate Windows bridge: one local private pipe, one exact guest at a time.

mod pipe;
mod socket;

use std::io::{self, Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use super::VmId;
use pipe::OwnerPipe;
use socket::{HvSocket, Winsock};

const POLL: Duration = Duration::from_millis(10);
const SESSION_DEADLINE: Duration = Duration::from_secs(120);
const IDLE_DEADLINE: Duration = Duration::from_mins(30);
const SESSION_LIMIT: usize = micro_rpc::framing::MAX_FRAME_BYTES * 4;

pub(super) fn serve(
    expected: VmId,
    port: u16,
    mut ready: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let _winsock = Winsock::start()?;
    let listener = HvSocket::listener(port)?;
    let mut pipe = OwnerPipe::reserve(expected)?;
    // Bound to the parent-owned stdout channel. This attests to reserved
    // endpoints, never confirms guest boot or permission to start a provider.
    ready()?;
    loop {
        let mut guest = wait_for_guest(&listener, expected)?;
        wait_for_client(&mut pipe)?;
        let result = relay_one_session(&mut pipe, &mut guest);
        pipe.release_client()?;
        drop(guest);
        result?;
    }
}

fn wait_for_guest(listener: &HvSocket, expected: VmId) -> io::Result<HvSocket> {
    let deadline = Instant::now() + IDLE_DEADLINE;
    while Instant::now() < deadline {
        if let Some(socket) = listener.accept_owned(expected)? {
            return Ok(socket);
        }
        thread::sleep(POLL);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "owned Hyper-V guest did not connect",
    ))
}

fn wait_for_client(pipe: &mut OwnerPipe) -> io::Result<()> {
    let deadline = Instant::now() + IDLE_DEADLINE;
    while Instant::now() < deadline {
        if pipe.admit_client()? {
            return Ok(());
        }
        thread::sleep(POLL);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "local owner did not connect to the bridge",
    ))
}

fn relay_one_session(pipe: &mut OwnerPipe, guest: &mut HvSocket) -> io::Result<()> {
    let deadline = Instant::now() + SESSION_DEADLINE;
    let mut to_guest = Transfer::default();
    let mut to_host = Transfer::default();
    while Instant::now() < deadline {
        let request = to_guest.progress(pipe, guest)?;
        let reply = to_host.progress(guest, pipe)?;
        if request == Turn::Eof || reply == Turn::Eof {
            // Never replay a partial frame into a fresh connection.
            // An ordinary guest-side clean EOF redials via --vsock.
            return Ok(());
        }
        if request == Turn::Pending && reply == Turn::Pending {
            thread::sleep(POLL);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Hyper-V bridge session expired",
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum Turn {
    Eof,
    Pending,
    Advanced,
}

struct Transfer {
    buffer: [u8; 4096],
    begin: usize,
    end: usize,
    total: usize,
}

impl Default for Transfer {
    fn default() -> Self {
        Self {
            buffer: [0; 4096],
            begin: 0,
            end: 0,
            total: 0,
        }
    }
}
impl Transfer {
    fn record_read(&mut self, bytes: usize) -> io::Result<()> {
        self.total = self.total.saturating_add(bytes);
        if self.total > SESSION_LIMIT {
            return Err(io::Error::other("Hyper-V bridge byte budget exceeded"));
        }
        self.begin = 0;
        self.end = bytes;
        Ok(())
    }

    fn progress(&mut self, source: &mut impl Read, sink: &mut impl Write) -> io::Result<Turn> {
        if self.begin == self.end {
            match source.read(&mut self.buffer) {
                Ok(0) => return Ok(Turn::Eof),
                Ok(bytes) => self.record_read(bytes)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(Turn::Pending);
                }
                Err(error) => return Err(error),
            }
        }
        match sink.write(&self.buffer[self.begin..self.end]) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.begin += n;
                Ok(Turn::Advanced)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(Turn::Pending),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ShortSink(Vec<u8>);
    impl Write for ShortSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let written = bytes.len().min(2);
            self.0.extend_from_slice(&bytes[..written]);
            Ok(written)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_short_write_carries_the_unsent_suffix_in_order() {
        let mut tx = Transfer::default();
        let mut input: &[u8] = b"packet";
        let mut output = ShortSink(Vec::new());
        for _ in 0..3 {
            assert_eq!(
                tx.progress(&mut input, &mut output).unwrap(),
                Turn::Advanced
            );
        }
        assert_eq!(tx.progress(&mut input, &mut output).unwrap(), Turn::Eof);
        assert_eq!(output.0, b"packet");
    }
}
