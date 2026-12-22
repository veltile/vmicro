//! One bounded, read-only observation of a configured platform helper.

use crate::{ResolvedPaths, runtime_path};
use serde::Deserialize;
use std::io::{self, Read};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(2);
const TIMED_OUT: &str = "timed out (2-second deadline)";
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const MAX_PAYLOAD: u64 = 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Observation {
    schema_version: u64,
    owner_generation: bool,
    process_identity: bool,
    disk_id: bool,
    intent: bool,
}

impl Observation {
    pub(super) fn decode(payload: &[u8]) -> Result<Self, &'static str> {
        if payload
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            != Some(b'{')
        {
            return Err("invalid helper capabilities JSON object");
        }
        serde_json::from_slice(payload).map_err(|_| "invalid helper capabilities JSON object")
    }

    pub(super) fn ownership_handshake(&self) -> bool {
        self.schema_version == 1 && self.owner_generation
    }

    pub(super) fn advertised_fields(&self) -> serde_json::Value {
        let ownership = self.ownership_handshake();
        serde_json::json!({
            "process_identity": ownership && self.process_identity,
            "disk_id": ownership && self.disk_id,
            "intent": ownership && self.intent
        })
    }
}

pub(super) fn observe(paths: &ResolvedPaths) -> Observation {
    if std::env::var_os("VMICRO_VZ_HELPER").is_none() && paths.config.platform_runtime.is_none() {
        return Observation::default();
    }
    let result = runtime_path(paths)
        .map_err(|_| "configured platform helper is not executable")
        .and_then(|(helper, _)| probe(&helper));
    match result {
        Ok(observation) => observation,
        Err(reason) => {
            eprintln!("capabilities: helper observation failed: {reason}");
            Observation::default()
        }
    }
}

fn probe(helper: &std::path::Path) -> Result<Observation, &'static str> {
    let deadline = Instant::now() + DEADLINE;
    let mut child = Command::new(helper)
        .arg("capabilities")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not start the configured helper")?;
    let result = child
        .stdout
        .take()
        .ok_or("helper stdout pipe not available")
        .and_then(capture_stdout)
        .and_then(|stdout| wait_for_reply(&mut child, stdout, deadline));
    if result.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
        // Only this invocation's retained child can be signalled. Never
        // block beyond the deadline waiting for it or an inherited pipe.
        let _ = child.kill();
        let _ = child.try_wait();
    }
    result
}

fn capture_stdout(stdout: ChildStdout) -> Result<Receiver<io::Result<Vec<u8>>>, &'static str> {
    let (sender, receiver) = mpsc::channel();
    // Drain while the helper is live: waiting for exit before reading can
    // deadlock on a full pipe. If a descendant holds the pipe, the receiver
    // has the same deadline and the CLI can still return without joining.
    std::thread::Builder::new()
        .name("helper-capabilities-stdout".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.take(MAX_PAYLOAD + 1).read_to_end(&mut bytes);
            let _ = sender.send(result.map(|_| bytes));
        })
        .map_err(|_| "could not start the helper output reader")?;
    Ok(receiver)
}

fn wait_for_reply(
    child: &mut Child,
    stdout: Receiver<io::Result<Vec<u8>>>,
    deadline: Instant,
) -> Result<Observation, &'static str> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(TIMED_OUT);
        }
        match child
            .try_wait()
            .map_err(|_| "could not observe helper exit")?
        {
            Some(status) if status.success() => return read_reply(stdout, deadline),
            Some(_) => return Err("helper exited unsuccessfully"),
            None => std::thread::sleep(POLL_INTERVAL.min(deadline - now)),
        }
    }
}

fn read_reply(
    stdout: Receiver<io::Result<Vec<u8>>>,
    deadline: Instant,
) -> Result<Observation, &'static str> {
    let now = Instant::now();
    if now >= deadline {
        return Err(TIMED_OUT);
    }
    let payload = match stdout.recv_timeout(deadline - now) {
        Ok(result) => result.map_err(|_| "could not read helper stdout")?,
        Err(RecvTimeoutError::Timeout) => return Err(TIMED_OUT),
        Err(RecvTimeoutError::Disconnected) => return Err("helper output reader stopped"),
    };
    if Instant::now() >= deadline {
        return Err(TIMED_OUT);
    }
    if payload.len() as u64 > MAX_PAYLOAD {
        return Err("helper stdout exceeded the 16 KiB limit");
    }
    Observation::decode(&payload)
}

#[cfg(test)]
mod tests {
    use super::{Observation, TIMED_OUT, read_reply};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn an_open_helper_output_pipe_cannot_extend_the_exit_deadline() {
        let (sender, output) = mpsc::channel();
        let result: Result<Observation, _> =
            read_reply(output, Instant::now() + Duration::from_millis(20));
        drop(sender);
        assert!(matches!(result, Err(TIMED_OUT)));
    }
}
