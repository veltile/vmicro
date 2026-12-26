//! Typed effects on an independently admitted existing generation.
//! The operation authority owns the durable one-shot consume and result;
//! these routines never create, recover, or release a generation lease.

use super::public_wire::{
    GuestCapabilities, GuestExit, GuestSample, LogKind, MAX_OUTPUT_BYTES, Observation, Operation,
    Outcome, ReadyReceipt, StoppedReceipt, TargetKey, WaitKind, hex,
};
use crate::ResolvedPaths;
use crate::Sha256State;
use crate::firecracker_launch_journal::{
    ActiveLaunch, LaunchScope, OperationBinding, RetirementInput, StopKey, lock_existing,
};
use crate::host_worker::{authority::boottime_ms, semantic::OperationPhase};
use micro_rpc::{ByteStreamDialer as _, GuestReadiness, NegotiationOutcome, SerialRpcClient};
use std::ffi::OsString;
use std::io;
use std::time::{Duration, Instant};

pub(super) struct EffectContext<'a> {
    pub(super) target: &'a TargetKey,
    pub(super) paths: &'a ResolvedPaths,
    pub(super) phase: OperationPhase,
    pub(super) spec_sha256: &'a str,
    pub(super) commit_sha256: &'a str,
    pub(super) terminal_v3_sha256: Option<&'a str>,
    pub(super) original_dispatch_id: &'a str,
    pub(super) ready_provider: crate::firecracker::ProviderLifetime,
    pub(super) cgroup: &'a crate::firecracker::HeldProviderCgroup,
    pub(super) output_seals: Option<[crate::host_worker::wire::FileSeal; 2]>,
    pub(super) exec_allowed: bool,
    pub(super) operation_deadline_ms: u64,
}

fn hold() -> io::Error {
    io::Error::other("HOLD: exact existing operation effect not confirmed")
}

fn digest(raw: &[u8]) -> String {
    let mut sha = Sha256State::new();
    sha.update(raw);
    hex(&sha.finish_bytes())
}

impl EffectContext<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        self.operation_deadline_ms
            .checked_sub(boottime_ms()?)
            .filter(|ms| *ms != 0)
            .map(Duration::from_millis)
            .ok_or_else(hold)
    }

    fn require_ready(&self, expected: &str) -> io::Result<()> {
        if self.phase != OperationPhase::Committed || self.commit_sha256 != expected {
            return Err(hold());
        }
        Ok(())
    }

    fn exact_binding(&self) -> OperationBinding<'_> {
        OperationBinding {
            target: RetirementInput {
                name: &self.target.machine,
                generation: &self.target.generation,
                attempt: &self.target.attempt,
                owner: &self.target.owner,
                disk: &self.target.disk_id,
            },
            commit_sha256: self.commit_sha256,
            spec_sha256: self.spec_sha256,
        }
    }

    fn with_active<T>(
        &self,
        call: impl FnOnce(&ActiveLaunch<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let held = lock_existing(&self.paths.state_dir, &self.target.machine)?;
        let scope =
            LaunchScope::from_held_guard(&self.paths.state_dir, &self.target.machine, &held)?;
        let binding = scope.latest_binding()?.ok_or_else(hold)?;
        if binding.generation != self.target.generation
            || binding.attempt != self.target.attempt
            || binding.owner != self.target.owner
            || binding.disk != self.target.disk_id
        {
            return Err(hold());
        }
        let launch = scope.active(StopKey {
            generation: &self.target.generation,
            attempt: &self.target.attempt,
            owner: &self.target.owner,
        })?;
        launch.require_operation(&self.exact_binding())?;
        if launch.wire_provider() != self.ready_provider {
            return Err(hold());
        }
        let value = call(&launch)?;
        launch.verify()?;
        Ok(value)
    }

    fn verify_guest_provider(
        &self,
        launch: &ActiveLaunch<'_>,
        provider: &crate::firecracker::SpawnedVmm,
    ) -> io::Result<()> {
        crate::firecracker_guest::verify(launch, provider).map_err(io::Error::other)?;
        self.cgroup.verify_membership(self.ready_provider.pid)?;
        crate::firecracker_guest::verify(launch, provider).map_err(io::Error::other)
    }

    fn with_guest<T>(
        &self,
        call: impl FnOnce(&SerialRpcClient<crate::firecracker::VsockDialer>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_active(|launch| {
            let (provider, dialer) =
                crate::firecracker_guest::attach(launch, &self.target.attempt, self.paths)
                    .map_err(io::Error::other)?;
            self.verify_guest_provider(launch, &provider)?;
            let result = call(&SerialRpcClient::new(dialer))?;
            self.verify_guest_provider(launch, &provider)?;
            Ok(result)
        })
    }

    fn stopped_receipt(&self, bytes: &[u8]) -> io::Result<StoppedReceipt> {
        // Bytes originate only from existing held reaper validation.
        let raw: serde_json::Value = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        let flush = raw
            .get("guest_ack_sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(hold)?;
        if raw.get("schema").and_then(serde_json::Value::as_str)
            != Some("veltile.dev/firecracker-terminal/v3")
            || raw
                .get("launch_commit_sha256")
                .and_then(serde_json::Value::as_str)
                != Some(self.commit_sha256)
            || raw.get("evidence").and_then(serde_json::Value::as_str)
                != Some("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero")
        {
            return Err(hold());
        }
        Ok(StoppedReceipt {
            terminal_v3_sha256: digest(bytes),
            commit_sha256: self.commit_sha256.into(),
            flush_receipt_sha256: flush.into(),
            wait_kind: WaitKind::Exited,
            wait_code: 0,
        })
    }

    fn stopped(&self) -> io::Result<StoppedReceipt> {
        if self.phase != OperationPhase::Stopped {
            return Err(hold());
        }
        self.with_active(|launch| {
            let raw = launch.qualified_terminal_bytes()?.ok_or_else(hold)?;
            let stopped = self.stopped_receipt(&raw)?;
            if Some(stopped.terminal_v3_sha256.as_str()) != self.terminal_v3_sha256 {
                return Err(hold());
            }
            Ok(stopped)
        })
    }

    fn guest_capabilities(&self) -> io::Result<GuestCapabilities> {
        self.with_guest(|client| {
            let negotiation = client
                .negotiate(self.remaining()?.min(Duration::from_secs(1)))
                .map_err(|_| hold())?;
            let readiness = GuestReadiness::from_negotiation(&negotiation);
            let actual = GuestCapabilities {
                peer_v2: matches!(negotiation, NegotiationOutcome::V2 { .. }),
                exec2: readiness.exec2_ready,
                flush: readiness.flush_ready,
            };
            if !actual.peer_v2 || !actual.flush {
                return Err(hold());
            }
            Ok(actual)
        })
    }

    fn status(&self) -> io::Result<Outcome> {
        let state = match self.phase {
            OperationPhase::Stopped => Observation::Stopped {
                stopped: self.stopped()?,
            },
            OperationPhase::Committed => {
                let capabilities = self.guest_capabilities()?;
                Observation::Ready {
                    ready: ReadyReceipt {
                        commit_sha256: self.commit_sha256.into(),
                        dispatch_id: self.original_dispatch_id.into(),
                        capabilities,
                    },
                }
            }
        };
        Ok(Outcome::Observed { state })
    }

    fn exec(&self, commit: &str, argv: &[String], timeout_ms: u32) -> io::Result<Outcome> {
        self.require_ready(commit)?;
        if !self.exec_allowed {
            return Err(hold());
        }
        let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
        let timeout = self
            .remaining()?
            .min(Duration::from_millis(u64::from(timeout_ms)));
        let out = self.with_guest(|client| {
            crate::exec_client(client, &argv, &[], Some(timeout), true).map_err(io::Error::other)
        })?;
        // Never return an invented truncated process result or infer Unix
        // signal identity from the guest protocol's byte exit-code convention.
        if out
            .stdout
            .len()
            .checked_add(out.stderr.len())
            .is_none_or(|len| len > MAX_OUTPUT_BYTES)
        {
            return Err(hold());
        }
        Ok(Outcome::ExecResult {
            commit_sha256: commit.into(),
            exit: GuestExit::Code {
                code: out.exit_code,
            },
            stdout_hex: hex(&out.stdout),
            stderr_hex: hex(&out.stderr),
        })
    }

    fn stats(&self, commit: &str) -> io::Result<Outcome> {
        self.require_ready(commit)?;
        let sample = self.with_guest(|client| {
            client
                .guest_stats(self.remaining()?.min(Duration::from_secs(1)))
                .map_err(|_| hold())
        })?;
        let sample = sample.map(|value| GuestSample {
            cpu_total_ticks: value.cpu_ticks.map(|ticks| ticks.0),
            cpu_busy_ticks: value.cpu_ticks.map(|ticks| ticks.1),
            uptime_ms: value.uptime_ms,
            mem_total_bytes: value.mem_total_bytes,
            mem_available_bytes: value.mem_available_bytes,
        });
        Ok(Outcome::StatsPage {
            commit_sha256: commit.into(),
            sample,
        })
    }

    fn guest_logs(&self, cursor: u64, max: usize) -> io::Result<LogResult> {
        self.with_active(|launch| {
            let (provider, dialer) =
                crate::firecracker_guest::attach(launch, &self.target.attempt, self.paths)
                    .map_err(io::Error::other)?;
            self.verify_guest_provider(launch, &provider)?;
            let deadline = Instant::now()
                .checked_add(self.remaining()?.min(Duration::from_secs(2)))
                .ok_or_else(hold)?;
            let mut stream = dialer.dial(deadline)?;
            let page = micro_rpc::guest_logs::read_logs(&mut stream, cursor, deadline)
                .map_err(|_| hold())?;
            stream.verify_owned_peer(launch.wire_provider())?;
            self.verify_guest_provider(launch, &provider)?;
            if Instant::now() >= deadline {
                return Err(hold());
            }
            bounded_guest_page(&page, cursor, max)
        })
    }

    fn logs(
        &self,
        commit: &str,
        kind: LogKind,
        cursor: Option<u64>,
        max_bytes: u32,
    ) -> io::Result<Outcome> {
        self.require_ready(commit)?;
        let cursor = cursor.unwrap_or(0);
        let max = usize::try_from(max_bytes).map_err(io::Error::other)?;
        let page = match kind {
            LogKind::GuestAgent => self.guest_logs(cursor, max)?,
            LogKind::Provider => self.with_active(|launch| {
                let expected = self.output_seals.ok_or_else(hold)?;
                let (provider, _) =
                    crate::firecracker_guest::attach(launch, &self.target.attempt, self.paths)
                        .map_err(io::Error::other)?;
                self.verify_guest_provider(launch, &provider)?;
                let page = super::provider_log::read_provider_page(
                    launch, self.paths, expected, cursor, max,
                )?;
                self.verify_guest_provider(launch, &provider)?;
                Ok(LogResult {
                    bytes: page.bytes,
                    next_cursor: page.next_cursor,
                    gap: page.gap,
                    truncated: page.truncated,
                })
            })?,
        };
        Ok(Outcome::LogsPage {
            commit_sha256: commit.into(),
            bytes_hex: hex(&page.bytes),
            log_kind: kind,
            next_cursor: page.next_cursor,
            gap: page.gap,
            truncated: page.truncated,
            complete: page.next_cursor.is_none(),
        })
    }

    fn stop(&self, commit: &str) -> io::Result<Outcome> {
        self.require_ready(commit)?;
        // The existing checked Stop transaction verifies the exact commit,
        // spec and disk inside its own lifecycle lock before the first guest
        // effect. Only the original Create worker's direct-child wait can
        // qualify the result.
        let raw =
            crate::firecracker_stop::stop_bound(&self.exact_binding(), self.cgroup, self.paths)
                .map_err(io::Error::other)?;
        let stopped = self.stopped_receipt(&raw)?;
        self.with_active(|launch| {
            let actual = launch.qualified_terminal_bytes()?.ok_or_else(hold)?;
            if actual != raw {
                return Err(hold());
            }
            Ok(())
        })?;
        Ok(Outcome::Stopped { stopped })
    }

    fn purge(&self, terminal: &str) -> io::Result<Outcome> {
        if self.phase != OperationPhase::Stopped || self.terminal_v3_sha256 != Some(terminal) {
            return Err(hold());
        }
        // The existing retirement transaction verifies the exact stopped
        // commit/spec/disk and V3 terminal in its held lock immediately
        // before the first deletion. No historical generation adoption.
        let seals = self.output_seals.ok_or_else(hold)?;
        let witness = retirement_log_witness(seals);
        let raw = crate::firecracker_retirement::purge_generation_bound(
            &self.exact_binding(),
            terminal,
            witness,
            self.paths,
        )
        .map_err(io::Error::other)?;
        // A broker separately verifies all completion/CID/cache absence
        // and alone may publish the generation accounting release.
        Ok(Outcome::Purged {
            terminal_v3_sha256: terminal.into(),
            retirement_sha256: digest(&raw),
        })
    }

    pub(super) fn execute(&self, command: &Operation) -> io::Result<Outcome> {
        command.validate(self.target).map_err(io::Error::other)?;
        self.remaining()?;
        match command {
            Operation::Create => Err(hold()),
            Operation::Status => self.status(),
            Operation::Exec {
                commit_sha256,
                argv,
                timeout_ms,
            } => self.exec(commit_sha256, argv, *timeout_ms),
            Operation::Stats { commit_sha256 } => self.stats(commit_sha256),
            Operation::Logs {
                commit_sha256,
                log_kind,
                cursor,
                max_bytes,
            } => self.logs(commit_sha256, *log_kind, *cursor, *max_bytes),
            Operation::Stop { commit_sha256 } => self.stop(commit_sha256),
            Operation::Purge { terminal_v3_sha256 } => self.purge(terminal_v3_sha256),
        }
    }
}

fn retirement_log_witness(
    seals: [crate::host_worker::wire::FileSeal; 2],
) -> crate::firecracker_retirement::RetirementLogWitness {
    use crate::firecracker_retirement::{RetirementLogWitness, RetirementOutputSeal};
    let [log, audit] = seals.map(|seal| RetirementOutputSeal {
        device: seal.device,
        inode: seal.inode,
        mount: seal.mount,
        birth_seconds: seal.birth_seconds,
        birth_nanos: seal.birth_nanos,
    });
    RetirementLogWitness { log, audit }
}

struct LogResult {
    bytes: Vec<u8>,
    next_cursor: Option<u64>,
    gap: bool,
    truncated: bool,
}

#[derive(serde::Serialize)]
struct JournalLine {
    sequence: u64,
    millis: u64,
    kind: &'static str,
}

fn bounded_guest_page(
    page: &micro_rpc::guest_logs::LogPage,
    cursor: u64,
    max: usize,
) -> io::Result<LogResult> {
    if !page.valid(cursor) || !(1..=MAX_OUTPUT_BYTES).contains(&max) {
        return Err(hold());
    }
    let gap = page.oldest > cursor;
    let mut bytes = Vec::new();
    let mut next = cursor.max(page.oldest);
    for event in &page.events {
        // Render only the validated typed fields, never guest workload
        // output or arbitrary messages. A log page is readable UTF-8.
        let line = serde_json::to_vec(&JournalLine {
            sequence: event.sequence,
            millis: event.millis,
            kind: event.kind.label(),
        })
        .map_err(io::Error::other)?;
        let size = bytes
            .len()
            .checked_add(line.len())
            .and_then(|len| len.checked_add(1))
            .ok_or_else(hold)?;
        if size > max {
            break;
        }
        bytes.extend(line);
        bytes.push(b'\n');
        next = event.sequence.checked_add(1).ok_or_else(hold)?;
    }
    let truncated = next < page.next;
    if truncated && bytes.is_empty() {
        return Err(hold());
    }
    Ok(LogResult {
        bytes,
        next_cursor: truncated.then_some(next),
        gap,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::bounded_guest_page;
    use micro_rpc::guest_logs::{EventKind, LogEvent, LogPage};

    fn sample() -> LogPage {
        LogPage {
            oldest: 3,
            next: 6,
            events: (3..6)
                .map(|sequence| LogEvent {
                    sequence,
                    millis: sequence,
                    kind: EventKind::ExecReplied,
                })
                .collect(),
        }
    }

    #[test]
    fn exact_operation_guest_log_page_never_splits_typed_text_events() {
        let expected = b"{\"sequence\":3,\"millis\":3,\"kind\":\"exec_replied\"}\n";
        let page = bounded_guest_page(&sample(), 1, expected.len()).unwrap();
        assert!(page.gap && page.truncated);
        assert_eq!(page.next_cursor, Some(4));
        assert_eq!(page.bytes, expected);
        assert!(bounded_guest_page(&sample(), 1, expected.len() - 1).is_err());
    }

    #[test]
    fn exact_operation_guest_log_page_reports_completion_and_invalid_cursor() {
        let page = bounded_guest_page(&sample(), 1, 1024).unwrap();
        assert!(page.gap && !page.truncated);
        assert_eq!(page.next_cursor, None);
        let text = std::str::from_utf8(&page.bytes).unwrap();
        let rows = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["sequence"], 3);
        assert_eq!(rows[2]["sequence"], 5);
        assert!(rows.iter().all(|row| row["kind"] == "exec_replied"));
        assert!(bounded_guest_page(&sample(), 7, 1024).is_err());
    }
}
