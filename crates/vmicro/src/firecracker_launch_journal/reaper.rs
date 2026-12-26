//! Durable child wait proof and qualified terminal combination. The caller
//! must still hold the exact launch scope; no pathname or numeric PID fallback.

use super::{
    ActiveLaunch, LaunchScope, PublishedStop, StopKey, StopRecord, TerminalFields, run_bytes,
};
use crate::firecracker::{ChildExit, ProviderLifetime, WaitOutcome};
use crate::firecracker_launch_journal::IntentRecord;
use crate::firecracker_launch_journal::{
    boot_id, component, file_identity, publish_record, read_record,
};
use crate::purge_history::open_at;
use crate::sha256_hex;
use micro_rpc::GuestShutdownAck;
use micro_rpc::ShutdownRequest;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::io;

const SCHEMA: &str = "veltile.dev/firecracker-child-wait/v1";
const TERMINAL: &str = "veltile.dev/firecracker-terminal/v3";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaperRecord {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    boot: String,
    launch_commit_sha256: String,
    provider: ProviderLifetime,
    wait: WaitOutcome,
}

// Owned counterpart of the existing flattened QualifiedTerminal serializer.
// Serde rejects both missing required fields and unknown/duplicate fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QualifiedTerminalWire {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    provider: ProviderLifetime,
    launch_commit_sha256: String,
    flush: String,
    request_id: [u8; 16],
    guest_budget_ms: u32,
    stop_intent_sha256: String,
    guest_ack_sha256: String,
    child_wait_sha256: String,
    evidence: String,
}

impl QualifiedTerminalWire {
    fn valid_shape(&self) -> bool {
        self.schema == TERMINAL
            && self.flush == "confirmed"
            && !self.name.is_empty()
            && super::canonical_run_id(&self.generation)
            && super::canonical_run_id(&self.attempt)
            && super::canonical_owner(&self.owner)
            && super::canonical_run_id(&self.disk)
            && self.provider.pid > 1
            && self.provider.birth != 0
            && self.provider.pidfs_inode != 0
            && self.request_id.iter().any(|byte| *byte != 0)
            && self.guest_budget_ms == super::GUEST_BUDGET_MS
            && [
                &self.launch_commit_sha256,
                &self.stop_intent_sha256,
                &self.guest_ack_sha256,
                &self.child_wait_sha256,
            ]
            .into_iter()
            .all(|digest| super::super::lower_hex(digest, 64))
            && self.evidence == "guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero"
    }
}

/// Complete child-wait or qualified-terminal wire, not exit authority.
pub(super) fn sibling_record_shape(raw: &[u8], schema: &str) -> io::Result<bool> {
    match schema {
        SCHEMA => {
            let record: ReaperRecord = serde_json::from_slice(raw).map_err(io::Error::other)?;
            Ok(record.schema == SCHEMA
                && !record.boot.is_empty()
                && record.provider.pid > 1
                && record.provider.birth != 0
                && record.provider.pidfs_inode != 0
                && super::super::lower_hex(&record.launch_commit_sha256, 64)
                && serde_json::to_vec(&record).map_err(io::Error::other)? == raw)
        }
        TERMINAL => {
            let record: QualifiedTerminalWire =
                serde_json::from_slice(raw).map_err(io::Error::other)?;
            if !record.valid_shape() {
                return Ok(false);
            }
            let exact = QualifiedTerminal {
                stop: StopRecord {
                    schema: TERMINAL,
                    name: &record.name,
                    generation: &record.generation,
                    attempt: &record.attempt,
                    owner: &record.owner,
                    disk: &record.disk,
                    provider: record.provider,
                    launch_commit_sha256: &record.launch_commit_sha256,
                    flush: "confirmed",
                    request_id: record.request_id,
                    guest_budget_ms: record.guest_budget_ms,
                },
                stop_intent_sha256: record.stop_intent_sha256,
                guest_ack_sha256: record.guest_ack_sha256,
                child_wait_sha256: record.child_wait_sha256,
                evidence: "guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero",
            };
            Ok(serde_json::to_vec(&exact).map_err(io::Error::other)? == raw)
        }
        _ => Ok(false),
    }
}

impl ActiveLaunch<'_> {
    fn reaper_leaf(&self) -> io::Result<CString> {
        component(&format!(
            "{}.{}.firecracker-child-wait.json",
            self.scope.name, self.key.attempt
        ))
    }
    fn reaper_record(&self, wait: WaitOutcome) -> io::Result<ReaperRecord> {
        Ok(ReaperRecord {
            schema: SCHEMA.into(),
            name: self.scope.name.into(),
            generation: self.key.generation.into(),
            attempt: self.key.attempt.into(),
            owner: self.key.owner.into(),
            disk: self.checkpoint.disk.clone(),
            boot: boot_id()?,
            launch_commit_sha256: self.checkpoint.launch_commit_sha256.clone(),
            provider: self.checkpoint.provider,
            wait,
        })
    }

    /// Called by the owning parent only with the real Linux WEXITED
    /// observation. A second caller may re-read exact bytes, never replace.
    pub(crate) fn record_child_exit(&self, child: &ChildExit) -> io::Result<()> {
        self.verify()?;
        if child.provider() != self.checkpoint.provider {
            return Err(io::Error::other(
                "HOLD: child wait proof belongs to another launch",
            ));
        }
        let leaf = self.reaper_leaf()?;
        let bytes =
            serde_json::to_vec(&self.reaper_record(child.outcome())?).map_err(io::Error::other)?;
        match open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0) {
            Ok(file) if read_record(&file)? == bytes => {
                file.sync_all()?;
                self.scope.locks.sync_all()?;
            }
            Ok(_) => return Err(io::Error::other("HOLD: child wait receipt differs")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                publish_record(&self.scope.locks, &leaf, &bytes)?;
            }
            Err(error) => return Err(error),
        }
        self.verify()?;
        let (reread, _) = self.read_child_exit()?;
        if reread != self.reaper_record(child.outcome())? {
            return Err(io::Error::other(
                "HOLD: child wait receipt readback differs",
            ));
        }
        Ok(())
    }

    fn read_child_exit(&self) -> io::Result<(ReaperRecord, String)> {
        self.verify()?;
        let leaf = self.reaper_leaf()?;
        let held = open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0)?;
        let raw = read_record(&held)?;
        let record: ReaperRecord = serde_json::from_slice(&raw).map_err(io::Error::other)?;
        if record != self.reaper_record(record.wait)?
            || serde_json::to_vec(&record).map_err(io::Error::other)? != raw
        {
            return Err(io::Error::other(
                "HOLD: child wait receipt is not the exact committed launch",
            ));
        }
        let named = open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0)?;
        if file_identity(&held)? != file_identity(&named)? || read_record(&named)? != raw {
            return Err(io::Error::other(
                "HOLD: child wait receipt replaced during readback",
            ));
        }
        self.verify()?;
        Ok((record, sha256_hex(&raw)))
    }

    pub(in crate::firecracker_launch_journal) fn confirmed_successful_wait(
        &self,
    ) -> io::Result<String> {
        let (record, sha) = self.read_child_exit()?;
        if record.wait != (WaitOutcome::Exited { status: 0 }) {
            return Err(io::Error::other(
                "HOLD: child did not exit normally with status zero",
            ));
        }
        Ok(sha)
    }
}

#[derive(Serialize)]
struct QualifiedTerminal<'a> {
    #[serde(flatten)]
    stop: StopRecord<'a>,
    stop_intent_sha256: String,
    guest_ack_sha256: String,
    child_wait_sha256: String,
    evidence: &'static str,
}

impl PublishedStop<'_> {
    /// Combines independently validated ACK and real parent/reaper proof.
    /// This distinct schema/leaf cannot be mistaken for the current v2
    /// diagnostic poll receipt. No production caller until supervisor
    /// handoff persists the actual wait authority.
    pub(in crate::firecracker_launch_journal) fn record_qualified_terminal(
        &self,
        acknowledgement: GuestShutdownAck,
    ) -> io::Result<Vec<u8>> {
        self.verify()?;
        if acknowledgement.request() != self.request {
            return Err(io::Error::other(
                "HOLD: guest ACK does not match durable intent",
            ));
        }
        self.active.publish_qualified(
            self.request,
            sha256_hex(&self.bytes),
            sha256_hex(&acknowledgement.request().ack_bytes()),
        )
    }
}

impl ActiveLaunch<'_> {
    /// Join the independently durable ACK observation (v2) and real child
    /// wait after the parent acquired and released its own lifecycle lock.
    pub(crate) fn join_reaper(&self) -> io::Result<Vec<u8>> {
        let raw = self
            .terminal_replay()?
            .ok_or_else(|| io::Error::other("HOLD: guest ACK and provider observation missing"))?;
        let terminal: TerminalFields = serde_json::from_slice(&raw).map_err(io::Error::other)?;
        let request = ShutdownRequest {
            attempt: run_bytes(self.key.attempt)?,
            nonce: self.checkpoint.boot_nonce,
            request_id: terminal.request_id,
            budget_ms: terminal.guest_budget_ms,
        };
        self.publish_qualified(
            request,
            terminal
                .stop_intent_sha256
                .ok_or_else(|| io::Error::other("missing Stop intent digest"))?,
            terminal
                .guest_ack_sha256
                .ok_or_else(|| io::Error::other("missing ACK digest"))?,
        )
    }

    fn publish_qualified(
        &self,
        request: ShutdownRequest,
        stop_intent_sha256: String,
        guest_ack_sha256: String,
    ) -> io::Result<Vec<u8>> {
        let child_wait_sha256 = self.confirmed_successful_wait()?;
        let bytes = serde_json::to_vec(&QualifiedTerminal {
            stop: self.stop_record(TERMINAL, "confirmed", request),
            stop_intent_sha256,
            guest_ack_sha256,
            child_wait_sha256: child_wait_sha256.clone(),
            evidence: "guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero",
        })
        .map_err(io::Error::other)?;
        let leaf = component(&format!(
            "{}.{}.firecracker-qualified-terminal.json",
            self.scope.name, self.key.attempt
        ))?;
        match open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0) {
            Ok(file) if read_record(&file)? == bytes => {
                file.sync_all()?;
                self.scope.locks.sync_all()?;
            }
            Ok(_) => return Err(io::Error::other("HOLD: qualified terminal changed")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                publish_record(&self.scope.locks, &leaf, &bytes)?;
            }
            Err(error) => return Err(error),
        }
        self.verify()?;
        if self.confirmed_successful_wait()? != child_wait_sha256
            || read_record(&open_at(&self.scope.locks, &leaf, libc::O_RDONLY, 0)?)? != bytes
        {
            return Err(io::Error::other(
                "HOLD: qualified terminal final readback failed",
            ));
        }
        Ok(bytes)
    }
}

impl LaunchScope<'_> {
    /// Historical Resume/Purge proof is strictly the qualified v3 terminal,
    /// not the intermediate observation. No missing or failed wait status.
    pub(super) fn verify_qualified_history(
        &self,
        intent: &IntentRecord,
        diagnostic: &[u8],
    ) -> io::Result<String> {
        let binding = &intent.binding;
        let key = StopKey {
            generation: &binding.generation,
            attempt: &binding.attempt,
            owner: &binding.owner,
        };
        let checkpoint = self.read_checkpoint(&key)?;
        let leaf = |suffix: &str| {
            component(&format!(
                "{}.{}.firecracker-{suffix}.json",
                self.name, key.attempt
            ))
        };
        let read = |suffix| read_record(&open_at(&self.locks, &leaf(suffix)?, libc::O_RDONLY, 0)?);
        let wait_raw = read("child-wait")?;
        let wait: ReaperRecord = serde_json::from_slice(&wait_raw).map_err(io::Error::other)?;
        let expected = ReaperRecord {
            schema: SCHEMA.into(),
            name: self.name.into(),
            generation: binding.generation.clone(),
            attempt: binding.attempt.clone(),
            owner: binding.owner.clone(),
            disk: binding.disk.clone(),
            boot: boot_id()?,
            launch_commit_sha256: checkpoint.launch_commit_sha256,
            provider: checkpoint.provider,
            wait: WaitOutcome::Exited { status: 0 },
        };
        if wait != expected || serde_json::to_vec(&wait).map_err(io::Error::other)? != wait_raw {
            return Err(io::Error::other(
                "HOLD: historical child wait proof unavailable",
            ));
        }
        let raw = read("qualified-terminal")?;
        let exact: serde_json::Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
        let mut qualified: serde_json::Value =
            serde_json::from_slice(diagnostic).map_err(io::Error::other)?;
        qualified["schema"] = TERMINAL.into();
        qualified["child_wait_sha256"] = sha256_hex(&wait_raw).into();
        qualified["evidence"] = "guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero".into();
        if exact != qualified {
            return Err(io::Error::other(
                "HOLD: qualified terminal does not match exact history",
            ));
        }
        self.verify_scope()?;
        Ok(sha256_hex(&raw))
    }
}
