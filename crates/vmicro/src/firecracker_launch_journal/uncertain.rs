//! Persistent diagnostic ownership for a spawned direct child without a
//! provable Ready commitment. Neither record is Stop/Purge authority.

use super::{
    Binding, IntentRecord, LaunchScope, PublishedIntent, boot_id, component, file_identity,
    publish_record, read_record,
};
use crate::firecracker::{ChildExit, ProviderLifetime, WaitOutcome};
use crate::purge_history::open_at;
use crate::sha256_hex;
use serde::Serialize;
use std::ffi::CStr;
use std::io;

const SCHEMA: &str = "veltile.dev/firecracker-uncertain-launch/v1";
const WAIT_SCHEMA: &str = "veltile.dev/firecracker-uncertain-child-wait/v1";

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UncertainReason {
    CommitPublication,
    ReadyObservation,
}

#[derive(Debug, Serialize)]
struct Record {
    schema: &'static str,
    binding: Binding,
    boot: String,
    cid: u32,
    intent_sha256: String,
    provider: ProviderLifetime,
    reason: UncertainReason,
}

#[derive(Debug, Serialize)]
struct WaitRecord<'a> {
    schema: &'static str,
    uncertain_sha256: String,
    binding: &'a Binding,
    provider: ProviderLifetime,
    wait: WaitOutcome,
}

/// Only an already held launch intent and directly owned child can form this
/// diagnostic expectation. It grants no positive lifecycle transition.
#[derive(Debug)]
pub(crate) struct UncertainLaunch {
    record: Record,
}
impl PublishedIntent<'_> {
    pub(crate) fn uncertain_child(
        &self,
        provider: ProviderLifetime,
        reason: UncertainReason,
    ) -> UncertainLaunch {
        UncertainLaunch {
            record: Record {
                schema: SCHEMA,
                binding: self.record.binding.clone(),
                boot: self.record.boot.clone(),
                cid: self.record.cid,
                intent_sha256: sha256_hex(&self.bytes),
                provider,
                reason,
            },
        }
    }
}

fn persist_exact(scope: &LaunchScope<'_>, leaf: &CStr, bytes: &[u8]) -> io::Result<()> {
    scope.verify_scope()?;
    let held = match open_at(&scope.locks, leaf, libc::O_RDONLY, 0) {
        Ok(file) if read_record(&file)? == bytes => {
            file.sync_all()?;
            scope.locks.sync_all()?;
            file
        }
        Ok(_) => {
            return Err(io::Error::other(
                "HOLD: retained uncertainty record differs",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            publish_record(&scope.locks, leaf, bytes)?
        }
        Err(error) => return Err(error),
    };
    let named = open_at(&scope.locks, leaf, libc::O_RDONLY, 0)?;
    if file_identity(&held)? != file_identity(&named)? || read_record(&named)? != bytes {
        return Err(io::Error::other(
            "HOLD: uncertainty record readback differs",
        ));
    }
    scope.verify_scope()
}

impl UncertainLaunch {
    pub(crate) fn name(&self) -> &str {
        &self.record.binding.name
    }

    fn verify_intent(&self, scope: &LaunchScope<'_>) -> io::Result<()> {
        scope.verify_scope()?;
        if scope.name != self.name() || boot_id()? != self.record.boot {
            return Err(io::Error::other("HOLD: uncertain launch scope changed"));
        }
        let leaf = scope.intent_leaf(&self.record.binding.attempt)?;
        let intent = open_at(&scope.locks, &leaf, libc::O_RDONLY, 0)?;
        let bytes = read_record(&intent)?;
        let value: IntentRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if value.binding != self.record.binding
            || value.cid != self.record.cid
            || value.boot != self.record.boot
            || sha256_hex(&bytes) != self.record.intent_sha256
        {
            return Err(io::Error::other("HOLD: uncertain launch intent changed"));
        }
        let named = open_at(&scope.locks, &leaf, libc::O_RDONLY, 0)?;
        if file_identity(&intent)? != file_identity(&named)? || read_record(&named)? != bytes {
            return Err(io::Error::other("HOLD: uncertain launch intent replaced"));
        }
        scope.verify_scope()
    }

    fn bytes(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&self.record).map_err(io::Error::other)
    }

    pub(crate) fn persist(&self, scope: &LaunchScope<'_>) -> io::Result<()> {
        self.verify_intent(scope)?;
        let leaf = component(&format!(
            "{}.{}.firecracker-uncertain.json",
            self.name(),
            self.record.binding.attempt
        ))?;
        persist_exact(scope, &leaf, &self.bytes()?)?;
        self.verify_intent(scope)
    }

    /// Record a real observed child exit without asserting a committed
    /// launch or guest flush. This never creates a terminal/reaper grant.
    pub(crate) fn persist_wait(
        &self,
        scope: &LaunchScope<'_>,
        child: &ChildExit,
    ) -> io::Result<()> {
        if child.provider() != self.record.provider {
            return Err(io::Error::other(
                "HOLD: uncertain exit belongs to another child",
            ));
        }
        self.persist(scope)?;
        let bytes = serde_json::to_vec(&WaitRecord {
            schema: WAIT_SCHEMA,
            uncertain_sha256: sha256_hex(&self.bytes()?),
            binding: &self.record.binding,
            provider: child.provider(),
            wait: child.outcome(),
        })
        .map_err(io::Error::other)?;
        let leaf = component(&format!(
            "{}.{}.firecracker-uncertain-wait.json",
            self.name(),
            self.record.binding.attempt
        ))?;
        persist_exact(scope, &leaf, &bytes)?;
        self.verify_intent(scope)
    }
}
