//! Canonical transient worker command records. These types prove byte
//! agreement only. Native peer, held paths, catalog, anchored ledger,
//! original Create Ready/consumed evidence and actual effect remain separate.
use super::public_wire::{
    MAX_AUTH_MS, MAX_FRAME, MAX_OPERATION_MS, Observation, Operation, Outcome, Reply, Request,
    SCHEMA, SessionBinding, TargetKey, canonical, check_completed, hex,
};
use crate::Sha256State;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(super) type Digest = [u8; 32];
const INTENT_SCHEMA: &str = "veltile.dev/private-worker-op-intent/v1";
const DISPATCH_SCHEMA: &str = "veltile.dev/private-worker-op-dispatch/v1";
const ENVELOPE_SCHEMA: &str = "veltile.dev/private-worker-op-envelope/v1";
const CONSUMED_SCHEMA: &str = "veltile.dev/private-worker-op-consumed/v1";
const REPLY_SCHEMA: &str = "veltile.dev/private-worker-op-reply/v1";
const OP_ID_DOMAIN: &[u8] = b"veltile-private-op-id-v1\0";

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum OpWireError {
    Invalid,
    Identity,
    Deadline,
    Canonical,
    Mismatch,
}
impl std::fmt::Display for OpWireError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "private operation wire refused: {self:?}")
    }
}
impl std::error::Error for OpWireError {}
type Result<T> = std::result::Result<T, OpWireError>;

pub(super) fn hash(bytes: &[u8]) -> Digest {
    let mut digest = Sha256State::new();
    digest.update(bytes);
    digest.finish_bytes()
}
pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    canonical(value).map_err(|_| OpWireError::Canonical)
}
fn parse<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(OpWireError::Invalid);
    }
    let decoded = serde_json::from_slice(bytes).map_err(|_| OpWireError::Canonical)?;
    if encode(&decoded)? != bytes {
        return Err(OpWireError::Canonical);
    }
    Ok(decoded)
}
fn nonzero(values: &[Digest]) -> Result<()> {
    if values.contains(&[0; 32]) {
        return Err(OpWireError::Identity);
    }
    Ok(())
}
fn boot_valid(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(i, byte)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && boot.bytes().any(|b| b != b'0' && b != b'-')
}
fn hex_component(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// No broker incarnation in this derivation: replay of the same external
/// nonce and original dispatch still selects the same immutable operation
/// name across a broker restart. No authority is conveyed by this hash.
pub(super) fn op_id(
    installation: &[u8; 16],
    boot: &str,
    original: &Digest,
    request_nonce: &Digest,
) -> Result<Digest> {
    if *installation == [0; 16] || !boot_valid(boot) {
        return Err(OpWireError::Identity);
    }
    nonzero(&[*original, *request_nonce])?;
    let mut digest = Sha256State::new();
    digest.update(OP_ID_DOMAIN);
    digest.update(installation);
    digest.update(boot.as_bytes());
    digest.update(original);
    digest.update(request_nonce);
    Ok(digest.finish_bytes())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RuntimePhase {
    Ready,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessSeal {
    pub pid: u32,
    pub birth: u64,
    pub pidfd_device: u64,
    pub pidfd_inode: u64,
}
impl ProcessSeal {
    const fn valid(self) -> bool {
        self.pid >= 2 && self.birth > 0 && self.pidfd_device > 0 && self.pidfd_inode > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSeal {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
    pub birth_seconds: i64,
    pub birth_nanos: u32,
}
impl FileSeal {
    const fn valid(self) -> bool {
        self.device != 0
            && self.inode != 0
            && self.mount != 0
            && self.birth_seconds > 0
            && self.birth_nanos < 1_000_000_000
    }
}

/// Immutable broker intent persisted before clone. Original Create record,
/// consumed and independently verified Ready bytes are separate exact roots
/// of identity; this record is not an assertion of actual Ready.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpIntent {
    pub schema: String,
    pub stage: String,
    pub installation: [u8; 16],
    pub boot_id: String,
    pub broker_incarnation: Digest,
    pub op_id: Digest,
    pub original_create_dispatch_id: Digest,
    pub original_create_record_sha256: Digest,
    pub original_create_consumed_sha256: Digest,
    pub original_create_ready_sha256: Digest,
    pub native_target_sha256: Digest,
    pub target_sha256: Digest,
    pub target_key: TargetKey,
    pub uid: u32,
    pub phase: RuntimePhase,
    pub current_commit_sha256: Digest,
    pub terminal_v3_sha256: Option<Digest>,
    pub ledger_index: u32,
    pub ledger_tip_sha256: Digest,
    pub journal_sha256: Digest,
    pub anchor_sha256: Digest,
    pub command: Operation,
    pub command_sha256: Digest,
    pub session_nonce: Digest,
    pub request_nonce: Digest,
    pub deadline_ms: u64,
    pub operation_deadline_ms: u64,
    pub enrollment_sha256: Digest,
    pub catalog_sha256: Digest,
    pub admin_exec_allowed: bool,
}
impl OpIntent {
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        let value: Self = parse(raw)?;
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<()> {
        self.target_key
            .validate()
            .map_err(|_| OpWireError::Identity)?;
        self.command
            .validate(&self.target_key)
            .map_err(|_| OpWireError::Invalid)?;
        nonzero(&[
            self.broker_incarnation,
            self.op_id,
            self.original_create_dispatch_id,
            self.original_create_record_sha256,
            self.original_create_consumed_sha256,
            self.original_create_ready_sha256,
            self.native_target_sha256,
            self.target_sha256,
            self.current_commit_sha256,
            self.ledger_tip_sha256,
            self.journal_sha256,
            self.anchor_sha256,
            self.command_sha256,
            self.session_nonce,
            self.request_nonce,
            self.enrollment_sha256,
            self.catalog_sha256,
        ])?;
        if self.schema != INTENT_SCHEMA
            || self.stage != "op_intent"
            || self.installation == [0; 16]
            || !boot_valid(&self.boot_id)
            || self.uid == 0
            || self.ledger_index == 0
            || self.op_id
                != op_id(
                    &self.installation,
                    &self.boot_id,
                    &self.original_create_dispatch_id,
                    &self.request_nonce,
                )?
            || self.target_sha256 != hash(&encode(&self.target_key)?)
            || self.command_sha256 != hash(&encode(&self.command)?)
            || self.deadline_ms == 0
            || self.operation_deadline_ms < self.deadline_ms
        {
            return Err(OpWireError::Mismatch);
        }
        self.validate_phase()
    }

    fn validate_phase(&self) -> Result<()> {
        let expected_commit = hex(&self.current_commit_sha256);
        match (&self.phase, &self.terminal_v3_sha256, &self.command) {
            (RuntimePhase::Ready, None, Operation::Status) => {}
            (RuntimePhase::Ready, None, Operation::Exec { commit_sha256, .. })
                if self.admin_exec_allowed && commit_sha256 == &expected_commit => {}
            (
                RuntimePhase::Ready,
                None,
                Operation::Stats { commit_sha256 }
                | Operation::Logs { commit_sha256, .. }
                | Operation::Stop { commit_sha256 },
            ) if commit_sha256 == &expected_commit => {}
            (RuntimePhase::Stopped, Some(terminal), Operation::Status) if *terminal != [0; 32] => {}
            (RuntimePhase::Stopped, Some(terminal), Operation::Purge { terminal_v3_sha256 })
                if *terminal != [0; 32] && terminal_v3_sha256 == &hex(terminal) => {}
            _ => return Err(OpWireError::Mismatch),
        }
        Ok(())
    }
    /// Check before admission/HELLO/consume only. This does not govern
    /// terminal wait or post-effect reconciliation of an admitted operation.
    pub(super) fn require_admission_time(&self, now_ms: u64) -> Result<()> {
        self.validate()?;
        let admission = self
            .deadline_ms
            .checked_sub(now_ms)
            .filter(|left| *left > 0 && *left <= MAX_AUTH_MS);
        let operation = self
            .operation_deadline_ms
            .checked_sub(now_ms)
            .filter(|left| *left > 0 && *left <= MAX_OPERATION_MS);
        if now_ms == 0 || admission.is_none() || operation.is_none() {
            return Err(OpWireError::Deadline);
        }
        Ok(())
    }
    pub(super) fn sha256(&self) -> Result<Digest> {
        self.validate()?;
        Ok(hash(&encode(self)?))
    }
    fn request(&self) -> Request {
        Request::Command {
            schema: SCHEMA.into(),
            session: SessionBinding {
                installation: hex(&self.installation),
                host_boot_id: self.boot_id.clone(),
                broker_incarnation: hex(&self.broker_incarnation),
                session_nonce: hex(&self.session_nonce),
                request_nonce: hex(&self.request_nonce),
                target_sha256: hex(&self.target_sha256),
                deadline_ms: self.deadline_ms,
            },
            target: self.target_key.clone(),
            command: self.command.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpDispatchRecord {
    pub schema: String,
    pub stage: String,
    pub intent: OpIntent,
    pub intent_sha256: Digest,
    pub broker: ProcessSeal,
    pub worker: ProcessSeal,
    pub challenge: Digest,
    pub broker_sha256: Digest,
    pub worker_sha256: Digest,
    pub root_scope_key: String,
    pub runtime_id: String,
    pub seals: [FileSeal; 7],
    pub engine_seal: FileSeal,
    pub dispatch_dir_seal: FileSeal,
    pub runtime_parent_seal: FileSeal,
}
impl OpDispatchRecord {
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        let value: Self = parse(raw)?;
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<()> {
        self.intent.validate()?;
        nonzero(&[
            self.intent_sha256,
            self.challenge,
            self.broker_sha256,
            self.worker_sha256,
        ])?;
        let broker_pidfd = (self.broker.pidfd_device, self.broker.pidfd_inode);
        let worker_pidfd = (self.worker.pidfd_device, self.worker.pidfd_inode);
        if self.schema != DISPATCH_SCHEMA
            || self.stage != "op_dispatch_reserved"
            || self.intent_sha256 != self.intent.sha256()?
            || !self.broker.valid()
            || !self.worker.valid()
            || self.broker.pid == self.worker.pid
            || broker_pidfd == worker_pidfd
            || self.broker_sha256 == self.worker_sha256
            || !hex_component(&self.root_scope_key, 64)
            || !hex_component(&self.runtime_id, 20)
        {
            return Err(OpWireError::Identity);
        }
        let mut seen = Vec::new();
        for seal in self.seals.into_iter().chain([
            self.engine_seal,
            self.dispatch_dir_seal,
            self.runtime_parent_seal,
        ]) {
            if !seal.valid()
                || seal.mount != self.seals[0].mount
                || seal.device != self.seals[0].device
                || seen.contains(&(seal.device, seal.inode))
            {
                return Err(OpWireError::Identity);
            }
            seen.push((seal.device, seal.inode));
        }
        Ok(())
    }
    pub(super) fn sha256(&self) -> Result<Digest> {
        self.validate()?;
        Ok(hash(&encode(self)?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpEnvelope {
    pub schema: String,
    pub stage: String,
    pub op_id: Digest,
    pub original_create_dispatch_id: Digest,
    pub intent_sha256: Digest,
    pub record_sha256: Digest,
    pub session_nonce: Digest,
    pub challenge: Digest,
    pub deadline_ms: u64,
}
impl OpEnvelope {
    pub(super) fn from_record(record: &OpDispatchRecord) -> Result<Self> {
        record.validate()?;
        Ok(Self {
            schema: ENVELOPE_SCHEMA.into(),
            stage: "op_dispatch_reserved".into(),
            op_id: record.intent.op_id,
            original_create_dispatch_id: record.intent.original_create_dispatch_id,
            intent_sha256: record.intent_sha256,
            record_sha256: record.sha256()?,
            session_nonce: record.intent.session_nonce,
            challenge: record.challenge,
            deadline_ms: record.intent.deadline_ms,
        })
    }
    pub(super) fn parse(raw: &[u8], record: &OpDispatchRecord) -> Result<Self> {
        let value: Self = parse(raw)?;
        if value != Self::from_record(record)? {
            return Err(OpWireError::Mismatch);
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpConsumed {
    pub schema: String,
    pub stage: String,
    pub installation: [u8; 16],
    pub boot_id: String,
    pub op_id: Digest,
    pub original_create_dispatch_id: Digest,
    pub intent_sha256: Digest,
    pub record_sha256: Digest,
    pub command_sha256: Digest,
    pub request_nonce: Digest,
    pub challenge: Digest,
    pub worker: ProcessSeal,
    pub target_sha256: Digest,
    pub deadline_ms: u64,
    pub consumed_boottime_ms: u64,
}
impl OpConsumed {
    /// Actual native worker observes boot time, persists this exact record
    /// `O_EXCL` and fsyncs before effects. This pure constructor is not proof.
    pub(super) fn from_record(
        record: &OpDispatchRecord,
        consumed_boottime_ms: u64,
    ) -> Result<Self> {
        record.validate()?;
        record.intent.require_admission_time(consumed_boottime_ms)?;
        let i = &record.intent;
        Ok(Self {
            schema: CONSUMED_SCHEMA.into(),
            stage: "op_consumed".into(),
            installation: i.installation,
            boot_id: i.boot_id.clone(),
            op_id: i.op_id,
            original_create_dispatch_id: i.original_create_dispatch_id,
            intent_sha256: record.intent_sha256,
            record_sha256: record.sha256()?,
            command_sha256: i.command_sha256,
            request_nonce: i.request_nonce,
            challenge: record.challenge,
            worker: record.worker,
            target_sha256: i.target_sha256,
            deadline_ms: i.deadline_ms,
            consumed_boottime_ms,
        })
    }
    pub(super) fn parse(raw: &[u8], record: &OpDispatchRecord) -> Result<Self> {
        let value: Self = parse(raw)?;
        if value != Self::from_record(record, value.consumed_boottime_ms)? {
            return Err(OpWireError::Mismatch);
        }
        Ok(value)
    }
    pub(super) fn sha256(&self, record: &OpDispatchRecord) -> Result<Digest> {
        if *self != Self::from_record(record, self.consumed_boottime_ms)? {
            return Err(OpWireError::Mismatch);
        }
        Ok(hash(&encode(self)?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpReply {
    pub schema: String,
    pub stage: String,
    pub op_id: Digest,
    pub original_create_dispatch_id: Digest,
    pub intent_sha256: Digest,
    pub record_sha256: Digest,
    pub command_sha256: Digest,
    pub op_consumed_sha256: Digest,
    pub challenge: Digest,
    pub request_nonce: Digest,
    pub target_sha256: Digest,
    pub outcome: Outcome,
}
impl OpIntent {
    fn require_status_phase(&self, outcome: &Outcome) -> Result<()> {
        // Public Status can observe several states, but a transient worker
        // may only report a positive witness for its immutable admitted phase.
        // Purged is observed by the broker from durable retirement, never
        // from a worker admitted against an earlier Ready or Stopped state.
        if matches!(self.command, Operation::Status) {
            let valid = match (&self.phase, outcome) {
                (
                    _,
                    Outcome::Uncertain { .. }
                    | Outcome::Observed {
                        state: Observation::Uncertain,
                    },
                ) => true,
                (
                    RuntimePhase::Ready,
                    Outcome::Observed {
                        state: Observation::Ready { ready },
                    },
                ) => {
                    ready.commit_sha256 == hex(&self.current_commit_sha256)
                        && ready.dispatch_id == hex(&self.original_create_dispatch_id)
                        && ready.capabilities.peer_v2
                        && ready.capabilities.flush
                        && (!self.admin_exec_allowed || ready.capabilities.exec2)
                }
                (
                    RuntimePhase::Stopped,
                    Outcome::Observed {
                        state: Observation::Stopped { stopped },
                    },
                ) => {
                    stopped.commit_sha256 == hex(&self.current_commit_sha256)
                        && self
                            .terminal_v3_sha256
                            .is_some_and(|terminal| stopped.terminal_v3_sha256 == hex(&terminal))
                }
                _ => false,
            };
            if !valid {
                return Err(OpWireError::Mismatch);
            }
        }
        Ok(())
    }
}

impl OpReply {
    pub(super) fn from_record(
        record: &OpDispatchRecord,
        consumed: &OpConsumed,
        outcome: Outcome,
    ) -> Result<Self> {
        record.validate()?;
        let i = &record.intent;
        // A worker operation was dispatched. Refusal is uncertainty, never
        // an assertion that a later effect, terminal or refund cannot exist.
        if matches!(outcome, Outcome::Hold { .. }) {
            return Err(OpWireError::Mismatch);
        }
        i.require_status_phase(&outcome)?;
        let request = i.request();
        let Request::Command { session, .. } = &request else {
            return Err(OpWireError::Mismatch);
        };
        let reply = Reply::Completed {
            schema: SCHEMA.into(),
            session: session.clone(),
            target_sha256: hex(&i.target_sha256),
            outcome: outcome.clone(),
        };
        check_completed(reply, &request).map_err(|_| OpWireError::Mismatch)?;
        Ok(Self {
            schema: REPLY_SCHEMA.into(),
            stage: "op_completed".into(),
            op_id: i.op_id,
            original_create_dispatch_id: i.original_create_dispatch_id,
            intent_sha256: record.intent_sha256,
            record_sha256: record.sha256()?,
            command_sha256: i.command_sha256,
            op_consumed_sha256: consumed.sha256(record)?,
            challenge: record.challenge,
            request_nonce: i.request_nonce,
            target_sha256: i.target_sha256,
            outcome,
        })
    }
    pub(super) fn parse(
        raw: &[u8],
        record: &OpDispatchRecord,
        consumed: &OpConsumed,
    ) -> Result<Self> {
        let value: Self = parse(raw)?;
        if value != Self::from_record(record, consumed, value.outcome.clone())? {
            return Err(OpWireError::Mismatch);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_OPERATION_MS, OpConsumed, OpDispatchRecord, OpEnvelope, OpIntent, OpReply, Operation,
        Outcome, RuntimePhase, encode, hash, hex,
    };
    const INTENT: &[u8] = include_bytes!("golden/op-intent.json");
    const RECORD: &[u8] = include_bytes!("golden/op-dispatch.json");
    const ENVELOPE: &[u8] = include_bytes!("golden/op-envelope.json");
    const CONSUMED: &[u8] = include_bytes!("golden/op-consumed.json");
    const REPLY: &[u8] = include_bytes!("golden/op-result.json");

    #[test]
    fn private_operation_goldens_bind_every_stage() {
        let intent = OpIntent::parse(INTENT).unwrap();
        let record = OpDispatchRecord::parse(RECORD).unwrap();
        assert_eq!(record.intent, intent);
        assert_eq!(
            encode(&OpEnvelope::parse(ENVELOPE, &record).unwrap()).unwrap(),
            ENVELOPE
        );
        let consumed = OpConsumed::parse(CONSUMED, &record).unwrap();
        assert_eq!(
            encode(&OpReply::parse(REPLY, &record, &consumed).unwrap()).unwrap(),
            REPLY
        );
    }
    #[test]
    fn private_operation_wrong_identity_commit_or_entitlement_refuses() {
        let intent = OpIntent::parse(INTENT).unwrap();
        let mut changed = intent.clone();
        changed.op_id[0] ^= 1;
        assert!(changed.validate().is_err());
        let mut changed = intent.clone();
        changed.current_commit_sha256[0] ^= 1;
        assert!(changed.validate().is_err());
        let mut changed = intent.clone();
        changed.admin_exec_allowed = false;
        assert!(changed.validate().is_err());
        let mut changed = intent;
        changed.phase = RuntimePhase::Stopped;
        assert!(changed.validate().is_err());
    }
    #[test]
    fn private_operation_distinct_deadlines_and_consumed_digest_are_exact() {
        let record = OpDispatchRecord::parse(RECORD).unwrap();
        assert!(
            record
                .intent
                .require_admission_time(record.intent.deadline_ms)
                .is_err()
        );
        assert!(OpConsumed::from_record(&record, record.intent.deadline_ms).is_err());
        let consumed = OpConsumed::parse(CONSUMED, &record).unwrap();
        let mut reply = OpReply::parse(REPLY, &record, &consumed).unwrap();
        reply.op_consumed_sha256[0] ^= 1;
        assert!(OpReply::parse(&encode(&reply).unwrap(), &record, &consumed).is_err());
        assert!(
            OpReply::from_record(
                &record,
                &consumed,
                Outcome::Hold {
                    reason: super::super::public_wire::HoldReason::Identity
                }
            )
            .is_err()
        );
    }
    #[test]
    fn private_operation_duplicate_descriptor_seal_or_wrong_challenge_refuses() {
        let record = OpDispatchRecord::parse(RECORD).unwrap();
        let mut duplicate = record.clone();
        duplicate.seals[1] = duplicate.seals[0];
        assert!(duplicate.validate().is_err());
        let mut envelope = OpEnvelope::parse(ENVELOPE, &record).unwrap();
        envelope.challenge[0] ^= 1;
        assert!(OpEnvelope::parse(&encode(&envelope).unwrap(), &record).is_err());
    }

    #[test]
    fn private_operation_same_mount_different_device_refuses() {
        let mut record = OpDispatchRecord::parse(RECORD).unwrap();
        record.seals[1].device += 1;
        assert!(record.validate().is_err());
    }

    #[test]
    fn private_operation_historical_consume_checks_both_deadlines() {
        let mut record = OpDispatchRecord::parse(RECORD).unwrap();
        let initial = OpConsumed::parse(CONSUMED, &record).unwrap();
        record.intent.operation_deadline_ms = initial.consumed_boottime_ms + MAX_OPERATION_MS + 1;
        record.intent_sha256 = record.intent.sha256().unwrap();
        assert!(record.validate().is_ok());
        assert!(OpConsumed::from_record(&record, initial.consumed_boottime_ms).is_err());
    }

    fn assert_ready_phase(record: &OpDispatchRecord, consumed: &OpConsumed) -> Outcome {
        let ready_json = serde_json::json!({
            "kind":"observed","state":{"kind":"ready","ready":{
                "commit_sha256":hex(&record.intent.current_commit_sha256),
                "dispatch_id":hex(&record.intent.original_create_dispatch_id),
                "capabilities":{"peer_v2":true,"exec2":true,"flush":true}
            }}
        });
        let ready: Outcome = serde_json::from_value(ready_json.clone()).unwrap();
        assert!(OpReply::from_record(record, consumed, ready.clone()).is_ok());
        for field in ["commit_sha256", "dispatch_id"] {
            let mut wrong = ready_json.clone();
            wrong["state"]["ready"][field] = serde_json::json!(hex(&[99; 32]));
            assert!(
                OpReply::from_record(record, consumed, serde_json::from_value(wrong).unwrap())
                    .is_err()
            );
        }
        let mut no_exec = ready_json;
        no_exec["state"]["ready"]["capabilities"]["exec2"] = serde_json::json!(false);
        assert!(
            OpReply::from_record(record, consumed, serde_json::from_value(no_exec).unwrap())
                .is_err()
        );
        ready
    }

    #[test]
    fn private_operation_status_is_exact_admitted_phase_without_purge() {
        let mut record = OpDispatchRecord::parse(RECORD).unwrap();
        let time = OpConsumed::parse(CONSUMED, &record)
            .unwrap()
            .consumed_boottime_ms;
        record.intent.command = Operation::Status;
        record.intent.command_sha256 = hash(&encode(&record.intent.command).unwrap());
        record.intent_sha256 = record.intent.sha256().unwrap();
        let consumed = OpConsumed::from_record(&record, time).unwrap();
        let ready = assert_ready_phase(&record, &consumed);
        let terminal = [98; 32];
        let stopped_json = serde_json::json!({
            "kind":"observed","state":{"kind":"stopped","stopped":{
                "commit_sha256":hex(&record.intent.current_commit_sha256),
                "terminal_v3_sha256":hex(&terminal),"flush_receipt_sha256":hex(&[97;32]),
                "wait_kind":"exited","wait_code":0
            }}
        });
        let stopped: Outcome = serde_json::from_value(stopped_json.clone()).unwrap();
        assert!(OpReply::from_record(&record, &consumed, stopped.clone()).is_err());
        record.intent.phase = RuntimePhase::Stopped;
        record.intent.terminal_v3_sha256 = Some(terminal);
        record.intent_sha256 = record.intent.sha256().unwrap();
        let consumed = OpConsumed::from_record(&record, time).unwrap();
        assert!(OpReply::from_record(&record, &consumed, stopped).is_ok());
        assert!(OpReply::from_record(&record, &consumed, ready).is_err());
        for field in ["commit_sha256", "terminal_v3_sha256"] {
            let mut wrong = stopped_json.clone();
            wrong["state"]["stopped"][field] = serde_json::json!(hex(&[96; 32]));
            assert!(
                OpReply::from_record(&record, &consumed, serde_json::from_value(wrong).unwrap())
                    .is_err()
            );
        }
        let purged: Outcome = serde_json::from_value(serde_json::json!({
            "kind":"observed","state":{"kind":"purged","terminal_v3_sha256":hex(&terminal),
                "retirement_sha256":hex(&[95;32])}
        }))
        .unwrap();
        assert!(OpReply::from_record(&record, &consumed, purged).is_err());
    }
}
