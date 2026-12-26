//! Exact A2 dispatch record shape. Parsing and prefix checks are not a permit.

use super::anchor;
use super::spec::{CanonicalWorkerSpec, CreateTarget};
use crate::Sha256State;
use serde::{Deserialize, Serialize};
use std::io;

type Digest = [u8; 32];
const SCHEMA: &str = "veltile.dev/private-worker-dispatch/v1";
const TOOL_PATHS: [&str; 3] = [
    "/usr/libexec/veltile/firecracker",
    "/usr/libexec/veltile/jailer",
    "/usr/libexec/veltile/mkfs.ext4",
];

fn refused() -> io::Error {
    io::Error::other("HOLD: exact worker dispatch record differs")
}

fn hash(bytes: &[u8]) -> Digest {
    let mut state = Sha256State::new();
    state.update(bytes);
    state.finish_bytes()
}

fn canonical<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let value = serde_json::to_value(value).map_err(io::Error::other)?;
    serde_json::to_vec(&value).map_err(io::Error::other)
}
fn hex(bytes: Digest) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSeal {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
    pub(super) birth_seconds: i64,
    pub(super) birth_nanos: u32,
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProcessSeal {
    pid: u32,
    birth: u64,
    pidfd_device: u64,
    pidfd_inode: u64,
}
impl ProcessSeal {
    const fn valid(self) -> bool {
        self.pid >= 2 && self.birth > 0 && self.pidfd_device > 0 && self.pidfd_inode > 0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Provider {
    LinuxFirecracker,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    installation: [u8; 16],
    uid: u32,
    coordinator_sha256: Digest,
    engine_sha256: Digest,
    provider: Provider,
    canonical_state_path_sha256: Digest,
    state_device: u64,
    state_inode: u64,
    state_mount_id: u64,
    state_birth_identity: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    uid: u32,
    owner: String,
    machine: String,
    generation: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    vcpu: u32,
    memory_mib: u64,
    disk_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    key: Key,
    scope: Scope,
    disk_id: String,
    manifest_sha256: Digest,
    image_sha256: Digest,
    compute: Budget,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    binding: Binding,
    attempt: String,
    spec_sha256: Digest,
    boot_id: String,
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    ReserveAndDispatch(Target),
}
#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: u32,
    prior: Digest,
    event: Event,
}
#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    frame: Frame,
    checksum: Digest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    schema: String,
    stage: String,
    pub(super) installation: [u8; 16],
    pub(super) boot_id: String,
    broker_incarnation: Digest,
    session_nonce: Digest,
    dispatch_id: Digest,
    event_sha256: Digest,
    journal_index: u32,
    ledger_tip_sha256: Digest,
    journal_sha256: Digest,
    anchor_sha256: Digest,
    v3_target_sha256: Digest,
    declaration_sha256: Digest,
    engine_spawn_sha256: Digest,
    worker_target: CreateTarget,
    worker_target_sha256: Digest,
    worker_sha256: Digest,
    tool_paths: [String; 3],
    tool_sha256: [Digest; 3],
    tool_seals: [FileSeal; 3],
    broker_sha256: Digest,
    enrollment_sha256: Digest,
    pub(super) kernel_sha256: Digest,
    pub(super) rootfs_sha256: Digest,
    root_scope_key: String,
    runtime_id: String,
    pub(super) runtime_parent_seal: FileSeal,
    pub(super) seals: [FileSeal; 7],
    pub(super) engine_seal: FileSeal,
    pub(super) dispatch_dir_seal: FileSeal,
    broker: ProcessSeal,
    worker: ProcessSeal,
    challenge: Digest,
    pub(super) deadline_ms: u64,
    target: Target,
}
impl Record {
    pub(super) fn parse(bytes: &[u8], now_ms: u64) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            return Err(refused());
        }
        let record: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if canonical(&record)? != bytes {
            return Err(refused());
        }
        record.validate(now_ms)?;
        Ok(record)
    }

    fn validate(&self, now_ms: u64) -> io::Result<()> {
        self.validate_envelope(now_ms)?;
        self.validate_seals()?;
        self.validate_target()
    }

    fn validate_envelope(&self, now_ms: u64) -> io::Result<()> {
        let target = &self.target;
        let binding = &target.binding;
        let scope = &binding.scope;
        if self.schema != SCHEMA
            || self.stage != "dispatch_reserved"
            || self.installation == [0; 16]
            || self.installation != scope.installation
            || self.boot_id != target.boot_id
            || self.deadline_ms <= now_ms
            || self.deadline_ms - now_ms > 20_000
            || binding.key.uid == 0
            || binding.key.uid != scope.uid
            || self.worker_sha256 != scope.engine_sha256
            || self.journal_index == 0
            || self.tool_paths.iter().map(String::as_str).ne(TOOL_PATHS)
            || !self.broker.valid()
            || !self.worker.valid()
            || self.broker.pid == self.worker.pid
            || [
                self.broker_incarnation,
                self.session_nonce,
                self.dispatch_id,
                self.event_sha256,
                self.ledger_tip_sha256,
                self.journal_sha256,
                self.anchor_sha256,
                self.v3_target_sha256,
                self.declaration_sha256,
                self.engine_spawn_sha256,
                self.worker_target_sha256,
                self.worker_sha256,
                self.broker_sha256,
                self.enrollment_sha256,
                self.kernel_sha256,
                self.rootfs_sha256,
                binding.manifest_sha256,
                binding.image_sha256,
                self.challenge,
            ]
            .contains(&[0; 32])
            || self.tool_sha256.contains(&[0; 32])
            || self.tool_seals.iter().any(|s| !s.valid())
            || self.seals.iter().any(|s| !s.valid())
            || !self.runtime_parent_seal.valid()
            || !self.engine_seal.valid()
            || !self.dispatch_dir_seal.valid()
        {
            return Err(refused());
        }
        Ok(())
    }

    fn validate_seals(&self) -> io::Result<()> {
        let mut seals = self.seals.to_vec();
        seals.extend(self.tool_seals);
        seals.extend([
            self.runtime_parent_seal,
            self.engine_seal,
            self.dispatch_dir_seal,
        ]);
        if seals.iter().enumerate().any(|(i, seal)| {
            seals[..i]
                .iter()
                .any(|prior| (prior.device, prior.inode) == (seal.device, seal.inode))
        }) {
            return Err(refused());
        }
        Ok(())
    }

    fn validate_target(&self) -> io::Result<()> {
        let target = &self.target;
        let scope = &target.binding.scope;
        let projected = self.projected_target();
        let spec = self.worker_spec()?;
        if self.engine_spawn_sha256 != target.spec_sha256
            || self.worker_target != projected
            || hash(&canonical(&projected)?) != self.worker_target_sha256
            || hash(&serde_json::to_vec(target).map_err(io::Error::other)?) != self.v3_target_sha256
            || hash(
                &serde_json::to_vec(&Event::ReserveAndDispatch(target.clone()))
                    .map_err(io::Error::other)?,
            ) != self.event_sha256
            || scope.state_device != self.engine_seal.device
            || scope.state_inode != self.engine_seal.inode
            || scope.state_mount_id != self.engine_seal.mount
            || scope.state_birth_identity != hash(&canonical(&self.engine_seal)?)
            || scope.canonical_state_path_sha256
                != hash(spec.engine().as_os_str().as_encoded_bytes())
        {
            return Err(refused());
        }
        spec.check_layout().map_err(io::Error::other)
    }

    pub(super) fn matches_tool_enrollment(
        &self,
        pins: [&str; 3],
        seals: &[crate::firecracker::EnrolledToolSeal; 3],
    ) -> bool {
        self.tool_sha256
            .map(hex)
            .iter()
            .map(String::as_str)
            .eq(pins)
            && self.tool_seals.iter().zip(seals).all(|(record, enrolled)| {
                (
                    record.device,
                    record.inode,
                    record.mount,
                    record.birth_seconds,
                    record.birth_nanos,
                ) == (
                    enrolled.device,
                    enrolled.inode,
                    enrolled.mount,
                    enrolled.birth_seconds,
                    enrolled.birth_nanos,
                )
            })
    }

    pub(super) const fn manifest_sha256(&self) -> Digest {
        self.target.binding.manifest_sha256
    }
    pub(super) const fn ready_identity(&self) -> (Digest, Digest, Digest) {
        (self.dispatch_id, self.event_sha256, self.challenge)
    }

    fn projected_target(&self) -> CreateTarget {
        let key = &self.target.binding.key;
        let binding = &self.target.binding;
        CreateTarget {
            root_scope_key: self.root_scope_key.clone(),
            runtime_id: self.runtime_id.clone(),
            name: key.machine.clone(),
            generation: key.generation.clone(),
            attempt: self.target.attempt.clone(),
            disk: binding.disk_id.clone(),
            owner: key.owner.clone(),
            image_sha256: hex(binding.image_sha256),
            cpu: binding.compute.vcpu,
            memory_mib: binding.compute.memory_mib,
            disk_bytes: binding.compute.disk_bytes,
            engine_spawn_sha256: hex(self.target.spec_sha256),
        }
    }

    pub(super) fn worker_spec(&self) -> io::Result<CanonicalWorkerSpec> {
        CanonicalWorkerSpec::derive(&self.projected_target()).map_err(io::Error::other)
    }

    pub(super) fn verify_anchored_last_event(
        &self,
        journal: &[u8],
        tip: &anchor::Tip,
    ) -> io::Result<()> {
        if tip.index != self.journal_index {
            return Err(refused());
        }
        if tip.journal_sha256 != self.journal_sha256
            || tip.frame_sha256 != self.ledger_tip_sha256
            || tip.anchor_sha256 != self.anchor_sha256
        {
            return Err(refused());
        }
        let body = journal.strip_suffix(b"\n").ok_or_else(refused)?;
        let mut lines = body.rsplit(|byte| *byte == b'\n');
        let last = lines.next().ok_or_else(refused)?;
        let prior = lines.next().ok_or_else(refused)?;
        let checked: Checked = serde_json::from_slice(last).map_err(io::Error::other)?;
        if serde_json::to_vec(&checked).map_err(io::Error::other)? != last
            || checked.frame.prior != hash(prior)
            || checked.frame.index != self.journal_index
            || checked.frame.event != Event::ReserveAndDispatch(self.target.clone())
        {
            return Err(refused());
        }
        let mut checksum = Sha256State::new();
        checksum.update(b"veltile-host-generation-frame-v3\0");
        checksum.update(&serde_json::to_vec(&checked.frame).map_err(io::Error::other)?);
        if checksum.finish_bytes() != checked.checksum {
            return Err(refused());
        }
        Ok(())
    }
}

/// Positive dispatch envelope is distinct from the old HOLD observation.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    schema: String,
    stage: String,
    dispatch_id: Digest,
    event_sha256: Digest,
    record_sha256: Digest,
    worker_target_sha256: Digest,
    session_nonce: Digest,
    challenge: Digest,
    deadline_ms: u64,
}

impl Envelope {
    pub(super) fn parse(bytes: &[u8], now_ms: u64) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(refused());
        }
        let envelope: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if canonical(&envelope)? != bytes
            || envelope.schema != "veltile.dev/private-worker-dispatch-envelope/v1"
            || envelope.stage != "dispatch_reserved"
            || envelope.deadline_ms <= now_ms
            || envelope.deadline_ms - now_ms > 20_000
            || [
                envelope.dispatch_id,
                envelope.event_sha256,
                envelope.record_sha256,
                envelope.worker_target_sha256,
                envelope.session_nonce,
                envelope.challenge,
            ]
            .contains(&[0; 32])
        {
            return Err(refused());
        }
        Ok(envelope)
    }

    /// Compare to the independently opened sealed record, never reconstruct
    /// an expected digest from the wire or treat this comparison as authority.
    pub(super) fn verify_record(&self, raw: &[u8], record: &Record, now_ms: u64) -> io::Result<()> {
        if now_ms >= self.deadline_ms
            || self.deadline_ms != record.deadline_ms
            || self.dispatch_id != record.dispatch_id
            || self.event_sha256 != record.event_sha256
            || self.record_sha256 != hash(raw)
            || self.worker_target_sha256 != record.worker_target_sha256
            || self.session_nonce != record.session_nonce
            || self.challenge != record.challenge
        {
            return Err(refused());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Binding, Budget, Checked, Event, FileSeal, Frame, Key, ProcessSeal, Provider, Record,
        SCHEMA, Scope, TOOL_PATHS, Target, canonical, hash,
    };
    use crate::Sha256State;

    fn seal(inode: u64) -> FileSeal {
        FileSeal {
            device: 1,
            inode,
            mount: 3,
            birth_seconds: 10,
            birth_nanos: 0,
        }
    }
    fn fixture_target() -> Target {
        let scope_key = "2".repeat(64);
        let runtime_id = "7".repeat(20);
        let state = format!("/var/lib/veltile/r/{runtime_id}");
        let bundle = format!("/var/lib/veltile/scopes/{scope_key}");
        let owner = format!("p{}", "6".repeat(64));
        let attempt = "3".repeat(32);
        let generation = "4".repeat(32);
        let spec = serde_json::to_vec(&serde_json::json!({
            "attempt_id":attempt,"cpu":2,"disk_id":attempt,"generation":generation,
            "image":bundle,"image_digest":format!("sha256:{}","05".repeat(32)),
            "intent":"create","memory_mb":512,"name":"alpha",
            "overlay":format!("{state}/alpha/overlay.img"),"owner_run_id":owner,
            "vsock_port_id":1024,"vsock_socket":format!("{state}/alpha/rpc.sock")
        }))
        .unwrap();
        let engine = seal(30);
        Target {
            binding: Binding {
                key: Key {
                    uid: 1001,
                    owner,
                    machine: "alpha".into(),
                    generation,
                },
                scope: Scope {
                    installation: [1; 16],
                    uid: 1001,
                    coordinator_sha256: [2; 32],
                    engine_sha256: [3; 32],
                    provider: Provider::LinuxFirecracker,
                    canonical_state_path_sha256: hash(state.as_bytes()),
                    state_device: engine.device,
                    state_inode: engine.inode,
                    state_mount_id: engine.mount,
                    state_birth_identity: hash(&canonical(&engine).unwrap()),
                },
                disk_id: attempt.clone(),
                manifest_sha256: [4; 32],
                image_sha256: [5; 32],
                compute: Budget {
                    vcpu: 2,
                    memory_mib: 512,
                    disk_bytes: 2 * 1024 * 1024 * 1024,
                },
            },
            attempt,
            spec_sha256: hash(&spec),
            boot_id: "12345678-1234-1234-1234-123456789abc".into(),
        }
    }

    fn fixture_history(target: &Target) -> (Vec<u8>, Vec<u8>, [u8; 32], [u8; 32]) {
        let event = Event::ReserveAndDispatch(target.clone());
        let event_sha256 = hash(&serde_json::to_vec(&event).unwrap());
        // Pure fixture tests last-event/frame-chain reconstruction only; it
        // is intentionally not a real v3 genesis or semantic replay.
        let header = b"fixture-genesis";
        let frame = Frame {
            index: 1,
            prior: hash(header),
            event,
        };
        let mut checksum = Sha256State::new();
        checksum.update(b"veltile-host-generation-frame-v3\0");
        checksum.update(&serde_json::to_vec(&frame).unwrap());
        let row = serde_json::to_vec(&Checked {
            frame,
            checksum: checksum.finish_bytes(),
        })
        .unwrap();
        let journal = [header.as_slice(), b"\n", &row, b"\n"].concat();
        let mut anchor = [b"VHTIP003".as_slice(), &[1; 16]].concat();
        let mut prior = hash(&anchor);
        let mut len = 0;
        for (index, line) in [header.as_slice(), row.as_slice()].into_iter().enumerate() {
            len += line.len() + 1;
            let item = [
                (index as u32).to_be_bytes().as_slice(),
                &(len as u64).to_be_bytes(),
                &hash(line),
                &hash(&journal[..len]),
                &prior,
            ]
            .concat();
            prior = hash(&item);
            anchor.extend(item);
        }
        (journal, anchor, event_sha256, hash(&row))
    }

    fn fixture_projection(target: &Target) -> super::CreateTarget {
        super::CreateTarget {
            root_scope_key: "2".repeat(64),
            runtime_id: "7".repeat(20),
            name: target.binding.key.machine.clone(),
            generation: target.binding.key.generation.clone(),
            attempt: target.attempt.clone(),
            disk: target.binding.disk_id.clone(),
            owner: target.binding.key.owner.clone(),
            image_sha256: super::hex(target.binding.image_sha256),
            cpu: target.binding.compute.vcpu,
            memory_mib: target.binding.compute.memory_mib,
            disk_bytes: target.binding.compute.disk_bytes,
            engine_spawn_sha256: super::hex(target.spec_sha256),
        }
    }

    pub(super) fn fixture() -> (Record, Vec<u8>, Vec<u8>) {
        let target = fixture_target();
        let (journal, anchor, event_sha256, tip) = fixture_history(&target);
        let mut record = Record {
            schema: SCHEMA.into(),
            stage: "dispatch_reserved".into(),
            installation: [1; 16],
            boot_id: target.boot_id.clone(),
            broker_incarnation: [7; 32],
            session_nonce: [8; 32],
            dispatch_id: [9; 32],
            event_sha256,
            journal_index: 1,
            ledger_tip_sha256: tip,
            journal_sha256: hash(&journal),
            anchor_sha256: hash(&anchor),
            v3_target_sha256: hash(&serde_json::to_vec(&target).unwrap()),
            declaration_sha256: [10; 32],
            engine_spawn_sha256: target.spec_sha256,
            worker_target: fixture_projection(&target),
            worker_target_sha256: [0; 32],
            worker_sha256: [3; 32],
            tool_paths: TOOL_PATHS.map(str::to_string),
            tool_sha256: [[11; 32], [12; 32], [13; 32]],
            tool_seals: [seal(11), seal(12), seal(13)],
            broker_sha256: [14; 32],
            enrollment_sha256: [15; 32],
            kernel_sha256: [16; 32],
            rootfs_sha256: [17; 32],
            root_scope_key: "2".repeat(64),
            runtime_id: "7".repeat(20),
            runtime_parent_seal: seal(29),
            seals: std::array::from_fn(|i| seal(i as u64 + 2)),
            engine_seal: seal(30),
            dispatch_dir_seal: seal(31),
            broker: ProcessSeal {
                pid: 100,
                birth: 1,
                pidfd_device: 1,
                pidfd_inode: 40,
            },
            worker: ProcessSeal {
                pid: 101,
                birth: 2,
                pidfd_device: 1,
                pidfd_inode: 41,
            },
            challenge: [18; 32],
            deadline_ms: 1000,
            target,
        };
        record.worker_target_sha256 = hash(&canonical(&record.worker_target).unwrap());
        (record, journal, anchor)
    }

    #[test]
    fn a2_record_exact_create_spec_and_independently_anchored_event_match() {
        let (record, journal, anchor) = fixture();
        let raw = canonical(&record).unwrap();
        let decoded = Record::parse(&raw, 1).unwrap();
        let tip = super::anchor::verify(&journal, &anchor, record.installation).unwrap();
        decoded.verify_anchored_last_event(&journal, &tip).unwrap();
        assert_eq!(
            decoded.worker_spec().unwrap().binding().spec_sha256,
            super::hex(record.target.spec_sha256)
        );
        assert_ne!(decoded.declaration_sha256, record.target.spec_sha256);
    }

    #[test]
    fn a2_record_refuses_substitutions_aliases_trailing_or_unanchored_event() {
        for mutate in [
            "event",
            "runtime",
            "tool",
            "alias",
            "target",
            "deadline",
            "projection",
            "engine",
        ] {
            let (mut record, _, _) = fixture();
            match mutate {
                "event" => record.event_sha256[0] ^= 1,
                "runtime" => record.runtime_id = "8".repeat(20),
                "tool" => record.tool_paths[0] = "/tmp/firecracker".into(),
                "alias" => record.seals[2] = record.seals[1],
                "target" => record.target.binding.key.machine = "other".into(),
                "projection" => record.worker_target.name = "other".into(),
                "engine" => record.engine_spawn_sha256[0] ^= 1,
                _ => record.deadline_ms = 1,
            }
            assert!(
                Record::parse(&canonical(&record).unwrap(), 1).is_err(),
                "{mutate}"
            );
        }
        let (record, mut journal, anchor) = fixture();
        let mut raw = canonical(&record).unwrap();
        raw.push(b'\n');
        assert!(Record::parse(&raw, 1).is_err());
        let tip = super::anchor::verify(&journal, &anchor, record.installation).unwrap();
        journal.pop();
        assert!(record.verify_anchored_last_event(&journal, &tip).is_err());
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::{Envelope, Record, canonical, hash};

    #[test]
    fn dispatch_envelope_binds_independent_record_not_legacy_observation() {
        let (record, _, _) = super::tests::fixture();
        let raw = canonical(&record).unwrap();
        let mut envelope = Envelope {
            schema: "veltile.dev/private-worker-dispatch-envelope/v1".into(),
            stage: "dispatch_reserved".into(),
            dispatch_id: record.dispatch_id,
            event_sha256: record.event_sha256,
            record_sha256: hash(&raw),
            worker_target_sha256: record.worker_target_sha256,
            session_nonce: record.session_nonce,
            challenge: record.challenge,
            deadline_ms: record.deadline_ms,
        };
        let decoded = Envelope::parse(&canonical(&envelope).unwrap(), 1).unwrap();
        let independent = Record::parse(&raw, 1).unwrap();
        decoded.verify_record(&raw, &independent, 1).unwrap();
        envelope.session_nonce[0] ^= 1;
        assert!(envelope.verify_record(&raw, &independent, 1).is_err());
        envelope.session_nonce = record.session_nonce;
        envelope.schema = "veltile.dev/private-worker-observation/v1".into();
        assert!(Envelope::parse(&canonical(&envelope).unwrap(), 1).is_err());
        let mut replaced = raw.clone();
        replaced.push(b'\n');
        assert!(decoded.verify_record(&replaced, &independent, 1).is_err());
    }
}

#[cfg(test)]
mod shared_golden {
    use super::{Envelope, Event, Record, canonical, hash};

    #[test]
    fn broker_worker_shared_golden_record_projection_spawn_event_and_envelope() {
        let raw = include_bytes!("golden/dispatch-record.json");
        let expected_target = include_bytes!("golden/v3-target.json");
        let expected_projection = include_bytes!("golden/worker-target.json");
        let expected_spawn = include_bytes!("golden/engine-spawn.json");
        let expected_event = include_bytes!("golden/v3-event.json");
        let record = Record::parse(raw, 1).unwrap();
        assert_eq!(
            serde_json::to_vec(&record.target).unwrap().as_slice(),
            expected_target.as_slice()
        );
        assert_eq!(
            canonical(&record.worker_target).unwrap().as_slice(),
            expected_projection.as_slice()
        );
        assert_eq!(
            record.worker_spec().unwrap().input(),
            expected_spawn.as_slice()
        );
        assert_eq!(
            serde_json::to_vec(&Event::ReserveAndDispatch(record.target.clone()))
                .unwrap()
                .as_slice(),
            expected_event.as_slice()
        );
        assert_eq!(
            record.manifest_sha256(),
            hash(include_bytes!("golden/manifest.yaml"))
        );
        assert_ne!(record.declaration_sha256, record.engine_spawn_sha256);
        let journal = include_bytes!("golden/journal");
        let anchor = include_bytes!("golden/ledger-tip");
        let tip = super::anchor::verify(journal, anchor, record.installation).unwrap();
        record.verify_anchored_last_event(journal, &tip).unwrap();
        let envelope = Envelope::parse(include_bytes!("golden/dispatch-envelope.json"), 1).unwrap();
        envelope.verify_record(raw, &record, 1).unwrap();
    }
}
