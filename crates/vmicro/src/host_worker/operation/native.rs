//! Native root operation custody. A historical Create record is entitlement
//! only after its exact consumed/Ready and current anchored ledger match.
use super::{effects::EffectContext, op_wire, public_wire};
use crate::ResolvedPaths;
use crate::firecracker::{HeldProviderCgroup, ProviderLifetime, WorkerParentProof};
use crate::firecracker_launch_journal::boot_id;
use crate::host_worker::{
    authority::{
        Entrance, NamedHold, admin::Admin, boottime_ms, publish_pending, require_ext_store,
        transport,
    },
    semantic, wire,
};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

const MAX_RECORD: u64 = 64 * 1024;
const MAX_JOURNAL: u64 = 16 * 1024 * 1024;
const MAX_ANCHOR: u64 = 24 + 108 * 65_537;
const MAX_MANIFEST: u64 = public_wire::MAX_MANIFEST as u64;

fn hold() -> io::Error {
    io::Error::other("HOLD: transient worker held authority differs")
}

const fn seal(value: wire::FileSeal) -> op_wire::FileSeal {
    op_wire::FileSeal {
        device: value.device,
        inode: value.inode,
        mount: value.mount,
        birth_seconds: value.birth_seconds,
        birth_nanos: value.birth_nanos,
    }
}
const fn process(value: ProviderLifetime) -> op_wire::ProcessSeal {
    op_wire::ProcessSeal {
        pid: value.pid,
        birth: value.birth,
        pidfd_device: value.pidfs_device,
        pidfd_inode: value.pidfs_inode,
    }
}

struct Peer {
    stream: UnixStream,
    parent: WorkerParentProof,
    worker: ProviderLifetime,
    worker_pidfd: OwnedFd,
    handshake: wire::Handshake,
    admin: Admin,
}
struct ReceivedOperation {
    peer: Peer,
    writer: File,
    envelope: Vec<u8>,
    files: [OwnedFd; 7],
}
impl Peer {
    fn receive(entrance: Entrance) -> io::Result<ReceivedOperation> {
        entrance.verify()?;
        let (stream, parent, writer) = entrance.into_parts()?;
        let admin = Admin::open()?;
        let start = boottime_ms()?;
        let challenge = transport::challenge(&stream, start.checked_add(20_000).ok_or_else(hold)?)?;
        let handshake = wire::Handshake::parse_challenge(&challenge, boottime_ms()?)?;
        let (worker, worker_pidfd) = WorkerParentProof::self_lifetime()?;
        let broker = parent.original_lifetime();
        handshake.require_root(&admin, &boot_id()?, broker, worker)?;
        admin.verify_executables(broker.pid, handshake.deadline_ms)?;
        parent.verify(&stream)?;
        WorkerParentProof::verify_self_lifetime(&worker_pidfd, worker)?;
        transport::hello(&stream, &handshake.hello()?, handshake.deadline_ms)?;
        let (envelope, files) = transport::envelope(&stream, handshake.deadline_ms)?;
        Ok(ReceivedOperation {
            peer: Self {
                stream,
                parent,
                worker,
                worker_pidfd,
                handshake,
                admin,
            },
            writer,
            envelope,
            files,
        })
    }

    fn verify_exec(&self, record: &op_wire::OpDispatchRecord, admission: bool) -> io::Result<()> {
        self.verify(record, admission)?;
        let deadline = if admission {
            record.intent.deadline_ms
        } else {
            record.intent.operation_deadline_ms
        };
        self.admin
            .verify_executables(self.parent.original_lifetime().pid, deadline)?;
        self.verify(record, admission)
    }

    fn verify(&self, record: &op_wire::OpDispatchRecord, admission: bool) -> io::Result<()> {
        self.parent.verify(&self.stream)?;
        WorkerParentProof::verify_self_lifetime(&self.worker_pidfd, self.worker)?;
        self.admin.verify_documents()?;
        let h = &self.handshake;
        let i = &record.intent;
        let now = boottime_ms()?;
        if admission {
            i.require_admission_time(now).map_err(io::Error::other)?;
        }
        if boot_id()? != i.boot_id
            || now >= i.operation_deadline_ms
            || h.dispatch_id != i.op_id
            || h.installation != i.installation
            || h.boot_id != i.boot_id
            || h.broker_incarnation != i.broker_incarnation
            || h.session_nonce != i.session_nonce
            || h.challenge != record.challenge
            || h.deadline_ms != i.deadline_ms
            || h.broker_sha256 != record.broker_sha256
            || h.worker_sha256 != record.worker_sha256
            || h.enrollment_sha256 != i.enrollment_sha256
            || record.broker != process(self.parent.original_lifetime())
            || record.worker != process(self.worker)
            || record.root_scope_key != self.admin.catalog.scope_key
            || record.runtime_id != self.admin.catalog.runtime_id
            || i.command.descriptor_count() != 0
            || i.catalog_sha256 != self.admin.catalog_sha256
            || i.admin_exec_allowed != self.admin.catalog.exec_allowed
        {
            return Err(hold());
        }
        Ok(())
    }
}

struct Holds {
    scope: NamedHold,
    manifest: NamedHold,
    kernel: NamedHold,
    rootfs: NamedHold,
    store: NamedHold,
    journal: NamedHold,
    anchor: NamedHold,
    runtime_parent: NamedHold,
    engine: NamedHold,
    dispatch_dir: NamedHold,
    intent: NamedHold,
    dispatch: NamedHold,
    original: NamedHold,
    original_consumed: NamedHold,
    original_ready: NamedHold,
    pending_outputs: Option<NamedHold>,
}
fn fixed_record(dir: &NamedHold, id: &str, suffix: &str) -> io::Result<NamedHold> {
    NamedHold::open_fixed(&dir.path().join(format!("{id}{suffix}")), 0o400, false)
}
fn bind_received(scope: &Path, store: &Path, files: [OwnedFd; 7]) -> io::Result<[NamedHold; 7]> {
    let [
        scope_fd,
        manifest_fd,
        kernel_fd,
        rootfs_fd,
        store_fd,
        journal_fd,
        anchor_fd,
    ] = files.map(File::from);
    Ok([
        NamedHold::from_received(scope, scope_fd, 0o700, true)?,
        NamedHold::from_received(&scope.join("manifest"), manifest_fd, 0o600, false)?,
        NamedHold::from_received(&scope.join("vmlinux"), kernel_fd, 0o600, false)?,
        NamedHold::from_received(&scope.join("rootfs.ext4"), rootfs_fd, 0o600, false)?,
        NamedHold::from_received(store, store_fd, 0o700, true)?,
        NamedHold::from_received(&store.join("journal"), journal_fd, 0o600, false)?,
        NamedHold::from_received(&store.join("ledger-tip"), anchor_fd, 0o600, false)?,
    ])
}

impl Holds {
    fn bind(peer: &Peer, files: [OwnedFd; 7]) -> io::Result<(Self, op_wire::OpDispatchRecord)> {
        let scope = Path::new("/var/lib/veltile/scopes").join(&peer.admin.catalog.scope_key);
        let store = Path::new("/var/lib/veltile/host-v3");
        let runtime_parent = NamedHold::open_fixed(Path::new("/var/lib/veltile/r"), 0o700, true)?;
        let engine = NamedHold::open_fixed(
            &runtime_parent.path().join(&peer.admin.catalog.runtime_id),
            0o700,
            true,
        )?;
        let dispatch_dir = NamedHold::open_fixed(&scope.join("dispatch"), 0o700, true)?;
        let id = wire::hex(peer.handshake.dispatch_id);
        let intent = fixed_record(&dispatch_dir, &id, ".op-intent.json")?;
        let dispatch = fixed_record(&dispatch_dir, &id, ".op-dispatch.json")?;
        let record = op_wire::OpDispatchRecord::parse(&dispatch.read(MAX_RECORD)?)
            .map_err(io::Error::other)?;
        let original_id = wire::hex(record.intent.original_create_dispatch_id);
        let original = fixed_record(&dispatch_dir, &original_id, ".json")?;
        let original_consumed = fixed_record(&dispatch_dir, &original_id, ".consumed.json")?;
        let original_ready = fixed_record(&dispatch_dir, &original_id, ".ready.json")?;
        let pending_outputs = if matches!(
            record.intent.command,
            public_wire::Operation::Logs {
                log_kind: public_wire::LogKind::Provider,
                ..
            } | public_wire::Operation::Purge { .. }
        ) {
            Some(fixed_record(
                &dispatch_dir,
                &original_id,
                ".provider-pending.json",
            )?)
        } else {
            None
        };
        let [scope, manifest, kernel, rootfs, store, journal, anchor] =
            bind_received(&scope, store, files)?;
        Ok((
            Self {
                scope,
                manifest,
                kernel,
                rootfs,
                store,
                journal,
                anchor,
                runtime_parent,
                engine,
                dispatch_dir,
                intent,
                dispatch,
                original,
                original_consumed,
                original_ready,
                pending_outputs,
            },
            record,
        ))
    }

    const fn received(&self) -> [&NamedHold; 7] {
        [
            &self.scope,
            &self.manifest,
            &self.kernel,
            &self.rootfs,
            &self.store,
            &self.journal,
            &self.anchor,
        ]
    }
    fn verify(&self, record: &op_wire::OpDispatchRecord) -> io::Result<()> {
        let store = self.store.wire_seal();
        for held in self.received().into_iter().chain([
            &self.runtime_parent,
            &self.engine,
            &self.dispatch_dir,
            &self.intent,
            &self.dispatch,
            &self.original,
            &self.original_consumed,
            &self.original_ready,
        ]) {
            held.verify()?;
            require_ext_store(held)?;
            let actual = held.wire_seal();
            if actual.device != store.device || actual.mount != store.mount {
                return Err(hold());
            }
        }
        if let Some(pending) = &self.pending_outputs {
            pending.verify()?;
            require_ext_store(pending)?;
            let stamp = pending.wire_seal();
            if stamp.device != store.device || stamp.mount != store.mount {
                return Err(hold());
            }
        }
        if self.received().map(|held| seal(held.wire_seal())) != record.seals
            || seal(self.engine.wire_seal()) != record.engine_seal
            || seal(self.runtime_parent.wire_seal()) != record.runtime_parent_seal
            || seal(self.dispatch_dir.wire_seal()) != record.dispatch_dir_seal
            || self.dispatch.read(MAX_RECORD)?
                != op_wire::encode(record).map_err(io::Error::other)?
            || op_wire::OpIntent::parse(&self.intent.read(MAX_RECORD)?).map_err(io::Error::other)?
                != record.intent
        {
            return Err(hold());
        }
        Ok(())
    }

    fn publish(&self, id: &str, suffix: &str, raw: &[u8]) -> io::Result<NamedHold> {
        self.dispatch_dir.verify()?;
        let leaf = CString::new(format!("{id}{suffix}")).map_err(io::Error::other)?;
        let held = publish_pending(&self.dispatch_dir, &leaf, raw)?;
        self.dispatch_dir.verify()?;
        if held.read(MAX_RECORD)? != raw {
            return Err(hold());
        }
        Ok(held)
    }
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ReadyBody {
    name: String,
    generation: String,
    owner: String,
    attempt: String,
    spec_sha256: String,
    commit_sha256: String,
    provider: ProviderLifetime,
}
#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct OriginalReady {
    schema: String,
    dispatch_id: op_wire::Digest,
    event_sha256: op_wire::Digest,
    challenge: op_wire::Digest,
    consumed_sha256: op_wire::Digest,
    exec_allowed: bool,
    ready: ReadyBody,
}
impl OriginalReady {
    fn parse(raw: &[u8]) -> io::Result<Self> {
        let body = raw.strip_suffix(b"\n").ok_or_else(hold)?;
        if body.len() > 4095 {
            return Err(hold());
        }
        let ready: Self = serde_json::from_slice(body).map_err(io::Error::other)?;
        if public_wire::canonical(&ready).map_err(io::Error::other)? != body
            || ready.schema != "veltile.dev/private-worker-ready/v1"
        {
            return Err(hold());
        }
        Ok(ready)
    }
    fn require(
        &self,
        record: &op_wire::OpDispatchRecord,
        original: &wire::Record,
        snapshot: &semantic::OperationSnapshot,
    ) -> io::Result<()> {
        let (dispatch, event, challenge) = original.ready_identity();
        let target = &record.intent.target_key;
        let body = &self.ready;
        if self.dispatch_id != dispatch
            || self.event_sha256 != event
            || self.challenge != challenge
            || self.consumed_sha256 != record.intent.original_create_consumed_sha256
            || self.exec_allowed != record.intent.admin_exec_allowed
            || body.name != target.machine
            || body.generation != target.generation
            || body.owner != target.owner
            || body.attempt != target.attempt
            || body.spec_sha256 != wire::hex(snapshot.target.spec_sha256)
            || body.commit_sha256 != wire::hex(snapshot.commit_sha256)
            || body.provider != snapshot.provider
        {
            return Err(hold());
        }
        Ok(())
    }
}

pub(super) struct NativeOperation {
    peer: Peer,
    holds: Holds,
    record: op_wire::OpDispatchRecord,
    original: wire::Record,
    ready: OriginalReady,
    cgroup: HeldProviderCgroup,
    writer: File,
    paths: ResolvedPaths,
}
pub(super) struct ConsumedOperation {
    native: NativeOperation,
    consumed: NamedHold,
    raw: Vec<u8>,
}

fn original_record(
    peer: &Peer,
    holds: &Holds,
    record: &op_wire::OpDispatchRecord,
) -> io::Result<wire::Record> {
    let i = &record.intent;
    let raw = holds.original.read(MAX_RECORD)?;
    let consumed = holds.original_consumed.read(MAX_RECORD)?;
    if wire::hash(&raw) != i.original_create_record_sha256
        || wire::hash(&consumed) != i.original_create_consumed_sha256
    {
        return Err(hold());
    }
    let original = wire::Record::parse_original(&raw)?;
    original.require_admin(&peer.admin)?;
    if original.ready_identity().0 != i.original_create_dispatch_id
        || original.installation != i.installation
        || original.boot_id != i.boot_id
        || original.consume_bytes(i.original_create_record_sha256)? != consumed
        || wire::hash(&original.native_target_bytes()?) != i.native_target_sha256
        || original.seals != holds.received().map(NamedHold::wire_seal)
        || original.engine_seal != holds.engine.wire_seal()
        || original.dispatch_dir_seal != holds.dispatch_dir.wire_seal()
        || original.runtime_parent_seal != holds.runtime_parent.wire_seal()
    {
        return Err(hold());
    }
    Ok(original)
}

fn verify_operation_target(
    peer: &Peer,
    record: &op_wire::OpDispatchRecord,
    snapshot: &semantic::OperationSnapshot,
) -> io::Result<()> {
    use semantic::OperationPhase;
    let i = &record.intent;
    let t = &i.target_key;
    let key = &snapshot.target.binding.key;
    if snapshot.index != i.ledger_index
        || snapshot.frame_tip_sha256 != i.ledger_tip_sha256
        || snapshot.journal_sha256 != i.journal_sha256
        || snapshot.anchor_sha256 != i.anchor_sha256
        || snapshot.phase != phase(i.phase)
        || snapshot.commit_sha256 != i.current_commit_sha256
        || snapshot.terminal_v3_sha256 != i.terminal_v3_sha256
        || snapshot.charged != snapshot.target.binding.compute
        || key.uid != i.uid
        || key.uid != peer.admin.catalog.uid
        || key.owner != t.owner
        || key.machine != t.machine
        || key.generation != t.generation
        || snapshot.target.attempt != t.attempt
        || snapshot.target.binding.disk_id != t.disk_id
        || wire::hex(snapshot.target.binding.manifest_sha256) != t.manifest_sha256
        || t.manifest_rel != peer.admin.catalog.manifest_rel
        || matches!(snapshot.phase, OperationPhase::Committed)
            != matches!(i.phase, op_wire::RuntimePhase::Ready)
    {
        return Err(hold());
    }
    Ok(())
}
const fn phase(value: op_wire::RuntimePhase) -> semantic::OperationPhase {
    match value {
        op_wire::RuntimePhase::Ready => semantic::OperationPhase::Committed,
        op_wire::RuntimePhase::Stopped => semantic::OperationPhase::Stopped,
    }
}

fn parse_pending_output_seals(raw: &[u8]) -> io::Result<[wire::FileSeal; 2]> {
    let value: serde_json::Value = serde_json::from_slice(raw).map_err(io::Error::other)?;
    if value.get("schema").and_then(serde_json::Value::as_str)
        != Some("veltile.dev/private-worker-provider-pending/v2")
    {
        return Err(hold());
    }
    let logs: [wire::FileSeal; 2] = [
        serde_json::from_value(value.get("jailer_log_seal").ok_or_else(hold)?.clone())
            .map_err(io::Error::other)?,
        serde_json::from_value(value.get("jailer_log_audit_seal").ok_or_else(hold)?.clone())
            .map_err(io::Error::other)?,
    ];
    if logs[0] == logs[1] || !logs.iter().all(|stamp| stamp.valid()) {
        return Err(hold());
    }
    Ok(logs)
}

impl NativeOperation {
    pub(super) fn authorize(entrance: Entrance) -> io::Result<Self> {
        let ReceivedOperation {
            peer,
            writer,
            envelope,
            files,
        } = Peer::receive(entrance)?;
        let (holds, record) = Holds::bind(&peer, files)?;
        op_wire::OpEnvelope::parse(&envelope, &record).map_err(io::Error::other)?;
        peer.verify(&record, true)?;
        holds.verify(&record)?;
        let original = original_record(&peer, &holds, &record)?;
        let raw_ready = holds.original_ready.read(4096)?;
        if wire::hash(&raw_ready) != record.intent.original_create_ready_sha256 {
            return Err(hold());
        }
        let ready = OriginalReady::parse(&raw_ready)?;
        let cgroup = HeldProviderCgroup::open_existing(
            &record.intent.target_key.generation,
            holds.store.file(),
            original.cgroup_enrollment(),
        )?;
        let paths = ResolvedPaths {
            state_dir: holds.engine.path().to_path_buf(),
            config: peer.admin.document.resolved_config(),
        };
        let value = Self {
            peer,
            holds,
            record,
            original,
            ready,
            cgroup,
            writer,
            paths,
        };
        value.verify_current(true)?;
        value.verify_assets()?;
        value.verify_current(true)?;
        Ok(value)
    }
    fn verify_assets(&self) -> io::Result<()> {
        let deadline = self.record.intent.deadline_ms;
        let (kernel, rootfs, _) = self.original.asset_sizes();
        if self.holds.kernel.file().metadata()?.len() != kernel
            || self.holds.rootfs.file().metadata()?.len() != rootfs
            || self.holds.manifest.file().metadata()?.len()
                != self.peer.admin.catalog.manifest_bytes
            || self.holds.kernel.digest(kernel, deadline)? != self.original.kernel_sha256
            || self.holds.rootfs.digest(rootfs, deadline)? != self.original.rootfs_sha256
            || wire::hash(&self.holds.manifest.read(MAX_MANIFEST)?)
                != self.original.manifest_sha256()
        {
            return Err(hold());
        }
        Ok(())
    }
    fn pending_output_seals(
        &self,
        snapshot: &semantic::OperationSnapshot,
    ) -> io::Result<Option<[wire::FileSeal; 2]>> {
        let Some(pending) = &self.holds.pending_outputs else {
            return Ok(None);
        };
        let raw = pending.read(MAX_RECORD)?;
        let logs = parse_pending_output_seals(&raw)?;
        let spec = self.original.worker_spec()?;
        let provider = snapshot.provider;
        let input = wire::PendingProviderInput {
            binding: spec.binding(),
            boot: &self.original.boot_id,
            cid: snapshot.cid,
            intent_sha256: &wire::hex(snapshot.intent_sha256),
            child: crate::firecracker::PendingChildSeal {
                pid: provider.pid,
                birth: provider.birth,
                pidfs_device: provider.pidfs_device,
                pidfs_inode: provider.pidfs_inode,
            },
            cgroup: self.original.cgroup_enrollment().provider_cgroup_seal,
            logs,
        };
        let i = &self.record.intent;
        let expected = self.original.pending_provider(
            input,
            i.original_create_record_sha256,
            i.original_create_consumed_sha256,
        )?;
        // This rebuilds every field in the exact v2 record, including the
        // original worker's child identity, CID, intent, and file stamps.
        // Old v1, different bytes or any scope substitution is not authority.
        if expected != raw {
            return Err(hold());
        }
        pending.verify()?;
        Ok(Some(logs))
    }

    fn verify_current(&self, admission: bool) -> io::Result<semantic::OperationSnapshot> {
        self.peer.verify(&self.record, admission)?;
        self.holds.verify(&self.record)?;
        if matches!(self.record.intent.phase, op_wire::RuntimePhase::Stopped) {
            self.cgroup.verify_prelaunch()?;
        } else {
            self.cgroup.verify()?;
        }
        self.cgroup.verify_management(
            self.peer.parent.original_lifetime().pid,
            self.peer.worker.pid,
        )?;
        let i = &self.record.intent;
        let original = original_record(&self.peer, &self.holds, &self.record)?;
        let raw_ready = self.holds.original_ready.read(4096)?;
        if wire::hash(&raw_ready) != i.original_create_ready_sha256
            || OriginalReady::parse(&raw_ready)? != self.ready
        {
            return Err(hold());
        }
        let journal = self.holds.journal.read(MAX_JOURNAL)?;
        let anchor = self.holds.anchor.read(MAX_ANCHOR)?;
        let snapshot = semantic::independently_replay_operation(
            &journal,
            &anchor,
            &semantic::OperationExpectation {
                policy: &self.peer.admin.document.policy,
                target: &original.native_target_bytes()?,
                original_event_sha256: original.event_digest(),
                phase: phase(i.phase),
                commit_sha256: i.current_commit_sha256,
                terminal_v3_sha256: i.terminal_v3_sha256,
            },
        )?;
        verify_operation_target(&self.peer, &self.record, &snapshot)?;
        self.ready.require(&self.record, &original, &snapshot)?;
        self.pending_output_seals(&snapshot)?;
        self.peer.verify(&self.record, admission)?;
        self.holds.verify(&self.record)?;
        Ok(snapshot)
    }
    pub(super) const fn record(&self) -> &op_wire::OpDispatchRecord {
        &self.record
    }
    pub(super) fn consume(self) -> io::Result<(ConsumedOperation, op_wire::OpConsumed)> {
        self.verify_current(true)?;
        self.peer.verify_exec(&self.record, true)?;
        let expected = op_wire::OpConsumed::from_record(&self.record, boottime_ms()?)
            .map_err(io::Error::other)?;
        let raw = op_wire::encode(&expected).map_err(io::Error::other)?;
        let id = wire::hex(self.record.intent.op_id);
        let consumed = self.holds.publish(&id, ".op-consumed.json", &raw)?;
        // Expired or partial consumption remains durable and uncertain.
        self.verify_current(true)?;
        Ok((
            ConsumedOperation {
                native: self,
                consumed,
                raw,
            },
            expected,
        ))
    }
}
impl ConsumedOperation {
    fn verify(&self, admission: bool) -> io::Result<semantic::OperationSnapshot> {
        self.consumed.verify()?;
        if self.consumed.read(MAX_RECORD)? != self.raw {
            return Err(hold());
        }
        self.native.verify_current(admission)
    }
    pub(super) fn execute(&self) -> io::Result<public_wire::Outcome> {
        let snapshot = self.verify(true)?;
        self.native.peer.verify_exec(&self.native.record, true)?;
        let i = &self.native.record.intent;
        EffectContext {
            target: &i.target_key,
            paths: &self.native.paths,
            phase: snapshot.phase,
            spec_sha256: &self.native.ready.ready.spec_sha256,
            commit_sha256: &self.native.ready.ready.commit_sha256,
            terminal_v3_sha256: i.terminal_v3_sha256.map(wire::hex).as_deref(),
            original_dispatch_id: &wire::hex(i.original_create_dispatch_id),
            ready_provider: snapshot.provider,
            cgroup: &self.native.cgroup,
            output_seals: self.native.pending_output_seals(&snapshot)?,
            exec_allowed: self.native.ready.exec_allowed,
            operation_deadline_ms: i.operation_deadline_ms,
        }
        .execute(&i.command)
    }
    pub(super) fn finish_result(&self, published: &NamedHold, raw: &[u8]) -> io::Result<()> {
        self.verify(false)?;
        if published.read(MAX_RECORD)? != raw {
            return Err(hold());
        }
        Ok(())
    }

    pub(super) fn publish_result(&self, raw: &[u8]) -> io::Result<(File, NamedHold)> {
        self.verify(false)?;
        self.native.peer.verify_exec(&self.native.record, false)?;
        let consumed =
            op_wire::OpConsumed::parse(&self.raw, &self.native.record).map_err(io::Error::other)?;
        op_wire::OpReply::parse(raw, &self.native.record, &consumed).map_err(io::Error::other)?;
        let id = wire::hex(self.native.record.intent.op_id);
        let published = self.native.holds.publish(&id, ".op-result.json", raw)?;
        self.verify(false)?;
        if published.read(MAX_RECORD)? != raw {
            return Err(hold());
        }
        Ok((self.native.writer.try_clone()?, published))
    }
}

#[cfg(test)]
mod tests {
    use super::{OriginalReady, ProviderLifetime, ReadyBody, public_wire};

    #[test]
    fn provider_output_pending_requires_v2_and_distinct_exact_seals() {
        use super::parse_pending_output_seals;
        let seal = |inode| serde_json::json!({"device":1,"inode":inode,"mount":3,"birth_seconds":10,"birth_nanos":0});
        let mut raw = serde_json::json!({
            "schema":"veltile.dev/private-worker-provider-pending/v2",
            "jailer_log_seal":seal(21), "jailer_log_audit_seal":seal(22),
        });
        let encode = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
        assert!(parse_pending_output_seals(&encode(&raw)).is_ok());
        raw["schema"] = "veltile.dev/private-worker-provider-pending/v1".into();
        assert!(parse_pending_output_seals(&encode(&raw)).is_err());
        raw["schema"] = "veltile.dev/private-worker-provider-pending/v2".into();
        raw["jailer_log_audit_seal"] = seal(21);
        assert!(parse_pending_output_seals(&encode(&raw)).is_err());
        raw["jailer_log_audit_seal"] = seal(0);
        assert!(parse_pending_output_seals(&encode(&raw)).is_err());
    }

    #[test]
    fn original_ready_requires_exact_canonical_line_and_no_extra_fields() {
        let ready = OriginalReady {
            schema: "veltile.dev/private-worker-ready/v1".into(),
            dispatch_id: [1; 32],
            event_sha256: [2; 32],
            challenge: [3; 32],
            consumed_sha256: [4; 32],
            exec_allowed: true,
            ready: ReadyBody {
                name: "alpha".into(),
                generation: "1".repeat(32),
                owner: format!("p{}", "2".repeat(64)),
                attempt: "3".repeat(32),
                spec_sha256: "4".repeat(64),
                commit_sha256: "5".repeat(64),
                provider: ProviderLifetime {
                    pid: 2,
                    birth: 3,
                    pidfs_device: 4,
                    pidfs_inode: 5,
                },
            },
        };
        let mut raw = public_wire::canonical(&ready).unwrap();
        assert!(OriginalReady::parse(&raw).is_err());
        raw.push(b'\n');
        assert_eq!(OriginalReady::parse(&raw).unwrap(), ready);
        raw.push(b'\n');
        assert!(OriginalReady::parse(&raw).is_err());
        let mut extra = serde_json::to_value(ready).unwrap();
        extra["extra"] = true.into();
        let mut raw = public_wire::canonical(&extra).unwrap();
        raw.push(b'\n');
        assert!(OriginalReady::parse(&raw).is_err());
    }
}
