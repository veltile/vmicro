//! Runner-owned, same-invocation VZ shutdown evidence.
//!
//! The caller must hold the verified instance lifecycle lock while admitting
//! this transaction and again when consuming its result. A crash leaves an
//! intent for reconciliation; no new process may revive a stale flush.

use crate::receipt_storage::{ReceiptArtifact, ReceiptStore};
use crate::vz_control_scope::{ControlScope, ScopeIdentity};
use crate::vz_peer_identity::{ExitWatch, HelperIdentity, PeerCheckpoint};
use crate::vz_stop_control::Control;
use crate::vz_stop_evidence::{
    Binding, EligibleTerminal, ProcessObservation, RetirementEvidence, RunnerFlush,
};
use crate::{Instance, ResolvedPaths};
use micro_rpc::{ByteStreamDialer, ShutdownRequest, UnixSocketDialer, shutdown_guest_checked};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const NAMESPACE: &str = "vz-stop";
const GUEST_BUDGET_MS: u32 = 5000;
const CONTROL_DEADLINE: Duration = Duration::from_secs(12);

// Runtime admission depends on the exact committed record, held peer,
// durable intent, guest acknowledgement and independently observed helper
// exit below. Native qualification and publication are external release
// gates, not evidence that can be inferred from a build or control ACK.

struct CheckpointBinding<'a> {
    request_id: &'a str,
    control_scope: ScopeIdentity,
}

struct Published {
    path: PathBuf,
    file: File,
    bytes: Vec<u8>,
}

impl Published {
    fn create(
        store: &ReceiptStore,
        path: PathBuf,
        binding: &Binding<'_>,
        phase: &str,
        checkpoint: &CheckpointBinding<'_>,
    ) -> Result<Self, String> {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": 1, "phase": phase, "name": binding.name,
            "owner_run_id": binding.owner, "generation": binding.generation,
            "attempt_id": binding.attempt, "disk_id": binding.disk,
            "spawn_claim_id": binding.claim, "helper_pid": binding.pid,
            "helper_proc_start": binding.proc_start, "guest_shutdown_request_id": checkpoint.request_id,
            "control_scope": checkpoint.control_scope,
        }))
        .map_err(|error| error.to_string())?;
        let file = store
            .publish_new(ReceiptArtifact::Stop, &path, &bytes)
            .map_err(|error| error.to_string())?;
        Ok(Self { path, file, bytes })
    }

    fn verify(&self, store: &ReceiptStore) -> Result<(), String> {
        store
            .check_published(&self.path, &self.file, &self.bytes)
            .map_err(|error| error.to_string())
    }
}

struct Checkpoints<'a> {
    binding: Binding<'a>,
    store: ReceiptStore,
    intent: Published,
    flush: Published,
    control: ControlScope,
}

#[allow(clippy::redundant_pub_crate)] // guest ACK is not terminal
pub(super) struct RequestedStop<'a>(Checkpoints<'a>, ExitWatch);

#[allow(clippy::redundant_pub_crate)] // orchestrator-only typed transaction
pub(super) struct ObservedStop<'a>(Checkpoints<'a>);

impl<'a> RequestedStop<'a> {
    pub(super) fn wait(self, deadline: Instant) -> Result<ObservedStop<'a>, String> {
        self.1
            .confirm_exit(deadline)
            .map_err(|error| format!("original VZ helper death not confirmed: {error}"))?;
        Ok(ObservedStop(self.0))
    }
}

#[allow(clippy::redundant_pub_crate)] // same-invocation completion only
pub(super) struct CompletedStop<'a> {
    evidence: EligibleTerminal<'a>,
    checkpoints: Checkpoints<'a>,
}

impl<'a> CompletedStop<'a> {
    /// Expose final receipt evidence only after exact control cleanup.
    pub(super) fn finish_control_scope(
        self,
        current: &Path,
    ) -> Result<RetirementEvidence<'a>, String> {
        self.checkpoints.intent.verify(&self.checkpoints.store)?;
        self.checkpoints.flush.verify(&self.checkpoints.store)?;
        self.checkpoints
            .control
            .remove_empty(current)
            .map_err(|error| error.to_string())?;
        Ok(crate::vz_stop_evidence::link_control_cleanup(
            self.evidence,
            &self.checkpoints.intent.bytes,
            &self.checkpoints.flush.bytes,
        ))
    }
}

impl<'a> ObservedStop<'a> {
    pub(super) fn terminal(self, paths: &ResolvedPaths) -> Result<CompletedStop<'a>, String> {
        let Self(checkpoints) = self;
        checkpoints.intent.verify(&checkpoints.store)?;
        checkpoints.flush.verify(&checkpoints.store)?;
        let binding = checkpoints.binding;
        let evidence = crate::vz_stop_evidence::prove_stop(
            &paths.state_dir,
            &binding,
            &ProcessObservation::ExactDeath(binding),
            &RunnerFlush::Confirmed(binding),
            |file, _| file.sync_all(),
        )
        .map_err(|error| error.to_string())?;
        Ok(CompletedStop {
            evidence,
            checkpoints,
        })
    }
}

fn binding<'a>(name: &'a str, instance: &'a Instance) -> Result<Binding<'a>, String> {
    let required = |value: Option<&'a str>, reason: &str| {
        value.ok_or_else(|| format!("incomplete VZ stop binding: {reason}"))
    };
    let binding = Binding {
        name,
        owner: required(instance.owner_run_id.as_deref(), "owner")?,
        generation: required(instance.generation.as_deref(), "generation")?,
        attempt: required(instance.attempt_id.as_deref(), "attempt")?,
        disk: required(instance.disk_id.as_deref(), "disk")?,
        claim: required(instance.spawn_claim_id.as_deref(), "spawn claim")?,
        pid: instance.pid,
        proc_start: instance.proc_start.ok_or("missing VZ helper birth token")?,
    };
    crate::vz_stop_evidence::expected_binding(&binding).map_err(|error| error.to_string())?;
    Ok(binding)
}

/// Hold the exact guest channel from negotiation until matching ACK.
/// The helper ARM has no provider effect; the authenticated guest is
/// the only actor allowed to power off, after actual quiescence and sync.
#[allow(clippy::redundant_pub_crate)] // entry point only
pub(super) fn shutdown_guest_exact<'a>(
    name: &'a str,
    instance: &'a Instance,
    paths: &ResolvedPaths,
    _lifecycle: &File,
) -> Result<RequestedStop<'a>, String> {
    let binding = binding(name, instance)?;
    crate::validate_committed_vz_record(name, instance, paths)?;
    if crate::read_exact_receipt(name, binding.attempt, paths)?.is_some() {
        return Err("a previously published Stop receipt cannot acquire retirement proof".into());
    }
    require_no_terminal(&binding, paths)?;
    let helper = HelperIdentity::from_committed_snapshot(binding.pid, binding.proc_start)
        .map_err(|error| error.to_string())?;
    let watched = ExitWatch::register(helper).map_err(|error| error.to_string())?;
    let request = make_request(&binding).map_err(|error| error.to_string())?;
    let request_id = encode_id(request.request_id);
    let deadline = Instant::now() + CONTROL_DEADLINE;
    let mut stream = UnixSocketDialer::new(instance.socket_path.clone())
        .map_err(|error| error.to_string())?
        .dial(deadline)
        .map_err(|error| error.to_string())?;
    PeerCheckpoint::observe(&stream, helper).map_err(|error| error.to_string())?;
    let held_peer = stream.try_clone().map_err(|error| error.to_string())?;

    let mut admitted = None;
    let ack = shutdown_guest_checked(&mut stream, request, deadline, || {
        let attempt = admit_shutdown(binding, paths, helper, &watched, &request_id)?;
        // Verify the same socket object after ARM and immediately before
        // sending Q. The duplicate exists solely for identity observation.
        PeerCheckpoint::observe(&held_peer, helper)?;
        admitted = Some(attempt);
        Ok(())
    })
    .map_err(|error| format!("exact VZ guest shutdown unconfirmed: {error}"))?;
    if ack.request() != request {
        return Err("guest shutdown acknowledgement binding changed".into());
    }
    let (store, scope, intent, control) =
        admitted.ok_or("missing durable guest shutdown intent")?;
    let flush = Published::create(
        &store,
        scope.join(format!("{}.flush.json", binding.attempt)),
        &binding,
        "confirmed",
        &CheckpointBinding {
            request_id: &request_id,
            control_scope: control.identity(),
        },
    )?;
    Ok(RequestedStop(
        Checkpoints {
            binding,
            store,
            intent,
            flush,
            control,
        },
        watched,
    ))
}

fn admit_shutdown(
    binding: Binding<'_>,
    paths: &ResolvedPaths,
    helper: HelperIdentity,
    watched: &ExitWatch,
    request_id: &str,
) -> io::Result<(ReceiptStore, PathBuf, Published, ControlScope)> {
    require_no_terminal(&binding, paths).map_err(io::Error::other)?;
    watched.require_live()?;
    let namespace = paths.state_dir.join(NAMESPACE);
    let scope = namespace.join(binding.name);
    let store = ReceiptStore::open(&paths.state_dir, &namespace, &scope)
        .map_err(|error| io::Error::other(error.to_string()))?;
    // Open and authenticate the control peer without sending ARM. Persist
    // its exact held directory identity before any authorized guest effect.
    let control = Control::open(
        &binding,
        helper,
        &paths.state_dir,
        Instant::now() + Duration::from_secs(2),
    )?;
    let intent = Published::create(
        &store,
        scope.join(format!("{}.intent.json", binding.attempt)),
        &binding,
        "intent",
        &CheckpointBinding {
            request_id,
            control_scope: control.scope_identity(),
        },
    )
    .map_err(io::Error::other)?;
    let control = control.arm()?;
    watched.require_live()?;
    intent.verify(&store).map_err(io::Error::other)?;
    Ok((store, scope, intent, control))
}

fn make_request(binding: &Binding<'_>) -> io::Result<ShutdownRequest> {
    let attempt = decode_id(binding.attempt)?;
    let nonce = decode_id(binding.claim)?;
    let mut request_id = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut request_id)?;
    let request = ShutdownRequest {
        attempt,
        nonce,
        request_id,
        budget_ms: GUEST_BUDGET_MS,
    };
    if !request.valid() {
        return Err(io::Error::other("missing exact guest shutdown binding"));
    }
    Ok(request)
}

fn decode_id(value: &str) -> io::Result<[u8; 16]> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !remainder.is_empty() {
        return Err(ErrorKind::InvalidData.into());
    }
    let parse = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ErrorKind::InvalidData),
    };
    let mut output = [0u8; 16];
    for (slot, pair) in output.iter_mut().zip(pairs) {
        *slot = (parse(pair[0])? << 4) | parse(pair[1])?;
    }
    Ok(output)
}

fn encode_id(value: [u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(32);
    for byte in value {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn require_no_terminal(binding: &Binding<'_>, paths: &ResolvedPaths) -> Result<(), String> {
    let terminal = crate::evidence_path(
        &paths.state_dir,
        "terminals",
        binding.name,
        Some(binding.attempt),
    )?;
    if matches!(fs::symlink_metadata(terminal), Err(error) if error.kind() == ErrorKind::NotFound) {
        Ok(())
    } else {
        Err("fresh VZ shutdown requires a provably absent terminal checkpoint".into())
    }
}

/// Cooperating calls inspect the exact attempt while taking the same lock.
/// Refusal is a HOLD, never tolerant recovery of a prior process's intent.
#[allow(clippy::redundant_pub_crate)] // entry point only
pub(super) fn require_no_intent(
    name: &str,
    instance: &Instance,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    if instance.spawn_claim_id.is_none() || instance.owner_run_id.is_none() {
        return Ok(());
    }
    let attempt = instance
        .attempt_id
        .as_deref()
        .filter(|attempt| crate::is_valid_attempt_id(attempt))
        .ok_or("managed VZ attempt is unconfirmed")?;
    let namespace = paths.state_dir.join(NAMESPACE);
    let scope = namespace.join(name);
    let root_device = fs::symlink_metadata(&paths.state_dir)
        .map_err(|error| format!("cannot inspect VZ state directory: {error}"))?
        .dev();
    if !private_directory_present(&namespace, root_device)?
        || !private_directory_present(&scope, root_device)?
    {
        return Ok(());
    }
    match fs::symlink_metadata(scope.join(format!("{attempt}.intent.json"))) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot inspect VZ shutdown intent: {error}")),
        Ok(_) => Err("VZ shutdown intent exists; preserve this attempt for reconciliation".into()),
    }
}

fn private_directory_present(path: &Path, device: u64) -> Result<bool, String> {
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_dir()
                && meta.dev() == device
                && meta.uid() == uid
                && meta.mode().trailing_zeros() >= 6 =>
        {
            Ok(true)
        }
        Ok(_) => Err("VZ shutdown scope is not a private directory".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot inspect VZ shutdown scope: {error}")),
    }
}

#[cfg(test)]
#[test]
fn malformed_managed_shutdown_binding_cannot_create_request() {
    let mut binding = Binding {
        name: "test",
        owner: "owner",
        generation: "1a",
        attempt: "truncated",
        disk: "disk",
        claim: "0123456789abcdef0123456789abcdef",
        pid: 234,
        proc_start: 2,
    };
    assert!(make_request(&binding).is_err());
    binding.attempt = "0123456789abcdef0123456789abcdef";
    binding.claim = "0123456789abcdef0123456789abcdeF";
    assert!(make_request(&binding).is_err());
}
