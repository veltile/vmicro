//! Exact VZ terminal validation. Only independent helper death and a
//! runner-owned flush witness for the same committed binding may qualify a
//! terminal checkpoint for a new scoped retirement receipt.
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_EVENT_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) struct Binding<'a> {
    pub(super) name: &'a str,
    pub(super) owner: &'a str,
    pub(super) generation: &'a str,
    pub(super) attempt: &'a str,
    pub(super) disk: &'a str,
    pub(super) claim: &'a str,
    pub(super) pid: u32,
    pub(super) proc_start: u64,
}

/// The future caller must produce this from an independently observed death
/// of the exact previously committed runtime, not terminal JSON or exit intent.
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) enum ProcessObservation<'a> {
    ExactDeath(Binding<'a>),
    #[cfg(test)]
    Unconfirmed,
}

/// The future caller must produce this only from an exact runner FLUSH ack.
/// Helper JSON is not a source of this observation.
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) enum RunnerFlush<'a> {
    Confirmed(Binding<'a>),
    #[cfg(test)]
    Unconfirmed,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalEvent {
    schema: u8,
    name: String,
    generation: String,
    attempt_id: String,
    monotonic_ns: u64,
    stop_reason: String,
    spawn_claim_id: String,
    flush_outcome: String,
    provider_state: String,
    stop_control_claim_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) enum SyncStage {
    Payload,
    InstanceScope,
    Terminals,
    StateRoot,
}

#[derive(Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) struct EligibleTerminal<'a> {
    binding: Binding<'a>,
    terminal_sha256: String,
}

/// Final receipt evidence, only created after the same checked transaction
/// verified and removed its held empty control namespace and synced its
/// parent. The digests bind the exact immutable intent and flush witnesses.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)] // same-invocation Stop writer only
pub(super) struct RetirementEvidence<'a> {
    terminal: EligibleTerminal<'a>,
    stop_intent_sha256: String,
    flush_witness_sha256: String,
}

#[allow(clippy::redundant_pub_crate)]
pub(super) fn link_control_cleanup<'a>(
    terminal: EligibleTerminal<'a>,
    intent: &[u8],
    flush: &[u8],
) -> RetirementEvidence<'a> {
    RetirementEvidence {
        terminal,
        stop_intent_sha256: crate::sha256_hex(intent),
        flush_witness_sha256: crate::sha256_hex(flush),
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn validated_component(value: &str) -> bool {
    crate::validate_name(&value.to_ascii_lowercase()).is_ok()
}

#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) fn expected_binding(binding: &Binding<'_>) -> io::Result<()> {
    if !validated_component(binding.name)
        || !validated_component(binding.owner)
        || !crate::is_valid_generation(binding.generation)
        || ![binding.attempt, binding.disk, binding.claim]
            .into_iter()
            .all(crate::is_valid_attempt_id)
        || binding.pid == 0
        || i32::try_from(binding.pid).is_err()
        || binding.proc_start == 0
    {
        return Err(invalid("committed VZ stop binding is incomplete"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
}

fn identity(file: &File, directory: bool) -> io::Result<Identity> {
    let meta = file.metadata()?;
    if meta.ino() == 0
        || meta.uid() != unsafe { libc::geteuid() }
        || if directory {
            !meta.is_dir() || meta.mode() & 0o022 != 0
        } else {
            !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0
        }
    {
        return Err(invalid("terminal evidence is not owner-controlled"));
    }
    Ok(Identity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn open_root(root: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
}

fn open_at(parent: &File, leaf: &str, directory: bool) -> io::Result<File> {
    let leaf = CString::new(leaf).map_err(|_| invalid("invalid terminal path component"))?;
    let kind = if directory {
        libc::O_DIRECTORY
    } else {
        libc::O_NONBLOCK
    };
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | kind | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn on_root_device(candidate: &File, directory: bool, root: Identity) -> io::Result<Identity> {
    let candidate = identity(candidate, directory)?;
    if candidate.dev != root.dev {
        return Err(invalid("terminal evidence crossed filesystems"));
    }
    Ok(candidate)
}

fn read_event(file: &File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_EVENT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_EVENT_BYTES {
        return Err(invalid("terminal evidence is empty or too large"));
    }
    Ok(bytes)
}

fn validate_control_terminal(event: &TerminalEvent, binding: &Binding<'_>) -> io::Result<()> {
    if event.schema != 1
        || event.name != binding.name
        || event.generation != binding.generation
        || event.attempt_id != binding.attempt
        || event.spawn_claim_id != binding.claim
        || event.monotonic_ns == 0
        // The helper can corroborate an exit path, but never runner FLUSH.
        || event.stop_reason != "requested"
        || event.provider_state != "stopped"
        || event.stop_control_claim_id != binding.claim
        || event.flush_outcome != "unknown"
    {
        return Err(invalid(
            "terminal proof does not match the confirmed attempt",
        ));
    }
    Ok(())
}

/// Run only while a future caller owns the lifecycle lock and has revalidated
/// its committed instance. Eligibility is not an SDK `.stopped` observation,
/// and this reader cannot supply the process/runner observations itself.
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) fn prove_stop<'a>(
    state_root: &Path,
    binding: &Binding<'a>,
    process: &ProcessObservation<'_>,
    flush: &RunnerFlush<'_>,
    mut sync: impl FnMut(&File, SyncStage) -> io::Result<()>,
) -> io::Result<EligibleTerminal<'a>> {
    expected_binding(binding)?;
    if !matches!(process, ProcessObservation::ExactDeath(observed) if observed == binding)
        || !matches!(flush, RunnerFlush::Confirmed(observed) if observed == binding)
    {
        return Err(invalid(
            "exact process death and runner flush were not confirmed",
        ));
    }
    let root = open_root(state_root)?;
    let root_id = identity(&root, true)?;
    let namespace = open_at(&root, "terminals", true)?;
    let namespace_id = on_root_device(&namespace, true, root_id)?;
    let scope = open_at(&namespace, binding.name, true)?;
    let scope_id = on_root_device(&scope, true, root_id)?;
    let leaf = format!("{}.json", binding.attempt);
    let file = open_at(&scope, &leaf, false)?;
    let file_id = on_root_device(&file, false, root_id)?;
    let bytes = read_event(&file)?;
    let event: TerminalEvent = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("terminal proof payload is malformed"))?;
    validate_control_terminal(&event, binding)?;
    for (f, stage) in [
        (&file, SyncStage::Payload),
        (&scope, SyncStage::InstanceScope),
        (&namespace, SyncStage::Terminals),
        (&root, SyncStage::StateRoot),
    ] {
        sync(f, stage)?;
    }
    let current_root = open_root(state_root)?;
    let current_namespace = open_at(&current_root, "terminals", true)?;
    let current_scope = open_at(&current_namespace, binding.name, true)?;
    let current_file = open_at(&current_scope, &leaf, false)?;
    if identity(&current_root, true)? != root_id
        || identity(&current_namespace, true)? != namespace_id
        || identity(&current_scope, true)? != scope_id
        || identity(&current_file, false)? != file_id
        || read_event(&current_file)? != bytes
    {
        return Err(invalid(
            "terminal proof identity or bytes changed during sync",
        ));
    }
    Ok(EligibleTerminal {
        binding: *binding,
        terminal_sha256: crate::sha256_hex(&bytes),
    })
}

/// Codec seam only. `NewScoped` models the outcome of a future exclusive
/// publication; it is not permission to probe an on-disk pathname for absence
/// then publish with the replace-capable ordinary `ReceiptStore` writer.
#[derive(Clone, Copy)]
#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) enum ReceiptSlot {
    NewScoped,
    #[cfg(test)]
    Existing,
    #[cfg(test)]
    LegacyOrUnknown,
}

#[allow(clippy::redundant_pub_crate)] // binary-internal stop evidence
pub(super) fn with_retirement_proof<'a>(
    mut receipt: crate::StopReceiptWrite<'a>,
    evidence: &'a RetirementEvidence<'a>,
    slot: ReceiptSlot,
) -> io::Result<crate::StopReceiptWrite<'a>> {
    let binding = evidence.terminal.binding;
    if !matches!(slot, ReceiptSlot::NewScoped)
        || receipt.schema != 1
        || receipt.stopped_unix == 0
        || receipt.name != binding.name
        || receipt.owner_run_id != Some(binding.owner)
        || receipt.generation != Some(binding.generation)
        || receipt.attempt_id != binding.attempt
        || receipt.disk_id != Some(binding.disk)
        || receipt.flush != "confirmed"
        || receipt.vz_retirement_proof.is_some()
        || binding.pid <= 1
        || binding.pid == std::process::id()
        || [
            binding.generation,
            binding.attempt,
            binding.disk,
            binding.claim,
        ]
        .into_iter()
        .any(|value| value.bytes().any(|byte| byte.is_ascii_uppercase()))
    {
        return Err(invalid(
            "refusing to annotate a non-new or mismatched scoped STOP receipt",
        ));
    }
    receipt.vz_retirement_proof = Some(crate::VzRetirementProofWrite {
        schema: 1,
        spawn_claim_id: binding.claim,
        terminal_sha256: &evidence.terminal.terminal_sha256,
        stop_intent_sha256: &evidence.stop_intent_sha256,
        flush_witness_sha256: &evidence.flush_witness_sha256,
        helper_pid: binding.pid,
        helper_proc_start: binding.proc_start,
    });
    Ok(receipt)
}

#[cfg(test)]
#[path = "vz_stop_evidence/tests.rs"]
mod tests;
