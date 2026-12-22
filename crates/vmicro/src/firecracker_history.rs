//! Managed Firecracker v2 footprint integration. All writes are under the
//! caller's VM lifecycle lock, which also owns the provider start fence.

use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

use crate::firecracker::{self, OwnedSpawnStage};
use crate::firecracker_artifacts::{
    FirecrackerLayout,
    footprint::{
        Attempt, AttemptPhase, Footprint, FootprintContext, JailIdentity, MachineBinding,
        ObjectIdentity, ProcessIdentity, TerminalReceiptRef,
    },
};
use crate::firecracker_footprint_storage::{FootprintSnapshot, FootprintStore};
use crate::{
    Instance, ReceiptArtifact, ReceiptStore, ResolvedPaths, decode_receipt, evidence_bytes,
    evidence_path, has_guest_shutdown_proof, jail_short_id, sha256_hex,
};

type HistoryContext<'a> = FootprintContext<'a, fn(&str) -> String>;

fn identity(value: (u64, u64, u32)) -> ObjectIdentity {
    let (device, inode, uid) = value;
    ObjectIdentity { device, inode, uid }
}

fn object_at(path: &Path, directory: bool) -> Result<ObjectIdentity, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "cannot inspect Firecracker footprint path {}: {error}",
            path.display()
        )
    })?;
    if !(if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    }) {
        return Err(format!(
            "unexpected Firecracker footprint path type: {}",
            path.display()
        ));
    }
    Ok(identity((metadata.dev(), metadata.ino(), metadata.uid())))
}

fn context<'a>(
    paths: &'a ResolvedPaths,
    machine: &'a MachineBinding,
    storage: &FootprintStore,
) -> HistoryContext<'a> {
    FootprintContext {
        state: &paths.state_dir,
        machine,
        state_directory: identity(storage.state_identity()),
        short_jail_id: jail_short_id,
    }
}

fn read_bound_history(
    paths: &ResolvedPaths,
    machine: &MachineBinding,
    storage: &FootprintStore,
) -> Result<(FootprintSnapshot, Footprint), String> {
    let snapshot = storage
        .read()
        .map_err(|error| error.to_string())?
        .ok_or("missing durable Firecracker footprint")?;
    let footprint = Footprint::decode(snapshot.bytes(), &context(paths, machine, storage))?;
    storage
        .confirm_durable(&snapshot)
        .map_err(|error| error.to_string())?;
    Ok((snapshot, footprint))
}

fn current_namespace() -> Result<(u64, u64), String> {
    let namespace = fs::metadata("/proc/self/ns/pid")
        .map_err(|error| format!("cannot inspect supervisor PID namespace: {error}"))?;
    Ok((namespace.dev(), namespace.ino()))
}

fn process_identity(vmm: firecracker::VmmIdentity) -> Result<ProcessIdentity, String> {
    let namespace = fs::metadata(format!("/proc/{}/ns/pid", vmm.pid))
        .map_err(|error| format!("cannot inspect Firecracker PID namespace: {error}"))?;
    let (device, inode) = current_namespace()?;
    if (namespace.dev(), namespace.ino()) != (device, inode)
        || crate::process_start_token(vmm.pid) != Some(vmm.proc_start)
    {
        return Err("Firecracker process or PID namespace changed".into());
    }
    Ok(ProcessIdentity {
        pid: vmm.pid,
        start_ticks: vmm.proc_start,
        pid_namespace_device: device,
        pid_namespace_inode: inode,
    })
}

fn check_namespace(process: &ProcessIdentity) -> Result<(), String> {
    if current_namespace()? != (process.pid_namespace_device, process.pid_namespace_inode) {
        return Err("recorded Firecracker PID namespace cannot be inspected".into());
    }
    Ok(())
}

pub(crate) fn jail_identity(layout: &FirecrackerLayout) -> Result<JailIdentity, String> {
    let executable_dir = layout
        .attempt_dir
        .parent()
        .ok_or("missing Firecracker executable directory")?;
    object_at(executable_dir, true)?;
    Ok(JailIdentity {
        attempt_directory: object_at(&layout.attempt_dir, true)?,
        root_directory: object_at(&layout.jail_root, true)?,
    })
}

fn verify_workspace(
    context: &HistoryContext<'_>,
    footprint: &Footprint,
) -> Result<ObjectIdentity, String> {
    let expected = footprint
        .workspace
        .ok_or("footprint lacks workspace identity")?;
    if object_at(&context.state.join(context.workspace_name()), false)? != expected {
        return Err("recorded Firecracker workspace changed".into());
    }
    exact_disk_record(&context.state.join(&context.machine.name), context.machine)?;
    Ok(expected)
}

fn verified_receipt(
    paths: &ResolvedPaths,
    machine: &MachineBinding,
    attempt: &str,
) -> Result<TerminalReceiptRef, String> {
    let path = evidence_path(&paths.state_dir, "receipts", &machine.name, Some(attempt))?;
    let bytes = evidence_bytes(&path)?.ok_or("missing exact Firecracker terminal receipt")?;
    let receipt = decode_receipt(&bytes)?;
    if receipt.name != machine.name
        || receipt.owner_run_id.as_deref() != Some(&machine.owner_run_id)
        || receipt.generation.as_deref() != Some(&machine.generation)
        || receipt.disk_id.as_deref() != Some(&machine.disk_id)
        || receipt.attempt_id.as_deref() != Some(attempt)
        || !matches!(receipt.flush.as_str(), "confirmed" | "skipped")
        || !has_guest_shutdown_proof(&receipt)
    {
        return Err("Firecracker terminal receipt does not prove this machine attempt".into());
    }
    let receipt_dir = path.parent().ok_or("missing Firecracker receipt scope")?;
    ReceiptStore::open(
        &paths.state_dir,
        &paths.state_dir.join("receipts"),
        receipt_dir,
    )
    .map_err(|error| error.to_string())?
    .sync_existing(ReceiptArtifact::Stop, &path)
    .map_err(|error| error.to_string())?;
    if evidence_bytes(&path)?.as_deref() != Some(&bytes) {
        return Err("Firecracker terminal receipt changed during durability check".into());
    }
    Ok(TerminalReceiptRef {
        sha256: sha256_hex(&bytes),
    })
}

fn verify_predecessors(
    paths: &ResolvedPaths,
    context: &HistoryContext<'_>,
    footprint: &Footprint,
    latest: &str,
) -> Result<(), String> {
    verify_workspace(context, footprint)?;
    let mut roots = Vec::new();
    for member in footprint.all_terminal(context, latest)? {
        check_namespace(member.process)?;
        require_terminal_process(member.process.pid, member.process.start_ticks)?;
        if verified_receipt(paths, context.machine, &member.attempt.id)? != *member.receipt
            || jail_identity(&member.layout)? != *member.jail
        {
            return Err("historical Firecracker jail or receipt changed".into());
        }
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&member.layout.jail_root)
            .map_err(|error| error.to_string())?;
        let observed = handle.metadata().map_err(|error| error.to_string())?;
        if identity((observed.dev(), observed.ino(), observed.uid())) != member.jail.root_directory
        {
            return Err("historical Firecracker jail changed while opening its root".into());
        }
        if firecracker::probe_held_api_socket(&handle, false) != firecracker::ApiProbe::Silent {
            return Err("historical Firecracker control endpoint not proved silent".into());
        }
        roots.push(handle);
    }
    firecracker::require_held_jails_quiet(
        roots.iter(),
        crate::linux_process::require_no_resident_tasks,
    )
    .map_err(|error| error.to_string())
}

struct OpenHistory {
    storage: FootprintStore,
    snapshot: FootprintSnapshot,
    footprint: Footprint,
}

pub(crate) struct OwnedStart<'a> {
    paths: &'a ResolvedPaths,
    machine: MachineBinding,
    attempt: &'a str,
    predecessor: Option<&'a str>,
    open: Option<OpenHistory>,
}

impl<'a> OwnedStart<'a> {
    pub(crate) fn new(
        paths: &'a ResolvedPaths,
        machine: MachineBinding,
        attempt: &'a str,
        predecessor: Option<&'a str>,
    ) -> Self {
        Self {
            paths,
            machine,
            attempt,
            predecessor,
            open: None,
        }
    }

    /// Reject unbound data before publishing a dispatch fence. The full
    /// read-only history proof is repeated before a new attempt is reserved.
    pub(crate) fn admit_resume(&self) -> Result<(), String> {
        let Some(prior) = self.predecessor else {
            return Ok(());
        };
        let storage = FootprintStore::open(&self.paths.state_dir, &self.machine.name)
            .map_err(|error| error.to_string())?;
        let (_, footprint) = read_bound_history(self.paths, &self.machine, &storage)?;
        let current = footprint.current()?;
        if current.id != prior || !matches!(current.status, AttemptPhase::Terminal { .. }) {
            return Err("Firecracker Resume does not name the last terminal attempt".into());
        }
        Ok(())
    }

    fn reserve(&mut self, executable: &str) -> Result<(), String> {
        if self.open.is_some() {
            return Err("duplicate Firecracker footprint reservation".into());
        }
        let instance = self.paths.state_dir.join(&self.machine.name);
        let preexisting = if self.predecessor.is_none() {
            match fs::DirBuilder::new().mode(0o700).create(&instance) {
                Ok(()) => false,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => true,
                Err(error) => {
                    return Err(format!(
                        "cannot reserve private Firecracker scope {}: {error}",
                        instance.display()
                    ));
                }
            }
        } else {
            false
        };
        let storage = FootprintStore::open(&self.paths.state_dir, &self.machine.name)
            .map_err(|error| error.to_string())?;
        if preexisting {
            require_project_slot(&instance, &self.machine, self.attempt)?;
        }
        let context = context(self.paths, &self.machine, &storage);
        let attempt = Attempt::reserved(self.attempt.to_owned(), executable.to_owned());
        // Validate the exact basename before accepting any existing
        // directory at that path. The history records phases, not arbitrary paths.
        let layout = attempt.layout(context.state, &jail_short_id)?;
        let executable_dir = layout
            .attempt_dir
            .parent()
            .ok_or("missing Firecracker executable directory")?;
        match fs::symlink_metadata(executable_dir) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err("Firecracker executable directory is not a real directory".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        let (expected, footprint) = if let Some(prior) = self.predecessor {
            let (snapshot, history) = read_bound_history(self.paths, &self.machine, &storage)?;
            verify_predecessors(self.paths, &context, &history, prior)?;
            (
                Some(snapshot),
                history.reserve_resume(&context, prior, attempt)?,
            )
        } else {
            (None, Footprint::reserve_first(&context, attempt)?)
        };
        let snapshot = storage
            .publish(expected.as_ref(), &footprint.encode(&context)?)
            .map_err(|error| error.to_string())?;
        self.open = Some(OpenHistory {
            storage,
            snapshot,
            footprint,
        });
        Ok(())
    }

    pub(crate) fn observe(&mut self, stage: OwnedSpawnStage<'_>) -> Result<(), String> {
        if let OwnedSpawnStage::Reserve { executable } = stage {
            return self.reserve(executable);
        }
        let open = self
            .open
            .as_mut()
            .ok_or("missing Firecracker reservation before spawn stage")?;
        let context = context(self.paths, &self.machine, &open.storage);
        let (phase, workspace) = stage_identity(
            stage,
            &context,
            &open.footprint,
            self.paths.config.fc_uid.unwrap_or(1000),
        )?;
        let updated = open
            .footprint
            .advance(&context, self.attempt, phase, workspace)?;
        open.snapshot = open
            .storage
            .publish(Some(&open.snapshot), &updated.encode(&context)?)
            .map_err(|error| error.to_string())?;
        open.footprint = updated;
        Ok(())
    }
}

/// vmcrate stages its own private registry before launching the engine.
/// Adopt no existing provider state; an exactly bound registry-only slot is
/// merely the local destination for a fresh v2 create.
fn require_project_slot(
    instance: &Path,
    machine: &MachineBinding,
    attempt: &str,
) -> Result<(), String> {
    let mut entries = fs::read_dir(instance).map_err(|error| error.to_string())?;
    let Some(entry) = entries
        .next()
        .transpose()
        .map_err(|error| error.to_string())?
    else {
        return Err("existing Firecracker slot is not a fresh registry-only slot".into());
    };
    if entry.file_name() != "instance.conf" || entries.next().is_some() {
        return Err("existing Firecracker slot has unresolved or legacy provider state".into());
    }
    if exact_project_registry(instance, machine, attempt)?.is_none() {
        return Err("existing Firecracker slot lacks its project registry".into());
    }
    Ok(())
}

fn read_private_control_file(path: &Path) -> Result<Option<String>, String> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "cannot read Firecracker control file {}: {error}",
                path.display()
            ));
        }
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    // SAFETY: geteuid has no parameters or side effects.
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(format!(
            "Firecracker control file is not private and regular: {}",
            path.display()
        ));
    }
    const MAX_RECORD: u64 = 64 * 1024;
    let mut text = String::new();
    file.take(MAX_RECORD + 1)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    if text.len() as u64 > MAX_RECORD {
        return Err(format!(
            "Firecracker control file exceeds size limit: {}",
            path.display()
        ));
    }
    Ok(Some(text))
}

fn exact_disk_record(instance: &Path, machine: &MachineBinding) -> Result<String, String> {
    let raw = read_private_control_file(&instance.join("disk.json"))?
        .ok_or("missing private Firecracker disk record")?;
    let disk: firecracker::WorkspaceIdentity = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid Firecracker disk record: {error}"))?;
    if disk.disk_id != machine.disk_id {
        return Err("Firecracker disk record differs from the exact machine disk identity".into());
    }
    Ok(sha256_hex(raw.as_bytes()))
}

fn exact_project_registry(
    instance: &Path,
    machine: &MachineBinding,
    attempt: &str,
) -> Result<Option<String>, String> {
    let Some(text) = read_private_control_file(&instance.join("instance.conf"))? else {
        return Ok(None);
    };
    let mut keys = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or("invalid Firecracker project registry line")?;
        if keys.insert(key, value).is_some() {
            return Err("duplicate Firecracker project registry key".into());
        }
    }
    let binding: serde_json::Value = serde_json::from_str(
        keys.get("DELEGATION")
            .ok_or("missing project registry delegation")?,
    )
    .map_err(|error| format!("invalid Firecracker project registry delegation: {error}"))?;
    if keys.get("OWNER_RUN_ID") != Some(&machine.owner_run_id.as_str())
        || binding["owner_run_id"].as_str() != Some(&machine.owner_run_id)
        || binding["generation"].as_str() != Some(&machine.generation)
        || keys.get("ATTEMPT_ID").copied() != Some(attempt)
    {
        return Err("Firecracker project registry is outside the exact machine attempt".into());
    }
    Ok(Some(sha256_hex(text.as_bytes())))
}

fn stage_identity(
    stage: OwnedSpawnStage<'_>,
    context: &HistoryContext<'_>,
    footprint: &Footprint,
    vmm_uid: u32,
) -> Result<(AttemptPhase, ObjectIdentity), String> {
    let attempt = footprint.current()?;
    let wanted = attempt.layout(context.state, &jail_short_id)?;
    let workspace_path = context.state.join(context.workspace_name());
    match stage {
        OwnedSpawnStage::Reserve { .. } => Err("duplicate Firecracker reservation".into()),
        OwnedSpawnStage::Prepared { layout, workspace } => {
            require_prepared_paths(&wanted, &workspace_path, layout, workspace)?;
            let jail = jail_identity(layout)?;
            Ok((
                AttemptPhase::Prepared { jail },
                object_at(workspace, false)?,
            ))
        }
        OwnedSpawnStage::LaunchUncertain => {
            let AttemptPhase::Prepared { jail } = &attempt.status else {
                return Err("Firecracker launch requires a prepared footprint".into());
            };
            if jail_identity(&wanted)? != *jail {
                return Err("Firecracker jail changed before launch".into());
            }
            Ok((
                AttemptPhase::LaunchUncertain { jail: jail.clone() },
                verify_workspace(context, footprint)?,
            ))
        }
        OwnedSpawnStage::Running {
            layout,
            workspace,
            vmm,
        } => {
            require_prepared_paths(&wanted, &workspace_path, layout, workspace)?;
            let jail = jail_identity(layout)?;
            if jail.root_directory.uid != vmm_uid {
                return Err(
                    "Firecracker jail root does not belong to the configured VMM identity".into(),
                );
            }
            Ok((
                AttemptPhase::Running {
                    jail,
                    process: process_identity(vmm)?,
                },
                verify_workspace(context, footprint)?,
            ))
        }
    }
}

fn require_prepared_paths(
    expected: &FirecrackerLayout,
    expected_disk: &Path,
    layout: &FirecrackerLayout,
    workspace: &Path,
) -> Result<(), String> {
    if layout != expected || workspace != expected_disk {
        return Err("provider stage does not match the reserved Firecracker layout".into());
    }
    Ok(())
}

fn machine_from_instance(name: &str, record: &Instance) -> Result<Option<MachineBinding>, String> {
    let Some(owner) = &record.owner_run_id else {
        return Ok(None);
    };
    let generation = record
        .generation
        .clone()
        .ok_or("missing Firecracker generation")?;
    let disk_id = record
        .disk_id
        .clone()
        .ok_or("missing Firecracker disk identity")?;
    Ok(Some(MachineBinding {
        name: name.into(),
        owner_run_id: owner.clone(),
        generation,
        disk_id,
    }))
}

fn check_stop_history(
    paths: &ResolvedPaths,
    context: &HistoryContext<'_>,
    record: &Instance,
    footprint: &Footprint,
) -> Result<bool, String> {
    let current = footprint.current()?;
    if record.attempt_id.as_deref() != Some(&current.id) {
        return Err("Firecracker footprint does not name the exact Stop attempt".into());
    }
    let context_layout = current.layout(context.state, &jail_short_id)?;
    if context_layout.vsock_socket != record.socket_path {
        return Err("Firecracker Stop endpoint differs from the durable footprint".into());
    }
    let (jail, process, preserved) = match &current.status {
        AttemptPhase::Running { jail, process } => (jail, process, None),
        AttemptPhase::Terminal {
            jail,
            process,
            receipt,
        } => (jail, process, Some(receipt)),
        _ => return Err("Firecracker footprint was not observed running".into()),
    };
    check_namespace(process)?;
    verify_workspace(context, footprint)?;
    if record.pid != process.pid
        || record.proc_start != Some(process.start_ticks)
        || jail_identity(&context_layout)? != *jail
    {
        return Err("Firecracker Stop identity does not match the durable footprint".into());
    }
    if let Some(preserved) = preserved
        && verified_receipt(paths, context.machine, &current.id)? != *preserved
    {
        return Err("Firecracker footprint terminal receipt changed".into());
    }
    Ok(preserved.is_some())
}

pub(crate) fn verify_stop(
    name: &str,
    record: &Instance,
    paths: &ResolvedPaths,
) -> Result<bool, String> {
    let Some(machine) = machine_from_instance(name, record)? else {
        return Ok(false);
    };
    let storage =
        FootprintStore::open(&paths.state_dir, name).map_err(|error| error.to_string())?;
    let (_, footprint) = read_bound_history(paths, &machine, &storage)?;
    check_stop_history(
        paths,
        &context(paths, &machine, &storage),
        record,
        &footprint,
    )
}

pub(crate) fn commit_stop(
    name: &str,
    record: &Instance,
    paths: &ResolvedPaths,
) -> Result<(), String> {
    let Some(machine) = machine_from_instance(name, record)? else {
        return Ok(());
    };
    let storage =
        FootprintStore::open(&paths.state_dir, name).map_err(|error| error.to_string())?;
    let (snapshot, footprint) = read_bound_history(paths, &machine, &storage)?;
    let context = &context(paths, &machine, &storage);
    if check_stop_history(paths, context, record, &footprint)? {
        return Ok(());
    }
    let current = footprint.current()?;
    let AttemptPhase::Running { jail, process } = &current.status else {
        return Err("Firecracker footprint lacks a running identity".into());
    };
    let receipt = verified_receipt(paths, &machine, &current.id)?;
    let updated = footprint.advance(
        context,
        &current.id,
        AttemptPhase::Terminal {
            jail: jail.clone(),
            process: process.clone(),
            receipt,
        },
        verify_workspace(context, &footprint)?,
    )?;
    storage
        .publish(Some(&snapshot), &updated.encode(context)?)
        .map_err(|error| error.to_string())?;
    Ok(())
}

use crate::firecracker_purge_v2 as purge;

fn purge_binding(
    target: &crate::purge_guard::PurgeTarget<'_>,
) -> Result<purge::PurgeBinding, String> {
    let owner = target
        .owner
        .filter(|owner| !owner.trim().is_empty())
        .ok_or("exact Firecracker owner is required")?;
    let disk = target
        .disk_id
        .filter(|disk| crate::is_valid_attempt_id(disk))
        .ok_or("exact Firecracker disk identity is required")?;
    let attempt = target
        .attempt
        .filter(|attempt| crate::is_valid_attempt_id(attempt))
        .ok_or("exact Firecracker attempt is required")?;
    Ok(purge::PurgeBinding {
        name: target.name.to_owned(),
        owner: owner.to_owned(),
        generation: target.generation.to_owned(),
        disk: disk.to_owned(),
        current_attempt: attempt.to_owned(),
    })
}

fn machine_from_purge(binding: &purge::PurgeBinding) -> MachineBinding {
    MachineBinding {
        name: binding.name.clone(),
        owner_run_id: binding.owner.clone(),
        generation: binding.generation.clone(),
        disk_id: binding.disk.clone(),
    }
}

fn purge_file_identity(object: ObjectIdentity) -> purge::FileIdentity {
    purge::FileIdentity {
        device: object.device,
        inode: object.inode,
        uid: object.uid,
    }
}

fn to_purge_process(process: &ProcessIdentity) -> purge::ProcessIdentity {
    purge::ProcessIdentity {
        pid: process.pid,
        start_ticks: process.start_ticks,
        pid_namespace_device: process.pid_namespace_device,
        pid_namespace_inode: process.pid_namespace_inode,
    }
}

fn plan_purge(
    paths: &ResolvedPaths,
    binding: purge::PurgeBinding,
) -> Result<purge::PurgePlan, String> {
    let machine = machine_from_purge(&binding);
    let storage =
        FootprintStore::open(&paths.state_dir, &binding.name).map_err(|error| error.to_string())?;
    let (snapshot, footprint) = read_bound_history(paths, &machine, &storage)?;
    let history = &context(paths, &machine, &storage);
    let workspace = verify_workspace(history, &footprint)?;
    let latest_receipt_digest = verified_receipt(paths, &machine, &binding.current_attempt)?.sha256;
    let mut jails = Vec::new();
    for member in footprint.all_terminal(history, &binding.current_attempt)? {
        if verified_receipt(paths, &machine, &member.attempt.id)? != *member.receipt
            || jail_identity(&member.layout)? != *member.jail
        {
            return Err(
                "Firecracker Purge could not verify all historical receipts and jails".into(),
            );
        }
        jails.push(purge::JailTarget {
            attempt: member.attempt.id.clone(),
            executable_basename: member.attempt.executable.clone(),
            short_attempt_id: member.layout.short_id,
            attempt_directory: purge_file_identity(member.jail.attempt_directory),
            root_directory: purge_file_identity(member.jail.root_directory),
            receipt_digest: member.receipt.sha256.clone(),
            process: to_purge_process(member.process),
        });
    }
    let instance = paths.state_dir.join(&machine.name);
    let disk_record_digest = exact_disk_record(&instance, &machine)?;
    let instance_registry_digest =
        exact_project_registry(&instance, &machine, &binding.current_attempt)?;
    Ok(purge::PurgePlan {
        binding,
        state: purge_file_identity(history.state_directory),
        instance: purge_file_identity(identity(storage.instance_identity())),
        workspace: purge_file_identity(workspace),
        manifest_digest: sha256_hex(snapshot.bytes()),
        disk_record_digest,
        instance_registry_digest,
        latest_receipt_digest,
        jails,
    })
}

fn require_terminal_process(pid: u32, start_ticks: u64) -> Result<(), String> {
    if crate::linux_process::history_process_exited(pid, start_ticks)
        .map_err(|error| format!("Firecracker historical process proof is unavailable: {error}"))?
    {
        return Ok(());
    }
    Err("recorded Firecracker process group has not exited".into())
}

fn check_purge_process(process: &purge::ProcessIdentity) -> Result<(), String> {
    if current_namespace()? != (process.pid_namespace_device, process.pid_namespace_inode) {
        return Err("Firecracker Purge cannot verify the recorded PID namespace".into());
    }
    require_terminal_process(process.pid, process.start_ticks)
}

fn verify_purge_plan(paths: &ResolvedPaths, plan: &purge::PurgePlan) -> Result<(), String> {
    let machine = machine_from_purge(&plan.binding);
    let latest = verified_receipt(paths, &machine, &plan.binding.current_attempt)?;
    if latest.sha256 != plan.latest_receipt_digest {
        return Err("current Firecracker retirement receipt changed before Purge".into());
    }
    for jail in &plan.jails {
        if jail_short_id(&jail.attempt) != jail.short_attempt_id
            || verified_receipt(paths, &machine, &jail.attempt)?.sha256 != jail.receipt_digest
        {
            return Err("historical Firecracker Purge proof changed".into());
        }
        check_purge_process(&jail.process)?;
    }
    Ok(())
}

pub(crate) fn purge_owned(
    paths: &ResolvedPaths,
    target: &crate::purge_guard::PurgeTarget<'_>,
) -> Result<(), String> {
    if !crate::scoped_guest_stop_matches(
        target.name,
        (
            Some(target.generation),
            target.attempt,
            target.owner,
            target.disk_id,
        ),
        paths,
    ) {
        return Err("exact prior guest shutdown proof required".into());
    }
    let binding = purge_binding(target)?;
    // Verify before creating/locking files; verify the same current receipt
    // again under the lifecycle lock before preparing any cleanup.
    let current = crate::firecracker_retirement::Proof::current(target.name, paths)?;
    validate_current_stop(paths, target, &binding, &current)?;
    let held = crate::lock_instance_lifecycle(&paths.state_dir, target.name)
        .map_err(|error| error.to_string())?;
    let current = crate::firecracker_retirement::Proof::current(target.name, paths)?;
    validate_current_stop(paths, target, &binding, &current)?;
    if let Some(done) =
        purge::completed_plan(&paths.state_dir, &held, target.name, target.generation)
            .map_err(|error| error.to_string())?
    {
        if done.binding != binding {
            return Err("completed Firecracker Purge belongs to another attempt or owner".into());
        }
        let acknowledgement = crate::firecracker_retirement::Proof::verified(target.name, paths)?;
        validate_current_stop(paths, target, &binding, &acknowledgement)?;
        verify_purge_plan(paths, &done)?;
        // The journal's Done branch only confirms that live and staged
        // objects are still absent; do not rewrite retirement evidence.
        return purge::purge(&paths.state_dir, &held, &done, verify_held_jails)
            .map_err(|error| error.to_string());
    }
    let plan = match purge::pending_plan(&paths.state_dir, &held, target.name, target.generation)
        .map_err(|error| error.to_string())?
    {
        Some(plan) if plan.binding == binding => plan,
        Some(_) => {
            return Err("pending Firecracker Purge belongs to another attempt or owner".into());
        }
        None => plan_purge(paths, binding)?,
    };
    verify_purge_plan(paths, &plan)?;
    purge::purge(&paths.state_dir, &held, &plan, verify_held_jails)
        .map_err(|error| error.to_string())?;
    current.publish(paths)?;
    if !crate::reservation_provably_absent(target.name, paths) {
        return Err("Firecracker reservation changed during Purge".into());
    }
    purge::finish_after_retirement(&paths.state_dir, &held, &plan)
        .map_err(|error| error.to_string())
}

fn verify_held_jails(jails: &[purge::HeldJail<'_>]) -> std::io::Result<()> {
    for jail in jails {
        check_purge_process(&jail.target.process).map_err(std::io::Error::other)?;
        if firecracker::probe_held_api_socket(jail.root, jail.api_directory_may_be_gone)
            != firecracker::ApiProbe::Silent
        {
            return Err(std::io::Error::other(
                "held Firecracker API endpoint is not provably silent",
            ));
        }
    }
    firecracker::require_held_jails_quiet(
        jails.iter().map(|jail| jail.root),
        crate::linux_process::require_no_resident_tasks,
    )
}

fn validate_current_stop(
    paths: &ResolvedPaths,
    target: &crate::purge_guard::PurgeTarget<'_>,
    binding: &purge::PurgeBinding,
    current: &crate::firecracker_retirement::Proof,
) -> Result<(), String> {
    if !current.matches(target)
        || target.flushed && current.receipt.flush != "confirmed"
        || !crate::scoped_guest_stop_matches(
            target.name,
            (
                Some(&binding.generation),
                Some(&binding.current_attempt),
                Some(&binding.owner),
                Some(&binding.disk),
            ),
            paths,
        )
    {
        return Err("exact prior guest shutdown proof required".into());
    }
    Ok(())
}

/// Build durable-state inputs from a benign fixture child and actual test
/// files. Synthetic receipt bytes exercise readers, not guest shutdown.
#[cfg(test)]
pub(crate) fn publish_test_footprint(
    paths: &ResolvedPaths,
    machine: &MachineBinding,
    attempt: &str,
    process: (u32, u64),
    prior_receipt: Option<&[u8]>,
) -> Vec<u8> {
    use std::os::unix::fs::PermissionsExt as _;

    let state = &paths.state_dir;
    let slot = state.join(&machine.name);
    for dir in [state, &slot] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let metadata = slot.join("disk.json");
    fs::write(
        &metadata,
        serde_json::to_vec(&firecracker::WorkspaceIdentity {
            disk_id: machine.disk_id.clone(),
            digest: "fixture".into(),
        })
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(metadata, fs::Permissions::from_mode(0o600)).unwrap();
    let storage = FootprintStore::open(state, &machine.name).unwrap();
    let context = context(paths, machine, &storage);
    let workspace = state.join(context.workspace_name());
    fs::write(&workspace, b"disk").unwrap();
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o600)).unwrap();
    let workspace = object_at(&workspace, false).unwrap();
    let exec = firecracker::exec_file_name(&crate::firecracker_configured_bin(paths)).unwrap();
    let candidate = Attempt::reserved(attempt.into(), exec);
    let layout = candidate.layout(state, &jail_short_id).unwrap();
    fs::create_dir_all(layout.jail_root.join("run")).unwrap();
    let jail = jail_identity(&layout).unwrap();
    let (pid_namespace_device, pid_namespace_inode) = current_namespace().unwrap();
    let process = ProcessIdentity {
        pid: process.0,
        start_ticks: process.1,
        pid_namespace_device,
        pid_namespace_inode,
    };
    let mut footprint = Footprint::reserve_first(&context, candidate).unwrap();
    for phase in [
        AttemptPhase::Prepared { jail: jail.clone() },
        AttemptPhase::LaunchUncertain { jail: jail.clone() },
        AttemptPhase::Running {
            jail: jail.clone(),
            process: process.clone(),
        },
    ] {
        footprint = footprint
            .advance(&context, attempt, phase, workspace)
            .unwrap();
    }
    if let Some(receipt) = prior_receipt {
        footprint = footprint
            .advance(
                &context,
                attempt,
                AttemptPhase::Terminal {
                    jail,
                    process,
                    receipt: TerminalReceiptRef {
                        sha256: sha256_hex(receipt),
                    },
                },
                workspace,
            )
            .unwrap();
    }
    let bytes = footprint.encode(&context).unwrap();
    let old = storage.read().unwrap();
    storage.publish(old.as_ref(), &bytes).unwrap();
    bytes
}
