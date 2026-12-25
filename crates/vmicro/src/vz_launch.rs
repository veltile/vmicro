//! Native macOS VZ spawn translation and exec handoff.

use super::{
    OwnershipExpected, ResolvedPaths, SpawnInput, append_log, pin_spawn_bundle, purge_history,
    read_exact_receipt, reservation_path, resolve_spawn_spec, runtime_path,
    verify_resume_ownership,
};
use serde::Serialize;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
struct HelperSpawnSpec<'a> {
    intent: &'a str,
    image_digest: Option<&'a str>,
    expected_disk_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resume_from_attempt_id: Option<&'a str>,
    kernel: &'a std::path::Path,
    initrd: &'a Option<PathBuf>,
    rootfs: &'a std::path::Path,
    cpu: u32,
    memory_mb: u32,
    name: &'a str,
    overlay: &'a Option<PathBuf>,
    vsock_socket: &'a str,
    vsock_port_id: u16,
    owner_run_id: &'a Option<String>,
    generation: &'a Option<String>,
    attempt_id: &'a Option<String>,
}

// Consumed across the crate-root boundary from a non-exportable bin-crate
// module tree; `clippy::redundant_pub_crate` cannot model that use.
// CLI console contract: this function writes the pinned stderr protocol lines.
// Structural debt (r11-s3 inventory): long CLI/provider orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::print_stderr)]
#[allow(clippy::redundant_pub_crate)]
pub(super) fn spawn(paths: &ResolvedPaths) -> u8 {
    let mut input = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut input) {
        eprintln!("spawn: stdin: {e}");
        return 2;
    }
    let spec: SpawnInput = match serde_json::from_slice(&input) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("spawn: invalid spec: {e}");
            return 2;
        }
    };
    let (kernel, rootfs, spec) = match resolve_spawn_spec(spec) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spawn: {e}");
            return 2;
        }
    };
    #[cfg(target_os = "macos")]
    if let Err(error) = purge_history::require_no_pending_purge(
        &paths.state_dir,
        &spec.name,
        spec.intent == "create",
    ) {
        eprintln!(
            "spawn: purge admission for {} is blocked or unavailable: {error}",
            spec.name
        );
        return 2;
    }
    let managed_resume = spec.intent == "resume" && spec.owner_run_id.is_some();
    if !managed_resume
        && let Some(attempt) = spec.attempt_id.as_deref()
        && !matches!(read_exact_receipt(&spec.name, attempt, paths), Ok(None))
    {
        eprintln!("spawn: attempt already has a stop receipt or its evidence is unknown");
        return 2;
    }
    if spec.intent == "create" {
        let slot = paths.state_dir.join(&spec.name);
        let receipt = paths
            .state_dir
            .join("receipts")
            .join(format!("{}.json", spec.name));
        let reservation = reservation_path(&spec.name, paths);
        let scoped_receipt = paths.state_dir.join("receipts").join(&spec.name);
        let artifact = |path: &std::path::Path| !matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
        if [
            slot.join("instance.json"),
            slot.join("disk.json"),
            slot.join("overlay.img"),
            reservation,
        ]
        .iter()
        .any(|path| artifact(path))
        {
            eprintln!("spawn: create refused; instance slot already has lifecycle artifacts");
            if let Some(generation) = spec.generation.as_deref()
                && purge_history::has_retained_retirement(&paths.state_dir, &spec.name, generation)
                    .is_ok_and(|retained| retained)
            {
                eprintln!(
                    "spawn: generation has retained purge history; it does not authorize creation"
                );
            }
            return 2;
        }
        if artifact(&receipt) || artifact(&scoped_receipt) {
            let (Some(owner), Some(generation), Some(attempt)) = (
                spec.owner_run_id.as_deref(),
                spec.generation.as_deref(),
                spec.attempt_id.as_deref(),
            ) else {
                eprintln!("spawn: create refused; instance slot already has lifecycle artifacts");
                return 2;
            };
            if let Err(error) = crate::purge_journal::recreation_evidence(
                &paths.state_dir,
                &spec.name,
                Some((owner, generation, attempt)),
            ) {
                eprintln!(
                    "spawn: create refused; instance slot already has lifecycle artifacts: {error}"
                );
                return 2;
            }
        }
    }
    if spec.intent == "resume"
        && (spec.disk_id.is_none()
            || spec.overlay.as_deref()
                != Some(
                    paths
                        .state_dir
                        .join(&spec.name)
                        .join("overlay.img")
                        .as_path(),
                )
            || (!managed_resume
                && !verify_resume_ownership(
                    &spec.name,
                    &OwnershipExpected {
                        generation: spec.generation.as_deref(),
                        attempt_id: None,
                        owner_run_id: spec.owner_run_id.as_deref(),
                        disk_id: spec.disk_id.as_deref(),
                    },
                    spec.attempt_id.as_deref(),
                    paths,
                )))
    {
        eprintln!("spawn: resume ownership proof missing or mismatched");
        return 2;
    }
    // Legacy ownerless resume remains isolated from managed authority. A
    // historical ordinary receipt can't authorize a new managed launch.
    let resume_from_attempt = if managed_resume {
        let (Some(owner), Some(generation), Some(attempt), Some(disk)) = (
            spec.owner_run_id.as_ref(),
            spec.generation.as_ref(),
            spec.attempt_id.as_ref(),
            spec.disk_id.as_ref(),
        ) else {
            eprintln!(
                "spawn: managed VZ Resume requires exact owner, generation, attempt and disk"
            );
            return 2;
        };
        let next = purge_history::PurgeBinding {
            name: spec.name.clone(),
            owner_run_id: owner.clone(),
            generation: generation.clone(),
            attempt_id: attempt.clone(),
            disk_id: disk.clone(),
        };
        match crate::purge_journal::managed_vz_resume_preflight(&paths.state_dir, &next) {
            Ok(previous) => Some(previous),
            Err(error) => {
                eprintln!(
                    "spawn: resume ownership proof missing or mismatched; managed VZ Resume proof refused: {error}"
                );
                return 2;
            }
        }
    } else {
        None
    };
    let (kernel, rootfs) = match pin_spawn_bundle(kernel, rootfs, &spec, paths) {
        Ok(bundle) => bundle,
        Err(error) => {
            eprintln!("spawn: cannot pin boot bundle: {error}");
            return 2;
        }
    };
    if !spec.forwards.is_empty() {
        eprintln!("spawn: port forwards are not supported on this provider");
        return 2;
    }
    let helper_spec = HelperSpawnSpec {
        intent: &spec.intent,
        image_digest: spec.image_digest.as_deref(),
        expected_disk_id: spec.disk_id.as_deref(),
        resume_from_attempt_id: resume_from_attempt.as_deref(),
        kernel: &kernel,
        initrd: &spec.initrd,
        rootfs: &rootfs,
        cpu: spec.cpu,
        memory_mb: spec.memory_mb,
        name: &spec.name,
        overlay: &spec.overlay,
        vsock_socket: &spec.vsock_socket,
        vsock_port_id: spec.vsock_port_id.unwrap_or(1024),
        owner_run_id: &spec.owner_run_id,
        generation: &spec.generation,
        attempt_id: &spec.attempt_id,
    };
    let bytes = match serde_json::to_vec(&helper_spec) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("spawn: encode spec: {e}");
            return 2;
        }
    };
    let (helper, runtime_source) = match runtime_path(paths) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("spawn: {e}");
            return 2;
        }
    };
    append_log(
        &paths.state_dir,
        &format!(
            "vmicro: runtime={} (source={runtime_source})",
            helper.display()
        ),
    );
    let error = exec_with_stdin(&helper, &bytes, &paths.state_dir);
    eprintln!("spawn: failed to exec runtime: {error}");
    2
}

fn exec_with_stdin(
    helper: &std::path::Path,
    bytes: &[u8],
    state_dir: &std::path::Path,
) -> std::io::Error {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == -1 {
        return std::io::Error::last_os_error();
    }
    let reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let child = unsafe { libc::fork() };
    if child == -1 {
        return std::io::Error::last_os_error();
    }
    if child == 0 {
        drop(reader);
        let mut writer = writer;
        let _ = writer.write_all(bytes);
        unsafe { libc::_exit(0) }
    }
    drop(writer);
    let stdin_fd = reader.as_raw_fd();
    if unsafe { libc::dup2(stdin_fd, libc::STDIN_FILENO) } == -1 {
        return std::io::Error::last_os_error();
    }
    std::mem::forget(reader);
    let mut command = std::process::Command::new(helper);
    command.arg("spawn");
    command.env("VMICRO_STATE_DIR", state_dir);
    command.exec()
}
