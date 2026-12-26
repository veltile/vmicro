//! Exact held Linux Stop, not a path-based cleanup. The public Linux
//! qualification gate remains closed pending full integrated lifecycle.

use crate::ResolvedPaths;
use crate::firecracker::SpawnedVmm;
use crate::firecracker::VsockDialer;
use crate::firecracker::exec_file_name;
use crate::firecracker::firecracker_layout;
use crate::firecracker_configured_bin;
use crate::firecracker_launch_journal::ActiveLaunch;
use crate::firecracker_launch_journal::LaunchScope;
use crate::firecracker_launch_journal::StopKey;
use crate::firecracker_launch_journal::lock_existing;
use crate::firecracker_launch_journal::route_fence::require_route_free;
use crate::jail_short_id;
use micro_rpc::{ByteStreamDialer, shutdown_guest_checked};
use std::time::Duration;
use std::time::Instant;

/// Consume only explicit name/generation/owner/attempt and re-read the
/// committed launch. The terminal result leaves the marker and artifacts for
/// later exact retirement; no path removal or reservation release here.
#[allow(
    clippy::redundant_pub_crate,
    reason = "Private Linux provider entry point used by crate-root CLI"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "Matches the pinned Stop command operands without introducing a parallel CLI shape"
)]
pub(super) fn stop(
    name: &str,
    generation: Option<&str>,
    attempt: Option<&str>,
    owner: Option<&str>,
    flush: bool,
    paths: &ResolvedPaths,
) -> Result<Vec<u8>, String> {
    if !flush {
        return Err(
            "HOLD: managed Linux Stop requires confirmed guest root and workspace flush".into(),
        );
    }
    let (Some(generation), Some(attempt), Some(owner)) = (generation, attempt, owner) else {
        return Err("HOLD: Linux Stop requires exact generation, attempt and owner".into());
    };
    {
        let lock = lock_existing(&paths.state_dir, name).map_err(|error| describe(&error))?;
        require_route_free(&lock).map_err(|error| describe(&error))?;
        let scope = LaunchScope::from_held_guard(&paths.state_dir, name, &lock)
            .map_err(|error| describe(&error))?;
        let launch = scope
            .active(StopKey {
                generation,
                attempt,
                owner,
            })
            .map_err(|error| describe(&error))?;
        if launch
            .terminal_replay()
            .map_err(|error| describe(&error))?
            .is_none()
        {
            stop_and_observe(&launch, attempt, paths)?;
        }
    }
    // The supervisor must acquire its own lifecycle lock to persist the
    // real child status. Our scoped ACK is already durable; no resend.
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        match join_wait(
            paths,
            name,
            StopKey {
                generation,
                attempt,
                owner,
            },
        ) {
            Ok(terminal) => return Ok(terminal),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::NotFound
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(error) => return Err(describe(&error)),
        }
    }
}

fn join_wait(paths: &ResolvedPaths, name: &str, key: StopKey<'_>) -> std::io::Result<Vec<u8>> {
    let lock = lock_existing(&paths.state_dir, name)?;
    // This is the Stop caller's own final receipt publication, not the
    // supervisor's independent reaper. Keep a new fence HOLD after unlock.
    require_route_free(&lock)?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, name, &lock)?;
    scope.active(key)?.join_reaper()
}

fn stop_and_observe(
    launch: &ActiveLaunch<'_>,
    attempt: &str,
    paths: &ResolvedPaths,
) -> Result<Vec<u8>, String> {
    launch
        .require_new_stop()
        .map_err(|error| describe(&error))?;
    let exec = exec_file_name(&firecracker_configured_bin(paths)).map_err(str::to_string)?;
    let layout = firecracker_layout(&paths.state_dir, &exec, &jail_short_id(attempt))?;
    if launch.instance().socket_path != layout.vsock_socket {
        return Err("HOLD: committed guest endpoint does not match this attempt".into());
    }
    let expected = launch.wire_provider();
    let provider = SpawnedVmm::reattach(
        &layout,
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
        expected,
    )?;
    let mut stream = VsockDialer::owned(layout.vsock_socket, 1024, expected)
        .dial(Instant::now() + Duration::from_secs(3))
        .map_err(|error| describe(&error))?;
    let request = launch
        .shutdown_request()
        .map_err(|error| describe(&error))?;
    let mut stop = None;
    let acknowledgement = shutdown_guest_checked(
        &mut stream,
        request,
        Instant::now() + Duration::from_secs(12),
        || {
            if provider.provider_witness().map_err(std::io::Error::other)? != expected {
                return Err(std::io::Error::other(
                    "provider changed before guest shutdown",
                ));
            }
            let published = launch.record_stop(request)?;
            published.verify()?;
            stop = Some(published);
            Ok(())
        },
    )
    .map_err(|error| format!("HOLD: exact guest shutdown acknowledgement unavailable: {error}"))?;
    let stop = stop.ok_or("HOLD: guest shutdown was not preceded by durable intent")?;
    let exited =
        provider.observe_guest_poweroff(expected, Instant::now() + Duration::from_secs(5))?;
    stop.record_terminal(acknowledgement, &exited)
        .map_err(|error| describe(&error))
}

fn describe(error: &std::io::Error) -> String {
    format!("HOLD: Linux Stop evidence unavailable: {error}")
}
