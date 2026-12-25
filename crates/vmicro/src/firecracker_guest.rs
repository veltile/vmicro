//! Linux guest operations through the exact held current launch and API
//! peer. No operation dials a path obtained from an unbound legacy marker.
#![allow(
    clippy::redundant_pub_crate,
    reason = "Private Linux guest control API consumed by crate root"
)]

use crate::ResolvedPaths;
use crate::firecracker::{SpawnedVmm, VsockDialer};
use crate::firecracker_launch_journal::{
    ActiveLaunch, Binding, LaunchScope, RetirementInput, StopKey, lock_existing, never_created,
};
use micro_rpc::{GuestReadiness, NegotiationError, NegotiationOutcome, SerialRpcClient};
use serde_json::{Value, json};
use std::time::Duration;

fn key(binding: &Binding) -> StopKey<'_> {
    StopKey {
        generation: &binding.generation,
        attempt: &binding.attempt,
        owner: &binding.owner,
    }
}

fn attach(
    launch: &ActiveLaunch<'_>,
    attempt: &str,
    paths: &ResolvedPaths,
) -> Result<(SpawnedVmm, VsockDialer), String> {
    launch.require_new_stop().map_err(|e| e.to_string())?;
    let exec = crate::firecracker::exec_file_name(&crate::firecracker_configured_bin(paths))
        .map_err(str::to_string)?;
    let layout = crate::firecracker::firecracker_layout(
        &paths.state_dir,
        &exec,
        &crate::jail_short_id(attempt),
    )?;
    if launch.instance().socket_path != layout.vsock_socket {
        return Err("HOLD: guest endpoint differs from committed attempt".into());
    }
    let expected = launch.wire_provider();
    let provider = SpawnedVmm::reattach(
        &layout,
        paths.config.fc_uid.unwrap_or(1000),
        paths.config.fc_gid.unwrap_or(1000),
        expected,
    )?;
    Ok((
        provider,
        VsockDialer::owned(layout.vsock_socket, 1024, expected),
    ))
}

fn verify(launch: &ActiveLaunch<'_>, provider: &SpawnedVmm) -> Result<(), String> {
    launch.verify().map_err(|e| e.to_string())?;
    launch.require_new_stop().map_err(|e| e.to_string())?;
    if provider.provider_witness()? != launch.wire_provider() {
        return Err("HOLD: guest provider changed during operation".into());
    }
    Ok(())
}

fn exact_binding(
    scope: &LaunchScope<'_>,
    owner: Option<&str>,
    attempt: Option<&str>,
    generation: Option<&str>,
) -> Result<Binding, String> {
    let (Some(owner), Some(attempt)) = (owner, attempt) else {
        return Err("HOLD: exact owner and attempt are required".into());
    };
    let latest = scope
        .latest_binding()
        .map_err(|e| e.to_string())?
        .ok_or("HOLD: no committed launch history")?;
    if latest.owner != owner
        || latest.attempt != attempt
        || generation.is_some_and(|g| latest.generation != g)
    {
        return Err("HOLD: requested guest differs from exact current launch".into());
    }
    Ok(latest)
}

/// Hold the lifecycle lock from admission through final re-observation.
/// Serial RPC uses one request per connection; each underlying dial itself
/// verifies this same committed provider PIDFD before any guest bytes.
pub(super) fn with_client<T>(
    name: &str,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
    call: impl FnOnce(&SerialRpcClient<VsockDialer>) -> Result<T, String>,
) -> Result<T, String> {
    let held = lock_existing(&paths.state_dir, name).map_err(|e| e.to_string())?;
    let scope =
        LaunchScope::from_held_guard(&paths.state_dir, name, &held).map_err(|e| e.to_string())?;
    let binding = exact_binding(&scope, owner, attempt, None)?;
    let launch = scope.active(key(&binding)).map_err(|e| e.to_string())?;
    let (provider, dialer) = attach(&launch, &binding.attempt, paths)?;
    let result = call(&SerialRpcClient::new(dialer))?;
    verify(&launch, &provider)?;
    Ok(result)
}

fn unknown(name: &str) -> Value {
    json!({"schema_version":2,"name":name,"state":"process_unknown","pid":null,"image":null,"agent":{"peer":"unknown","exec2":false,"flush":false}})
}

fn absence(name: &str) -> Value {
    json!({"schema_version":2,"name":name,"state":"absent","pid":null,"image":null,"agent":{"peer":"unknown","exec2":false,"flush":false}})
}

#[cfg_attr(test, allow(dead_code))]
pub(super) fn observe(name: &str, paths: &ResolvedPaths) -> Result<Value, String> {
    let held = match lock_existing(&paths.state_dir, name) {
        Ok(held) => held,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            never_created(&paths.state_dir, name).map_err(|e| e.to_string())?;
            return Ok(absence(name));
        }
        Err(error) => return Err(error.to_string()),
    };
    let scope =
        LaunchScope::from_held_guard(&paths.state_dir, name, &held).map_err(|e| e.to_string())?;
    let Some(binding) = scope.latest_binding().map_err(|e| e.to_string())? else {
        return Err("HOLD: retained lifecycle lock without launch history".into());
    };
    let expected = RetirementInput {
        name,
        generation: &binding.generation,
        attempt: &binding.attempt,
        owner: &binding.owner,
        disk: &binding.disk,
    };
    if let Some(raw) = crate::firecracker_retirement::read_completed(&scope, &expected)
        .map_err(|e| e.to_string())?
    {
        let completion: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let mut result = absence(name);
        result["retired"] = json!({"schema_version":1,"name":name,"generation":binding.generation,"attempt_id":binding.attempt,"owner_run_id":binding.owner,"disk_id":binding.disk});
        result["retirement_completion"] = completion;
        return Ok(result);
    }
    let launch = scope.active(key(&binding)).map_err(|e| e.to_string())?;
    let mut result = unknown(name);
    result["generation"] = binding.generation.clone().into();
    result["attempt_id"] = binding.attempt.clone().into();
    result["owner_run_id"] = binding.owner.clone().into();
    result["disk_id"] = binding.disk.clone().into();
    result["pid"] = launch.instance().pid.into();
    result["image"] = launch.instance().image.clone().into();
    if launch.qualified_stopped().map_err(|e| e.to_string())? {
        result["state"] = "stopped".into();
        return Ok(result);
    }
    let (state, agent) = observe_agent(&launch, &binding.attempt, paths, &result["agent"])?;
    result["state"] = state.into();
    result["agent"] = agent;
    Ok(result)
}

fn observe_agent(
    launch: &ActiveLaunch<'_>,
    attempt: &str,
    paths: &ResolvedPaths,
    unknown_agent: &Value,
) -> Result<(&'static str, Value), String> {
    let (provider, dialer) = attach(launch, attempt, paths)?;
    let response = SerialRpcClient::new(dialer).negotiate(Duration::from_secs(1));
    verify(launch, &provider)?;
    let outcome = match response {
        Ok(NegotiationOutcome::V1Peer) => {
            ("running", json!({"peer":"v1","exec2":false,"flush":false}))
        }
        Ok(outcome @ NegotiationOutcome::V2 { features }) => {
            let readiness = GuestReadiness::from_negotiation(&outcome);
            (
                "running",
                json!({"peer":"v2","features":format!("0x{features:02x}"),"exec2":readiness.exec2_ready,"flush":readiness.flush_ready}),
            )
        }
        Err(NegotiationError::MalformedReply(_)) => (
            "running",
            json!({"peer":"malformed","exec2":false,"flush":false}),
        ),
        Err(_) => ("agent_unreachable", unknown_agent.clone()),
    };
    Ok(outcome)
}

#[allow(clippy::print_stdout)]
pub(super) fn status(name: &str, paths: &ResolvedPaths) -> u8 {
    if crate::validate_name(name).is_err() {
        return 2;
    }
    let observation = observe(name, paths).unwrap_or_else(|_| unknown(name));
    let absent = observation["state"] == "absent";
    println!("{observation}");
    if absent { 129 } else { 0 }
}

#[allow(clippy::print_stdout)]
pub(super) fn stats(
    name: &str,
    owner: Option<&str>,
    attempt: Option<&str>,
    paths: &ResolvedPaths,
) -> u8 {
    let response = with_client(name, owner, attempt, paths, |client| {
        client
            .guest_stats(Duration::from_secs(1))
            .map_err(|e| e.to_string())
    });
    let (status, sample) = match response {
        Ok(Some(sample)) => (
            "ok",
            json!({"cpu_total_ticks":sample.cpu_ticks.map(|ticks|ticks.0),"cpu_busy_ticks":sample.cpu_ticks.map(|ticks|ticks.1),"uptime_ms":sample.uptime_ms,"mem_total_bytes":sample.mem_total_bytes,"mem_available_bytes":sample.mem_available_bytes}),
        ),
        Ok(None) => ("unsupported", Value::Null),
        Err(_) => ("record_error", Value::Null),
    };
    println!(
        "{}",
        json!({"schema_version":1,"name":name,"source":"guest","status":status,"sample":sample})
    );
    0
}

#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(super) fn logs(
    name: &str,
    owner: &str,
    generation: &str,
    attempt: &str,
    paths: &ResolvedPaths,
) -> u8 {
    match logs_scoped(name, owner, generation, attempt, paths) {
        Ok(page) => {
            let events:Vec<_>=page.events.iter().map(|event|json!({"sequence":event.sequence,"millis":event.millis,"kind":event.kind.label()})).collect();
            println!(
                "{}",
                json!({"schema_version":1,"name":name,"owner_run_id":owner,"generation":generation,"attempt_id":attempt,"source":"live_agent","oldest":page.oldest,"next":page.next,"events":events})
            );
            0
        }
        Err(micro_rpc::guest_logs::LogError::Unsupported) => 131,
        Err(_) => {
            eprintln!("bound guest logs unavailable or unconfirmed");
            2
        }
    }
}
fn logs_scoped(
    name: &str,
    owner: &str,
    generation: &str,
    attempt: &str,
    paths: &ResolvedPaths,
) -> Result<micro_rpc::guest_logs::LogPage, micro_rpc::guest_logs::LogError> {
    use micro_rpc::{ByteStreamDialer as _, guest_logs::LogError};
    let held = lock_existing(&paths.state_dir, name).map_err(|_| LogError::Transport)?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, name, &held)
        .map_err(|_| LogError::Transport)?;
    let binding = exact_binding(&scope, Some(owner), Some(attempt), Some(generation))
        .map_err(|_| LogError::Transport)?;
    let launch = scope
        .active(key(&binding))
        .map_err(|_| LogError::Transport)?;
    let (provider, dialer) = attach(&launch, attempt, paths).map_err(|_| LogError::Transport)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut stream = dialer.dial(deadline).map_err(|_| LogError::Transport)?;
    let page = micro_rpc::guest_logs::read_logs(&mut stream, 0, deadline)?;
    verify(&launch, &provider).map_err(|_| LogError::Transport)?;
    Ok(page)
}

/// Exact peer identification for the separate policy-authorized host broker.
/// This type alone grants no route permission.
#[allow(
    dead_code,
    reason = "H4 route policy coordinator is integrated separately"
)]
#[derive(Clone, Copy)]
pub(super) struct RouteTarget<'a> {
    pub name: &'a str,
    pub owner: &'a str,
    pub generation: &'a str,
    pub attempt: &'a str,
}

#[allow(dead_code, reason = "H4 route coordinator integration")]
pub(super) struct HeldRoutePeer<'a> {
    target: RouteTarget<'a>,
    launch: &'a ActiveLaunch<'a>,
    provider: SpawnedVmm,
    dialer: VsockDialer,
}

#[allow(dead_code, reason = "H4 route coordinator integration")]
impl<'a> HeldRoutePeer<'a> {
    pub(super) const fn target(&self) -> RouteTarget<'a> {
        self.target
    }
    pub(super) const fn boot_discriminator(&self) -> [u8; 16] {
        self.launch.boot_discriminator()
    }
    /// Existing committed launch schemas do not bind route projection
    /// bytes to actual guest boot. No runtime path may substitute a caller
    /// digest, reconstruct from its policy, or promote unmanaged metadata.
    pub(super) fn committed_route_projection(&self) -> Result<[u8; 32], String> {
        self.verify()?;
        Err("HOLD: committed launch has no verified route boot projection".into())
    }
    pub(super) fn verify(&self) -> Result<(), String> {
        verify(self.launch, &self.provider)
    }
    pub(super) fn dial(
        &self,
        deadline: std::time::Instant,
    ) -> std::io::Result<crate::firecracker::VsockStream> {
        use micro_rpc::ByteStreamDialer as _;
        self.verify().map_err(std::io::Error::other)?;
        self.dialer.dial(deadline)
    }
}

/// The caller supplies independently authorized route policy, not merely
/// these identities. A deterministic lock order serializes with stop/resume.
#[allow(dead_code, reason = "H4 route coordinator integration")]
pub(super) fn with_two_committed_attempts<T>(
    paths: &ResolvedPaths,
    one: RouteTarget<'_>,
    two: RouteTarget<'_>,
    call: impl FnOnce(&HeldRoutePeer<'_>, &HeldRoutePeer<'_>) -> Result<T, String>,
) -> Result<T, String> {
    if one.name == two.name {
        return Err("HOLD: route must address distinct held attempts".into());
    }
    let (first, second, reversed) = if one.name < two.name {
        (one, two, false)
    } else {
        (two, one, true)
    };
    let first_lock = lock_existing(&paths.state_dir, first.name).map_err(|e| e.to_string())?;
    let second_lock = lock_existing(&paths.state_dir, second.name).map_err(|e| e.to_string())?;
    let first_scope = LaunchScope::from_held_guard(&paths.state_dir, first.name, &first_lock)
        .map_err(|e| e.to_string())?;
    let second_scope = LaunchScope::from_held_guard(&paths.state_dir, second.name, &second_lock)
        .map_err(|e| e.to_string())?;
    let a = exact_binding(
        &first_scope,
        Some(first.owner),
        Some(first.attempt),
        Some(first.generation),
    )?;
    let b = exact_binding(
        &second_scope,
        Some(second.owner),
        Some(second.attempt),
        Some(second.generation),
    )?;
    let first_launch = first_scope.active(key(&a)).map_err(|e| e.to_string())?;
    let second_launch = second_scope.active(key(&b)).map_err(|e| e.to_string())?;
    let (provider, dialer) = attach(&first_launch, first.attempt, paths)?;
    let first_peer = HeldRoutePeer {
        target: first,
        launch: &first_launch,
        provider,
        dialer,
    };
    let (provider, dialer) = attach(&second_launch, second.attempt, paths)?;
    let second_peer = HeldRoutePeer {
        target: second,
        launch: &second_launch,
        provider,
        dialer,
    };
    first_peer.verify()?;
    second_peer.verify()?;
    let result = if reversed {
        call(&second_peer, &first_peer)
    } else {
        call(&first_peer, &second_peer)
    }?;
    first_peer.verify()?;
    second_peer.verify()?;
    Ok(result)
}
