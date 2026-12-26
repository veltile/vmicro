//! P2 no-provider single fresh Create preparation. The broker session
//! client will use this held scope; no production caller or provider path
//! may derive authorization from the parsed specimen.
#![allow(dead_code, reason = "P2 root-authorized session client not wired")]

mod native;
mod wire;

use crate::firecracker_launch_journal::{Binding, LaunchScope, lock_existing};
use crate::{ResolvedPaths, SpawnInput, decode_firecracker_spawn_spec};
use std::path::{Component, Path, PathBuf};

const MAX_SPAWN_BYTES: usize = 16 * 1024;
const SPAWN_KEYS: [&str; 13] = [
    "attempt_id",
    "cpu",
    "disk_id",
    "generation",
    "image",
    "image_digest",
    "intent",
    "memory_mb",
    "name",
    "overlay",
    "owner_run_id",
    "vsock_port_id",
    "vsock_socket",
];

fn hold(message: &str) -> String {
    format!("HOLD: P2 fresh Create preparation {message}")
}

fn clean_absolute(path: &Path) -> bool {
    if !path.is_absolute()
        || path.to_str().is_none()
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return false;
    }
    let canonical: PathBuf = path.components().collect();
    canonical.as_os_str() == path.as_os_str()
}

fn exact_create_spec(state: &Path, input: &[u8]) -> Result<(Binding, SpawnInput), String> {
    if input.is_empty() || input.len() > MAX_SPAWN_BYTES {
        return Err(hold("spawn byte length differs"));
    }
    // The P2 protocol accepts exactly the app's canonical field map, then
    // still invokes the ordinary provider's existing decoder/binding.
    let raw: serde_json::Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    let object = raw
        .as_object()
        .ok_or_else(|| hold("spawn input is not a map"))?;
    if !object.keys().map(String::as_str).eq(SPAWN_KEYS)
        || serde_json::to_vec(&raw).map_err(|e| e.to_string())? != input
    {
        return Err(hold("spawn map not canonical or exact"));
    }
    let spec = decode_firecracker_spawn_spec(input)?;
    let binding = Binding::from_spec(&spec, input)?;
    let slot = state.join(&binding.name);
    let socket = slot.join("rpc.sock");
    let overlay = slot.join("overlay.img");
    if spec.intent != "create"
        || !binding
            .owner
            .strip_prefix('p')
            .is_some_and(|v| v.bytes().any(|b| b != b'0'))
        || binding.disk != binding.attempt
        || spec.cpu == 0
        || spec.memory_mb == 0
        || spec.vsock_port_id != Some(1024)
        || spec.kernel.is_some()
        || spec.rootfs.is_some()
        || spec.initrd.is_some()
        || !spec.image.as_deref().is_some_and(clean_absolute)
        || !clean_absolute(state)
        || spec.overlay.as_deref().map(Path::as_os_str) != Some(overlay.as_os_str())
        || socket.to_str() != Some(spec.vsock_socket.as_str())
        || !binding
            .image_digest
            .strip_prefix("sha256:")
            .is_some_and(|v| v.bytes().any(|b| b != b'0'))
    {
        return Err(hold("fresh Create binding, image or control scope differs"));
    }
    Ok((binding, spec))
}

fn verify_fresh(scope: &LaunchScope<'_>, binding: &Binding) -> Result<(), String> {
    // V2 is intentionally initial-Create-only even though the current engine
    // can independently validate a later generation after qualified Purge.
    scope.require_fresh().map_err(|error| error.to_string())?;
    scope
        .validate_create(binding)
        .map_err(|error| error.to_string())
}

/// Observe a bounded non-authorizing root-broker result under held custody.
/// It cannot obtain a raw guard, provider handle or detached worker. Both
/// observations are under the exact original lifecycle lock. We do not call
/// `resolve_spawn_spec` (mutable pathname image reads), `prepare_firecracker`
/// or any CID/cache/attempt/provider effect here. Root broker independently
/// qualifies held image/manifest/scope descriptors and physical safety.
fn inspect_fresh_create<T>(
    paths: &ResolvedPaths,
    input: &[u8],
    observe: impl FnOnce(&Binding, &SpawnInput, &[u8]) -> Result<T, String>,
) -> Result<T, String> {
    let (binding, spec) = exact_create_spec(&paths.state_dir, input)?;
    // Pre-provisioned namespace only. No state/locks are created by P2.
    let lock = lock_existing(&paths.state_dir, &binding.name).map_err(|e| e.to_string())?;
    let scope = LaunchScope::from_held_guard(&paths.state_dir, &binding.name, &lock)
        .map_err(|e| e.to_string())?;
    verify_fresh(&scope, &binding)?;
    let result = observe(&binding, &spec, input);
    verify_fresh(&scope, &binding)?;
    result
}

/// Real private root session preparation under the exact existing engine
/// lifecycle guard. Only a typed HOLD can emerge; never a provider permit.
fn inspect_root_hold(
    paths: &ResolvedPaths,
    input: &[u8],
    proposal: &wire::Proposal,
    opened: &wire::OpenedSession,
    files: [&std::fs::File; 3],
) -> Result<wire::PreparedHold, String> {
    inspect_fresh_create(paths, input, |_, spec, bytes| {
        let scope = paths
            .state_dir
            .parent()
            .ok_or_else(|| hold("project scope absent"))?;
        let image = spec.image.as_deref().ok_or_else(|| hold("image absent"))?;
        let body = opened.prepare_request(proposal, bytes, scope, image)?;
        wire::Request::parse(&body)?;
        let mut root = native::RootStream::open().map_err(|e| e.to_string())?;
        let boot = native::kernel_boot().map_err(|e| e.to_string())?;
        let now = native::boottime_ms().map_err(|e| e.to_string())?;
        let identity = opened.identity();
        if identity.installation != wire::hex(&root.installation())
            || identity.host_boot_id != boot
            || identity.deadline_ms <= now
        {
            return Err(hold("root session identity or lease changed"));
        }
        let raw = root
            .exchange_prepare(&body, files)
            .map_err(|e| e.to_string())?;
        let result = wire::PreparedHold::parse(
            &raw,
            native::boottime_ms().map_err(|e| e.to_string())?,
            &root.installation(),
            &boot,
            identity,
        )?;
        if native::kernel_boot().map_err(|e| e.to_string())? != boot {
            return Err(hold("host boot changed"));
        }
        root.verify().map_err(|e| e.to_string())?;
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::{Binding, ResolvedPaths, SpawnInput, exact_create_spec, inspect_fresh_create};
    use crate::firecracker_launch_journal::LifecycleGuard;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::path::{Path, PathBuf};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> std::io::Result<Self> {
            let p = std::env::temp_dir().join(format!(
                "p2-fresh-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&p)?;
            Ok(Self(p))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn input(state: &Path) -> serde_json::Value {
        let attempt = "a".repeat(32);
        serde_json::json!({
            "attempt_id":attempt,"cpu":1,"disk_id":attempt,"generation":"b".repeat(32),
            "image":"/fixture/image","image_digest":format!("sha256:{}", "c".repeat(64)),
            "intent":"create","memory_mb":512,"name":"alpha",
            "overlay":state.join("alpha/overlay.img"),"owner_run_id":format!("p{}", "d".repeat(64)),
            "vsock_port_id":1024,"vsock_socket":state.join("alpha/rpc.sock")
        })
    }

    #[test]
    fn p2_preparation_binds_canonical_exact_spawn_map_without_provider() -> std::io::Result<()> {
        let state = Path::new("/fixture/project/micro");
        let spec = input(state);
        let bytes = serde_json::to_vec(&spec)?;
        let (binding, _) = exact_create_spec(state, &bytes).map_err(std::io::Error::other)?;
        assert_eq!(binding.spec_sha256, crate::sha256_hex(&bytes));
        assert_eq!(binding.disk, binding.attempt);
        for (key, wrong) in [
            ("intent", serde_json::json!("resume")),
            ("disk_id", serde_json::json!("e".repeat(32))),
            ("overlay", serde_json::json!("/foreign/overlay.img")),
            ("image", serde_json::json!("/fixture/../image")),
            ("vsock_port_id", serde_json::json!(1026)),
            ("extra", serde_json::json!(true)),
        ] {
            let mut invalid = spec.clone();
            invalid[key] = wrong;
            assert!(
                exact_create_spec(state, &serde_json::to_vec(&invalid)?).is_err(),
                "{key}"
            );
        }
        let mut trailing = bytes;
        trailing.push(b'\n');
        assert!(exact_create_spec(state, &trailing).is_err());
        Ok(())
    }

    #[test]
    fn p2_preparation_held_initial_scope_refuses_existing_slot_without_effect()
    -> std::io::Result<()> {
        let fixture = Fixture::new()?;
        let state = fixture.0.join("state");
        let paths = ResolvedPaths {
            config_path: fixture.0.join("vmicro.toml"),
            config: crate::Config::default(),
            state_dir: state.clone(),
        };
        let bytes = serde_json::to_vec(&input(&state))?;
        let called = std::cell::Cell::new(false);
        let inspect = |binding: &Binding, _: &SpawnInput, input: &[u8]| {
            called.set(true);
            assert_eq!(binding.spec_sha256, crate::sha256_hex(input));
            Ok("fixture only, no permit")
        };
        assert!(inspect_fresh_create(&paths, &bytes, inspect).is_err());
        assert!(!called.get());
        assert!(!state.exists());
        // Explicit pre-provisioning only in the owned fixture, never P2.
        let held = LifecycleGuard::acquire(&state, "alpha", false)?;
        drop(held);
        assert_eq!(
            inspect_fresh_create(&paths, &bytes, inspect).map_err(std::io::Error::other)?,
            "fixture only, no permit"
        );
        let slot = state.join("alpha");
        let record = slot.join("fixture");
        // A stale observation cannot be returned if the held scope changes
        // between the initial check and the final check.
        let observed = inspect_fresh_create(&paths, &bytes, |_, _, _| {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&slot)
                .map_err(|error| error.to_string())?;
            std::fs::write(&record, b"untouched existing slot")
                .map_err(|error| error.to_string())?;
            Ok("stale fixture observation")
        });
        assert!(observed.is_err());
        called.set(false);
        assert!(inspect_fresh_create(&paths, &bytes, inspect).is_err());
        assert!(!called.get());
        assert_eq!(std::fs::read(&record)?, b"untouched existing slot");
        assert_eq!(std::fs::read_dir(state.join("locks"))?.count(), 1);
        assert_eq!(std::fs::read_dir(&state)?.count(), 2);
        Ok(())
    }
}
