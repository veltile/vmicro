use super::*;
use crate::firecracker::DirectLaunchGuard;
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Sandbox(std::path::PathBuf);

impl Sandbox {
    fn new() -> io::Result<Self> {
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("vlj-{}-{serial}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn binding(name: &str) -> Binding {
    Binding {
        name: name.into(),
        generation: "a".repeat(32),
        owner: format!("p{}", "b".repeat(64)),
        attempt: "1".repeat(32),
        disk: "1".repeat(32),
        image_digest: format!("sha256:{}", "2".repeat(64)),
        spec_sha256: "3".repeat(64),
    }
}

#[test]
fn all_zero_owner_never_forms_a_canonical_launch_binding() {
    let zero = format!("p{}", "0".repeat(64));
    assert!(!canonical_owner(&zero));
    let mut launch = binding("alpha");
    assert!(launch.validate().is_ok());
    launch.owner = zero;
    assert!(launch.validate().is_err());
    let nonzero = format!("p{}1", "0".repeat(63));
    assert!(canonical_owner(&nonzero));
    launch.owner = nonzero;
    assert!(launch.validate().is_ok());
}

fn staged(root: &Sandbox, binding: &Binding) -> io::Result<std::path::PathBuf> {
    let Binding {
        name,
        attempt,
        generation,
        disk,
        image_digest: digest,
        ..
    } = binding;
    let dir = root.0.join(name);
    let path = dir.join("attempts").join(attempt);
    let backing = root.0.join(format!("workspace-{name}-{generation}.ext4"));
    if !dir.exists() {
        std::fs::create_dir_all(dir.join("attempts"))?;
        let metadata = serde_json::to_vec(&serde_json::json!({"disk_id": disk, "digest": digest}))
            .map_err(io::Error::other)?;
        std::fs::write(dir.join("disk.json"), metadata)?;
        std::fs::write(&backing, b"fixture disk")?;
    }
    std::fs::create_dir(&path)?;
    let jail = format!("firecracker/{}", crate::jail_short_id(attempt));
    std::fs::create_dir_all(root.0.join(&jail).join("root"))?;
    std::fs::hard_link(&backing, root.0.join(&jail).join("root/workspace.img"))?;
    let manifest = serde_json::to_vec(&serde_json::json!({
        "provider": "firecracker",
        "workspace": format!("workspace-{name}-{generation}.ext4"),
        "jails": [jail],
    }))
    .map_err(io::Error::other)?;
    std::fs::write(path.join("provider.json"), manifest)?;
    Ok(path)
}

#[test]
fn committed_and_uncommitted_intents_keep_their_reserved_cids() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock_a = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let a = LaunchScope::open(&root.0, "alpha", &lock_a)?;
    let _pending = a.publish(binding("alpha"), 42)?;
    let lock_b = crate::lock_instance_lifecycle(&root.0, "beta")?;
    let b = LaunchScope::open(&root.0, "beta", &lock_b)?;
    assert_eq!(b.reserved_cids()?, [42]);
    assert!(a.publish(binding("alpha"), 43).is_err());
    let beta = binding("beta");
    let slot = staged_after_publish(&root, &b, beta, 44)?;
    let (slot, intent) = slot;
    let witness = || {
        Ok(ProviderLifetime {
            pid: 109,
            birth: 120,
            pidfs_device: 4,
            pidfs_inode: 202,
        })
    };
    intent.record_with_witness(b"fixture-marker", witness)?;
    assert_eq!(
        std::fs::read(slot.join("instance.json"))?,
        b"fixture-marker"
    );
    assert!(
        intent
            .record_with_witness(b"foreign-marker", witness)
            .is_err()
    );
    assert_eq!(
        std::fs::read(slot.join("instance.json"))?,
        b"fixture-marker"
    );
    let mut cids = b.reserved_cids()?;
    cids.sort_unstable();
    assert_eq!(cids, [42, 44]);
    Ok(())
}

#[test]
fn partial_intent_and_mixed_legacy_slot_retain_state_without_updating_it() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let slot = root.0.join("alpha");
    std::fs::create_dir(&slot)?;
    std::fs::write(slot.join("instance.conf"), b"legacy companion")?;
    assert!(scope.publish(binding("alpha"), 55).is_err());
    assert_eq!(
        std::fs::read(slot.join("instance.conf"))?,
        b"legacy companion"
    );
    let partial = root.0.join(format!(
        "locks/alpha.{}.firecracker-intent.json",
        "1".repeat(32)
    ));
    std::fs::write(&partial, b"{")?;
    assert!(scope.reserved_cids().is_err());
    assert_eq!(std::fs::read(partial)?, b"{");
    Ok(())
}

#[test]
fn noncanonical_launch_ids_are_rejected() {
    let mut invalid = binding("alpha");
    invalid.attempt = "F".repeat(32);
    invalid.disk = invalid.attempt.clone();
    assert!(invalid.validate().is_err());
    invalid.attempt = "0".repeat(32);
    invalid.disk = invalid.attempt.clone();
    assert!(invalid.validate().is_err());
    invalid.attempt = "1".repeat(32);
    invalid.disk = "2".repeat(32);
    assert!(
        invalid.validate().is_ok(),
        "a Resume retains a different disk ID"
    );
    invalid.disk = invalid.attempt.clone();
    invalid.owner = "by-name".into();
    assert!(invalid.validate().is_err());
}

#[test]
fn exact_committed_stop_intent_does_not_replay_or_adopt_altered_marker() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let exact = binding("alpha");
    let generation = exact.generation.clone();
    let attempt = exact.attempt.clone();
    let owner = exact.owner.clone();
    let disk = exact.disk.clone();
    let key = || StopKey {
        generation: &generation,
        attempt: &attempt,
        owner: &owner,
    };
    let (slot, published) = staged_after_publish(&root, &scope, exact, 42)?;
    let marker = serde_json::to_vec(&serde_json::json!({
        "pid": 109, "proc_start": 120, "socket_path": "/fixture.sock",
        "image": "fixture image", "created_unix": 123,
        "owner_run_id": owner, "attempt_id": attempt, "generation": generation,
        "disk_id": disk, "transport": "vsock", "vsock_cid": 42
    }))
    .map_err(io::Error::other)?;
    let provider = ProviderLifetime {
        pid: 109,
        birth: 120,
        pidfs_device: 4,
        pidfs_inode: 202,
    };
    published.record_with_witness(&marker, || Ok(provider))?;
    let mut foreign = key();
    foreign.owner = "foreign";
    assert!(scope.active(foreign).is_err());
    let active = scope.active(key())?;
    let request = active.shutdown_request()?;
    let stop = active.record_stop(request)?;
    stop.verify()?;
    assert!(active.record_stop(request).is_err());
    std::fs::rename(slot.join("instance.json"), slot.join("original-marker"))?;
    std::fs::write(slot.join("instance.json"), &marker)?;
    assert!(
        stop.verify().is_err(),
        "identical bytes do not substitute the prior file"
    );
    assert_eq!(std::fs::read(slot.join("original-marker"))?, marker);
    assert!(
        !root
            .0
            .join(format!("locks/alpha.{attempt}.firecracker-terminal.json"))
            .exists()
    );
    Ok(())
}

fn staged_after_publish<'a>(
    root: &Sandbox,
    scope: &'a LaunchScope<'a>,
    binding: Binding,
    cid: u32,
) -> io::Result<(std::path::PathBuf, PublishedIntent<'a>)> {
    let fixture = binding.clone();
    let pending = scope.publish(binding, cid)?;
    let path = staged(root, &fixture)?;
    pending.verify_staged()?;
    Ok((path, pending))
}

fn positive_model(
    intent: &PublishedIntent<'_>,
    scope: &LaunchScope<'_>,
    root: &Sandbox,
    binding: &Binding,
    cid: u32,
) -> io::Result<()> {
    let observed = crate::firecracker::fixture_observation(0)?;
    let provider = observed.provider();
    let marker = serde_json::to_vec(&serde_json::json!({
        "pid": provider.pid, "proc_start": provider.birth, "socket_path": "/fixture.sock",
        "image": "fixture image", "created_unix": 123,
        "owner_run_id": binding.owner, "attempt_id": binding.attempt,
        "generation": binding.generation, "disk_id": binding.disk,
        "transport": "vsock", "vsock_cid": cid
    }))
    .map_err(io::Error::other)?;
    intent.record_with_witness(&marker, || Ok(provider))?;
    let active = scope.active(StopKey {
        generation: &binding.generation,
        attempt: &binding.attempt,
        owner: &binding.owner,
    })?;
    let request = active.shutdown_request()?;
    let proof = active.record_stop(request)?;
    proof.verify()?;
    // Storage/schema fixture only. The production writer additionally
    // requires a still-held kernel exit witness and cannot take a DTO as
    // terminal authority.
    let leaf = |suffix| {
        root.0.join(format!(
            "locks/{}.{}.firecracker-{suffix}.json",
            binding.name, binding.attempt
        ))
    };
    std::fs::write(leaf("terminal"), proof.fixture_terminal_bytes()?)?;
    active.record_child_exit(&observed)?;
    active.join_reaper()?;
    Ok(())
}

#[test]
fn exact_resume_chain_retains_two_prior_attempts_and_one_disk() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let first = binding("alpha");
    let (one, first_pending) = staged_after_publish(&root, &scope, binding("alpha"), 42)?;
    positive_model(&first_pending, &scope, &root, &first, 42)?;
    let first_args = first_pending.shutdown_boot_args("x86_64")?;
    assert!(first_args.contains(&format!("vmagent.shutdown_attempt={}", first.attempt)));
    assert!(first_args.contains("vmagent.shutdown_nonce="));

    let mut second = binding("alpha");
    second.attempt = "2".repeat(32);
    let (parent, ordinal) = scope.require_resume(&second)?;
    assert_eq!(ordinal, 1);
    assert_eq!(parent.attempt, first.attempt);
    let second_pending = scope.publish_resume(second.clone(), 43)?;
    let two = staged(&root, &second)?;
    second_pending.verify_staged()?;
    positive_model(&second_pending, &scope, &root, &second, 43)?;
    let second_args = second_pending.shutdown_boot_args("x86_64")?;
    assert!(second_args.contains(&format!("vmagent.shutdown_attempt={}", second.attempt)));
    assert_ne!(
        first_args
            .split("vmagent.shutdown_nonce=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next(),
        second_args
            .split("vmagent.shutdown_nonce=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next(),
    );

    let mut third = binding("alpha");
    third.attempt = "3".repeat(32);
    let (parent, ordinal) = scope.require_resume(&third)?;
    assert_eq!((parent.attempt, ordinal), (second.attempt, 2));
    let backing = scope.retained_backing(&third, 2)?;
    assert_eq!(backing.disk, first.disk);
    assert!(one.join("instance.json").is_file());
    assert!(two.join("instance.json").is_file());
    let old = root.0.join(format!(
        "locks/alpha.{}.firecracker-terminal.json",
        first.attempt
    ));
    let raw = std::fs::read(&old)?;
    let mut terminal: serde_json::Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    terminal["guest_ack_sha256"] = "0".repeat(64).into();
    std::fs::write(
        &old,
        serde_json::to_vec(&terminal).map_err(io::Error::other)?,
    )?;
    assert!(scope.require_resume(&third).is_err());
    std::fs::write(&old, b"malformed terminal")?;
    assert!(scope.require_resume(&third).is_err());
    assert!(one.join("instance.json").is_file());
    assert!(two.join("instance.json").is_file());
    Ok(())
}

/// Real child wait evidence with a synthetic provider marker and guest wire.
/// This is a storage/interface fixture, not a running VM or guest ACK.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one exact wait and guest-reply storage scenario with both exit outcomes"
)]
fn qualified_terminal_requires_actual_zero_wait_and_exact_guest_reply() -> io::Result<()> {
    use crate::firecracker::fixture_observation;
    use micro_rpc::{ByteStream, ShutdownRequest, shutdown_guest};
    use std::io::{Cursor, Read, Write};
    use std::time::{Duration, Instant};

    struct Wire(Cursor<Vec<u8>>);
    impl Read for Wire {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.0.read(bytes)
        }
    }
    impl Write for Wire {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ByteStream for Wire {
        fn set_deadline(&mut self, _: Instant) -> io::Result<()> {
            Ok(())
        }
    }
    fn wire(request: ShutdownRequest) -> Wire {
        let raw = request.ack_bytes();
        Wire(Cursor::new(
            [
                &2_u32.to_be_bytes()[..],
                b"q\x01",
                &u32::try_from(raw.len()).unwrap().to_be_bytes(),
                &raw,
            ]
            .concat(),
        ))
    }

    for code in [0, 7] {
        let root = Sandbox::new()?;
        let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
        let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
        let binding = binding("alpha");
        let (slot, intent) = staged_after_publish(&root, &scope, binding.clone(), 42)?;
        let exited = fixture_observation(code)?;
        let witness = exited.provider();
        let marker = serde_json::to_vec(&serde_json::json!({
            "pid": witness.pid, "proc_start": witness.birth, "socket_path": "/fixture.sock",
            "image": "fixture image", "created_unix": 123,
            "owner_run_id": binding.owner, "attempt_id": binding.attempt,
            "generation": binding.generation, "disk_id": binding.disk,
            "transport": "vsock", "vsock_cid": 42
        }))
        .map_err(io::Error::other)?;
        intent.record_with_witness(&marker, || Ok(witness))?;
        let active = scope.active(StopKey {
            generation: &binding.generation,
            owner: &binding.owner,
            attempt: &binding.attempt,
        })?;
        let request = active.shutdown_request()?;
        let pending = active.record_stop(request)?;
        let ack = shutdown_guest(
            &mut wire(request),
            request,
            Instant::now() + Duration::from_secs(15),
        )
        .map_err(io::Error::other)?;
        assert!(
            pending.record_qualified_terminal(ack).is_err(),
            "no actual wait receipt yet"
        );
        let foreign = fixture_observation(0)?;
        assert!(active.record_child_exit(&foreign).is_err());
        active.record_child_exit(&exited)?;
        active.record_child_exit(&exited)?;
        if code == 0 {
            let original = pending.record_qualified_terminal(ack)?;
            let again = pending.record_qualified_terminal(ack)?;
            assert_eq!(original, again);
            let typed: serde_json::Value =
                serde_json::from_slice(&original).map_err(io::Error::other)?;
            assert_eq!(typed["schema"], "veltile.dev/firecracker-terminal/v3");
            let wait = root.0.join(format!(
                "locks/alpha.{}.firecracker-child-wait.json",
                binding.attempt
            ));
            assert_eq!(
                typed["child_wait_sha256"],
                sha256_hex(&std::fs::read(&wait)?)
            );
            std::fs::write(wait, b"corrupt wait proof")?;
            assert!(pending.record_qualified_terminal(ack).is_err());
        } else {
            assert!(pending.record_qualified_terminal(ack).is_err());
            assert!(active.confirmed_successful_wait().is_err());
        }
        assert_eq!(std::fs::read(slot.join("instance.json"))?, marker);
    }
    Ok(())
}

#[test]
fn direct_child_preflight_log_is_exclusive_and_scoped() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let exact = binding("alpha");
    let (_slot, intent) = staged_after_publish(&root, &scope, exact.clone(), 42)?;
    let jail = crate::jail_short_id(&exact.attempt);
    let path = root.0.join("firecracker").join(&jail).join("jailer.log");
    assert!(
        intent
            .open_supervised_jailer_log(&root.0, &jail, Path::new("/wrong"))
            .is_err()
    );
    assert!(
        intent
            .open_supervised_jailer_log(Path::new("/foreign"), &jail, Path::new("/firecracker"))
            .is_err()
    );
    assert!(!path.exists());
    let held = intent.open_supervised_jailer_log(&root.0, &jail, Path::new("/firecracker"))?;
    assert_eq!(held.metadata()?.ino(), std::fs::metadata(&path)?.ino());
    assert!(
        intent
            .open_supervised_jailer_log(&root.0, &jail, Path::new("/firecracker"))
            .is_err()
    );
    assert_eq!(std::fs::read(path)?, [] as [u8; 0]);
    Ok(())
}

#[test]
fn pending_purge_reopens_real_held_authority_after_stage_and_unlink() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let first = binding("alpha");
    let (_one, pending) = staged_after_publish(&root, &scope, first.clone(), 42)?;
    positive_model(&pending, &scope, &root, &first, 42)?;
    let mut second = first.clone();
    second.attempt = "2".repeat(32);
    let pending = scope.publish_resume(second.clone(), 43)?;
    staged(&root, &second)?;
    pending.verify_staged()?;
    positive_model(&pending, &scope, &root, &second, 43)?;
    std::fs::write(root.0.join("shared-cache"), b"cache")?;
    std::fs::write(root.0.join("firecracker/foreign"), b"co-tenant")?;
    let expected = RetirementInput {
        name: &second.name,
        generation: &second.generation,
        attempt: &second.attempt,
        owner: &second.owner,
        disk: &second.disk,
    };
    let raw = crate::firecracker_retirement::exercise_fixture(&scope, &expected)?;
    let completion: serde_json::Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    assert_eq!(
        completion["schema"],
        "veltile.dev/firecracker-purge-completion/v2"
    );
    assert_eq!(std::fs::read(root.0.join("shared-cache"))?, b"cache");
    assert_eq!(
        std::fs::read(root.0.join("firecracker/foreign"))?,
        b"co-tenant"
    );
    assert!(!root.0.join("alpha").exists());
    assert!(
        !root
            .0
            .join(format!("workspace-alpha-{}.ext4", first.generation))
            .exists()
    );
    Ok(())
}

#[test]
fn new_linux_guest_operations_require_latest_exact_owned_live_attempt() -> io::Result<()> {
    let parent = Sandbox::new()?;
    let root = Sandbox(parent.0.join("micro"));
    let paths = crate::ResolvedPaths {
        config: crate::Config::default(),
        state_dir: root.0.clone(),
    };
    let early = crate::firecracker_guest::observe("fresh", &paths).map_err(io::Error::other)?;
    assert_eq!(early["state"], "absent");
    assert!(!root.0.join("locks").exists());
    let lock = LifecycleGuard::acquire(&root.0, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&root.0, "alpha", &lock)?;
    let exact = binding("alpha");
    let (_slot, pending) = staged_after_publish(&root, &scope, exact.clone(), 42)?;
    positive_model(&pending, &scope, &root, &exact, 42)?;
    drop(pending);
    drop(scope);
    drop(lock);
    // No provider socket exists in this fixture; stopped is exact v3,
    // not a process or path absence heuristic.
    let observed = crate::firecracker_guest::observe("alpha", &paths).map_err(io::Error::other)?;
    assert_eq!(observed["state"], "stopped");
    assert_eq!(observed["attempt_id"], exact.attempt);
    let checkpoint = std::cell::Cell::new(false);
    for (owner, attempt) in [
        (None, None),
        (Some("foreign"), Some(exact.attempt.as_str())),
        (Some(exact.owner.as_str()), Some("foreign")),
        (Some(exact.owner.as_str()), Some(exact.attempt.as_str())),
    ] {
        let outcome =
            crate::firecracker_guest::with_client("alpha", owner, attempt, &paths, |_| {
                checkpoint.set(true);
                Ok(())
            });
        assert!(outcome.is_err());
    }
    assert!(!checkpoint.get());
    assert_unowned_guest_logs_refuse(&paths, &exact);
    assert_unowned_guest_routes_refuse(&paths, &exact);
    let terminal = root.0.join(format!(
        "locks/alpha.{}.firecracker-qualified-terminal.json",
        exact.attempt
    ));
    std::fs::write(terminal, b"damaged terminal")?;
    assert!(crate::firecracker_guest::observe("alpha", &paths).is_err());
    Ok(())
}

fn assert_unowned_guest_logs_refuse(paths: &crate::ResolvedPaths, exact: &Binding) {
    for (owner, generation, attempt) in [
        ("foreign", exact.generation.as_str(), exact.attempt.as_str()),
        (exact.owner.as_str(), "foreign", exact.attempt.as_str()),
        (exact.owner.as_str(), exact.generation.as_str(), "foreign"),
        (
            exact.owner.as_str(),
            exact.generation.as_str(),
            exact.attempt.as_str(),
        ),
    ] {
        // This fixture is stopped, stale and never has a provider socket.
        // A current complete binding is not live permission.
        assert_eq!(
            crate::firecracker_guest::logs(
                crate::guest_journal::Target {
                    name: "alpha",
                    owner,
                    generation,
                    attempt
                },
                crate::guest_journal::Query::fixture_default(),
                paths,
            ),
            2
        );
    }
}

fn assert_unowned_guest_routes_refuse(paths: &crate::ResolvedPaths, exact: &Binding) {
    let target = crate::firecracker_guest::RouteTarget {
        name: "alpha",
        owner: &exact.owner,
        generation: &exact.generation,
        attempt: &exact.attempt,
    };
    let route_effect = std::cell::Cell::new(false);
    let repeated =
        crate::firecracker_guest::with_two_committed_attempts(paths, target, target, |_, _| {
            route_effect.set(true);
            Ok(())
        });
    assert!(matches!(repeated, Err(error) if error.contains("distinct held attempts")));
    let foreign = crate::firecracker_guest::RouteTarget {
        name: "unowned",
        ..target
    };
    assert!(
        crate::firecracker_guest::with_two_committed_attempts(paths, target, foreign, |_, _| {
            route_effect.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!route_effect.get());
}

#[test]
fn completed_generation_recreate_releases_exact_cids_and_never_touches_successor() -> io::Result<()>
{
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let first = binding("alpha");
    let (_, intent) = staged_after_publish(&root, &scope, first.clone(), 42)?;
    positive_model(&intent, &scope, &root, &first, 42)?;
    let retired = RetirementInput {
        name: &first.name,
        generation: &first.generation,
        attempt: &first.attempt,
        owner: &first.owner,
        disk: &first.disk,
    };
    let completed = crate::firecracker_retirement::exercise_fixture(&scope, &retired)?;
    let mut next = first.clone();
    next.generation = "c".repeat(32);
    next.attempt = "9".repeat(32);
    next.disk = next.attempt.clone();
    assert!(
        scope.validate_create(&next).is_err(),
        "complete cleanup alone is not CID release"
    );
    assert_eq!(scope.reserved_cids()?, vec![42]);
    let cid_lock = open_at(
        &scope.locks,
        c"fixture-cid.lock",
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    // SAFETY: privately created test-only descriptor, no provider effects.
    assert_eq!(
        unsafe { libc::flock(cid_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    scope.publish_cid_release(&retired, &completed)?;
    scope.publish_cid_release(&retired, &completed)?;
    assert_eq!(scope.reserved_cids()?, [] as [u32; 0]);
    let mut wrong_owner = next.clone();
    wrong_owner.owner = format!("p{}", "f".repeat(64));
    assert!(scope.validate_create(&wrong_owner).is_err());
    assert!(scope.validate_create(&first).is_err());
    scope.validate_create(&next)?;
    let successor = scope.publish(next.clone(), 42)?;
    drop(cid_lock);
    let slot = staged(&root, &next)?;
    successor.verify_staged()?;
    assert_historical_successor(&scope, &root, &next, &retired, (&completed, &slot))?;

    Ok(())
}

fn assert_historical_successor(
    scope: &LaunchScope<'_>,
    root: &Sandbox,
    next: &Binding,
    retired: &RetirementInput<'_>,
    evidence: (&[u8], &Path),
) -> io::Result<()> {
    let (completed, slot) = evidence;
    assert_eq!(scope.intents()?.len(), 1);
    assert_eq!(scope.all_intents()?.len(), 2);
    assert_eq!(
        scope.reserved_cids()?,
        vec![42],
        "successor reused CID remains charged"
    );
    assert!(scope.historical_generation(retired)?);
    assert!(!scope.is_current_generation(retired)?);
    let old = crate::firecracker_retirement::read_completed(scope, retired)?
        .ok_or_else(|| io::Error::other("historical qualified completion missing"))?;
    assert_eq!(old, completed);
    assert!(slot.join("provider.json").exists());
    assert!(
        root.0
            .join(format!("workspace-alpha-{}.ext4", next.generation))
            .exists()
    );
    // A damaged historical release is not credit for any generation.
    let release = root.0.join(format!(
        "locks/alpha.{}.firecracker-cid-release.json",
        retired.generation
    ));
    std::fs::write(release, b"malformed release")?;
    assert!(scope.reserved_cids().is_err());
    assert!(slot.join("provider.json").exists());
    Ok(())
}

#[test]
fn interrupted_generation_claim_is_hold_not_retry_as_new() -> io::Result<()> {
    let root = Sandbox::new()?;
    let lock = crate::lock_instance_lifecycle(&root.0, "alpha")?;
    let scope = LaunchScope::open(&root.0, "alpha", &lock)?;
    let first = binding("alpha");
    let prepared = scope.next_generation(&first)?;
    scope.publish_generation(&prepared)?;
    assert!(scope.intents()?.is_empty());
    assert!(scope.validate_create(&first).is_err());
    let mut other = first;
    other.generation = "d".repeat(32);
    other.attempt = "3".repeat(32);
    other.disk = other.attempt.clone();
    assert!(scope.validate_create(&other).is_err());
    assert!(!root.0.join("alpha").exists());
    Ok(())
}

fn sibling_history_files(
    root: &Path,
    binding: &Binding,
) -> io::Result<Vec<(std::path::PathBuf, Vec<u8>)>> {
    let locks = root.join("locks");
    let mut paths = [
        "intent",
        "commit",
        "stop-intent",
        "terminal",
        "child-wait",
        "qualified-terminal",
    ]
    .map(|suffix| {
        locks.join(format!(
            "{}.{}.firecracker-{suffix}.json",
            binding.name, binding.attempt
        ))
    })
    .to_vec();
    paths.extend(["generation", "cid-release"].map(|suffix| {
        locks.join(format!(
            "{}.{}.firecracker-{suffix}.json",
            binding.name, binding.generation
        ))
    }));
    paths.push(locks.join(format!(
        "{}.{}.firecracker-purge/binding.json",
        binding.name, binding.generation
    )));
    paths
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path)?;
            Ok((path, bytes))
        })
        .collect()
}

#[test]
fn complete_canonical_dotted_sibling_history_does_not_hold_independent_name() -> io::Result<()> {
    let parent = Sandbox::new()?;
    let root = Sandbox(parent.0.canonicalize()?.join("micro"));
    let name = "db.replica";
    let guard = LifecycleGuard::acquire(&root.0, name, false)?;
    let scope = LaunchScope::from_held_guard(&root.0, name, &guard)?;
    let original = binding(name);
    {
        let cid = guard.lock_cid(true)?;
        let (_, pending) = staged_after_publish(&root, &scope, original.clone(), 42)?;
        positive_model(&pending, &scope, &root, &original, 42)?;
        cid.verify()?;
    }
    // All live/terminal record shapes, while the exact sibling remains held.
    never_created(&root.0, "db")?;
    assert!(!root.0.join("locks/db.lifecycle").exists());
    let retired = RetirementInput {
        name,
        generation: &original.generation,
        attempt: &original.attempt,
        owner: &original.owner,
        disk: &original.disk,
    };
    {
        let cid = guard.lock_cid(false)?;
        let completed = crate::firecracker_retirement::exercise_fixture(&scope, &retired)?;
        scope.publish_cid_release(&retired, &completed)?;
        cid.verify()?;
    }
    // All eight actual canonical writer records and the exact purge binding
    // remain present after fixture retirement; only a distinct name may be
    // excluded by the new naming grammar.
    let history = sibling_history_files(&root.0, &original)?;
    assert_eq!(history.len(), 9);
    assert!(never_created(&root.0, name).is_err());
    assert!(LifecycleGuard::acquire(&root.0, name, false).is_err());
    never_created(&root.0, "db")?;
    let independent = LifecycleGuard::acquire(&root.0, "db", false)?;
    independent.verify()?;
    guard.verify()?;
    for (path, bytes) in history {
        assert_eq!(std::fs::read(path)?, bytes);
    }
    Ok(())
}

#[test]
fn intent_alone_cannot_admit_provider_and_uncertain_child_wait_is_not_terminal() -> io::Result<()> {
    let parent = Sandbox::new()?;
    let state = parent.0.join("micro");
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let binding = binding("alpha");
    let intent = scope.publish(binding.clone(), 42)?;
    assert!(intent.verify_provider_admission().is_err());
    let child = crate::firecracker::fixture_observation(0)?;
    let other = crate::firecracker::fixture_observation(0)?;
    let uncertain = intent.uncertain_child(child.provider(), UncertainReason::CommitPublication);
    uncertain.persist(&scope)?;
    assert!(uncertain.persist_wait(&scope, &other).is_err());
    uncertain.persist_wait(&scope, &child)?;
    uncertain.persist_wait(&scope, &child)?;
    let conflicting = intent.uncertain_child(child.provider(), UncertainReason::ReadyObservation);
    assert!(conflicting.persist(&scope).is_err());
    let prefix = format!("alpha.{}.firecracker-", binding.attempt);
    let marker = state.join("locks").join(format!("{prefix}uncertain.json"));
    let wait = state
        .join("locks")
        .join(format!("{prefix}uncertain-wait.json"));
    let marker_bytes = std::fs::read(marker)?;
    let wait_bytes = std::fs::read(wait)?;
    let marker_value: serde_json::Value =
        serde_json::from_slice(&marker_bytes).map_err(io::Error::other)?;
    let wait_value: serde_json::Value =
        serde_json::from_slice(&wait_bytes).map_err(io::Error::other)?;
    assert_eq!(
        marker_value["schema"],
        "veltile.dev/firecracker-uncertain-launch/v1"
    );
    assert_eq!(
        wait_value["schema"],
        "veltile.dev/firecracker-uncertain-child-wait/v1"
    );
    assert_eq!(wait_value["uncertain_sha256"], sha256_hex(&marker_bytes));
    assert!(
        !state
            .join("locks")
            .join(format!("{prefix}child-wait.json"))
            .exists()
    );
    assert!(
        scope
            .active(StopKey {
                generation: &binding.generation,
                owner: &binding.owner,
                attempt: &binding.attempt
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn uncommitted_early_failure_retains_exact_wait_without_provider_or_terminal() -> io::Result<()> {
    use crate::firecracker::{EarlyFailureStage, WaitOutcome, fixture_uncommitted};
    let parent = Sandbox::new()?;
    let state = parent.0.join("micro");
    let lock = LifecycleGuard::acquire(&state, "alpha", false)?;
    let scope = LaunchScope::from_held_guard(&state, "alpha", &lock)?;
    let binding = binding("alpha");
    let intent = scope.publish(binding.clone(), 42)?;
    let launch = intent.uncommitted_launch(EarlyFailureStage::ApiConfiguration);
    let (mut child, mut release) = fixture_uncommitted(7)?;
    let (mut foreign, mut foreign_release) = fixture_uncommitted(8)?;
    let identity = child.identity()?;
    let foreign_identity = foreign.identity()?;
    launch.persist(&scope, identity)?;
    launch.persist(&scope, identity)?;
    assert!(launch.persist(&scope, foreign_identity).is_err());
    let other_stage = intent.uncommitted_launch(EarlyFailureStage::ApiIdentity);
    assert!(other_stage.persist(&scope, identity).is_err());
    release.write_all(b"go\n")?;
    foreign_release.write_all(b"go\n")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    foreign.observe_and_reap(foreign_identity, deadline, |observed| {
        assert!(launch.persist_wait(&scope, identity, observed).is_err());
        Ok(())
    })?;
    assert!(
        child
            .observe_and_reap(identity, deadline, |_| Err(io::Error::other(
                "injected persistence failure"
            )))
            .is_err()
    );
    child.observe_and_reap(identity, deadline, |observed| {
        assert_eq!(observed.outcome(), WaitOutcome::Exited { status: 7 });
        launch.persist_wait(&scope, identity, observed)?;
        launch.persist_wait(&scope, identity, observed)
    })?;
    assert_uncommitted_wait_records(&state, &binding)?;
    assert!(
        scope
            .active(StopKey {
                generation: &binding.generation,
                attempt: &binding.attempt,
                owner: &binding.owner
            })
            .is_err()
    );
    Ok(())
}

fn assert_uncommitted_wait_records(state: &Path, binding: &Binding) -> io::Result<()> {
    let prefix = format!("alpha.{}.firecracker-", binding.attempt);
    let marker = state
        .join("locks")
        .join(format!("{prefix}uncommitted.json"));
    let wait = state
        .join("locks")
        .join(format!("{prefix}uncommitted-wait.json"));
    let raw = std::fs::read(marker)?;
    let marker_value: serde_json::Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    let wait_value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(wait)?).map_err(io::Error::other)?;
    assert_eq!(
        marker_value["schema"],
        "veltile.dev/firecracker-uncommitted-launch/v1"
    );
    assert_eq!(marker_value["stage"], "api_configuration");
    assert!(marker_value.get("provider").is_none());
    assert!(marker_value["child"].get("birth").is_none());
    assert_eq!(
        wait_value["schema"],
        "veltile.dev/firecracker-uncommitted-child-wait/v1"
    );
    assert_eq!(wait_value["uncommitted_sha256"], sha256_hex(&raw));
    assert_eq!(marker_value["child"], wait_value["child"]);
    assert!(
        !state
            .join("locks")
            .join(format!("{prefix}child-wait.json"))
            .exists()
    );
    Ok(())
}
