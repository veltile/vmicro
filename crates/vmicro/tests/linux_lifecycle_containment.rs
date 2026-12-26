//! Public CLI regression for actual Linux runtime refusal without qualified host.
#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

const REFUSAL: &str = "firecracker_runtime_refused";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn create() -> std::io::Result<Self> {
        let serial = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vmicro-linux-containment-{}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        // Malformed configuration is read-only and refuses before generic log
        // or state creation; no provider call is reached.
        std::fs::write(path.join("vmicro.toml"), b"not TOML [")?;
        Ok(Self(path))
    }

    fn vmicro(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
        command
            .env("VMICRO_CONFIG", self.0.join("vmicro.toml"))
            .env("VMICRO_STATE_DIR", self.0.join("state"))
            .env("VMICRO_FC_BIN", "/unqualified/firecracker")
            .env("VMICRO_VZ_HELPER", "/unqualified/vz-helper")
            .current_dir(&self.0);
        command
    }

    fn assert_refused(&self, args: &[&str]) -> std::io::Result<()> {
        let output = self.vmicro().args(args).output()?;
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(REFUSAL),
            "{args:?}: {output:?}"
        );
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn runtime_verbs_refuse_without_qualified_host_or_state_creation() {
    let fixture = Fixture::create().unwrap();
    for args in [
        vec!["spawn"],
        vec!["__firecracker-supervisor"],
        vec!["stop", "--name", "example", "--flush-guest"],
        vec!["purge", "--name", "example", "--generation", "aa"],
        vec!["exec", "--name", "example", "--", "true"],
        vec!["stats", "--name", "example"],
        vec!["status", "--name", "example", "--read-only"],
        vec!["copy-in", "--name", "example", "--src", "input"],
        vec!["export-diff", "--name", "example", "--out", "output"],
    ] {
        fixture.assert_refused(&args).unwrap();
    }
    assert!(!fixture.0.join("state").exists());
    assert!(!fixture.0.join("output").exists());
}

#[test]
fn fully_bound_stop_and_purge_cannot_consume_existing_state() {
    let fixture = Fixture::create().unwrap();
    let slot = fixture.0.join("state/example");
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(slot.join("instance.json"), b"state marker").unwrap();
    std::fs::write(slot.join("provider.json"), b"provider marker").unwrap();

    for verb in ["stop", "purge"] {
        let mut args = vec![
            verb,
            "--name",
            "example",
            "--generation",
            "22222222222222222222222222222222",
            "--owner",
            "p1111111111111111111111111111111111111111111111111111111111111111",
            "--attempt",
            "0123456789abcdef0123456789abcdef",
            "--flush-guest",
        ];
        if verb == "purge" {
            args.extend(["--disk-id", "33333333333333333333333333333333"]);
        }
        fixture.assert_refused(&args).unwrap();
    }

    assert_eq!(
        std::fs::read(slot.join("instance.json")).unwrap(),
        b"state marker"
    );
    assert_eq!(
        std::fs::read(slot.join("provider.json")).unwrap(),
        b"provider marker"
    );
    assert_eq!(
        std::fs::read_dir(fixture.0.join("state")).unwrap().count(),
        1
    );
}

#[test]
fn capabilities_make_no_positive_runtime_claims() {
    let fixture = Fixture::create().unwrap();
    let output = fixture.vmicro().arg("capabilities").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["delegated_spawn"], false);
    assert_eq!(value["project_flush"], false);
    assert_eq!(value["managed_firecracker_lifecycle_v2"], false);
    assert_eq!(
        value["managed_firecracker_lifecycle_implementation_v2"],
        true
    );
    assert_eq!(
        value["helpers"],
        serde_json::json!({"process_identity":false,"disk_id":false,"intent":false})
    );
    assert_eq!(value["firecracker_host"]["status"], "unavailable");
    assert!(!fixture.0.join("state").exists());
}

#[test]
fn native_preflight_failure_never_creates_state_or_qualifies_runtime() -> std::io::Result<()> {
    let fixture = Fixture::create()?;
    std::fs::write(fixture.0.join("vmicro.toml"), b"")?;
    let image = fixture.0.join("image");
    std::fs::create_dir(&image)?;
    std::fs::write(image.join("vmlinux"), b"kernel")?;
    std::fs::write(image.join("rootfs.ext4"), b"image")?;
    let attempt = "3".repeat(32);
    let spec = serde_json::to_vec(&serde_json::json!({
        "name":"example","intent":"create","cpu":1,"memory_mb":128,
        "image":image,"image_digest":"sha256:92125516eb0df65f6641bb31804342c60f7b5c3edfc5996a72b024ef0e1a7b53",
        "owner_run_id":format!("p{}", "1".repeat(64)),
        "generation":"2".repeat(32),"attempt_id":attempt,"disk_id":attempt,
        "vsock_socket":"/unused/rpc.sock","vsock_port_id":1024
    })).map_err(std::io::Error::other)?;
    let mut command = fixture.vmicro();
    command.arg("native-preflight");
    let out = if cfg!(target_arch = "aarch64") {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("missing preflight stdin"))?
            .write_all(&spec)?;
        child.wait_with_output()?
    } else {
        // Unreviewed hosts refuse before consuming even valid input.
        command.output()?
    };
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(out.stdout, [] as [u8; 0]);
    let expected = if cfg!(target_arch = "aarch64") {
        "firecracker binary is missing"
    } else {
        "firecracker_unsupported_target"
    };
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(expected),
        "{out:?}"
    );
    assert!(!fixture.0.join("state").exists());
    fixture.assert_refused(&["spawn"])?;
    let caps = fixture.vmicro().arg("capabilities").output()?;
    let value: serde_json::Value =
        serde_json::from_slice(&caps.stdout).map_err(std::io::Error::other)?;
    assert_eq!(value["managed_firecracker_lifecycle_v2"], false);
    assert_eq!(
        value["managed_firecracker_lifecycle_implementation_v2"],
        true
    );
    assert!(!fixture.0.join("state").exists());
    Ok(())
}

#[test]
fn exact_existing_routes_do_not_require_launch_tools_or_create_namespace() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::create()?;
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(fixture.0.join("vmicro.toml"), b"")?;
    let owner = format!("p{}", "1".repeat(64));
    let attempt = "2".repeat(32);
    let generation = "3".repeat(32);
    let disk = "4".repeat(32);
    let mut args = vec![
        "stop",
        "--name",
        "unknown",
        "--owner",
        &owner,
        "--attempt",
        &attempt,
        "--generation",
        &generation,
        "--flush-guest",
    ];
    let stop = fixture.vmicro().args(&args).output()?;
    assert_eq!(stop.status.code(), Some(1), "{stop:?}");
    assert!(String::from_utf8_lossy(&stop.stderr).contains("stop:"));
    args[0] = "purge";
    args.extend(["--disk-id", &disk]);
    let purge = fixture.vmicro().args(&args).output()?;
    assert_eq!(purge.status.code(), Some(1), "{purge:?}");
    assert!(String::from_utf8_lossy(&purge.stderr).contains("purge:"));
    let status = fixture
        .vmicro()
        .args(["status", "--name", "unknown", "--read-only"])
        .output()?;
    let value: serde_json::Value =
        serde_json::from_slice(&status.stdout).map_err(std::io::Error::other)?;
    // Only a supported private ext-family root may prove absence. Any
    // other filesystem or custody error reports process_unknown instead.
    assert!(matches!(
        value["state"].as_str(),
        Some("absent" | "process_unknown")
    ));
    assert!(!fixture.0.join("state").exists());
    Ok(())
}

#[test]
fn configured_but_unpinned_tools_never_execute_or_advertise_growth() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::create()?;
    std::fs::write(fixture.0.join("vmicro.toml"), b"")?;
    let firecracker = fixture.0.join("firecracker");
    let jailer = fixture.0.join("jailer");
    for path in [&firecracker, &jailer] {
        std::fs::write(
            path,
            b"#!/bin/sh
printf 'unexpected' > executed-tool
printf '1.19.0\n'
",
        )?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut command = fixture.vmicro();
    command
        .env("VMICRO_FC_BIN", &firecracker)
        .env("VMICRO_FC_JAILER", &jailer)
        .env("VMICRO_FC_SHA256", "0".repeat(64));
    let output = command.arg("capabilities").output()?;
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(std::io::Error::other)?;
    assert_eq!(value["managed_firecracker_lifecycle_v2"], false);
    assert_eq!(
        value["managed_firecracker_lifecycle_implementation_v2"],
        true
    );
    assert_eq!(value["firecracker_host"]["status"], "unavailable");
    assert!(!fixture.0.join("executed-tool").exists());
    assert!(!fixture.0.join("state").exists());
    Ok(())
}

#[cfg(not(target_arch = "aarch64"))]
fn refused_with_open_input(
    fixture: &Fixture,
    provider: &std::path::Path,
    verb: &str,
) -> std::io::Result<()> {
    use std::time::{Duration, Instant};
    let mut child = fixture
        .vmicro()
        .env("VMICRO_FC_BIN", provider)
        .arg(verb)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let held_input = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("missing fixture stdin"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exited = false;
    while Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // The fixture has malformed configuration and cannot launch a VM.
    // Close only our own test input pipe on failure, never signal a VM.
    drop(held_input);
    let output = child.wait_with_output()?;
    assert!(exited, "{verb}: read input before architecture refusal");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("firecracker_unsupported_target"));
    Ok(())
}

/// The held open input pipe detects any accidental attempt to parse a
/// direct or internal growth request before the architecture refusal.
#[cfg(not(target_arch = "aarch64"))]
#[test]
fn unsupported_growth_refuses_before_configuration_tools_or_input() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::create()?;
    let provider = fixture.0.join("firecracker");
    std::fs::write(&provider, b"#!/bin/sh\nprintf unexpected > executed-tool\n")?;
    std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o700))?;
    for verb in ["spawn", "__firecracker-supervisor", "native-preflight"] {
        refused_with_open_input(&fixture, &provider, verb)?;
    }
    let output = fixture
        .vmicro()
        .env("VMICRO_FC_BIN", &provider)
        .arg("capabilities")
        .output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(std::io::Error::other)?;
    assert_eq!(value["managed_firecracker_lifecycle_v2"], false);
    assert_eq!(value["delegated_spawn"], false);
    assert_eq!(value["project_flush"], false);
    assert_eq!(
        value["managed_firecracker_lifecycle_implementation_v2"],
        true
    );
    assert_eq!(value["firecracker_host"]["status"], "unavailable");
    assert!(
        value["firecracker_host"]["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("firecracker_unsupported_target"))
    );
    assert!(!fixture.0.join("executed-tool").exists());
    assert!(!fixture.0.join("state").exists());
    assert_eq!(std::fs::read(fixture.0.join("vmicro.toml"))?, b"not TOML [");
    Ok(())
}

fn route_fixture_lock(root: &std::path::Path, name: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join(format!("{name}.lifecycle")))?;
    Ok(())
}

fn route_cli_effect(fixture: &Fixture, verb: &str, name: &str) -> std::io::Result<String> {
    let owner = format!("p{}", "1".repeat(64));
    let generation = "2".repeat(32);
    let attempt = "3".repeat(32);
    let disk = "4".repeat(32);
    let mut cmd = fixture.vmicro();
    cmd.args([
        verb,
        "--name",
        name,
        "--owner",
        &owner,
        "--generation",
        &generation,
        "--attempt",
        &attempt,
        "--flush-guest",
    ]);
    if verb == "purge" {
        cmd.args(["--disk-id", &disk]);
    }
    let output = cmd.output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn route_fence_cli_stop_and_purge_refuse_only_exact_address_before_runtime() -> std::io::Result<()>
{
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
    let fixture = Fixture::create()?;
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(fixture.0.join("vmicro.toml"), b"")?;
    let state = fixture.0.join("state");
    let locks = state.join("locks");
    std::fs::DirBuilder::new().mode(0o700).create(&state)?;
    std::fs::DirBuilder::new().mode(0o700).create(&locks)?;
    route_fixture_lock(&locks, "alpha")?;
    route_fixture_lock(&locks, "beta")?;
    // A targeted pending file, orphaned intent/commit, and dangling alias
    // must refuse before reading a launch or acquiring a CID lock.
    for (leaf, link) in [
        (".route-fence-v2.alpha.pending", false),
        ("alpha.route-intent-v2.json", false),
        ("alpha.route-commit-v2.json", false),
        (".route-fence-v2.alpha.pending", true),
    ] {
        let marker = locks.join(leaf);
        if link {
            symlink("missing-fixture-target", &marker)?;
        } else {
            std::fs::write(&marker, b"partial")?;
        }
        for verb in ["stop", "purge"] {
            let blocked = route_cli_effect(&fixture, verb, "alpha")?;
            assert!(blocked.contains("route custody not free"), "{blocked}");
            let unrelated = route_cli_effect(&fixture, verb, "beta")?;
            assert!(!unrelated.contains("route custody not free"), "{unrelated}");
        }
        if link {
            assert_eq!(
                std::fs::read_link(&marker)?,
                PathBuf::from("missing-fixture-target")
            );
        } else {
            assert_eq!(std::fs::read(&marker)?, b"partial");
        }
        std::fs::remove_file(marker)?;
        assert_eq!(std::fs::read_dir(&locks)?.count(), 2);
        assert_eq!(std::fs::read_dir(&state)?.count(), 1);
    }
    for verb in ["stop", "purge"] {
        let absent = route_cli_effect(&fixture, verb, "alpha")?;
        assert!(!absent.contains("route custody not free"), "{absent}");
    }
    Ok(())
}
