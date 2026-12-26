//! No-provider host admission tests. Real local tools only; never a VM.

use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("fc-preflight-{}-{label}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture_digest(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| error.to_string())
}

#[test]
fn preflight_rejects_missing_tool_without_state_or_jail_creation() -> Result<(), String> {
    let scratch = Scratch::new("missing").map_err(|error| error.to_string())?;
    let state = scratch.0.join("state");
    let missing = scratch.0.join("missing");
    let result = preflight_launch(
        PreflightPaths {
            state: &state,
            firecracker: &missing,
            jailer: &missing,
            mkfs: &missing,
        },
        "0123456789abcdef",
        1000,
        1000,
        &fixture_digest,
    );
    assert!(
        result
            .unwrap_err()
            .contains("firecracker binary is missing")
    );
    assert!(!state.exists());
    assert_eq!(
        fs::read_dir(&scratch.0)
            .map_err(|error| error.to_string())?
            .count(),
        0
    );
    Ok(())
}

#[test]
fn preflight_external_digest_and_exact_supported_version_are_mandatory() {
    let pin = "1234567890abcdef".repeat(4);
    let actual = format!("sha256:{pin}");
    assert!(require_digest_pin(&actual, &pin).is_ok());
    for invalid in [
        String::new(),
        "0".repeat(64),
        "a".repeat(64),
        pin.to_uppercase(),
        actual.clone(),
    ] {
        assert!(require_digest_pin(&actual, &invalid).is_err());
    }
    assert!(verify_reviewed_versions("1.19.0", "1.19.0", None).is_ok());
    assert!(verify_reviewed_versions("1.19.0", "1.19.0", Some("1.19.0")).is_ok());
    assert!(verify_reviewed_versions("1.18.0", "1.18.0", None).is_err());
    assert!(verify_reviewed_versions("1.19.0", "1.18.0", None).is_err());
    assert!(verify_reviewed_versions("1.19.0", "1.19.0", Some("1.20.0")).is_err());
}

#[test]
fn preflight_actual_tool_replacement_even_same_bytes_is_refused() -> Result<(), String> {
    let scratch = Scratch::new("tool").map_err(|error| error.to_string())?;
    let path = scratch.0.join("firecracker");
    let replacement = scratch.0.join("replacement");
    for file in [&path, &replacement] {
        fs::write(file, "same vendor bytes").map_err(|error| error.to_string())?;
        fs::set_permissions(file, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let held = PinnedTool::open(&path, &fixture_digest)?;
    held.verify(&fixture_digest)?;
    fs::rename(&replacement, &path).map_err(|error| error.to_string())?;
    assert!(held.verify(&fixture_digest).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
    assert!(PinnedTool::open(&path, &fixture_digest).is_err());
    Ok(())
}

#[test]
fn preflight_kvm_device_and_api_and_effective_capabilities_are_strict() {
    assert!(super::super::require_kvm_device(true, libc::makedev(10, 232), 232).is_ok());
    assert!(super::super::require_kvm_device(false, libc::makedev(10, 232), 232).is_err());
    assert!(super::super::require_kvm_device(true, libc::makedev(10, 233), 232).is_err());
    assert!(super::super::require_kvm_device(true, libc::makedev(11, 232), 232).is_err());
    assert!(super::super::require_kvm_api(12).is_ok());
    for version in [-1, 0, 11, 13] {
        assert!(super::super::require_kvm_api(version).is_err());
    }
    let required = (1 << 0) | (1 << 6) | (1 << 7) | (1 << 18) | (1 << 21) | (1 << 27);
    assert!(require_jailer_capabilities(Some(required)).is_ok());
    assert!(require_jailer_capabilities(None).is_err());
    for bit in [0, 6, 7, 18, 21, 27] {
        assert!(require_jailer_capabilities(Some(required & !(1 << bit))).is_err());
    }
}

#[test]
fn preflight_version_query_is_bounded_to_owned_child_output_and_deadline() -> io::Result<()> {
    let mut safe = Command::new("/bin/sh");
    safe.args(["-c", "printf 'Firecracker v1.19.0\\n'"]);
    let bytes = capture_owned_tool(&mut safe, Duration::from_secs(1))?;
    assert_eq!(bytes, b"Firecracker v1.19.0\n");
    let mut failed = Command::new("/bin/sh");
    failed.args(["-c", "exit 7"]);
    assert!(capture_owned_tool(&mut failed, Duration::from_secs(1)).is_err());
    let mut blocked = Command::new("/bin/sh");
    blocked.args(["-c", "exec /bin/sleep 5"]);
    let begin = Instant::now();
    assert_eq!(
        capture_owned_tool(&mut blocked, Duration::from_millis(40))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(begin.elapsed() < Duration::from_secs(2));
    let mut oversized = Command::new("/bin/sh");
    oversized.args(["-c", "exec head -c 65536 /dev/zero"]);
    assert!(capture_owned_tool(&mut oversized, Duration::from_secs(1)).is_err());
    Ok(())
}

#[test]
fn preflight_pidfs_identifies_the_current_kernel_socketpair_peer() -> io::Result<()> {
    super::super::held_peer::probe_kernel_peer_identity()
}

#[test]
fn preflight_filesystem_requires_private_ext_family_no_acl() -> Result<(), String> {
    let scratch = Scratch::new("storage").map_err(|error| error.to_string())?;
    verify_state_filesystem(&scratch.0)?;
    let state = scratch.0.join("future-state");
    verify_state_filesystem(&state)?;
    assert!(!state.exists());
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755))
        .map_err(|error| error.to_string())?;
    assert!(verify_state_filesystem(&state).is_err());
    assert!(!state.exists());
    Ok(())
}

#[test]
fn preflight_foreign_jail_namespace_symlink_is_never_adopted() -> Result<(), String> {
    let scratch = Scratch::new("foreign").map_err(|e| e.to_string())?;
    let state = scratch.0.join("state");
    let foreign = scratch.0.join("foreign");
    for path in [&state, &foreign] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|e| e.to_string())?;
    }
    let layout = super::super::firecracker_layout(&state, "firecracker", "0123456789abcdef")?;
    verify_jail_namespace(&state, &layout)?;
    std::os::unix::fs::symlink(&foreign, state.join("firecracker")).map_err(|e| e.to_string())?;
    assert!(verify_jail_namespace(&state, &layout).is_err());
    assert_eq!(
        fs::read_dir(&foreign).map_err(|e| e.to_string())?.count(),
        0
    );
    Ok(())
}

#[test]
fn preflight_kvm_version_passes_explicit_zero_and_preserves_errno() -> io::Result<()> {
    let null = File::open("/dev/null")?;
    let fd = null.as_raw_fd();
    let checked = super::super::query_kvm_api(fd, |observed_fd, request, argument| {
        assert_eq!(observed_fd, fd);
        assert_eq!(request, 0xAE00);
        assert_eq!(argument, 0);
        Ok(12)
    });
    assert!(checked.is_ok());
    let errno = super::super::query_kvm_api(fd, super::super::kvm_ioctl)
        .expect_err("the ordinary non-KVM device rejects KVM_GET_API_VERSION");
    assert!(errno.contains("KVM_GET_API_VERSION ioctl failed"));
    assert!(errno.contains(&io::Error::from_raw_os_error(libc::ENOTTY).to_string()));
    assert!(super::super::query_kvm_api(fd, |_, _, _| Ok(13)).is_err());
    Ok(())
}

#[test]
fn enrolled_preflight_refuses_relative_tools_before_native_effect() {
    let digest = "1".repeat(64);
    let result = preflight_enrolled_launch(
        PreflightPaths {
            state: Path::new("/fixture/state"),
            firecracker: Path::new("firecracker"),
            jailer: Path::new("jailer"),
            mkfs: Path::new("mkfs.ext4"),
        },
        "0123456789abcdef",
        &EnrolledPins {
            firecracker: &digest,
            jailer: &digest,
            mkfs: &digest,
            version: "1.19.0",
            seals: &[EnrolledToolSeal {
                device: 1,
                inode: 1,
                mount: 1,
                birth_seconds: 1,
                birth_nanos: 0,
            }; 3],
            uid: 1000,
            gid: 1000,
        },
        &fixture_digest,
    );
    assert!(
        result
            .unwrap_err()
            .contains("absolute canonical enrolled object")
    );
}
