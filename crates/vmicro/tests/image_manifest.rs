//! `image add` / `image resolve` — the digest-to-store-object contract.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

// Fixture helpers outside #[test] bodies (clippy's test exemption does not
// apply): setup failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn temp_root(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "vmicro-image-{}-{}-{label}",
        std::process::id(),
        nanos % 1_000_000
    ));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    root
}

// Fixture helper: bundle creation failures must abort the test loudly.
#[allow(clippy::unwrap_used)]
fn write_bundle(root: &Path, name: &str, kernel: &[u8], rootfs: &[u8]) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("vmlinux"), kernel).unwrap();
    std::fs::write(dir.join("rootfs.ext4"), rootfs).unwrap();
    dir
}

fn vmicro(state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmicro"));
    command.env("VMICRO_STATE_DIR", state);
    command
}

fn store_object(state: &Path, digest: &str) -> PathBuf {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    state.join("images").join("objects").join(hex)
}

/// Golden vector for the published recipe
/// `sha256("vmicro-image-v1" || u64le(len) || vmlinux || u64le(len) ||
/// rootfs.ext4)` over `KERNEL` + `ROOTFS`, computed independently of the
/// implementation. The digest is the delegation allowlist key: it must stay
/// byte-stable across refactors (the streaming hash included).
///
/// A successful add publishes a store object holding exactly the hashed
/// bytes, and resolve answers with that object after re-hashing it.
#[test]
fn image_add_matches_v1_digest_vector_and_publishes_the_store_object() {
    let root = temp_root("golden");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");

    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert_eq!(added.status.code(), Some(0));
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();
    assert_eq!(
        digest,
        "sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f"
    );

    // The published object holds exactly the hashed bytes; the user path is
    // not the canonical identity.
    let object = store_object(&state, &digest);
    assert_eq!(
        std::fs::read(object.join("vmlinux")).unwrap(),
        b"KERNEL".to_vec()
    );
    assert_eq!(
        std::fs::read(object.join("rootfs.ext4")).unwrap(),
        b"ROOTFS".to_vec()
    );

    let resolved = vmicro(&state)
        .args(["image", "resolve", "--digest", &digest])
        .output()
        .unwrap();
    assert_eq!(resolved.status.code(), Some(0));
    assert_eq!(
        PathBuf::from(String::from_utf8_lossy(&resolved.stdout).trim()),
        object
    );

    std::fs::remove_dir_all(&root).unwrap();
}

/// A caller expectation that disagrees is refused, not overridden — and the
/// refusal happens before anything is published. The expected digest must
/// be passed as one `--digest` value: a split value would be rejected by
/// the argument parser (exit 2 from clap) without ever reaching the hash
/// check, which is exactly the false pass this test replaces.
#[test]
fn image_add_rejects_mismatched_digest_before_publish() {
    let root = temp_root("mismatch");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");

    let mismatch = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .arg("--digest")
        .arg(format!("sha256:{}", "0".repeat(64)))
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));
    assert_eq!(mismatch.stdout, b"");
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("digest mismatch"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // Nothing was published under the computed digest: resolve is a plain miss.
    let miss = vmicro(&state)
        .args([
            "image",
            "resolve",
            "--digest",
            "sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f",
        ])
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(1));
    assert_eq!(miss.stdout, b"");

    // The failed import left no staging directory behind.
    let images = state.join("images");
    let leftovers: Vec<_> = std::fs::read_dir(&images)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("staging-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    std::fs::remove_dir_all(&root).unwrap();
}

/// One output for every success path: a repeat of the same pair — and of
/// the same bytes at a different path — prints the same digest and never
/// re-points the record at an ad-hoc user path. Both records canonicalize
/// to the store object, so the working directory of the importing process
/// is irrelevant.
#[test]
fn repeated_image_add_prints_same_digest_and_canonicalizes_the_record() {
    let root = temp_root("repeat");
    let state = root.join("state");
    let one = write_bundle(&root, "one", b"KERNEL", b"ROOTFS");
    let two = write_bundle(&root, "two", b"KERNEL", b"ROOTFS");

    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&one)
        .output()
        .unwrap();
    assert_eq!(added.status.code(), Some(0));
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();

    // Same bytes, another path, and from a different working directory:
    // deterministic, idempotent, canonical.
    let again = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&two)
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(0));
    assert_eq!(again.stdout, added.stdout);

    // A relative path must not become the canonical identity either.
    let relative = vmicro(&state)
        .args(["image", "add", "--path", "one"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(relative.status.code(), Some(0));
    assert_eq!(relative.stdout, added.stdout);

    let resolved = vmicro(&state)
        .args(["image", "resolve", "--digest", &digest])
        .current_dir("/")
        .output()
        .unwrap();
    assert_eq!(resolved.status.code(), Some(0));
    assert_eq!(
        PathBuf::from(String::from_utf8_lossy(&resolved.stdout).trim()),
        store_object(&state, &digest)
    );

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn image_add_refuses_to_reimport_a_corrupted_published_object() {
    let root = temp_root("reimport-corrupt");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");
    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert_eq!(added.status.code(), Some(0));
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();
    let object = store_object(&state, &digest);
    let manifest_path = state.join("images").join("manifest.json");
    let manifest_before = std::fs::read(&manifest_path).unwrap();

    std::fs::write(object.join("rootfs.ext4"), b"CORRUPTED").unwrap();
    let corrupted_before = std::fs::read(object.join("rootfs.ext4")).unwrap();
    let refused = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .arg("--digest")
        .arg(&digest)
        .output()
        .unwrap();

    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(refused.stdout, b"");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("re-import refused"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        std::fs::read(object.join("rootfs.ext4")).unwrap(),
        corrupted_before
    );
    assert_eq!(std::fs::read(&manifest_path).unwrap(), manifest_before);
    let leftovers: Vec<_> = std::fs::read_dir(state.join("images"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("staging-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    std::fs::remove_dir_all(&root).unwrap();
}

/// Byte verification at use: a store object whose bytes were changed after
/// publication must not resolve — the digest is the promise, the object is
/// only as good as its current bytes.
#[test]
fn image_resolve_refuses_an_object_whose_bytes_changed() {
    let root = temp_root("tampered");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");
    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .output()
        .unwrap();
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();

    let object = store_object(&state, &digest);
    std::fs::write(object.join("rootfs.ext4"), b"TAMPERED").unwrap();
    let tampered = vmicro(&state)
        .args(["image", "resolve", "--digest", &digest])
        .output()
        .unwrap();
    assert_eq!(tampered.status.code(), Some(1));
    assert_eq!(tampered.stdout, b"");
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("no longer holds"),
        "{}",
        String::from_utf8_lossy(&tampered.stderr)
    );

    std::fs::remove_dir_all(&root).unwrap();
}

/// A legacy record pointing at an arbitrary user path is not a canonical
/// identity: resolve refuses it and asks for an explicit re-registration.
#[test]
fn image_resolve_refuses_a_legacy_user_path_record() {
    let root = temp_root("legacy");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");
    let digest = "sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f";
    // Hand-write the pre-store manifest shape: a user path as the identity.
    let images = state.join("images");
    std::fs::create_dir_all(&images).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o700)).unwrap();
    let manifest = format!(
        "{{\"schema_version\":1,\"images\":[{{\"digest\":\"{digest}\",\"path\":\"{}\",\"added_unix\":1}}]}}",
        bundle.display()
    );
    std::fs::write(images.join("manifest.json"), manifest).unwrap();

    let legacy = vmicro(&state)
        .args(["image", "resolve", "--digest", digest])
        .output()
        .unwrap();
    assert_eq!(legacy.status.code(), Some(1));
    assert_eq!(legacy.stdout, b"");
    assert!(
        String::from_utf8_lossy(&legacy.stderr).contains("re-register"),
        "{}",
        String::from_utf8_lossy(&legacy.stderr)
    );

    // The explicit re-registration canonicalizes the record.
    let reregistered = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .output()
        .unwrap();
    assert_eq!(reregistered.status.code(), Some(0));
    let resolved = vmicro(&state)
        .args(["image", "resolve", "--digest", digest])
        .output()
        .unwrap();
    assert_eq!(resolved.status.code(), Some(0));
    assert_eq!(
        PathBuf::from(String::from_utf8_lossy(&resolved.stdout).trim()),
        store_object(&state, digest)
    );

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn image_resolve_refuses_a_stale_bundle_and_bad_input() {
    let root = temp_root("stale");
    let state = root.join("state");
    let bundle = write_bundle(&root, "alpine", b"KERNEL", b"ROOTFS");
    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&bundle)
        .output()
        .unwrap();
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();

    // A store object that lost a file must not resolve silently.
    let object = store_object(&state, &digest);
    std::fs::remove_file(object.join("rootfs.ext4")).unwrap();
    let resolve_missing = vmicro(&state)
        .args(["image", "resolve", "--digest", &digest])
        .output()
        .unwrap();
    assert_eq!(resolve_missing.status.code(), Some(1));
    assert_eq!(resolve_missing.stdout, b"");

    let bad = vmicro(&state)
        .args(["image", "resolve", "--digest", "latest"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // A bundle missing a required file is refused at add time.
    let incomplete = root.join("incomplete");
    std::fs::create_dir_all(&incomplete).unwrap();
    std::fs::write(incomplete.join("vmlinux"), b"KERNEL").unwrap();
    let refused = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&incomplete)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));

    std::fs::remove_dir_all(&root).unwrap();
}

/// The digest is content-addressed: identical bytes map to one digest and
/// one object; changed bytes map to a different digest.
#[test]
fn image_digest_is_content_addressed() {
    let root = temp_root("content");
    let state = root.join("state");
    let one = write_bundle(&root, "one", b"KERNEL", b"ROOTFS");
    let added = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&one)
        .output()
        .unwrap();
    let digest = String::from_utf8_lossy(&added.stdout).trim().to_owned();
    assert_eq!(
        digest,
        "sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f"
    );

    // Different bytes: a different digest, a second object, both recorded.
    let changed = write_bundle(&root, "changed", b"KERNEL-V2", b"ROOTFS");
    let other = vmicro(&state)
        .args(["image", "add", "--path"])
        .arg(&changed)
        .output()
        .unwrap();
    let other_digest = String::from_utf8_lossy(&other.stdout).trim().to_owned();
    assert_ne!(digest, other_digest);
    assert!(store_object(&state, &other_digest).is_dir());

    std::fs::remove_dir_all(&root).unwrap();
}

/// Two concurrent imports must not lose a record: the manifest lock
/// serializes the read-modify-write, and both digests land.
#[test]
fn concurrent_image_adds_do_not_lose_records() {
    let root = temp_root("concurrent");
    let state = root.join("state");
    let first = write_bundle(&root, "first", b"KERNEL", b"ROOTFS");
    let second = write_bundle(&root, "second", b"KERNEL-V2", b"ROOTFS");

    let (added_a, added_b) = {
        let state_a = state.clone();
        let state_b = state.clone();
        std::thread::scope(|scope| {
            let a = scope.spawn(move || {
                vmicro(&state_a)
                    .args(["image", "add", "--path"])
                    .arg(&first)
                    .output()
                    .unwrap()
            });
            let b = scope.spawn(move || {
                vmicro(&state_b)
                    .args(["image", "add", "--path"])
                    .arg(&second)
                    .output()
                    .unwrap()
            });
            (a.join().unwrap(), b.join().unwrap())
        })
    };
    assert_eq!(added_a.status.code(), Some(0));
    assert_eq!(added_b.status.code(), Some(0));

    let manifest = std::fs::read_to_string(state.join("images").join("manifest.json")).unwrap();
    let digest_a = String::from_utf8_lossy(&added_a.stdout).trim().to_owned();
    let digest_b = String::from_utf8_lossy(&added_b.stdout).trim().to_owned();
    assert_ne!(digest_a, digest_b);
    assert!(manifest.contains(&digest_a), "{manifest}");
    assert!(manifest.contains(&digest_b), "{manifest}");

    std::fs::remove_dir_all(&root).unwrap();
}
