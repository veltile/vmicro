//! Windows-native CLI and protected-state admission fixtures.
//! Tests never start a VM or intentionally probe Hyper-V.
#![cfg(windows)]

use std::process::{Command, Output, Stdio};

fn cli(argument: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vmicro"))
        .arg(argument)
        .stdin(Stdio::null())
        .output()
        .expect("native vmicro CLI test executable")
}

#[test]
fn help_and_version_do_not_require_any_provider() {
    let help = cli("--help");
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    let help = std::str::from_utf8(&help.stdout).unwrap();
    assert!(help.contains("Usage:") && help.contains("Commands:"));

    let version = cli("--version");
    assert!(version.status.success());
    assert!(version.stderr.is_empty());
    let mut words = std::str::from_utf8(&version.stdout)
        .unwrap()
        .split_whitespace();
    assert_eq!(words.next(), Some("vmicro"));
    assert_eq!(words.next(), Some(env!("CARGO_PKG_VERSION")));
    let digest = words
        .next()
        .and_then(|value| value.strip_prefix("sha256-"))
        .unwrap();
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert!(words.next().is_none());
}

#[test]
fn unknown_command_is_refused_by_parser_before_any_provider() {
    let rejected = cli("not-a-vmicro-command");
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    let diagnostic = std::str::from_utf8(&rejected.stderr).unwrap();
    assert!(
        diagnostic.contains("unrecognized subcommand")
            && diagnostic.contains("not-a-vmicro-command")
    );
}

#[test]
fn windows_without_protected_state_refuses_before_creating_or_modifying_state() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "vmicro-windows-protected-state-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let scratch = Scratch(root);
    let config = scratch.0.join("config.toml");
    fs::write(&config, b"# disposable fixture\n").unwrap();
    let existing = scratch.0.join("existing");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("sentinel"), b"unchanged").unwrap();
    let missing = scratch.0.join("missing");

    let commands: &[&[&str]] = &[
        &["spawn"],
        &["exec", "--name", "testvm", "--", "fixture-do-not-run"],
        &[
            "copy-in",
            "--name",
            "testvm",
            "--src",
            "missing-fixture-path",
        ],
        &[
            "export-diff",
            "--name",
            "testvm",
            "--out",
            "missing-fixture-path",
        ],
        &["stop", "--name", "testvm"],
        &["purge", "--name", "testvm", "--generation", "abcd"],
        &["status", "--name", "testvm"], // This mode would write a log.
        &["image", "add", "--path", "missing-fixture-path"],
    ];
    for state in [&missing, &existing] {
        for argv in commands {
            let output = Command::new(env!("CARGO_BIN_EXE_vmicro"))
                .args(*argv)
                .env("VMICRO_CONFIG", &config)
                .env("VMICRO_STATE_DIR", state)
                .current_dir(&scratch.0)
                .stdin(Stdio::null())
                .output()
                .expect("native vmicro CLI test executable");
            assert_eq!(output.status.code(), Some(2), "{argv:?}: {output:?}");
            assert!(output.stdout.is_empty(), "{argv:?}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("no protected state root implementation"),
                "{argv:?}: {output:?}"
            );
            assert!(!missing.exists(), "{argv:?} created a state directory");
            assert_eq!(fs::read_dir(&existing).unwrap().count(), 1, "{argv:?}");
            assert_eq!(fs::read(existing.join("sentinel")).unwrap(), b"unchanged");
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2, "{argv:?}");
        }
    }
}

#[test]
fn hyperv_bridge_refuses_without_protected_state_before_any_dispatch() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "vmicro-windows-bridge-protected-state-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let scratch = Scratch(root);
    let config = scratch.0.join("config.toml");
    fs::write(&config, b"# disposable fixture\n").unwrap();
    let existing = scratch.0.join("existing");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("sentinel"), b"unchanged").unwrap();
    let missing = scratch.0.join("missing");
    // The internal Hyper-V bridge entry point runs the same protected-state
    // prerequisite as the public commands: a parseable bridge request still
    // refuses before any dispatch or state-directory effect.
    let argv = [
        "__hyperv-bridge",
        "testvm",
        "00000000-0000-0000-0000-000000000000",
    ];
    for state in [&missing, &existing] {
        let output = Command::new(env!("CARGO_BIN_EXE_vmicro"))
            .args(argv)
            .env("VMICRO_CONFIG", &config)
            .env("VMICRO_STATE_DIR", state)
            .current_dir(&scratch.0)
            .stdin(Stdio::null())
            .output()
            .expect("native vmicro CLI test executable");
        assert_eq!(output.status.code(), Some(2), "{state:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{state:?}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains("vmicro bridge:")
                && diagnostic.contains("no protected state root implementation"),
            "{state:?}: {output:?}"
        );
        assert!(!missing.exists(), "{state:?} created a state directory");
        assert_eq!(fs::read_dir(&existing).unwrap().count(), 1, "{state:?}");
        assert_eq!(fs::read(existing.join("sentinel")).unwrap(), b"unchanged");
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2, "{state:?}");
    }
}
