//! Invalid mixed stop options must not become a successful host version.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): setup failures must abort the test loudly.
    #[allow(clippy::unwrap_used)]
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("vmicro-stop-argv-{}-{nonce}", std::process::id()));
        let mut directory = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&root).unwrap();
        fs::write(root.join("config"), b"not valid TOML!").unwrap();
        Self(root)
    }

    // Fixture helper outside a #[test] body (clippy's test exemption does
    // not apply): a failed invocation must abort the test loudly.
    #[allow(clippy::unwrap_used)]
    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vmicro"))
            .args(args)
            .env("VMICRO_CONFIG", self.0.join("config"))
            .env("VMICRO_STATE_DIR", self.0.join("never-created"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Exclusively created for this test; never a provider state root.
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stop_version_requires_standalone_version_or_errors_on_mixed_operands() {
    let f = Fixture::new();
    let host = f.cli(&["--version"]);
    assert_eq!(host.status.code(), Some(0), "{host:?}");
    assert!(host.stdout.starts_with(b"vmicro "));
    for flag in ["--version", "-V"] {
        let standalone = f.cli(&["stop", flag]);
        assert_eq!(standalone.status.code(), Some(0), "{standalone:?}");
        assert_eq!(standalone.stdout, host.stdout);
        assert_eq!(standalone.stderr, b"");

        for args in [
            &["stop", "--checked=true", "--name", "worker", flag][..],
            &["stop", "--name", "worker", "--generation", flag][..],
            &["stop", "--name", "worker", "--name", "other", flag][..],
            &["stop", "--name", "worker", flag][..],
        ] {
            let invalid = f.cli(args);
            assert_eq!(invalid.status.code(), Some(2), "{args:?}: {invalid:?}");
            assert_eq!(invalid.stdout, b"");
            assert!(String::from_utf8_lossy(&invalid.stderr).contains("error:"));
        }
    }
    let help = f.cli(&["stop", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--name"));
    assert!(!f.0.join("never-created").exists());
    assert_eq!(fs::read(f.0.join("config")).unwrap(), b"not valid TOML!");
}
