//! Windows-native process fixtures for parsing and version reporting only.
//! None reaches config loading, creates state, or probes Hyper-V.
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
