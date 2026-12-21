//! Command-line grammar and arguments. Parsing alone never creates state.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// vmicro — local microVM runner (macOS Virtualization.framework /
/// Windows Hyper-V / Linux Firecracker), consumed by vmcrate as a pinned
/// external binary.
#[derive(Parser)]
#[command(name = "vmicro", version, about)]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Advertise supported admission contracts without starting a VM
    Capabilities,
    /// Boot a microVM from a JSON spec on stdin
    Spawn,
    /// Run one command inside the guest
    Exec {
        #[arg(long)]
        name: String,
        /// Bind this exec to the runtime owner. Omit with --attempt for legacy standalone exec.
        #[arg(long)]
        owner: Option<String>,
        /// Bind this exec to the runtime attempt (32 hexadecimal characters). Omit with --owner for legacy standalone exec.
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long, default_value_t = 300_000)]
        timeout_ms: u64,
        #[arg(last = true, required = true)]
        argv: Vec<std::ffi::OsString>,
    },
    /// Copy files from the host into the guest
    CopyIn {
        #[arg(long)]
        name: String,
        #[arg(long)]
        src: PathBuf,
        #[arg(long, default_value = "/workspace")]
        dst: PathBuf,
    },
    /// Export the guest filesystem diff as an archive
    ExportDiff {
        #[arg(long)]
        name: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stop a running microVM
    Stop {
        #[arg(long)]
        name: String,
        /// Refuse unless the instance record carries exactly this
        /// generation: a stop bound to an older generation never tears down
        /// a newer one, and the metadata stays preserved.
        #[arg(long)]
        generation: Option<String>,
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        /// On macOS, require the bound guest to flush its root disk before stopping.
        #[arg(long)]
        flush_guest: bool,
    },
    /// Stop and remove an instance directory after generation confirmation.
    Purge {
        #[arg(long)]
        name: String,
        #[arg(long, required = true)]
        generation: String,
        #[arg(long)]
        attempt: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        disk_id: Option<String>,
        #[arg(long)]
        flush_guest: bool,
    },
    /// Read optional metrics from the microVM guest agent
    Stats {
        #[arg(long)]
        name: String,
        #[arg(long, requires = "attempt")]
        owner: Option<String>,
        #[arg(long, requires = "owner")]
        attempt: Option<String>,
    },
    /// Report the status of a microVM
    Status {
        #[arg(long)]
        name: String,
        /// Inspect without creating or appending runtime logs.
        #[arg(long)]
        read_only: bool,
    },
    /// Manage the digest-to-bundle image manifest
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
}

#[derive(Subcommand)]
pub(super) enum ImageCommand {
    /// Record a local image bundle in the state manifest under its
    /// canonical digest
    Add {
        /// Local bundle directory containing `vmlinux` and `rootfs.ext4`.
        #[arg(long)]
        path: PathBuf,
        /// The digest the caller expects; it must equal the computed
        /// canonical bundle digest (see docs/contract.md) or the command
        /// fails.
        #[arg(long)]
        digest: Option<String>,
    },
    /// Print the recorded bundle path for a digest (one line)
    Resolve {
        /// The digest to resolve (`sha256:<64 hex>`).
        #[arg(long)]
        digest: String,
    },
}
