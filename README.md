# vmicro

<p align="center"><img src="assets/kraken.png" alt="Veltile" width="120"></p>

A Rust microVM runner with platform-specific virtualization backends,
authenticated guest control and a durable lifecycle. It is the pinned
runtime used by [vmcrate](https://github.com/veltile/vmcrate), not another
project orchestrator.

## Platforms

| Host | Backend | Status |
| --- | --- | --- |
| macOS ARM64 | Apple Virtualization (Swift helper) | Managed lifecycle tested on Apple Silicon |
| Linux ARM64 | Firecracker 1.19.0 / KVM | Managed lifecycle tested in a nested-KVM laboratory; bare-metal validation pending |
| Windows | Hyper-V | Experimental implementation; native runtime unqualified and gated |

ARM64 Linux guests use the static Rust `vmagent` as PID 1. The official
guest image includes a minimal BusyBox shell and basic commands. Linux uses
a read-only root image with a separate persistent workspace. Managed Stop,
Resume and Purge use exact owner, generation and attempt evidence; unknown
state is retained rather than cleaned up by name or numeric PID. No direct
guest networking or host shares are enabled for managed microVMs. Live
inter-guest routing is not production-qualified.

## Build and configure

Build from an exact reviewed source checkout with the pinned Rust toolchain.

```sh
cargo build --release --locked -p vmicro
cargo install --locked --path crates/vmicro
vmicro --version
vmicro capabilities
```

On macOS, build the native helper and prepare a new locally signed executable
before running the managed backend. Strip before signing. The preparation and
verification scripts require the virtualization entitlement and refuse an
existing output. Use a private, owner-controlled output directory.

```sh
swift build -c release --package-path helpers/vz-micro
helper_dir=$(mktemp -d)
cp helpers/vz-micro/.build/release/vz-micro "$helper_dir/vz-micro-input"
strip -x "$helper_dir/vz-micro-input"
./scripts/prepare-vz-helper.sh "$helper_dir/vz-micro-input" "$helper_dir/vz-micro"
./scripts/check-vz-helper.sh "$helper_dir/vz-micro"
export VMICRO_VZ_HELPER="$helper_dir/vz-micro"
```

The helper's ad hoc signature is for local execution, not distribution or
notarization. On Linux, the host preflight checks KVM API 12, PIDFS and
same-stream peer PIDFD support, the private ext-family state layout, and
exact provider/formatter inputs. The jailer must run with the effective
privileges required for CHOWN, SETUID, SETGID, SYS_CHROOT, SYS_ADMIN and MKNOD;
cross-UID process proof additionally needs SYS_PTRACE. The jailed VMM must use
a non-root UID and GID. Root in a restricted container is not sufficient.
Use a properly administered host and do not bypass a failed preflight.
Configure independently reviewed Firecracker and jailer paths, make
`mkfs.ext4` available on the trusted PATH, and supply SHA-256 pins
(`VMICRO_FC_BIN`, `VMICRO_FC_JAILER`, `VMICRO_FC_SHA256`,
`VMICRO_FC_JAILER_SHA256`, `VMICRO_FC_MKFS_SHA256`).
Use `vmicro native-preflight --help` for the read-only native admission check.

## Images

A bundle contains `vmlinux` and `rootfs.ext4`. Obtain both from the same
reviewed [guest-image workflow](https://github.com/veltile/vmicro/actions)
artifact. Verify the producer manifest and the independently pinned archive
before use. The bundle digest is SHA-256 over the bytes of
`vmicro-image-v1`, then for each file (kernel first, rootfs second) the
little-endian unsigned 64-bit file length and exact file contents.

The CLI accepts explicit image registration and resolution:

```sh
vmicro image add --path ./image --digest sha256:c426044d542c7dac9e8bf5d5e0d76ea71782ec7dd8b94ac2db500cdc9d48ce67
vmicro image resolve --digest sha256:c426044d542c7dac9e8bf5d5e0d76ea71782ec7dd8b94ac2db500cdc9d48ce67
```

This digest is for the reviewed ARM64 build from
[guest-image run 51842776415](https://github.com/veltile/vmicro/actions/runs/51842776415).
Replace it when using another independently reviewed image.

## Command contract

Use the orchestrator for managed workloads. `vmicro --help` lists low-level
commands, including `capabilities`, `spawn`, `status`, `exec`, `stats`,
`guest-logs`, `stop`, `purge` and `image`. Managed lifecycle mutations require
exact ownership proof; no unqualified raw transfer or recursive fallback.

Guest command exit codes 0–125 are distinct from protocol/management
errors: 126 frame/protocol violation, 127 dial/connect failure, 128 timeout,
129 unknown instance, 130 cancelled; 131 typed Exec unavailable. The typed
result path reports guest streams and execution status separately.

## Development

```sh
./scripts/check.sh
cargo check --locked --target aarch64-unknown-linux-musl --tests
cargo check --locked --target x86_64-unknown-linux-gnu --tests
```

`crates/micro-rpc/` contains the protocol, `crates/vmicro/` the host runtime,
`crates/guest-agent/` the guest peer, `helpers/` the platform helper, and
`guest/` the image builder and test reference. Tests do not authorize actual
VM launches. Artifact assembly is separate from release qualification.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
