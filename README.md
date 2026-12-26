# vmicro

<p align="center"><img src="assets/kraken.png" alt="Veltile" width="120"></p>

A Rust microVM runner with platform-specific virtualization backends, authenticated guest control, and durable lifecycle records. It is the pinned runtime used by [vmcrate](https://github.com/veltile/vmcrate).

## Platforms

| Host | Backend | Status |
| --- | --- | --- |
| macOS ARM64 | Apple Virtualization (Swift helper) | Managed lifecycle verified on earlier Apple Silicon builds; current release candidate requires qualification. |
| Linux ARM64 | Firecracker 1.19.0 / KVM | Earlier nested-KVM lifecycle verified; current launch, Stop and Purge remain gated pending exact-build qualification. |
| Windows | Hyper-V | Experimental implementation; native runtime not qualified. |
| Other host architectures | | Not qualified. |

ARM64 Linux guests use the static Rust `vmagent` as PID 1; the guest image includes BusyBox. Linux uses a read-only root image and separate persistent workspace. Managed lifecycle records bind owner, generation, and attempt evidence. Unknown state is retained rather than cleaned up by name or numeric PID. Current Linux managed launch, Stop, Resume, and Purge are not production-qualified. Direct guest networking, host shares, and inter-guest routing are also not production-qualified.

## Build and configure

Build a reviewed checkout with the pinned Rust toolchain:

```sh
cargo build --release --locked -p vmicro
cargo install --locked --path crates/vmicro
vmicro --version
vmicro capabilities
```

On macOS, build the native helper and prepare a locally signed executable. Strip before signing. The preparation and verification scripts require the virtualization entitlement and refuse existing output. Use a private, owner-controlled output directory:

```sh
swift build -c release --package-path helpers/vz-micro
helper_dir=$(mktemp -d)
cp helpers/vz-micro/.build/release/vz-micro "$helper_dir/vz-micro-input"
strip -x "$helper_dir/vz-micro-input"
./scripts/prepare-vz-helper.sh "$helper_dir/vz-micro-input" "$helper_dir/vz-micro"
./scripts/check-vz-helper.sh "$helper_dir/vz-micro"
export VMICRO_VZ_HELPER="$helper_dir/vz-micro"
```

The helper's ad hoc signature is for local execution, not distribution, or notarization. Linux development requires compatible KVM, PIDFS, same-stream peer PIDFD support, private ext-family state, and exact Firecracker, jailer, and formatter inputs. The native preflight reports the required host capabilities:

```sh
vmicro native-preflight --help
```

The preflight is diagnostic only. It does not authorize launch. The protected host broker and worker are still under qualification; do not bypass an unavailable capability or run a privileged setup to work around it.

## Images

A bundle contains `vmlinux` and `rootfs.ext4`. Obtain both from the same independently reviewed [guest-image workflow](https://github.com/veltile/vmicro/actions) artifact. Verify archive and member checksums, manifest, and guest agent before use. The canonical bundle digest is SHA-256 over `vmicro-image-v1`, followed by each file's unsigned little-endian 64-bit length and exact contents: kernel first, then rootfs.

Set `IMAGE_DIGEST` to the verified canonical bundle digest, including the `sha256:` prefix:

```sh
vmicro image add --path ./image --digest "$IMAGE_DIGEST"
vmicro image resolve --digest "$IMAGE_DIGEST"
```

Earlier ARM64 image and static binary builds passed their artifact checks. They do not establish the same result for a changed source tree, or qualify a live provider.

## Command contract

Use the orchestrator for managed workloads. `vmicro --help` lists the low-level commands, including `capabilities`, `spawn`, `status`, `exec`, `stats`, `stop`, `purge` and `image`. Linux managed mutations require exact ownership and available capabilities; these routes remain gated. Managed transfer is unsupported on Linux. Guest event journal framing has native ARM64 regression coverage on earlier builds, but live access requires qualification on the current build.

Guest command exit codes 0–125 are distinct from protocol or management errors: 126 frame/protocol violation, 127 connection failure, 128 timeout, 129 unknown instance, 130 cancelled, 131 typed Exec unavailable. Typed results distinguish guest streams and exit status. An uncertain observation or absence is not a qualified Stop or Purge receipt.

## Development

```sh
./scripts/check.sh
```

`crates/micro-rpc/` contains the protocol, `crates/vmicro/` the host runtime, `crates/guest-agent/` the guest peer, `helpers/` the platform helper, and `guest/` the image builder and reference test peer. Tests do not authorize VM launches. Native ARM64 tests and static linking passed on earlier exact revisions; this source requires fresh checks. Artifact assembly is separate from release qualification.

## Security

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/veltile/vmicro/security/advisories). Do not open public issues containing vulnerability details.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The license expression is declared in [Cargo.toml](Cargo.toml). By contributing, you agree that your contributions are licensed under the same expression.
