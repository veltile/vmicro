# AGENTS.md

## Repository

`vmicro` is a local micro-VM runner: a Firecracker analogue by contract and
lifecycle, not a self-written hypervisor. macOS uses a Swift helper over
Virtualization.framework in `helpers/vz-micro`; the lightweight Hyper-V
profile for Windows and the Firecracker driver for Linux are implemented
but not live-verified on a real virtualization host (Windows:
host-probed / compile-probed only; Firecracker: exercised only in a
disposable nested-KVM laboratory during development; evidence labels
live in `docs/contract.md`). The sibling
`../vmcrate` repository (a sibling directory checked out next to this
repository) is the orchestrator; it consumes a pinned `vmicro` binary.

## Layers

- **L1 — `crates/micro-rpc`:** pure protocol, with no I/O. Platform dialers
  live under this crate, including `crates/micro-rpc/src/unix.rs`.
- **L2 — `crates/vmicro`:** host CLI and orchestration, including transfer
  path policy.
- **L3 — `crates/guest-agent`:** the static musl `vmagent`. As PID 1 it mounts
  guest filesystems, reaps children, handles SIGTERM, and applies the cgroup
  pids limit when available.
- **Swift helper — `helpers/vz-micro`:** the only non-Rust component; avoid
  bindings in other components.
- **Guest image — `guest/micro/`:** ships exactly one executable,
  `/vmagent`, as Workload-as-PID-1. Workloads arrive through copy-in into
  `/workspace`.

## Conventions

Read [Architecture rules](ARCHITECTURE_RULES.md) before changing Rust modules.

- Fail closed. Protocol v1/v2 opcodes reject unknown input.
- Transfer chunks are at most 6 MiB; see `docs/contract.md`.
- Guest workload exit codes are 0–125. Codes 126–130 are reserved as
  documented in `docs/contract.md`.
- Label evidence as **implemented**, **host-probed**, or **live-verified**.
  Shim and relay tests are not live proof.

## Required gate before any commit

Run the Rust gate and both target checks:

```sh
./scripts/check.sh --baseline
cargo check --locked --target aarch64-unknown-linux-musl --tests
cargo check --locked --target x86_64-unknown-linux-gnu --tests
```

`scripts/check.sh` is the canonical root-relative gate: `--baseline` is the
green gate, the default run adds the blocking strict lint audit, and
`--lint-audit` is the promoted strict audit whose rules live in the
`[workspace.lints]` tables; it is required in CI and clean on macOS and
the cross Linux targets (the profile is described in
[ARCHITECTURE_RULES.md](ARCHITECTURE_RULES.md)). For the Swift helper, the
macOS-only admission check is `scripts/check-vz-helper.sh` against the built,
signed binary.

For Swift changes, run `swift build -c release` in `helpers/vz-micro`; full
`swift test` is not a reliable check on the development Mac — before
believing a red (or green) result, follow the retry/remedy protocol at the
top of `docs/vz-helper.md` (retry once; `swift package purge-cache`; remove
the stale `helpers/vz-micro/.build/out` XCBuild cache). For changes to
`guest/agent-linux-x86_64/serial_relay.py`, run
`PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile
guest/agent-linux-x86_64/serial_relay.py`. For changes to
`guest/micro/make-e2e-bundle.sh`, run
`bash guest/micro/test-make-e2e-bundle.sh`. The lead runs the final gate and
commits.

## Image and kernel discipline

`guest/micro/build-micro-image.sh` has a strict environment contract: digests
are required, and `PLACEHOLDER` values are rejected. Kernel digests are pinned
in `.github/workflows/image.yml` and checked by `verify_kernel`. The
`.github/workflows/kernel.yml` workflow (`micro-kernel`) builds both
architectures; it is `workflow_dispatch`-only, and a dispatched kernel
rebuild must be followed by re-pinning `KERNEL_IMAGE_SHA256_*` in
`.github/workflows/image.yml`. `.github/workflows/image.yml`
(`guest-image`) depends on it.

## Executor workflow

Keep tasks small and give them explicit file lists. Edit only listed files;
do not change public contracts unless the task says to. Executors do not run
git commands. Never commit with a red gate.

## Pointers

- `docs/contract.md` — host CLI and exit-code contract.
- `docs/protocol.md` — protocol specification.
- `docs/vz-helper.md` — Swift helper.
- `docs/kernel.md` — guest kernel.
- `guest/micro/README.md` — image and build environment contract.
- vmcrate boundary decision: ADR-0006
  (`../vmcrate/docs/adr/0006-micro-runtime-boundary.md`).
