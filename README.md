<p align="center"><img src="docs/assets/kraken.png" alt="vmicro mascot — the kraken" width="160"></p>

# vmicro

Local microVM runner: boots and controls small, short-lived VMs for safe AI
agent work. The providers are at different stages:

- **macOS:** native Apple Virtualization through a Swift helper. The managed path
  uses authenticated guest quiescence, exact helper/control custody and durable
  terminal evidence. Modern Resume and Purge require linked records.
- **Linux:** pinned Firecracker/jailer, immutable per-attempt launch history, held
  pidfd/peer identity, guest shutdown acknowledgement and actual supervised child
  exit. The root image is read-only; a separate workspace is retained across
  Resume. Purge retires every proven attempt and its workspace through a typed,
  recoverable ledger. Unknown artifacts or uncertain process state are retained;
  there is no name-based cleanup, recursive fallback or forced-success result.
- **Windows:** Hyper-V and protected NTFS components are under development;
  the native runtime remains unqualified and gated.

The Rust guest agent (`vmagent`) runs as PID 1. `crates/micro-rpc` implements
framed, versioned control, including negotiated exact Exec results, guest
shutdown and bounded agent logs where admitted. Native transports remain
provider-specific. The serial Python peer under `guest/` is a test reference,
not the shipped guest runtime.

Spec: [`docs/protocol.md`](docs/protocol.md).

## Relationship to vmcrate

vmcrate consumes vmicro as a **pinned external binary**, following the
house external-pinned-binary pattern (vmcrate ADR-0001). `backends/micro.rs`
invokes the pinned `vmicro` binary through the documented CLI and exit-code
contract. `MICRO_BIN` selects the binary; the checksum expectation comes
from the `VMCRATE_MICRO_SHA256` environment variable, checked against the
resolved file before invocation. The two
repositories have no Rust dependency between them. A checksum mismatch fails
closed. That contract is drafted in
[`docs/contract.md`](docs/contract.md) (historical baseline and current managed-contract notes). The boundary decision is vmcrate ADR-0006,
`../vmcrate/docs/adr/0006-micro-runtime-boundary.md`.

## Status

The engine host CLI includes `capabilities`, `spawn`, `exec`, `guest-logs`,
`status`, `stats`, `stop`, `purge`, `native-preflight` (Linux) and `image add` /
`image resolve`. Raw transfer commands are not enabled for managed strict
Linux runs. Read-only diagnostics, dynamic host admission and provider effects
are distinct; an unsupported feature is not silently translated into another
provider or a less restrictive operation.

Prior exact pairs completed actual Apple VZ on Mac (`f882b158`/`f469dee7`)
and nested Linux ARM64 Firecracker/KVM (`093bc3fe`/`a4d91d8f`) lifecycle
acceptance; these are not proof of the integrated pair. The stricter Mac modern
Resume change has native fixture proof and needs exact live requalification.
Bare-metal Linux, Windows Hyper-V, native NTFS and live guest routing remain
unqualified. The paired vmcrate support matrix records exact source and scope;
validation-only packages are not releases.

Supporting crates:

- `crates/micro-rpc` — protocol v1/v2 framing ported verbatim from vmcrate's
  former `mod serial_rpc` (the serial transport moved to this repository at
  the repo split; vmcrate's `src/guest_transport.rs` records the move),
  transport-neutral behind a `ByteStreamDialer` trait
  (std `UnixStream`; the Hyper-V named pipe on Windows; the Firecracker
  vsock packet dialer lives in `crates/vmicro`), shim-tested against fake
  relays and framing unit tests.
- `crates/guest-agent` — `vmagent`, the Rust guest agent: the protocol v2
  peer (PING/EXEC/EXEC2/CANCEL/COPY_IN/EXPORT_DIFF, STREAM fail-closed)
  running as PID 1 in the micro guest image (`init=/vmagent`; no init
  script, no shell, no python in the image).
- `guest/` — the micro image recipe plus the python relay kept as the
  reference peer for the test suites (retired from the image).

## Layout

    Cargo.toml            workspace (edition 2024, toolchain pinned 1.100.1)
    crates/vmicro/        CLI binary
    crates/micro-rpc/     serial control protocol v1/v2 framing + dialers
    crates/guest-agent/   vmagent — in-VM guest agent, PID 1 of the micro image
    guest/                micro image recipe + python reference relay
    docs/contract.md      vmcrate<->vmicro CLI/exit-code contract
    docs/protocol.md      protocol v1 spec + v2 additions
    .github/workflows/    CI (fmt, clippy, tests on ubuntu + macOS)

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

All three gates must pass before any change is committed.

## License

vmicro is dual-licensed under the MIT and the Apache License 2.0, at your
option: [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE) (the workspace crate field is
`license = "MIT OR Apache-2.0"`).
