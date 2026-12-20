<p align="center"><img src="docs/assets/kraken.png" alt="vmicro mascot — the kraken" width="160"></p>

# vmicro

Local microVM runner: boots and controls small, short-lived VMs for safe AI
agent work. The providers are at different stages:

- **macOS** — Virtualization.framework (VZ) via a small Swift helper; live-verified.
- **Windows** — Hyper-V provider implemented and host-probed; live checks need a real Hyper-V host.
- **Linux** — Firecracker provider implemented and host-probed; live checks need a real KVM host. The jailer chroots every VMM into a per-attempt jail under the state directory. A fail-closed failure guard stops what a failed spawn may have left running and removes its artifacts when a `/proc` sweep proves the jail empty, so the same command can be retried; otherwise the jail is kept and the error names the pid — and a non-root caller never gets a removal once the jailer was started. `purge` removes the jail and workspace only behind the stop-receipt checks.

The guest control path is the **vmcrate serial control protocol**: a
length-prefixed protocol over the VM's serial console (PING/EXEC in v1).
`crates/micro-rpc` implements the host side. The Rust agent in
`crates/guest-agent` (`vmagent`) implements the guest side and runs as PID 1
in the micro guest image. `guest/agent-linux-x86_64/serial_relay.py` remains
the Python reference peer for the test suites. Spec:
[`docs/protocol.md`](docs/protocol.md).

## Relationship to vmcrate

vmcrate consumes vmicro as a **pinned external binary**, following the
house external-pinned-binary pattern (vmcrate ADR-0001). `backends/micro.rs`
invokes the pinned `vmicro` binary through the documented CLI and exit-code
contract. `MICRO_BIN` selects the binary; the checksum expectation comes
from the `VMCRATE_MICRO_SHA256` environment variable, checked against the
resolved file before invocation. The two
repositories have no Rust dependency between them. A checksum mismatch fails
closed. That contract is drafted in
[`docs/contract.md`](docs/contract.md) (**DRAFT, pending architect
review**). The boundary decision is vmcrate ADR-0006,
`../vmcrate/docs/adr/0006-micro-runtime-boundary.md`.

## Status

Implemented. `crates/vmicro` is the host CLI with the verbs `capabilities`,
`spawn`, `exec`, `copy-in`, `export-diff`, `stats`, `stop`, `purge`,
`status`, and `image add`/`image resolve`
(`crates/vmicro/src/main.rs`, `enum Command`). Providers and their
verification posture:

- **macOS — Virtualization.framework (VZ) via the Swift helper**
  (`helpers/vz-micro`): implemented; lifecycle live-verified with vmcrate
  on 2026-12-19 (`apply`, `status`, `exec`, `stats`, `stop`, `destroy` on
  the vmcrate `dbc9e7e` + vmicro `391b320` pair; see vmcrate's support
  matrix), with earlier live boot evidence in `docs/contract.md` and
  `docs/vz-helper.md`.
- **Linux — Firecracker** (`crates/vmicro/src/firecracker.rs`):
  implemented; host-probed by unit and fixture tests
  (`crates/vmicro/tests/firecracker_fixtures.rs`) and exercised only in a
  disposable nested-KVM laboratory during development, as root — never run
  on a production KVM host, and live checks still need one.
- **Windows — Hyper-V** (`crates/vmicro/src/hyperv.rs`): implemented;
  compile-probed and host-probed only
  (`crates/vmicro/tests/windows_cli_frontend.rs` plus the `hyperv` model
  tests), never run live — live checks need a real Hyper-V host.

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
    docs/contract.md      vmcrate<->vmicro CLI/exit-code contract (DRAFT)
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
