# guest/ — guest-side artifacts

Guest-side pieces of the vmicro runner live here.

## agent-linux-x86_64/serial_relay.py — reference peer (retired from the image)

The **v2 peer with v1 compatibility** of `crates/micro-rpc`: a serial-console
relay that serves framed PING/EXEC/EXEC2/CANCEL requests over stdin/stdout.
STREAM currently fails closed with an explicit ERROR. The relay has been
**retired from the guest image** — the image now runs the Rust agent
`crates/guest-agent` (`vmagent`) as PID 1, which replicates these semantics
byte-for-byte (identical PING feature mask `0x0D`, EXEC2 deadline kill,
CANCEL acks) with two documented deltas: STREAM refuses with
`stream op not supported by agent v2.0`, and COPY_IN refuses hidden path
components because the wire carries no allow-hidden flag byte. This python
file stays in the repository as the **reference peer** for the host-side
test suites (`crates/micro-rpc/tests/relay_v2.rs`); it must keep working
unchanged.

Rules for this copy:

- Keep the python-relay test suites green when touching protocol-adjacent
  code; the relay is the byte-level reference the vmagent tests are
  patterned on.
- The full v1/v2 wire contract is in this file's docstring and in
  `docs/protocol.md`.

## crates/guest-agent (vmagent) — the in-image peer

`vmagent` is the workload of the micro guest image: the kernel execs it
directly as PID 1 (`init=/vmagent`; no init script, no shell, no python in
the image). See `guest/micro/README.md` for the image recipe and
`crates/guest-agent` for the agent itself.

## Planned

- An arm64 copy of the retired relay is only needed when a non-x86_64 Linux
  backend exists; both the relay and vmagent are arch-independent sources
  (vmagent cross-builds via the musl rustup targets).
