# vmcrate serial control protocol — v1

**Status: implemented.** The macOS live runs of 2026-12-19 and 2026-12-20
exercised protocol v2 (PING/EXEC/EXEC2/STATS/FLUSH_ROOT) over vsock on
real VMs (vmcrate's `docs/support-matrix.md`, the `macos/arm64
micro/micro` row); the Linux/Firecracker runtime's transport was exercised
live on 2026-12-20 in the laboratory — Firecracker v1.19.0 answered the
text handshake on the VMM's vsock UDS, and protocol v2 carried a fresh
nonce (`exec`, byte-exact) and a `stats` sample through vmicro's product
path. Evidence labels follow vmcrate's `docs/support-matrix.md`
conventions.

This spec originated in the vmcrate (tartctl repo) framing docs — the
`src/guest_transport.rs` `mod serial_rpc` module documentation and the
`guest/agent-linux-x86_64/serial_relay.py` docstring — and was copied
verbatim at the time. The repo split moved the serial transport into this
repository; vmcrate's `src/guest_transport.rs` module documentation
records the move. The Rust port in
`crates/micro-rpc` reproduces these bytes exactly. The guest-side peers are
the Rust agent `crates/guest-agent` (`vmagent`) — the binary installed in
the micro guest image as PID 1 (`init=/vmagent`) — and the python relay
`guest/agent-linux-x86_64/serial_relay.py`, which stays unchanged in the
repository as the reference peer for the host-side test suites (retired
from the image).

## Framing

All integers are big-endian. For ordinary one-shot requests, the host dials
the per-VM endpoint, sends one framed request, and reads one framed reply.
The v2 STATS and FLUSH_ROOT exchanges keep their feature probe and
negotiated request on one connection.

    frame = u32 length + payload, length <= MAX_FRAME_BYTES (8388608 = 8 MiB)

## Opcodes

### PING — `0x50` (`P`)

No body. The reply payload is the single byte `0x50`. Health/ready probe.

### EXEC — `0x45` (`E`)

Request payload:

    u32 argc
    argc * (u32 len + bytes)   argv entries
    u32 stdin_len
    stdin bytes

Reply payload:

    0x45
    u32 exit code              the guest process exit code, 0..=255
    u32 stdout_len
    stdout bytes
    u32 stderr_len
    stderr bytes

A child killed by signal N is reported by the relay as `128 + N` (shell
convention).

### ERROR — `0x21` (`!`)

    u32 len
    UTF-8 message

Sent by the relay when it refuses a request (unknown opcode, empty payload,
PING with a body, malformed EXEC, empty argv, child output above the relay
capture cap, ...). The frame boundary is still known, so the relay keeps
serving after a refused request.

## Fail-closed rules

- Unknown opcodes, truncated replies, announced frames above the cap, and
  terminal outcomes outside the range specified for the opcode fail closed on the host side.
- A frame announcing more than `MAX_FRAME_BYTES`, or a frame truncated by
  EOF, destroys frame alignment; the relay answers with one ERROR frame
  (when it can) and exits non-zero so init/supervision restarts it on a
  clean console.
- v1 carries no deadline field. There is no relay-side timeout; the host
  bounds every exchange against a wall-clock budget and fails closed on
  silence. When the agent advertises EXEC2, the host forwards the remaining
  exec budget as an absolute Unix epoch deadline; otherwise it bounds the v1
  exchange by that remainder. Absolute deadlines assume reasonably aligned
  host and guest clocks, and clock skew can alter the effective guest runtime.
- v1 has no bulk design: single frames are capped at 8 MiB, and bulk
  transfers do not belong on the control channel (v2 adds COPY_IN /
  EXPORT_DIFF).
- VM lifecycle (spawn/stop/teardown) stays with the backend/supervisor
  layer, never in the protocol channel.

## Channel discipline

The relay serves frames sequentially (read one frame, write one reply) over
its console stdio. On a raw console there are no connections, only
back-to-back frames.

## v2 additions

Framing remains `u32 BE length + payload`, capped at 8 MiB. Existing v1
`PING`, `EXEC`, and `ERROR` payloads and meanings are unchanged. A peer
advertises v2 support in the PING reply: v1 replies remain the single byte
`0x50`; v2 replies are `0x50` followed by one `u8 features` bitmask. A host
must only send an advertised feature and must treat malformed replies as
protocol errors. Unknown feature bits are reserved and ignored.

| Opcode | Value | Request payload after opcode | Meaning |
|---|---:|---|---|
| `STREAM` | `0x53` (`S`) | `u32 stream_id`, `u32 purpose_tag`, remaining bytes optional initial data | Opens a persistent duplex stream; subsequent stream traffic uses that stream id. Broker bridge carrier. |
| `CANCEL` | `0x58` (`X`) | `u32 id` | Kills the process group identified by its process-group id. |
| `EXEC2` | `0x65` (`e`) | v1 EXEC fields followed by `u64 deadline_ms` | EXEC with an absolute Unix epoch deadline in milliseconds. Reply uses the EXEC reply body with opcode `0x65`. |
| `FLUSH_ROOT` | `0x46` (`F`) | none | Flush root filesystem and acknowledge only after completion. |

Feature bits: `0x01` v2 framing/features, `0x02` STREAM, `0x04` CANCEL,
`0x08` EXEC2, `0x10` Linux STATS, `0x20` FLUSH_ROOT. The v2 feature byte itself is present only when the peer
supports v2; bit `0x01` must be set in that case. After the framed STREAM
open, its connection remains open for duplex stream frames until cancelled
or closed. STATS and FLUSH_ROOT instead use a bounded PING followed by one
negotiated operation. Frames still use the same length prefix and outer cap.

Malformed or truncated v2 payloads fail closed; parsers reject trailing
bytes where the opcode has a fixed shape. `EXEC` remains available and
byte-identical for peers that do not advertise `EXEC2`.

The versioned PING request is `0x50` followed by the protocol revision
byte; both Rust peers take it from the shared `micro_rpc::PROTOCOL_VERSION`
constant (currently 2) instead of a magic literal, so a future revision
changes one constant per peer and never the wire shape by accident. The
request byte and the reply bytes are unchanged by this refactor.

STREAM decision (explicit): `0x53` (`S`) and feature bit `0x02` remain
defined but fail-closed. No peer advertises `0x02`, both the reference
relay and vmagent answer a STREAM request with one ERROR frame ("stream op
not supported"), and hosts must never send STREAM — a stream request can
never silently half-open. The opcode and the feature bit are reserved on
the wire and must not be reused for another meaning; unknown feature bits
stay ignored as above.

For relay v2.0, `PING` request `0x50 0x02` asks for the v2 feature byte
(`0x0D`: base v2, CANCEL, EXEC2; STREAM is not advertised);
plain one-byte v1 PING keeps its one-byte reply. `CANCEL` replies with a
five-byte payload: `0x58`, echoed `u32 id`, then `u8 status` (`1` means the
process group was killed, `0` means no active group was found). The relay's
sequential console loop cannot receive CANCEL while an EXEC is still being
drained; a CANCEL arriving as a later frame therefore only addresses a
currently registered process group. Relay v2.0 fails closed for STREAM with
ERROR `stream op not supported
by relay v2.0`; no partial stream behavior is implemented.

vmagent (crates/guest-agent) adds feature bit 0x80 for EXEC_RESULT.
Linux advertises mask 0xBD (v2, CANCEL, EXEC2, STATS, root flush, EXEC_RESULT),
or 0xFD in the Firecracker listener mode (also workspace flush). Host test
agents on other Unix systems advertise 0x8D. Versioned PING returns
0x50 followed by that platform mask; the reference relay's mask is unchanged.

EXEC_RESULT (0x72, r) uses the EXEC2 request and reply layout with both
opcodes replaced by 0x72. Reply status 0..=255 is a normal exit, while
257..=383 is signal 1..=127 (status minus 256). The host sends it only when
the peer advertises support. It never infers a signal from an EXEC2 code.
There is no retry/fallback after sending a workload request.

The Linux handler acknowledges FLUSH_ROOT after syncfs on /. In Firecracker
listener mode it also requires a separately mounted workspace and successful
syncfs there. Feature 0x40 confirms the latter; older agents advertising
only 0x20 do not satisfy Firecracker's stop check. The agent uses one local
monotonic deadline after converting the request's epoch milliseconds. On
expiry it refuses with ERROR "EXEC2 deadline exceeded; no complete child
result", trying to stop a still-tracked child group but not claiming that
the entire workload is gone. CANCEL acknowledgement bytes are unchanged. vmagent's AF_UNIX
`--listen` mode serves one thread per connection, so a CANCEL can reach a
group whose EXEC is still draining on another connection (the sequential
console mode keeps the relay's limitation). The vsock modes are sequential
too, one connection at a time: in `--vsock` mode the guest dials the host
(CID 2 — the macOS VZ helper bridge), while in `--vsock-listen` mode the
guest listens and the host initiates the connection (the Firecracker
runtime, whose host side connects to the VMM's vsock UDS, performs the
one-line `connect <port>` handshake, and then exchanges raw bytes); the
framed protocol is identical in both. vmagent fails closed for STREAM
with ERROR `stream op not supported by agent v2.0`; no partial stream
behavior is implemented. One policy delta: the COPY_IN request carries no
allow-hidden flag byte, so both peers refuse hidden path components
(leading-dot entries) in v1, in addition to the shared refusals
(absolute paths, `..`, empty/`.` components, `.git/hooks`, symlink
components); its EXPORT_DIFF snapshot reply is capped at
`MAX_FRAME_BYTES - 13` exactly like the relay's.

Flush readiness requires negotiated `0x20` FLUSH_ROOT together with v2; a
plain PING never proves that a flush can be performed. The two-byte feature
reply and `FLUSH_ROOT` request and acknowledgment use one connection and
one deadline; on error or timeout the client does not reconnect to retry.
This exchange does not authenticate the host-side provider or prove that
the VM has stopped.

### Optional Linux guest stats

A Linux vmagent can advertise capability bit `0x10` in its versioned PING
reply. Without both v2 and this capability the host sends no STATS. When
advertised, the host sends STATS on the same connection under the same
deadline; it does not reconnect to retry. STATS is a read-only request with
payload `0x54` (`T`), no body. The reply is
exactly 43 bytes: opcode `0x54`, schema byte `1`, then a presence mask and
five big-endian `u64` fields in this order:

1. Uptime in milliseconds.
2. MemTotal in bytes.
3. MemAvailable in bytes.
4. Total CPU ticks across guest CPUs.
5. Busy CPU ticks across guest CPUs.

Mask bits 0–4 correspond to fields in order; bits 5–7 are reserved and
must be zero. Absent fields encode zero and are not reported as measured
values. Both CPU fields are present or both absent. CPU ticks use Linux
USER_HZ, with busy derived by subtracting idle and I/O wait from the
total, and guest tick fields excluded from double-counting. These are
guest counters, not host usage or trusted policy measurements. The
client bounds both the overall deadline and STATS reply allocation.

## v2 bulk transfer opcodes

`COPY_IN` (`0x49`, `I`) request payload is `I` + `u32 file_count` + entries.
`EXPORT_DIFF` (`0x44`, `D`) request payload is the single byte `D`; its
reply is `D` + `u32 entry_count` + entries. Each entry is `u32 path_len` +
UTF-8 relative path + `u8 kind` (0 = regular file) + `u32 mode` + `u64
data_len` + data. Other kinds are protocol errors. Each blob is at most
6 MiB and complete frames remain subject to the 8 MiB limit. v1 export is a
full-tree `/workspace` snapshot; true change-based diffing is deferred. An
oversized snapshot is refused with `diff too large; narrow the workspace`.

### Host CLI projection

`vmicro stats --name NAME` emits one JSON object with `schema_version: 1`,
`name`, `source: "guest"`, `status`, and `sample`. Status `ok` contains
a sample with nullable `cpu_total_ticks`, `cpu_busy_ticks`, `uptime_ms`,
`mem_total_bytes`, and `mem_available_bytes`. Statuses `unsupported`,
`unreachable`, `absent`, and `record_error` have a null sample and exit
zero; these are observations, not successful collection. The command
does not cache old measurements. Invalid usage exits nonzero.

Non-interactive `vmicro exec` supplies empty stdin when run from a
terminal. A pipe or redirected file still supplies binary stdin up to
the framed protocol's limit (argv and frame fields occupy part of it).
On Unix, redirected input and the RPC share one monotonic host timeout;
a pipe that does not reach EOF in time exits 128. A timed-out host exchange
does not prove guest-process cancellation. OP_STREAM remains unsupported by
the agent and is refused.

### Managed Linux guest checked-shutdown extension v1

This is a separate negotiated extension to the existing bounded frame
envelope. It is not a new bit in the one-byte v2 feature mask. The engine
sends `q 01` and requires `q 01` in reply on the **same already
authenticated Firecracker or Apple VZ guest stream** before sending any
shutdown request. Non-managed guest transports do not advertise it.
The host-to-guest request and ACK are:

| Frame | Fixed body |
| --- | --- |
| Shutdown | `Q 01` + 16-byte attempt + 16-byte boot nonce + 16-byte fresh request ID + u32 BE work budget (1–15000 ms) |
| Quiesced/synced ACK | `Q 01` + the identical attempt, nonce and request ID |

No positive response permits host cleanup or proves guest power state.
The host must independently verify the terminal state and exit of the
original provider; any uncertainty keeps the attempt in HOLD. A failed
feature probe, authorization, deadline, sync or exact ACK has no legacy
FLUSH, numeric signal, reconnect, or force fallback.

The Linux guest requires an explicit kernel boot binding
(`vmagent.shutdown_attempt=<32 lowercase hex>` and
`vmagent.shutdown_nonce=<32 lowercase hex>`), a supported PID-1 vsock
profile with no forwards, and a boot-pinned ext4 root and workspace.
Firecracker uses a separate workspace block device; Apple VZ uses a
workspace directory on the same ext4 root. The kernel-reported bound
peer must be the host CID.
The boot nonce is generation correlation, not a secret from guest root.
This is a cooperative guest protocol, not attestation against malicious
guest root: it can change data or shut down its own VM. The host must
protect its launch and endpoint ownership independently.

On admission, the sequential guest accept loop locks out all subsequent
commands. It waits for earlier workloads including detached processes to
end naturally, and syncs the held root and workspace descriptors. It
writes an exact ACK only within its budget, before native guest poweroff.
Combined guest failure paths are fail-closed: an authenticated failure
after admission does not reopen execution. A failed poweroff after a
positive ACK is still HOLD unless the host has independent exit proof.

For the Apple VZ candidate the helper is separately armed through
`VZCT2|ARM` while the runner holds the exact existing guest stream.
Arming admits no provider stop action; the helper refuses new/pending
bridge pairs but keeps that single existing pair. A matched `Q` ACK
comes from the guest and does not come from the helper control socket.
Only the guest powers itself off. A managed host Stop without
`--flush-guest`, the exact helper ARM acknowledgement or a qualified
guest profile cannot fall back to signaling a numeric PID. The host
observes the original helper separately from the authenticated
guest-origin `.stopped` terminal checkpoint. The helper does not remove
the authoritative managed instance marker; only the runner that proved
the exact guest ACK and recorded a durable receipt can clean it up.
Production qualification still requires native acceptance.

### Live agent event journal v1

The exact current authenticated guest stream negotiates `l 01`, then
requests `L 01` and a u64 BE sequence cursor. The response carries
`L 01`, u64 BE oldest, u64 BE next (exclusive), u16 BE count, then
17-byte records: u64 sequence, u64 monotonic milliseconds, u8 event kind.
At most 128 events remain; oldest greater than requested cursor is an
eviction gap. Only actual typed initialization, execution, copy and
export reply/refusal events enter the journal. No workload output, argv,
environment, paths, arbitrary messages or secrets are exported.
This is live agent diagnostics, not boot/kernel console, post-stop
history or attestation against malicious guest root.
