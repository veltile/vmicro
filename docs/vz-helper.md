# macOS Virtualization.framework helper

`helpers/vz-micro` is a separate SwiftPM executable, not a Cargo workspace
member. Build it on macOS 14 or later with Xcode command line tools:

```sh
cd helpers/vz-micro
swift build -c release
swift test                     # Swift Testing suite (no XCTest needed)
```

Toolchain quirk on this machine (Apple Swift 6.4.2, swift-driver 1.168.6,
CLT package `com.apple.pkg.CLTools_Executables` 27.2.0): running
`swift test` immediately after `swift build -c release` can lose the
Swift Testing macro plugin registration ("plugin for module
'TestingMacros' not found"); `swift package purge-cache` fixes it.
Building and testing in that order only affects the test build, never
the release binary. On 2026-12-20 the same failure also appeared on
plain `swift test` runs with no preceding release build — typically the
first run after a source edit, failing while the host was under heavy
parallel CI load, with a later identical run passing — so on this
machine a failed `swift test` is retried once before it is believed.
Later that day, four consecutive cold `swift test` runs failed at build
time with the same error; `swift package purge-cache` followed by a
rerun, and a rerun after a 15-minute wait, did not help; removing the
untracked build-output directory `helpers/vz-micro/.build/out` (stale
XCBuild caches that `purge-cache` does not clear) made the next cold
run pass (51 tests, exit 0). That is an observation from this one host
on one day, not a guaranteed remedy.

The package has three targets: `VZMicro` (the executable), `VZMicroKit`
(testable core: spec validation, instance registry, AF_UNIX listener,
overlay clone, VZ boot + vsock bridge), and `VZMicroKitTests` (Swift
Testing; the tests run on CLT-only machines, which ship no XCTest runtime).

## Spec and configuration

`vz-micro spawn` reads one JSON object from stdin (never argv). Its schema
is:

```json
{
  "kernel": "/absolute/path/vmlinux",
  "initrd": "/absolute/path/initrd",
  "rootfs": "/absolute/path/rootfs.img",
  "cpu": 2,
  "memory_mb": 1024,
  "name": "demo",
  "overlay": "/absolute/path/rootfs-overlay.img",
  "vsock_socket": "/absolute/path/relay.sock",
  "vsock_port_id": 1024,
  "owner_run_id": "run-123",
  "generation": "a1b2c3d4"
}
```

- `kernel`, `rootfs`, `cpu`, `memory_mb` are required; `kernel`, `rootfs`
  (and `initrd` when given) must exist and be readable — a missing artifact
  fails closed with exit `2` before the helper touches anything else.
- `name` is the registry instance name (see below); when absent the helper
  generates a free `vz-<12 hex>` name.
- `overlay` is optional for create. With `intent: create`, the helper clones
  the base rootfs to a fresh overlay with APFS `clonefile(2)` (copy-on-write),
  then boots it read-write; the base image is never written. Existing overlays
  are refused with a pointer to `resume`. Clone failure is explicit — there is
  no full-copy fallback. With `intent: resume`, the helper validates and opens
  the existing recorded overlay; it never creates a replacement. When absent,
  the base rootfs itself is attached
  **read-only**, so a no-overlay spawn cannot mutate the base image either.
- `vsock_socket` is the AF_UNIX path the helper creates and bridges to the
  guest; it defaults to `<state root>/<name>/relay.sock`. A leftover socket
  file from a crashed helper is adopted only when connect(2) is refused
  (dead endpoint); a live peer makes spawn fail closed.
- `vsock_port_id` is optional and defaults to the fixed control port
  **1024** documented below.
- `owner_run_id` is optional and is persisted in `instance.json`; when set it
  follows the same 1–128 ASCII instance-name rules as `name`.
- `generation` is optional; when set it must contain 1–64 hexadecimal
  characters and becomes the reservation and instance-record generation.
  Otherwise the helper generates a fresh generation.
- `intent` is `create` or `resume` (default `create`). `create` may clone a
  fresh overlay and writes `<root>/<name>/disk.json` once the overlay exists.
  The file contains a 32-character lowercase hex `disk_id` and the base
  `image_digest`. `resume` requires the named `<root>/<name>/overlay.img`, a
  valid `disk.json` matching `expected_disk_id`, a fresh attempt ID, and
  a matching terminal receipt checked under the shared lifecycle lock.
  An owned resume also supplies the existing owner and generation. A missing
  disk or unresolved previous attempt refuses the operation.

Instance cleanup first reads and decodes `instance.json`. It removes the socket
and record only for a matching generation (or a legacy record without one).
Absent records, unreadable/corrupt records, and foreign generations preserve
both paths and return explicit `recordAbsent`, `recordUnreadable`, or
`generationMismatch` outcomes. The direct helper stop checks `proc_start` and
distinguishes alive, finished, and unknown process identity. Unknown identity
refuses without signaling or cleanup. The lifecycle lock is stored outside
the deletable instance directory at `<root>/locks/<name>.lifecycle`. Direct
`vz-micro stop <name>` is for standalone unowned instances only. It refuses
any recorded owner or attempt, including partially populated bindings, and
does not signal or clean up those records. A helper-generated claim and
generation without either managed field are still a standalone record.

A checked requested stop requires the exact `VZVirtualMachine` to report
`.stopped` on its owner queue and its own stop completion to succeed, in
either callback order, within five seconds. The schema-1 terminal checkpoint
then records `stop_reason: "requested"` with `provider_state: "stopped"`.
A request, helper exit, timeout, unknown state or callback error is not
provider evidence. The runtime keeps its marker, socket path and attempt
metadata on unconfirmed requested stop; it does not publish a terminal
checkpoint. Older checkpoints can be read but are never upgraded in place.
The provider checkpoint does not attest guest flush or route drain.

The VZ configuration uses `VZLinuxBootLoader` with the fixed command line

    console=hvc0 quiet root=/dev/vda rw init=/vmagent --vsock

The helper bakes the `--vsock` agent argument in (`VMEngine.swift`);
there is no knob to append or remove it (the kernel passes the remaining
command line to init as argv). The guest always boots in vsock mode, so
the agent dials the helper's bridge and serves the protocol there, with
the console as diagnostics-out and its dial-exhaustion fallback. hvc0
console and virtio-socket are independent devices.

VZ's `VZVirtioConsoleDeviceSerialPortConfiguration` enumerates in the Linux
guest as `/dev/hvc0` (virtio console) — not `ttyS0` (16550A, used by the
QEMU/image manifests) and not a `hls0` device; `init=/vmagent` therefore
puts the guest agent's stdio on `hvc0`. One writable virtio block device
carries the boot disk, one virtio-socket device carries the control path,
and no NIC is created.

## Control channel: vsock port 1024 -> AF_UNIX bridge

The control channel is the **virtio-socket bridge**; the console is
diagnostics only. The design:

1. The helper binds AF_UNIX at the instance's bridge socket path and
   listens.
2. After `VZVirtualMachine.start` succeeds, the helper registers a
   `VZVirtioSocketListener` on the guest vsock port **1024** of the
   runtime `VZVirtioSocketDevice`. The host is the listener: a guest agent
   connects to CID 2 (host) port 1024. A guest that connects before the
   listener is armed gets a refused connection and must retry.
3. The bridge pairs **one accepted AF_UNIX client at a time** with one
   guest connection and pumps raw bytes in both directions (fd-to-fd,
   64 KiB chunks; `VZVirtioSocketConnection` exposes its socket fd
   directly). The helper queues up to eight waiting host clients in arrival
   order, without replaying any request. Additional clients are refused.
   A guest connection offered while a pair is active is refused (the agent
   retries).
4. Guest console output goes to the helper's **stderr** (early-boot
   diagnostics; `quiet` keeps it short). Console input is never delivered,
   so the console cannot become a shadow control channel.

On spawn success the helper prints the contract line to stdout:
`<instance name> <bridge socket path>`, then parks until the VM stops or
it receives SIGTERM/SIGINT.

## Instance registry (shared with the vmicro binary)

The helper writes the **same** registry the Rust `vmicro` binary uses, so
`vmicro status/exec/stop` operate on helper-spawned VMs unchanged:

- Location: `$VMICRO_STATE_DIR/<name>/instance.json`, default
  `/tmp/vmicro/<name>/instance.json`.
- Fields (exact names/types, snake_case): `pid` (helper process id),
  `socket_path` (bridge socket), `image` (boot disk: overlay clone or
  read-only base), `created_unix` (seconds since epoch). Written
  atomically (temp + rename).
- The helper puts itself in its own process group (`setpgid(0, 0)`), so
  `pid` doubles as the pgid `vmicro stop` signals with
  `kill(-pid, SIGTERM)`.
- The helper and vmicro share the external `<root>/locks/<name>.lifecycle`
  lock. Confirmed vmicro stops write `<root>/receipts/<name>.json` only after
  removing the record; purge requires the matching name and generation receipt
  before deleting the complete instance directory.
- SIGTERM/SIGINT handling: the helper stops the VM gracefully
  (`VZVirtualMachine.stop`), removes the bridge socket file and its
  `instance.json`, and exits `0` — well inside the 10 s budget before
  `vmicro stop` escalates to SIGKILL. An unexpected guest stop cleans up
  the same state and exits `1`.
- The helper also has its own `vz-micro status <name>` /
  `vz-micro stop <name>` verbs reading the same registry. The by-name stop
  is standalone-only; `vmicro` remains the authoritative CLI (`vmicro status` probes the bridge socket with a
  protocol PING, the helper's status only checks helper liveness).

Guest-side dial contract (crates/guest-agent `--vsock`): the agent dials
CID 2 port 1024 and serves the same framed protocol as its console mode
(`vmicro status`'s PING probe and `vmicro exec` therefore work unchanged
over the bridge once the guest is booted with `--vsock`). Refused dials —
expected while the listener is not yet armed or the bounded queue is full —
are retried every 250ms for up to 30s; on exhaustion the agent logs to
stderr and falls back to console stdio serving, never exiting (it is PID
1). While the vsock channel is served, the agent does not read the console
in parallel; console output stays diagnostics-out via stderr (item 4
above). Each clean frame-boundary EOF is followed by a fresh guest dial.
A host stats exchange keeps its PING and STATS requests on the same
connection.

## Exit behavior

The helper uses `2` for usage errors (unknown verb, malformed spec JSON,
missing artifacts) and `1` for runtime failures (clonefile, socket bind,
VM start, unexpected guest stop). `status` on an unknown instance exits
`129` and `stop` on an unknown instance succeeds idempotently. The
contract's reserved `126`–`130` codes belong to `exec` transport/tool
errors (protocol violation, dial failure, deadline, unknown instance,
cancelled); the Rust vmicro process remains responsible for mapping
backend errors to that table over the bridge.

## Signing and entitlements

Virtualization requires the `com.apple.security.virtualization`
entitlement for `VZVirtualMachine.start`. Verify the exact binary before
attempting a boot:

```sh
scripts/check-vz-helper.sh helpers/vz-micro/.build/release/vz-micro
```

This read-only check runs on macOS with the Xcode command-line tools. It
requires an executable file, verifies its existing signature with
`codesign --verify --strict`, and parses its embedded entitlement plist.
It does not execute, sign, or modify the helper, select a signing identity,
or start a VM. Passing is not a boot test or proof of distribution trust.

To prepare a signed development copy without changing the build output,
run the following with an existing privately owned output directory. OUTPUT
must not exist; a symlink input or an existing output is rejected. The
script uses only an ad hoc identity, verifies the copy, and creates the
output atomically without overwriting:

```sh
scripts/prepare-vz-helper.sh \
  helpers/vz-micro/.build/release/vz-micro /path/to/private-dir/vz-micro-signed
export VMICRO_VZ_HELPER=/path/to/private-dir/vz-micro-signed
```

Check the signed copy with `scripts/check-vz-helper.sh` before using it for
a boot. The preparation command does not start a VM or access the keychain.

If the check fails (or a local development boot reports “Operation not
permitted”), inspect the path first. To repair a **local development
build** explicitly, run this from the repository root. It modifies the
named binary and uses an ad hoc signature, not a personal identity:

```sh
codesign --force --sign - \
  --entitlements helpers/vz-micro/vz-micro.entitlements \
  helpers/vz-micro/.build/release/vz-micro
```

`com.apple.vm.networking` is not needed because this helper creates no
NIC, and no network client/server entitlements are required: the
host/guest channel is virtio-socket plus a local Unix socket bound by the
helper itself. Developer ID signing and Apple notarization are required
only for Gatekeeper-friendly distribution; local builds can use the
active Xcode toolchain. The final entitlement profile must be tested
against the shipped launch model.

## Live boot status

**Local paired smoke, 2026-12-14 (Apple Silicon VZ).** A disposable helper
copy was signed; the existing helper was not changed. With the older
attested upstream rootfs, the local vmcrate/vmicro pair reported guest metrics
as unsupported. A separate derived image with a rebuilt static ARM64 vmagent
returned CPU ticks 172 → 245, uptime 1.77 → 2.52 s, and MemTotal 486236160 B.
After stop the instance was confirmed absent. The derived image was not a
published artifact, and these observations are not a benchmark.

**Live-verified on macOS arm64 with Virtualization.framework (2026-12-13).**
The boot used the guest-image workflow artifact from GitHub Actions run
49075888991; its kernel SHA-256 was verified against the pinned digest before
boot. Kernel SHA-256:
`53a3e6a71ed2d5f8d8b76b0d293524ee3c22828d9afdbe0651fabb9e221b0b8f`;
rootfs SHA-256:
`1eeda8ce136597d2bff7e35f0c96517bfeaeb9ffb9060de8c0a392434f161e0e`.
The guest booted to `vmagent` as PID 1 with `--vsock` and a clonefile overlay;
`vmicro status`'s PING answered and reported `running`.

Live checks: copy-in of a directory snapshot landed in `/workspace`; any
other `--dst` was refused with exit 2. Exec of the copied-in static workload
exited 0 with captured stdout. Exec of a missing path returned the guest-side
`cannot exec argv[0]` diagnostic and host exit 127. A dotfile source was
refused with exit 126. A workload exiting 129 surfaced as 125, within the
documented guest exit range. Export-diff produced a tar containing the
copied-in files. `vmicro stop` completed in 109 ms with exit 0; subsequent
status was 129 (unknown instance), and the helper process was gone.

PID-1 pids limit is **live-verified**: the console reported
`vmagent: pids.max=256 enforced`. A static fork-probe workload made 400 fork
attempts with children sleeping; it reported `fork ok=251 fail=149`, with
failed forks returning EAGAIN when the cgroup limit was reached.

Older coarse single-run measurements on the lead's Mac, not benchmarks:
spawn to first answered PING was about 0.2 s (50 ms poll interval, including
helper start, clonefile, boot, and vsock dial); exec round-trip was 4 ms.
These timings came from the earlier run that measured them. Helper process
RSS was 15 MiB, not VM memory. No repeated runs or variance measurement were
made. The current run's only new timing measured here is stop at 109 ms.

The x86_64 image was CI-built in run 49075888991 but was not booted live; no
x86_64 VZ host was available. Windows, Linux/Firecracker, STREAM opcode,
cancel latency, guest memory, and restart/snapshot are also not verified live.

## Identity, overlays, and capabilities

Published instance records include `proc_start`, a platform-local process
identity token. Linux records use the `/proc/<pid>/stat` start-time tick count;
macOS records use nanoseconds since the epoch. These values are never compared
across platforms. A live legacy record without the token requires manual
reconciliation. A stop without `--flush-guest` skips only guest flushing; it
still checks process identity and generation.

The optional `attempt_id` is a 32-hex vmcrate token minted for every create or
resume attempt and is persisted in the helper's instance record. The helper
capabilities response includes `process_identity`, `disk_id`, and `intent`.

`create` materializes a fresh overlay and records its id and base digest in
`disk.json`. `resume` requires that nonempty overlay and metadata, requires a
matching expected disk id, and never creates a replacement. A process identity
state of `unknown` is a fail-closed stop refusal; only `alive` may be signaled
and `finished` may be cleaned up.

`project_flush` is advertised only after a bounded `vz-micro capabilities`
handshake returns schema version 1 and `owner_generation: true`; it also
advertises `process_identity`, `disk_id`, and `intent`. Missing or
legacy helpers report the capability as false. Reservation removal is
generation-scoped: vmicro removes
one only when its generation matches the stopped record, or when an absent
record is paired with the same explicit stop generation.
