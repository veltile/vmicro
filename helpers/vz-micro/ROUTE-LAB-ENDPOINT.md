# Private lab endpoint and sealed B1 unarmed grant
The normal VZ helper still does not read fd 3/4 or advertise routing. The
private build can retain a validated inherited pair at boot; it does not arm
routes. CLI arguments, the environment contract, spawn JSON, capabilities,
the management listener and release workflow have no new feature surface.

Automatic builds omit the helper compartment (`#if VELTILE_ROUTE_LAB`).
The following commands compile and test the private surface; they do not launch VZ:

```sh
swift build --package-path helpers/vz-micro -Xswiftc -DVELTILE_ROUTE_LAB
swift test --package-path helpers/vz-micro -Xswiftc -DVELTILE_ROUTE_LAB --filter RouteLabEndpointTests
```

If a standalone Command Line Tools SwiftBuild misses TestingMacros, add
`-Xswiftc -load-plugin-library -Xswiftc <CLT>/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib`
to the test command. No test creates a VZ VM.

The compartment checks a read-held exact committed snapshot under the
existing lifecycle lock, including the owner's live helper birth, exact disk
metadata and overlay, and absence of pending or terminal evidence. It then
requires the exact running VM/socket device and two independently connected
idle Unix stream endpoints. Kernel socket object identities exclude aliases
and opposite ends of a single pair; these are not peer PID or authentication
evidence. Fixed descriptor roles are 3/4, set nonblocking and close-on-exec
only after pair validation. Adoption is one attempt for the helper process.
Refusing unknown descriptors does not close them. The supervised failed
helper launch must not continue to use them.

The private helper captures the fixed pair at `spawn` entry, before reading
stdin or opening runtime files. Both absent means the private build can run
ordinary spawn without retaining an endpoint; any partial, unrelated,
closed or preloaded pair refuses instead of falling back. A dedicated lab
launcher must isolate unrelated inherited descriptors and not transmit until
the private helper sends the B1 OFFER described below.

Normal reservation publication and release occur before VM boot and before
retention. The successful start callback checks the exact retained VM and
its socket device, then takes the already-existing lifecycle lock shared and
nonblocking. The snapshot's held file descriptor, lock and record parser are
released before readiness, any stop or observable route state. A busy lock
or stale marker is refusal, not a wait on the VM queue.

The VM owner invalidates pending and retained endpoints before requested
provider stop and on stopping/stopped/error/finish. A failed boot handoff
cannot publish readiness; it requests stop only on the directly retained VM
and reports failure. If that stop is not confirmed, it preserves registry
and socket evidence without writing a success checkpoint. No arming, data
descriptor accessor or drain receipt exists here. Snapshot acceptance alone
does not enable forwarding.

## Dedicated B1 grant on retained control FD only

Before checking boot artifacts or running SpawnResolver, the private helper
requires an explicit create (not a resume/default), a fresh overlay and no
previous disk ID, nil initrd, no NIC/host forwards, and one of the two sealed
bundle **metadata** pins. The two pins determine A/B independent of guest
names or proposal fields. The trusted directly launched controller separately
verifies actual boot artifact bytes before handing off. A compiled helper
with no inherited lab pair never runs this preflight.

After retaining the exact committed provider attempt, send neutral B1 OFFER
(01). OFFER is 35 bytes: one body length 34, tag B1, opcode, binary committed
attempt[16], fresh OS-random offer ID[16]. GRANT (02) and ACK (03) are exactly
44 bytes (body length 43), appending one role byte A=01/B=02 and BE u64 epoch
exactly 1. This is a dedicated boot-handshake dialect, not V1/V2 setup framing.
The offer ID is single-use correlation, not authority. No current or
previous setup clock is communicated here; the socket handshake has one
local absolute 2s CLOCK_UPTIME_RAW cutoff.

Require a single, byte-exact GRANT: correct held attempt, offer, role pin
and epoch. Reprove the same current running VM's durable state while
bracketing with exact parent lineage, before granting and around ACK.
Malformed, foreign, stale, late, preloaded or pipelined input closes
without admitting a role. The ACK signals only **bound but unarmed**.
Later inbound data, duplicate GRANT, EOF, or VM invalidation closes the
pair. No guest data is read, no listener is armed, no route activated or
policy authorized. Native role mapping trusts only the sealed build's pin
table and the exact direct controller; it must never be derived from
a VM name, guest arguments, arbitrary environment or a matching echo.

### Trusted launch lineage (necessary, not sufficient for a grant)

Child fd 3 and fd 4 must each be a distinct connected AF_UNIX stream
created by the helper's directly observed live parent. The child checks
kernel LOCAL_PEERPID and getpeereid for both, bracketed by getppid and
the parent's proc_bsdinfo identity (PID, effective UID, birth sec/usec,
not zombie). The kernel creator values are not the remote child's PID
when read by the parent. Helper launch/refusal checks must therefore run
in the child. The capture also pins the exact four in-process socket
identities and rechecks the same proof on retention, before/after the
fresh committed-attempt check on BIND. PID change, effective UID change,
process replacement, unavailable identity, or a different socket pair is
a refusal. Never read a PID/path from coordinator input.

This is an inherited launch-lineage proof, not executable attestation or
proof that any arbitrary same-UID process is trusted. Lineage alone grants
nothing; B1 must also satisfy the sealed profile, attempt identity, exact
current grant bytes and lifecycle revalidation.

### Durable claim handoff before private boot

Only the exact inherited lab-pair path replaces the ordinary claim release.
After publishing the instance record, hold the existing scoped lifecycle
lock exclusively and nonblocking with no path re-resolution through links.
Re-read the held live PID/birth, committed owner/generation/attempt/disk/claim,
exact overlay/state paths and pinned role image digest. The active
reservation must be a protected schema-2 inode and its complete bytes must
decode to the exact minted claim (including all fields and no duplicate
keys). Never synthesize a claim from the marker.

Publish those original bytes unchanged to the owner-only namespace
`route-lab-handoffs/<attempt>.json` (directory mode 0700, file mode 0600,
no extended ACL). A deterministic attempt-keyed pending file is fsynced,
then renamed with no replacement; sync the target directory and owner root
before removing the exact verified active reservation under that same lock.
Sync the reservation directory and root again. Pending/published files and
active evidence are left alone on refusal; if the final unlink sync was
uncertain, the archive remains and no VM boots. Do not overwrite or retry.
The held private pair requires successful in-process durability and current
lineage before committing to retention. Runtime retention also requires the
durable exact archive, no pending handoff or active reservation, and the
other current live provider safeguards. Archive bytes do not independently
prove VZ startup, authorize a grant, or imply a successful stop.
