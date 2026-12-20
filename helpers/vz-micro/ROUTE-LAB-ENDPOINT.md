# Private lab endpoint and neutral V2 control offer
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
the private helper sends the V2 OFFER described below.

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

## Neutral boot-handshake steps (dedicated V2 FD only)

OFFER (10), BIND (11), and ROLE_EPOCH_UNAVAILABLE (12) are private V2
boot-handshake opcodes, not data-plane frames or production capabilities. On
the already-held fd 3, main-queue nonblocking turns emit OFFER only after
retaining the exact committed attempt. Fixed length 44: one length byte (43),
version 2, opcode, role byte, epoch (u64 BE), raw 16-byte attempt (decoded from
the exact 32 lowercase hexadecimal digits), host-issued tick and deadline
(u64 BE each, CLOCK_UPTIME_RAW). OFFER has zero role and epoch; its ticks
only bound the control handshake, not any future inbound route setup.
On BIND, require exact attempt and unchanged tick/deadline fields, nonzero
proposed epoch, role 1/2, and valid framing within the 2s initial budget;
no mixed V1 fallback. Recheck the exact committed attempt and running VM
before the reply. Malformed, late, foreign or stale input closes the pair
without a reply. A well-formed current proposal receives
ROLE_EPOCH_UNAVAILABLE (zero role/epoch), then the pair closes. No BOUND or
guest data operations exist.

Future BIND success requires provenance from a directly launched controller
holding independent, exact private fd lineage, plus an explicit sealed
role/epoch grant that binds the current committed attempt and product policy.
The current record proves VM ownership only. Names, environment, candidate
wire fields, mock constants, or echoing the BIND are not authority. A received
OFFER is only neutral control availability, not VM readiness for routing.
The release build and public capability JSON remain unchanged.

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
proof that any arbitrary same-UID process is trusted. It does not grant
role/epoch or weaken the typed BIND refusal. No B1 wire is accepted here.
