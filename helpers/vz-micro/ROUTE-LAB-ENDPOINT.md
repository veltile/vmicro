# Private lab endpoint, retention only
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
the endpoint is retained (there is presently no negotiated-ready message).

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
and socket evidence without writing a success checkpoint. No arming,
descriptor accessor, protocol or drain receipt exists here. Snapshot
acceptance alone must not enable future forwarding: revalidate the
committed attempt and bind the parent's future handshake before adding any
route capability.
