# Private lab endpoint, not wired
The normal VZ helper still does not read fd 3/4 or advertise routing. Nothing
in this compartment changes CLI arguments, the environment contract, spawn
JSON, capabilities, the management listener, or the release workflow.

Automatic builds omit the helper compartment (`#if VELTILE_ROUTE_LAB`).
The following option is only a compiler check, not a runtime start option:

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

A future private launcher must retain the exact endpoint on the VM's main
queue and call `invalidateBeforeVMStops()` before releasing that VM. No
arming, pipe accessor, protocol, or receipts exist here. Snapshot acceptance
alone does not authorize a future open: revalidate the current committed
attempt when proving the parent's handshake, and gate arm/revoke and drain
proof independently. The current code merely retains an **unarmed**
`VZRouteTransport`; the normal helper never constructs it.
