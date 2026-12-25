# Linux guest-local route adapter

This adapter is an experimental seam, not an advertised guest capability.
The existing PING, ordinary agent request dispatcher and shutdown feature
do not register it. Public routes must still be refused until actual
provider, identity, lifecycle and two-VM evidence exists.

A trusted launch/supervisor independently constructs the exact local
GuestRun from the authenticated current-attempt boot/control state,
manifest revision, canonical project scope and broker incarnation.
It pre-registers explicitly approved service ports, then mints a
single-use RouteLease and matching opaque RouteControl for the exact
directional H2 binding. A wire negotiation, guest address, CID, guest
application data, or challenge echo is not that authority.

The source endpoint is a private already-opened local Unix stream.
The destination adapter opens only IPv4 loopback at the independently
approved TCP service port, after exact H2 negotiation and OPEN, under
the current local admission gate. No arbitrary guest target, host address,
NIC, DNS, default listener, direct VM route or fallback is configured.
Guest application code must run in the independently prepared guest
network/service namespace; loopback readiness and service identity are
part of the as-yet-unqualified provider adapter contract.

Every I/O call is bounded by the supplied deadline. Socket writes
acknowledge kernel acceptance only, not application-level processing.
The local adapter has no asynchronous payload queue. Revocation closes
new admission, fences the already-held exact socket and awaits an
explicit close under the same effect gate. A failed/unknown exchange
cordons the exact route and keeps a bounded tombstone; it does not
release host quota or synthesize a DRAINED receipt. There is no retry or
reconnect. An uncertain local endpoint remains held even after EOF.
A fresh registry/incarnation needs independently reconciled old custody.

The guest shutdown authority must close route admission and require the
local barrier plus independently proven host drain before proceeding.
The current shutdown route-fenced contract is not changed or bypassed.

Local tests exercise real Unix pairs and fixed ephemeral loopback TCP
services, as well as two local guest adapters through the H2 host pair.
These are not tests of real VM isolation, boot nonce custody, actual
provider dispatch, durable route admission or production guest-agent
shutdown coordination. Do not enable the extension based on them.
