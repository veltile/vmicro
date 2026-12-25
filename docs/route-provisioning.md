# Route provisioning and exact held attempts

Status: internal Linux candidate only. This does not register an opcode
with the regular agent handler, advertise a PING feature, add a public
route command, or authorize a native provider launch. The app's current
route refusal remains unchanged.

## Boot authority and identity

The host app must derive both ordered canonical run identities from
its validated project manifest and exact committed runtime custody.
The manifest revision is the SHA-256 of the exact validated manifest
bytes. The scope digest is the decoded canonical owner identifier
`p<64 lowercase hex digits>`. The machine digest uses the exact
engine instance name (not the human manifest display name):

    SHA256("veltile-route-machine-v1\0" + scope[32]
           + big-endian u32 length of UTF-8 engine name + name bytes)

Generation and attempt are the exact nonzero 16-byte canonical run IDs.
The engine adapter derives these from the retained ActiveLaunch binding
and the actual boot discriminator from that launch's committed intent.
The transport retains both lifecycle authority objects; it does not
re-dial by guest name, CID, numeric PID or cached observation.

The proposed optional `vmagent.route_profile=<lowerhex>` boot value
is canonical version 1: installation(16), incarnation(16), manifest
revision(32), canonical scope(32), local machine digest(32),
generation(16), attempt(16), rule count(1), and up to 8 sorted,
distinct directional rules (source machine digest 32, destination
machine digest 32, nonzero TCP service port 2). No IP or socket path
is accepted. The actual launch producer must persist the precise
profile in the immutable spec/intent and verify its local identity
against the exact committed attempt before dispatch. Rules must come
from the app's validated manifest and approved service registry, not
raw user-supplied engine command-line parameters.

The guest checks the profile against the existing independent
`vmagent.shutdown_attempt=` and `vmagent.shutdown_nonce=` boot
parameters, before accepting application work. These correlations
are not secrets or authentication; the real control peer must
independently be the kernel-verified AF_VSOCK host CID. PID 1, no
forwards, canonical unique boot arguments, and exact local run are
required. The current launch producer does not yet install these
route rules and no source application supervisor provisions private
streams; the guest route constructor therefore remains unavailable
at runtime, and that refusal must be preserved.

## Same-channel provisioning

The independent route-control protocol uses opcode `t` (0x74),
version 1, attempt(16), boot discriminator(16), fresh request ID(16),
and the exact canonical 278-byte H2 directional binding. The total
request is 328 bytes, and the exact retained preparation reply
changes the opcode to `T` (0x54). Only the boot-authorized guest
controller may acknowledge, after registration of one exact opaque
guest lease. The reply is correlation, not proof of provider identity.

On the same retained authenticated stream, the peer accepts the H2
`r/R` negotiation with that exact lease. Both peers must acknowledge
independent preparations **before either H2 OPEN**. The source uses
a preinstalled private local source stream, and only the registered
destination loopback TCP service can connect. No direct VM NIC,
host TCP, guest-supplied destination address or protocol downgrade.

`OwnedRoutePair` borrows both committed provider-authority objects.
It validates the exact scope and both run keys and boot correlations,
verifies both providers before and after each admitted dial, prepare,
open, read or write, and separately requires exclusive policy drain
authority. No retry of a dispatched proposal or uncertain endpoint.
The Linux adapter uses deterministic two-attempt lifecycle lock
acquisition, the original held API provider identity and verified
same-process vsock dial. Its bounded control cycle is not a permanent
broker data-plane worker; holding lifecycle locks over arbitrary
traffic would block Stop and Resume. A future persistent broker
must reserve durable exact route custody, close admission on Stop,
drain both endpoints, then release the exact attempt reservations.

## Guest shutdown

The guest controller's `before_shutdown` closes admission, revokes
all registered local sessions, and closes only positively unspent
private source sockets. It requires local explicit drain and refuses
held/unknown custody. Host exclusive drain requires both exact
endpoint acknowledgements; no socket EOF, missing peer or local
close alone substitutes. A missing final control response leaves
the route in HOLD. The D3 managed shutdown dispatcher must invoke
this barrier only after authentication and the shutdown admission
latch, before filesystem sync and poweroff, and only after the host
has verified both route drains. The dispatcher seam for an already
consumed first frame accepts the exact authenticated host channel
and calls the controller. Do not construct that channel using an
ordinary local Unix stream. The callback is deliberately not wired
until actual boot/source authority, durable holds, and provider
qualification exist.

## Evidence

Local fixtures pass actual held Unix stream pairs and registered
loopback TCP through two independent boot profiles, typed host
ownership adapters, exact preparations, H2 request/response and
two terminal drains. Negative cases cover a foreign attempt before
dial, wrong boot nonce before connect, non-host Unix channel,
missing/duplicated or mismatched boot authority, malformed request
encoding, revoked admission between read/write, and shutdown HOLD.
The test provider peers and host policy fence are fixtures, not a
kernel-proof Firecracker adapter test or real two-VM acceptance.

Remaining integration: validated app manifest-to-engine route
authority, immutable launch boot profile producer, trusted local
source stream provisioning, durable reservation/orphan journal,
actual host-only guest dispatcher and D3 barrier wiring, exact native
two-VM verification including revocation and independent reverse
denial. These are release gates, not optional direct-network
fallbacks.
