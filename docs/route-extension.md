# Authenticated route extension

Status: experimental transport primitive. The main RPC handler does not
register this extension, and PING does not advertise it. The project
interface must continue to refuse guest-to-guest routes until authenticated
provider adapters and the admission/drain integration are qualified.

## Boundary

The host broker independently admits a directional route between two
exact project runs. It obtains a retained, authenticated provider
transport to each attempt. A guest supervisor independently prepares a
local endpoint for that binding under the same admission.

The negotiation binds a session to an installation, broker incarnation,
manifest revision, exact project scope, ordered source and destination
run keys, registered TCP service port, endpoint role, and challenge.
Matching fields and the challenge echo correlate a session. They do not
authenticate a peer or replace provider custody. Never derive authority
from a guest supplied identity, address, CID, or port.

The transport accepts held streams and registered endpoint implementations.
It does not create listeners, dial a host address, enable a NIC, install
forwarding, or select a destination from data supplied by the guest. The
host policy owns the address-to-service mapping, including verification
that the guest service and endpoint belong to the correct run.

## Wire format

Integers are big-endian. Outer framing remains the existing length-
prefixed micro-rpc format. Independent negotiation uses opcode `r`
(0x72), extension version 1, and a direction byte (0 for request, 1 for
reply). No existing v2 feature bit is repurposed. The 278-byte negotiation
payload has the following fixed fields:

| Field | Bytes |
| --- | ---: |
| Opcode, extension version, direction | 3 |
| Installation, broker incarnation | 16 each |
| Manifest revision digest, project scope digest | 32 each |
| Session identifier | 16 |
| Source machine digest, generation, attempt | 32, 16, 16 |
| Destination machine digest, generation, attempt | 32, 16, 16 |
| Approved service port | 2 |
| Role (1 source, 2 destination) | 1 |
| Endpoint challenge | 32 |

Both supervisors must pin the exact fields before negotiation. A new
broker incarnation must never reuse durable route authority from an
older daemon. The two held peers use distinct pinned challenges.

After the exact negotiation response, each message uses opcode `R`
(0x52), version 1, session identifier (16 bytes), endpoint challenge
(32 bytes), a strictly increasing u32 sequence, an operation byte, and
optional body. The fixed header is 55 bytes. Every reply matches the same
sequence; no reconnect, retries or fallback to another protocol are
permitted.

- OPEN (1) requires empty body and ACK (0x81).
- PUSH (2) requires nonempty bounded bytes and ACK after the endpoint
  accepts all bytes.
- PULL (3) requires empty body and returns DATA (0x82 with nonempty bytes),
  EMPTY (0x83), or EOF (0x84). A response on the existing admitted flow
  is not an independent reverse-route grant.
- CLOSE (4) requires empty body and DRAINED (0x85) only after the exact
  endpoint has closed and drained.

The limit is 64 KiB body bytes per frame, 16 MiB aggregate sent and
received payload per peer, 8192 operations, 300 seconds of session life,
and a 2-second budget per exchange. The host policy separately enforces
project and route aggregate quotas. No unbounded queue or multiplexed
legacy STREAM feature is involved.

## Admission and recovery

`RoutePair::open` validates both full bindings before effects and obtains
effect admission separately for the two opens. `RoutePair::relay_once`
uses a separate admission for reading and forwarding the resulting
chunk. A revoked grant between them discards the bytes. The admission
provider holds the policy effect guard across each actual bounded
operation. It must not invoke an effect after the grant becomes stale
or attempt the callback again. Existing in-flight admission must be
bounded and accounted for before revocation completes.

The policy owner closes new admission before draining. `RoutePair::drain`
requires exclusive custody and both exact DRAINED replies. EOF,
timeout, malformed acknowledgement, a disconnect, or a poisoned stream
does not release quota or prove drain. Cancellation is best effort and
not a terminal receipt. After an ambiguous effect, keep the affected
session fenced until the provider independently resolves both endpoints.

On restart, do not resume an old numeric session or route authority:
use a fresh broker incarnation and reconcile durable orphaned custody.
The shutdown authority must revoke route admission and confirm drain
before reporting guest closure. It cannot treat a separate negotiated
shutdown acknowledgement as route drain while an unresolved endpoint
exists.

## Qualification

The transport tests use actual held Unix stream pairs for the two
independent peers and their pre-registered application endpoints.
They exchange request and response bytes through the host relay,
require two exact drains, and reject stale binding, incorrect role,
scope, attempt, epoch or challenge, legacy negotiation replies, sequence
replay, oversized messages, disconnection, missing drain acknowledgement,
mismatched pairs and revocation between read and write.

These are local IPC tests, not tests of guest networking, VM isolation,
provider identity, a production guest-agent endpoint, the persistence
of route admission, or the project's CLI. Production qualification
requires an authenticated provider adapter and a real two-VM scenario
on each advertised provider, with the exact release artifacts, no
direct network fallback, reverse-route refusal, quota bounds, revocation,
drain, disconnect and restart recovery. Until that evidence exists,
do not advertise the extension or enable public project routes.
