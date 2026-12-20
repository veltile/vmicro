# Dormant VZ lab flow control reducer

Build-only under `VELTILE_ROUTE_LAB`. No helper dispatch, management, V1,
VMEngine, listener, transport invocation, or launch flag changes. This
component consumes owner-queue events and returns effects; neither a stage
transition nor these tests are evidence of a real VZ operation.

## Bind and setup

`RouteLabHostPairBound` is a typed adapter input only. Its constructor
compares both exact B1 ACKs with the two independently retained expected
attempts/roles/offer IDs at the pinned B1 epoch, rejects missing/duplicate
members, and cannot bind a foreign local member. Checking ACK bytes here
does not replace the host's exact direct-child/lifecycle/image checks. It
must never be built from guest input, helper stdout, or only a local
`boundUnarmed` bit. ARM consumes that same verified pair as a typed event.
There is no new V2 ARM opcode or made-up accept timestamp. Source ARM
produces an abstract listen effect; destination ARM is still idle.

The wire byte layout is unchanged from the private Rust/Swift V2 fixture:

```
43 | version 2 | opcode | role | epoch(u64 BE) | attempt(16)
   | acceptedAt(u64 BE) | originalSetupDeadline(u64 BE)
```

Use host-local Darwin `CLOCK_UPTIME_RAW` nanoseconds for every control
sample and frame bound. A window comes only from the exact retained native
source acceptance, is ≤2 seconds, and is not shortened/restarted after
binding. It is validated against the role-specific B1 binding on receive.
The controller must separately validate the fixed and bounded OPEN on the
setup lane before providing the source ACCEPTED to the destination.
Deadline equality is expired, and malformed/bad-role/wrong-attempt/changed
window control poisons the one channel. No downgrade or blind retry.

## Ordering and actual readiness

* Accepted A → ACCEPTED on the exact owner; typed OPEN-admitted with the
  same immutable window anchors B's own CONNECT. B receives its own role
  and attempt in V2 CONNECT.
* When the native B callback actually settles successfully, retain that
  exact lease externally and report it to the reducer. It remains unready.
  Require bounded in-band destination service readiness proven from that
  same lease, never stdout or wire READY passed blindly into this method.
  The reducer only holds a weak identity check; it never borrows, reads,
  closes, or extends the lifetime of the lease. B then emits READY.
* The trusted parent supplies broker-commit evidence only after the exact
  READY and actual runner registration/admission of both streams. On B
  this yields a typed activation effect; the V2 fixture specifies RELEASE
  only to A, not a new B opcode. On A, the commit edge only marks Ready;
  a subsequent exact V2 RELEASE is required to yield ActivatePump. Check
  the real pump activation result before counting this effect performed.
* The owner services control before driving data. There is no control turn
  loop or new VZ transport wiring in this patch.

## Fence and unresolved callback

A verified FENCE is admissible in each nonterminal stage, even after setup
expires, under an independent deadline. Before an ACCEPTED window exists,
this is only a typed local control event and its eventual native-closed
output is also typed; do not invent 44-byte timestamps for those events.
A repeated/foreign FENCE or lost control cannot acknowledge closure. Setup
expiry independently fences local data and still allows a later exact
fence to collect known closure. DiscardControl requires dropping the
control holder **and** telling the data pump control was lost (cancel its
deferred receipt).

The reducer only emits CLOSED after a trusted, actual pump `nativeClosed`
callback (local descriptor dropped and native connection closed). An
intermediate `dataFenced` observation or unsettled VZ dial is insufficient.
Feed actual framework callback settlement, not a local timeout notice.
A late success produces CloseLateNativeLease: dispose that returned
native VZ object on its owning queue and only then feed the actual pump
native closure. The reducer never provides closure evidence independently
of that callback. No VM stop evidence comes from this protocol.

**Unwired seam:** the current B1 bound-but-unarmed session rejects later
bytes and has no typed dual-proof handoff. A later patch must transfer the
verified exact local binding and already-retained control/data fds to the
correct reducer and bounded frame driver after the host's dual checks. It
must also connect the real framework settlement callback, same-lease
in-band readiness, broker registration and terminal control receipts.
There is no safe way to infer or simulate those facts in this component.

Test: `swift test --disable-xctest -Xswiftc -DVELTILE_ROUTE_LAB --filter RouteLabFlowReducerTests`.
On the development Mac the same explicit Swift Testing plugin workaround
described in ROUTE-LAB-DATA-PUMP.md is used.
