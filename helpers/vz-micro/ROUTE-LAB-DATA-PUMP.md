# Dormant lab data pump

Only compiled under `VELTILE_ROUTE_LAB`. No VMRuntime, listener, role
authority, CLI, wire detour, or activation call site is enabled. A raw
inherited data socket is single-use and represents one exact flow. Its
control socket remains outside the pump. Do not reuse the pair or send
other flows over it.

## Internal component contract

* The (future) VM-queue owner supplies the retained, already-authorized
  `RouteLabRetainedFlowBinding` (existing exact attempt plus epoch) and
  consumes the one verified data descriptor
  through `RouteLabOwnedDataSocket(taking:)`; it must not hand in control,
  management, any borrowed descriptor, or another owner's endpoint. Queue,
  binding and setup/final monotonic bounds never come from guest data.
* Make a `RouteLabVZLease` from the exact accepted/dialed
  `VZRouteSocketID`. The lease is queue-confined, validates the existing
  slot and is single owner for that slot. A poll synchronously borrows each
  fd only within the transport owner, with one nonblocking operation per
  direction and no read while a 16 KiB chunk is pending. It refuses a
  native socket that cannot be protected against SIGPIPE, or either
  descriptor that is blocking on reborrow. On Darwin `MSG_DONTWAIT` alone
  did not keep a blocking socket from waiting under backpressure. Mode is
  shared across `dup`/inherited descriptors referring to the same open file
  description. The owning process must not duplicate, fork with, or
  transfer the active data fd, must prohibit aliases and concurrent
  `F_SETFL`, and must apply the same no-alias rule to the retained VZ
  fd. A check cannot prevent a foreign change after it runs.
  The borrowed fd
  is not duplicated, closed, sent to Rust or registered with a readiness
  source. EOF closes the flow; native half-close is not promised.
* Before exact activation the pump performs no payload reads or writes.
  The constrained route-open header and authenticated success negotiation
  occur separately, before parent activation. A control driver services
  fences before its next explicit data turn. Scope-local acceptance time
  anchors non-renewing deadlines (setup ≤2s, lifetime ≤60s); no remote
  clock can extend them; data writes are capped per direction.
* At fence, local pending buffers are discarded, the local data fd closes
  exactly once, and the VZ owner releases its object on its queue. Only
  then is the exact native closed receipt available. An unresolved native
  dial gives only DataFenced; keep the separate control holder to receive a
  later exact native-closed callback. A foreign/late callback always
  closes its own native connection and cannot reattach. No acknowledgment
  survives loss of control.
* **Integration prerequisite:** `RouteTransport.connectGuestService` can
  report a caller timeout/unavailability before Virtualization.framework
  actually finishes a dial. Do not feed that early notification into
  `nativeDialSettled`. Future integration needs an actual native callback
  settlement signal (or independently prove the exact helper died) before
  aggregating final drain. This patch changes neither the transport's
  callback API nor the boot control handshake.

## Tests and scope

`swift test --disable-xctest -Xswiftc -DVELTILE_ROUTE_LAB --filter RouteLabDataPumpTests`
uses real Darwin Unix socketpairs and a fake retained native object. Its
coverage includes before/after activation, exact fd closure on both sides
before ACK (control unaffected), blocked payload never escaping a fence,
late fulfillment after local timeout, wrong/duplicate native callback,
loss of control, active monotonic cutoff, blocking-socket admission and
shared-mode changes after activation. This is not real VZ I/O,
provider readiness, inherited-process launch, or an end-to-end guest test.

For the Command Line Tools macro-loading issue on the development Mac,
the reproducible run additionally passed
`-Xswiftc -load-plugin-library -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib`
on a separate scratch build path.
