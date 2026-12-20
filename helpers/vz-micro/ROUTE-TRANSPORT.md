# Dormant VZ route transport

This helper is internal and has no VMRuntime call site. It does not enable
project routes or add a public configuration flag or host listener.

The listener records the local monotonic acceptance tick (`DispatchTime`)
on entry and uses that tick plus 2 seconds as the setup deadline. Taking
the queued offer returns the original tick and absolute deadline with its
socket ID. Offers at the boundary are expired and never exposed. A future
broker may use an earlier cutoff, never a fresh budget at dequeue time. The
caller must fence setup work and release an already-claimed socket if setup
expires. Product integration must also use an independent expiry path to
close claimed-but-not-admitted sockets if the broker stalls or disappears;
the dormant adapter does not implement that path. Promote only upon exact
typed admission for this socket and held attempt. Established streams use
separate relay lifetime/idle limits.

Destination connect requires the caller's already-running absolute deadline
in the same host monotonic domain. VZ uses the earlier of that deadline and
5 seconds from the dial. Expired requests are rejected without a VZ call;
a callback at or after the cutoff cannot publish a descriptor. The timer's
notification can be delayed by the VM queue, but delayed delivery cannot
extend the deadline. Timeout notification retires the broker completion,
not the native slot: the slot stays occupied until the framework actually
completes and any late native connection is closed. Invalidation ends the
whole transport without arming or transferring any listener.
