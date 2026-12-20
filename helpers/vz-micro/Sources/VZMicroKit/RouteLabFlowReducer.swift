#if VELTILE_ROUTE_LAB
/// Runtime-independent, single-use reducer for one side of a private VZ lab
/// flow. Effects are for the owner queue. No event is read from guest data
/// by this component, and no effect directly opens or changes a VM.

enum RouteLabFlowFault: Error, Equatable {
    case framing, binding, clock, deadline, phase, nativeEvidence
}

enum RouteLabV2Opcode: UInt8 {
    case accepted = 3, connect = 4, ready = 5, release = 6, echoed = 7, fence = 8, closed = 9
}

struct RouteLabSetupWindow: Equatable {
    let acceptedAt: UInt64
    let deadline: UInt64

    func valid(at now: UInt64) -> Bool {
        acceptedAt > 0 && acceptedAt <= now && deadline > acceptedAt
            && deadline - acceptedAt <= 2_000_000_000
    }
}

struct RouteLabV2Frame: Equatable {
    static let length = 44
    let opcode: RouteLabV2Opcode
    let role: RouteLabBundleRole
    let epoch: UInt64
    let attempt: [UInt8]
    let window: RouteLabSetupWindow

    init(opcode: RouteLabV2Opcode, role: RouteLabBundleRole, epoch: UInt64,
         attempt: [UInt8], window: RouteLabSetupWindow) throws {
        guard epoch != 0, attempt.count == 16 else { throw RouteLabFlowFault.binding }
        self.opcode = opcode
        self.role = role
        self.epoch = epoch
        self.attempt = attempt
        self.window = window
    }

    private static func bigEndian(_ bytes: ArraySlice<UInt8>) -> UInt64 {
        bytes.reduce(0) { ($0 << 8) | UInt64($1) }
    }

    static func decode(_ bytes: [UInt8]) throws -> Self {
        guard bytes.count == Self.length, bytes[0] == 43, bytes[1] == 2,
              let opcode = RouteLabV2Opcode(rawValue: bytes[2]),
              let role = RouteLabBundleRole(rawValue: bytes[3])
        else { throw RouteLabFlowFault.framing }
        return try Self(opcode: opcode, role: role, epoch: bigEndian(bytes[4..<12]),
                        attempt: Array(bytes[12..<28]),
                        window: RouteLabSetupWindow(acceptedAt: bigEndian(bytes[28..<36]),
                                                    deadline: bigEndian(bytes[36..<44])))
    }

    func encode() -> [UInt8] {
        func bytes(_ value: UInt64) -> [UInt8] {
            (0..<8).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        }
        return [43, 2, opcode.rawValue, role.rawValue] + bytes(epoch) + attempt
            + bytes(window.acceptedAt) + bytes(window.deadline)
    }
}

/// This is an assertion of *already verified*, independently retained B1
/// child ownership. It must be provided by the trusted host-side adapter,
/// never inferred from a local B1 bound bool, a role byte, or guest input.
struct RouteLabB1Member<Exact: Equatable>: Equatable {
    let exact: Exact
    let role: RouteLabBundleRole
    let epoch: UInt64
    let attempt: [UInt8]
    let offer: [UInt8]
}

/// The typed result of the host verifying both exact B1 acknowledgements
/// and revalidating both retained children. Correlation checks below are
/// defense in depth, not authorizing or verifying remote processes.
struct RouteLabHostPairBound<Exact: Equatable>: Equatable {
    let source: RouteLabB1Member<Exact>
    let destination: RouteLabB1Member<Exact>

    init(verifiedSource source: RouteLabB1Member<Exact>, sourceACK: [UInt8],
         verifiedDestination destination: RouteLabB1Member<Exact>, destinationACK: [UInt8]) throws {
        let b1Epoch = RouteLabControlWire.epoch.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard source.role == .source, destination.role == .destination,
              source.epoch == b1Epoch, destination.epoch == b1Epoch,
              source.exact != destination.exact,
              source.attempt.count == 16, destination.attempt.count == 16,
              source.offer.count == 16, destination.offer.count == 16,
              source.attempt != destination.attempt, source.offer != destination.offer,
              source.attempt.contains(where: { $0 != 0 }), destination.attempt.contains(where: { $0 != 0 }),
              source.offer.contains(where: { $0 != 0 }), destination.offer.contains(where: { $0 != 0 })
        else { throw RouteLabFlowFault.binding }
        func expectedACK(_ member: RouteLabB1Member<Exact>) -> [UInt8] {
            RouteLabControlWire.encode(opcode: RouteLabControlWire.ack,
                attempt: member.attempt, offerID: member.offer, role: member.role)
        }
        guard sourceACK == expectedACK(source), destinationACK == expectedACK(destination)
        else { throw RouteLabFlowFault.binding }
        self.source = source
        self.destination = destination
    }

    func contains(_ member: RouteLabB1Member<Exact>) -> Bool {
        member == source || member == destination
    }
}

enum RouteLabFlowAction: Equatable {
    case armSource, startDestinationDial(RouteLabSetupWindow)
    case send(RouteLabV2Frame), activatePump, fencePump, closeLateNativeLease
    case nativeClosedBeforeAccepted, discardControl
}

struct RouteLabFlowStep: Equatable {
    let actions: [RouteLabFlowAction]
    let fault: RouteLabFlowFault?
}

/// Reports from the actual data pump. DataFenced is not a native close; the
/// wrapper must report the distinct later pump callback once the exact
/// native connection closed on the VM queue.
enum RouteLabPumpDrain {
    case dataFenced, nativeClosed
}

private final class RouteLabWeakNativeProof {
    weak var lease: (any RouteLabNativeLease)?

    init(_ lease: any RouteLabNativeLease) { self.lease = lease }
}

final class RouteLabFlowReducer<Exact: Equatable> {
    enum Phase: Equatable {
        case boundUnarmed, armed, accepted, connecting, awaitingDestinationProof
        case ready, relay, fencing, closed, failed
    }

    private let local: RouteLabB1Member<Exact>
    private let pair: RouteLabHostPairBound<Exact>
    private(set) var phase: Phase = .boundUnarmed
    private var window: RouteLabSetupWindow?
    private var lastTick: UInt64
    private var nativePending = false
    private var nativeLease: RouteLabWeakNativeProof?
    private var armDeadline: UInt64?
    private var knownPumpClosed = false
    private var fenceRequested = false
    private var drainDeadline: UInt64?
    private var releaseCommitted = false
    private var echoed = false

    init(local: RouteLabB1Member<Exact>, verifiedPair: RouteLabHostPairBound<Exact>,
         now: UInt64) throws {
        guard verifiedPair.contains(local), now > 0 else { throw RouteLabFlowFault.binding }
        self.local = local
        pair = verifiedPair
        lastTick = now
    }

    private func result(_ actions: [RouteLabFlowAction] = []) -> RouteLabFlowStep {
        RouteLabFlowStep(actions: actions, fault: nil)
    }

    private func fail(_ fault: RouteLabFlowFault) -> RouteLabFlowStep {
        guard phase != .closed, phase != .failed else {
            return RouteLabFlowStep(actions: [], fault: fault)
        }
        let needFence = phase != .fencing
        phase = .failed
        drainDeadline = nil
        return RouteLabFlowStep(actions: needFence ? [.fencePump, .discardControl] : [.discardControl],
                                fault: fault)
    }

    private func clock(_ now: UInt64, before deadline: UInt64) throws {
        guard now >= lastTick else { throw RouteLabFlowFault.clock }
        guard now < deadline else { throw RouteLabFlowFault.deadline }
        lastTick = now
    }

    private func check(_ frame: RouteLabV2Frame, role: RouteLabB1Member<Exact>,
                       now: UInt64) throws {
        guard frame.role == role.role, frame.epoch == role.epoch, frame.attempt == role.attempt,
              let window, frame.window == window, window.valid(at: now)
        else { throw RouteLabFlowFault.binding }
    }

    private func frame(_ op: RouteLabV2Opcode) throws -> RouteLabV2Frame {
        guard let window else { throw RouteLabFlowFault.binding }
        return try RouteLabV2Frame(opcode: op, role: local.role, epoch: local.epoch,
                                   attempt: local.attempt, window: window)
    }

    /// Typed, host-authorized ARM. No V2 frame invents an accepted timestamp
    /// for this phase. Destination ARM only prepares/holds state.
    func arm(verifiedPair: RouteLabHostPairBound<Exact>, now: UInt64,
                      controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase == .boundUnarmed else { return fail(.phase) }
        guard verifiedPair == pair else { return fail(.binding) }
        do { try clock(now, before: controlDeadline) }
        catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
        armDeadline = controlDeadline
        phase = .armed
        return result(local.role == .source ? [.armSource] : [])
    }

    /// Source provider has already retained the exact inbound connection.
    /// This method never normalizes or invents its original acceptance tick.
    func sourceAccepted(exact: Exact, held lease: any RouteLabNativeLease,
                                 original: RouteLabSetupWindow, now: UInt64, controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase == .armed, local.role == .source else { return fail(.phase) }
        guard exact == local.exact, original.valid(at: now) else { return fail(.binding) }
        do {
            try clock(now, before: min(controlDeadline, original.deadline))
            window = original
            nativeLease = RouteLabWeakNativeProof(lease)
            phase = .accepted
            return result([.send(try frame(.accepted))])
        } catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
    }

    /// Destination receives the exact original A ACCEPTED evidence over
    /// its trusted control authority before taking B CONNECT. The caller
    /// must have checked the single bounded OPEN on the source setup lane.
    func sourceOpenAdmitted(accepted: RouteLabV2Frame, now: UInt64,
                                     controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase == .armed, local.role == .destination, accepted.opcode == .accepted,
              accepted.role == pair.source.role, accepted.epoch == pair.source.epoch,
              accepted.attempt == pair.source.attempt, accepted.window.valid(at: now)
        else { return fail(.binding) }
        do { try clock(now, before: min(controlDeadline, accepted.window.deadline)) }
        catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
        window = accepted.window
        phase = .accepted
        return result()
    }

    /// Complete fixed frame from the already verified parent control only;
    /// ACCEPTED/READY/ECHOED/CLOSED never drive local native state as input.
    func receive(_ bytes: [UInt8], now: UInt64, controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase != .failed, phase != .closed else { return result() }
        do {
            let decoded = try RouteLabV2Frame.decode(bytes)
            try check(decoded, role: local, now: now)
            if decoded.opcode == .fence {
                return fence(exact: local, now: now, controlDeadline: controlDeadline)
            }
            guard let window else { return fail(.binding) }
            try clock(now, before: min(controlDeadline, window.deadline))
            switch (phase, local.role, decoded.opcode) {
            case (.accepted, .destination, .connect):
                nativePending = true
                phase = .connecting
                return result([.startDestinationDial(window)])
            case (.ready, .source, .release) where releaseCommitted && nativeLease?.lease != nil:
                phase = .relay
                return result([.activatePump])
            default: return fail(.phase)
            }
        } catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.framing) }
    }

    /// Only the actual VZ completion may resolve a pending dial. A timeout
    /// notification is not completion and must not pass through this method.
    /// A late success is handed back for *real* native disposal; this
    /// transition itself never creates a closed receipt.
    func nativeDialSettled(exact: Exact, held lease: (any RouteLabNativeLease)?,
                                    now: UInt64, controlDeadline: UInt64) -> RouteLabFlowStep {
        let connected = lease != nil
        guard exact == local.exact, nativePending else {
            return result(connected ? [.closeLateNativeLease] : [])
        }
        nativePending = false
        guard phase == .connecting, let window else {
            return result(connected ? [.closeLateNativeLease] : [])
        }
        guard let lease else { return fail(.nativeEvidence) }
        do {
            try clock(now, before: min(controlDeadline, window.deadline))
        } catch {
            let failure = fail(.deadline)
            return RouteLabFlowStep(actions: [.closeLateNativeLease] + failure.actions,
                                    fault: failure.fault)
        }
        nativeLease = RouteLabWeakNativeProof(lease)
        phase = .awaitingDestinationProof
        return result()
    }

    /// A successful native callback alone is not destination readiness.
    /// The exact retained lease and bounded in-band fixture readiness must
    /// already have been verified by the owner before invoking this event.
    func destinationServiceVerified(exact: Exact, held lease: any RouteLabNativeLease,
                                              now: UInt64, controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase == .awaitingDestinationProof, local.role == .destination else { return fail(.phase) }
        guard exact == local.exact, let window else { return fail(.binding) }
        guard nativeLease?.lease === lease else { return fail(.nativeEvidence) }
        do {
            try clock(now, before: min(controlDeadline, window.deadline))
            phase = .ready
            return result([.send(try frame(.ready))])
        } catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
    }

    /// Parent-only broker commit, after exact B READY and registration of
    /// both connected streams. On A this only makes RELEASE admissible;
    /// on B it is the separate typed activation edge (no invented B RELEASE).
    func brokerCommitted(verifiedPair: RouteLabHostPairBound<Exact>,
                                  ready: RouteLabV2Frame, now: UInt64,
                                  controlDeadline: UInt64) -> RouteLabFlowStep {
        guard verifiedPair == pair, ready.opcode == .ready, !releaseCommitted,
              let window else { return fail(.binding) }
        guard nativeLease?.lease != nil else { return fail(.nativeEvidence) }
        guard (phase == .accepted && local.role == .source)
                || (phase == .ready && local.role == .destination) else { return fail(.phase) }
        do {
            try check(ready, role: pair.destination, now: now)
            try clock(now, before: min(controlDeadline, window.deadline))
            releaseCommitted = true
            if local.role == .destination {
                phase = .relay
                return result([.activatePump])
            }
            phase = .ready
            return result()
        } catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
    }

    func sourceEchoVerified(exact: Exact, now: UInt64,
                                     controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase == .relay, local.role == .source, !echoed else { return fail(.phase) }
        guard exact == local.exact else { return fail(.binding) }
        do {
            try clock(now, before: controlDeadline)
            echoed = true
            return result([.send(try frame(.echoed))])
        } catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
    }

    /// Exact trusted fence. Before ACCEPTED this is a typed local control
    /// event; afterwards the unchanged V2 FENCE can carry the same binding.
    /// Setup expiry never extends or prevents a separately bounded drain.
    func fence(exact: RouteLabB1Member<Exact>, now: UInt64,
                        controlDeadline: UInt64) -> RouteLabFlowStep {
        guard phase != .failed, phase != .closed else { return result() }
        guard exact == local, !fenceRequested else { return fail(.binding) }
        do { try clock(now, before: controlDeadline) }
        catch let error as RouteLabFlowFault { return fail(error) }
        catch { return fail(.clock) }
        fenceRequested = true
        drainDeadline = controlDeadline
        let alreadyFencing = phase == .fencing
        phase = .fencing
        if knownPumpClosed { return finishFence() }
        return result(alreadyFencing ? [] : [.fencePump])
    }

    /// Deliver the real data pump effect's result and then, when pending,
    /// its later exact native-closed callback. No synthetic ACK on timeout.
    func pumpDrained(exact: Exact, _ observation: RouteLabPumpDrain,
                              now: UInt64) -> RouteLabFlowStep {
        guard phase == .fencing else { return result() }
        guard exact == local.exact else { return fail(.binding) }
        if let deadline = drainDeadline {
            do { try clock(now, before: deadline) }
            catch let error as RouteLabFlowFault { return fail(error) }
            catch { return fail(.clock) }
        } else if now < lastTick {
            return fail(.clock)
        } else {
            lastTick = now
        }
        guard observation == .nativeClosed else { return result() }
        guard !nativePending else { return fail(.nativeEvidence) }
        knownPumpClosed = true
        return fenceRequested ? finishFence() : result()
    }

    private func finishFence() -> RouteLabFlowStep {
        phase = .closed
        if window == nil { return result([.nativeClosedBeforeAccepted]) }
        do { return result([.send(try frame(.closed))]) }
        catch { return fail(.binding) }
    }

    /// Independent setup deadline: silence cannot keep a claimed endpoint
    /// open. A later trusted FENCE may still obtain actual native closure.
    func tick(now: UInt64) -> RouteLabFlowStep {
        guard phase != .closed, phase != .failed else { return result() }
        guard now >= lastTick else { return fail(.clock) }
        lastTick = now
        if phase == .fencing, let drainDeadline, now >= drainDeadline {
            return fail(.deadline)
        }
        if phase != .relay, phase != .fencing,
           let deadline = window?.deadline ?? armDeadline, now >= deadline {
            phase = .fencing
            return result([.fencePump])
        }
        return result()
    }

    func controlLost() -> RouteLabFlowStep {
        guard phase != .closed, phase != .failed else { return result() }
        return fail(.nativeEvidence)
    }
}

typealias RetainedRouteLabFlowReducer = RouteLabFlowReducer<RouteLabAttemptBinding>
#endif
