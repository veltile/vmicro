/// A one-shot decision on the VM owner queue. Command intent, helper
/// exit and provider callback success are not themselves terminal proof.
struct RequestedVZStopProof {
    enum Observation: Equatable {
        case runningOrPaused, stopping, stopped, unavailable
    }
    enum Decision: Equatable {
        case callStop, wait, observedStopped, preserve
    }
    private enum Phase {
        case idle
        case pending(deadline: UInt64, callbackSucceeded: Bool)
        case sealed
        case refused
    }

    static let timeoutNanoseconds: UInt64 = 5_000_000_000
    private var phase = Phase.idle

    var requested: Bool {
        if case .idle = phase { return false }
        return true
    }

    mutating func begin(observation: Observation, now: UInt64) -> Decision {
        guard case .idle = phase else { return .wait }
        let (deadline, overflow) = now.addingReportingOverflow(Self.timeoutNanoseconds)
        guard observation == .runningOrPaused, !overflow else { return refuse() }
        phase = .pending(deadline: deadline, callbackSucceeded: false)
        return .callStop
    }

    mutating func callback(
        matchesOwner: Bool, succeeded: Bool, observation: Observation, now: UInt64
    ) -> Decision {
        guard matchesOwner, case .pending(let deadline, _) = phase else { return .wait }
        guard succeeded, now < deadline, observation != .unavailable else { return refuse() }
        phase = .pending(deadline: deadline, callbackSucceeded: true)
        return observe(matchesOwner: true, observation: observation, now: now)
    }

    mutating func observe(matchesOwner: Bool, observation: Observation, now: UInt64) -> Decision {
        guard matchesOwner, case .pending(let deadline, let callbackSucceeded) = phase else {
            return .wait
        }
        guard now < deadline, observation != .unavailable else { return refuse() }
        guard observation == .stopped, callbackSucceeded else { return .wait }
        phase = .sealed
        return .observedStopped
    }

    mutating func expire(now: UInt64) -> Decision {
        guard case .pending(let deadline, _) = phase, now >= deadline else { return .wait }
        return refuse()
    }

    private mutating func refuse() -> Decision {
        phase = .refused
        return .preserve
    }
}
