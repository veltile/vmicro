#if VELTILE_ROUTE_LAB
import Testing
@testable import VZMicroKit

private final class FixtureLease: RouteLabNativeLease {
    func withBorrowed(_ body: (Int32) -> Void) -> Bool {
        Issue.record("pure reducer cannot borrow an fd")
        return false
    }
    func closeNative() { Issue.record("pure reducer cannot close an fd") }
}

private enum Fixture {
    typealias Pair = RouteLabHostPairBound<Int>
    typealias Reducer = RouteLabFlowReducer<Int>
    static let source = RouteLabB1Member(exact: 1, role: .source, epoch: 1,
                                         attempt: Array(repeating: 1, count: 16),
                                         offer: Array(repeating: 3, count: 16))
    static let destination = RouteLabB1Member(exact: 2, role: .destination, epoch: 1,
                                              attempt: Array(repeating: 2, count: 16),
                                              offer: Array(repeating: 4, count: 16))
    static let window = RouteLabSetupWindow(acceptedAt: 100, deadline: 1000)
    static let later: UInt64 = 2000

    static func ack(_ member: RouteLabB1Member<Int>) -> [UInt8] {
        RouteLabControlWire.encode(opcode: RouteLabControlWire.ack, attempt: member.attempt,
                                   offerID: member.offer, role: member.role)
    }

    static func pair() throws -> Pair {
        try Pair(verifiedSource: source, sourceACK: ack(source),
                 verifiedDestination: destination, destinationACK: ack(destination))
    }

    static func frame(_ op: RouteLabV2Opcode, member: RouteLabB1Member<Int>,
                      window: RouteLabSetupWindow = window) throws -> RouteLabV2Frame {
        try RouteLabV2Frame(opcode: op, role: member.role, epoch: member.epoch,
                            attempt: member.attempt, window: window)
    }

    static func acceptedSource(lease: FixtureLease) throws -> Reducer {
        let pair = try pair()
        let reducer = try Reducer(local: source, verifiedPair: pair, now: 10)
        #expect(reducer.arm(verifiedPair: pair, now: 20, controlDeadline: later).actions == [.armSource])
        let frame = try frame(.accepted, member: source)
        let accepted = reducer.sourceAccepted(exact: source.exact, held: lease, original: window,
                                              now: 100, controlDeadline: later)
        #expect(accepted.actions == [.send(frame)])
        return reducer
    }

    static func dialingDestination() throws -> Reducer {
        let pair = try pair()
        let reducer = try Reducer(local: destination, verifiedPair: pair, now: 10)
        #expect(reducer.arm(verifiedPair: pair, now: 20, controlDeadline: later).actions.isEmpty)
        let accepted = try frame(.accepted, member: source)
        #expect(reducer.sourceOpenAdmitted(accepted: accepted, now: 100, controlDeadline: later).fault == nil)
        let connect = try frame(.connect, member: destination).encode()
        #expect(reducer.receive(connect, now: 110, controlDeadline: later).actions == [.startDestinationDial(window)])
        return reducer
    }
}

struct RouteLabFlowReducerTests {
    @Test func unchangedV2RustWireVectorsDecodeAndReencodeExactBytes() throws {
        let header = "2b0205020102030405060708666978747572652d617474656d707432000000012a05f20000000001836e2100"
        let chars = Array(header)
        let bytes = try stride(from: 0, to: chars.count, by: 2).map {
            try #require(UInt8(String(chars[$0...$0+1]), radix: 16))
        }
        let value = try RouteLabV2Frame.decode(bytes)
        #expect(value.opcode == .ready && value.role == .destination)
        #expect(value.epoch == 0x0102030405060708)
        #expect(value.attempt == Array("fixture-attempt2".utf8))
        #expect(value.window == RouteLabSetupWindow(acceptedAt: 5_000_000_000, deadline: 6_500_000_000))
        #expect(value.encode() == bytes)
        for malformed in [Array(bytes.dropLast()), bytes + [0], [27, 1] + Array(bytes.dropFirst(2))] {
            #expect(throws: RouteLabFlowFault.framing) { try RouteLabV2Frame.decode(malformed) }
        }
    }

    @Test func twoExactB1AcksAndLocalMembershipAreMandatory() throws {
        let pair = try Fixture.pair()
        var stale = Fixture.ack(Fixture.destination)
        stale[19] ^= 1
        #expect(throws: RouteLabFlowFault.binding) {
            try Fixture.Pair(verifiedSource: Fixture.source, sourceACK: Fixture.ack(Fixture.source),
                             verifiedDestination: Fixture.destination, destinationACK: stale)
        }
        #expect(throws: RouteLabFlowFault.binding) {
            try Fixture.Pair(verifiedSource: Fixture.source, sourceACK: Fixture.ack(Fixture.destination),
                             verifiedDestination: Fixture.destination, destinationACK: Fixture.ack(Fixture.source))
        }
        let foreign = RouteLabB1Member(exact: 90, role: .source, epoch: 1,
                                       attempt: Fixture.source.attempt, offer: Fixture.source.offer)
        #expect(throws: RouteLabFlowFault.binding) {
            try Fixture.Reducer(local: foreign, verifiedPair: pair, now: 1)
        }
    }

    @Test func exactDestinationLeaseAndBrokerGrantPrecedeSourceRelease() throws {
        let aLease = FixtureLease()
        let bLease = FixtureLease()
        let pair = try Fixture.pair()
        let a = try Fixture.acceptedSource(lease: aLease)
        let b = try Fixture.dialingDestination()
        let ready = try Fixture.frame(.ready, member: Fixture.destination)
        let release = try Fixture.frame(.release, member: Fixture.source).encode()
        #expect(b.nativeDialSettled(exact: 2, held: bLease, now: 120, controlDeadline: 2000).actions.isEmpty)
        #expect(b.phase == .awaitingDestinationProof)
        #expect(b.destinationServiceVerified(exact: 2, held: bLease, now: 130, controlDeadline: 2000).actions == [.send(ready)])
        #expect(b.phase == .ready)
        #expect(b.brokerCommitted(verifiedPair: pair, ready: ready, now: 140, controlDeadline: 2000).actions == [.activatePump])
        #expect(a.brokerCommitted(verifiedPair: pair, ready: ready, now: 140, controlDeadline: 2000).actions.isEmpty)
        #expect(a.phase == .ready)
        #expect(a.receive(release, now: 150, controlDeadline: 2000).actions == [.activatePump])
        #expect(a.phase == .relay && b.phase == .relay)
        let echoed = try Fixture.frame(.echoed, member: Fixture.source)
        #expect(a.sourceEchoVerified(exact: 1, now: 1100, controlDeadline: 2000).actions == [.send(echoed)])
        withExtendedLifetime((aLease, bLease)) {}
    }

    @Test func wireReadyAndEarlyReleaseCannotReplaceNativeEvidence() throws {
        let aLease = FixtureLease()
        let a = try Fixture.acceptedSource(lease: aLease)
        let earlyRelease = try Fixture.frame(.release, member: Fixture.source).encode()
        #expect(a.receive(earlyRelease, now: 110, controlDeadline: 2000).actions == [.fencePump, .discardControl])
        let b = try Fixture.dialingDestination()
        let ready = try Fixture.frame(.ready, member: Fixture.destination).encode()
        #expect(b.receive(ready, now: 120, controlDeadline: 2000).fault == .phase)
        let bWrongLease = try Fixture.dialingDestination()
        let retained = FixtureLease()
        let wrong = FixtureLease()
        #expect(bWrongLease.nativeDialSettled(exact: 2, held: retained, now: 120, controlDeadline: 2000).fault == nil)
        #expect(bWrongLease.destinationServiceVerified(exact: 2, held: wrong, now: 121, controlDeadline: 2000).fault == .nativeEvidence)
        #expect(bWrongLease.phase == .failed)
        withExtendedLifetime((aLease, retained, wrong)) {}
    }

    @Test func expiredOrRewrittenOriginalWindowNeverAdmits() throws {
        let aLease = FixtureLease()
        let a = try Fixture.acceptedSource(lease: aLease)
        let pair = try Fixture.pair()
        let ready = try Fixture.frame(.ready, member: Fixture.destination)
        #expect(a.brokerCommitted(verifiedPair: pair, ready: ready, now: 1000, controlDeadline: 2000).fault == .deadline)
        let b = try Fixture.dialingDestination()
        let changed = try Fixture.frame(.fence, member: Fixture.destination,
                                        window: RouteLabSetupWindow(acceptedAt: 100, deadline: 1100)).encode()
        #expect(b.receive(changed, now: 120, controlDeadline: 2000).fault == .binding)
        let c = try Fixture.Reducer(local: Fixture.destination, verifiedPair: pair, now: 10)
        let original = try Fixture.frame(.accepted, member: Fixture.source)
        #expect(c.arm(verifiedPair: pair, now: 20, controlDeadline: 2000).fault == nil)
        #expect(c.sourceOpenAdmitted(accepted: original, now: 1000, controlDeadline: 2000).fault == .deadline)
        withExtendedLifetime(aLease) {}
    }

    @Test func fenceFromUnarmedAndExpiredSetupCannotProduceEarlyNativeClosed() throws {
        let pair = try Fixture.pair()
        let unarmed = try Fixture.Reducer(local: Fixture.source, verifiedPair: pair, now: 10)
        #expect(unarmed.fence(exact: Fixture.source, now: 20, controlDeadline: 2000).actions == [.fencePump])
        #expect(unarmed.pumpDrained(exact: 1, .dataFenced, now: 21).actions.isEmpty)
        #expect(unarmed.pumpDrained(exact: 1, .nativeClosed, now: 22).actions == [.nativeClosedBeforeAccepted])
        let b = try Fixture.dialingDestination()
        #expect(b.tick(now: 1000).actions == [.fencePump])
        let fence = try Fixture.frame(.fence, member: Fixture.destination)
        #expect(b.receive(fence.encode(), now: 1001, controlDeadline: 2000).actions.isEmpty)
        #expect(b.pumpDrained(exact: 2, .dataFenced, now: 1002).actions.isEmpty)
        let late = FixtureLease()
        #expect(b.nativeDialSettled(exact: 2, held: late, now: 1003, controlDeadline: 2000).actions == [.closeLateNativeLease])
        let closed = try Fixture.frame(.closed, member: Fixture.destination)
        #expect(b.pumpDrained(exact: 2, .nativeClosed, now: 1004).actions == [.send(closed)])
        #expect(b.pumpDrained(exact: 2, .nativeClosed, now: 1005).actions.isEmpty)
    }

    @Test func prematureRepeatedOrForeignFenceNeverAcknowledgesDrain() throws {
        let b = try Fixture.dialingDestination()
        let fence = try Fixture.frame(.fence, member: Fixture.destination)
        #expect(b.receive(fence.encode(), now: 120, controlDeadline: 2000).actions == [.fencePump])
        #expect(b.pumpDrained(exact: 2, .nativeClosed, now: 121).fault == .nativeEvidence)
        #expect(b.phase == .failed)
        let bRepeated = try Fixture.dialingDestination()
        #expect(bRepeated.receive(fence.encode(), now: 120, controlDeadline: 2000).fault == nil)
        #expect(bRepeated.receive(fence.encode(), now: 121, controlDeadline: 2000).fault == .binding)
        #expect(bRepeated.phase == .failed)
        let bForeign = try Fixture.dialingDestination()
        let foreign = try Fixture.frame(.fence, member: Fixture.source)
        #expect(bForeign.receive(foreign.encode(), now: 120, controlDeadline: 2000).fault == .binding)
        #expect(bForeign.phase == .failed)
    }

    @Test func independentArmAndDrainDeadlinesAndPoisonedLateCallback() throws {
        let pair = try Fixture.pair()
        let a = try Fixture.Reducer(local: Fixture.source, verifiedPair: pair, now: 10)
        #expect(a.arm(verifiedPair: pair, now: 20, controlDeadline: 2000).fault == nil)
        #expect(a.tick(now: 2000).actions == [.fencePump])
        let b = try Fixture.dialingDestination()
        #expect(b.fence(exact: Fixture.destination, now: 120, controlDeadline: 2000).actions == [.fencePump])
        #expect(b.tick(now: 2000).fault == .deadline)
        let late = FixtureLease()
        #expect(b.nativeDialSettled(exact: 2, held: late, now: 2001, controlDeadline: 3000).actions == [.closeLateNativeLease])
        #expect(b.pumpDrained(exact: 2, .nativeClosed, now: 2002).actions.isEmpty)
    }
}
#endif
