import Dispatch
import Testing
@testable import VZMicroKit

@Suite struct RouteTransportTests {
    @Test func dataPlanePortsCannotOverlapConfiguredManagement() {
        #expect(VZRoutePorts.isSeparate(from: 1024))
        #expect(VZRoutePorts.isSeparate(from: 1500))
        #expect(!VZRoutePorts.isSeparate(from: VZRoutePorts.ingress))
        #expect(!VZRoutePorts.isSeparate(from: VZRoutePorts.service))
        #expect(VZRoutePorts.ingress != VZRoutePorts.service)
    }

    @Test func listenerClaimIsExclusiveAndCannotBeSurrenderedByAnotherAttempt() throws {
        final class Device {}
        let slots = VZRouteSlots<Int>(capacity: 2) { _ in }
        let first = try #require(slots.beginDial())
        let second = try #require(slots.beginDial())
        let device = Device()
        let otherDevice = Device()
        let owners = VZRouteListenerOwners()
        #expect(owners.claim(device, as: first))
        #expect(!owners.claim(device, as: second))
        #expect(!owners.surrender(device, as: second))
        #expect(owners.claim(otherDevice, as: second))
        #expect(owners.surrender(device, as: first))
        #expect(owners.claim(device, as: second))
        #expect(!owners.surrender(device, as: first))
        #expect(owners.surrender(device, as: second))
        #expect(owners.surrender(otherDevice, as: second))
    }

    @Test func inboundOfferRequiresClaimAndSharesCapacityWithDials() throws {
        var closed: [Int] = []
        let slots = VZRouteSlots<Int>(capacity: 2) { closed.append($0) }
        let now = DispatchTime(uptimeNanoseconds: 100)
        #expect(slots.offer(10, until: now + .seconds(1)))
        let outbound = try #require(slots.beginDial())
        #expect(slots.beginDial() == nil)
        #expect(!slots.offer(11, until: now + .seconds(1)))
        #expect(closed.isEmpty) // false tells the framework to reject; no owned close
        let inbound = try #require(slots.takeOffer(now: now))
        #expect(slots.takeOffer(now: now) == nil)
        #expect(slots.withSocket(inbound) { value, direction in
            value == 10 && direction == .inbound
        } == true)
        #expect(slots.withSocket(outbound) { _, _ in true } == nil)
        #expect(slots.completeDial(outbound, connection: 12, usable: true) == outbound)
        #expect(slots.withSocket(outbound) { value, direction in
            value == 12 && direction == .outbound
        } == true)
        slots.release(inbound)
        slots.release(inbound)
        #expect(closed == [10])
        slots.invalidate()
        slots.invalidate()
        #expect(closed == [10, 12])
        #expect(slots.beginDial() == nil)
    }

    @Test func expiredOfferClosesWithoutBeingExposedAndLeavesFifoOrder() throws {
        var closed: [Int] = []
        let slots = VZRouteSlots<Int>(capacity: 3) { closed.append($0) }
        let now = DispatchTime(uptimeNanoseconds: 100)
        #expect(slots.offer(1, until: now))
        #expect(slots.offer(2, until: now + .seconds(1)))
        #expect(slots.offer(3, until: now + .seconds(1)))
        let first = try #require(slots.takeOffer(now: now))
        let second = try #require(slots.takeOffer(now: now))
        #expect(slots.withSocket(first) { socket, _ in socket } == 2)
        #expect(slots.withSocket(second) { socket, _ in socket } == 3)
        #expect(closed == [1])
        slots.invalidate()
        #expect(Set(closed) == [1, 2, 3])
    }

    @Test func lateAndInvalidatedDialsCloseWithoutExposingDescriptors() throws {
        var closed: [Int] = []
        let old = VZRouteSlots<Int>(capacity: 1) { closed.append($0) }
        let current = VZRouteSlots<Int>(capacity: 1) { closed.append($0) }
        let expired = try #require(old.beginDial())
        // Reporting a deadline to the broker alone cannot add capacity.
        #expect(old.beginDial() == nil)
        #expect(old.completeDial(expired, connection: 7, usable: false) == nil)
        let pending = try #require(old.beginDial())
        old.invalidate()
        #expect(old.completeDial(pending, connection: 8, usable: true) == nil)
        let unrelated = try #require(current.beginDial())
        #expect(current.completeDial(unrelated, connection: 9, usable: true) == unrelated)
        #expect(current.withSocket(pending) { _, _ in true } == nil)
        #expect(closed == [7, 8])
        current.invalidate()
        #expect(closed == [7, 8, 9])
    }
}
