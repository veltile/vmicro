#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch
import Testing
@testable import VZMicroKit

private struct Exact: Equatable {
    let attempt: Int
    let epoch: Int
}

private final class Peer {
    enum Read: Equatable { case bytes([UInt8]), waiting, eof, failed(Int32) }
    private(set) var fd: Int32?

    init(_ fd: Int32) { self.fd = fd }

    static func pair() throws -> (Peer, Peer) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            throw RouteLabDataError.syscall(errno)
        }
        do {
            try RouteLabDescriptorInspection.harden(fds[0])
            try RouteLabDescriptorInspection.harden(fds[1])
        } catch {
            close(fds[0])
            close(fds[1])
            throw error
        }
        return (Peer(fds[0]), Peer(fds[1]))
    }

    func take() throws -> Int32 {
        let fd = try #require(fd)
        self.fd = nil
        return fd
    }

    func closeOwned() {
        guard let fd else { return }
        self.fd = nil
        _ = shutdown(fd, SHUT_RDWR)
        close(fd)
    }

    func read() throws -> Read {
        let fd = try #require(fd)
        var payload = [UInt8](repeating: 0, count: 8192)
        let count = payload.withUnsafeMutableBytes {
            recv(fd, $0.baseAddress, $0.count, MSG_DONTWAIT)
        }
        if count > 0 { return .bytes(Array(payload.prefix(count))) }
        if count == 0 { return .eof }
        let error = errno
        return error == EAGAIN || error == EWOULDBLOCK ? .waiting : .failed(error)
    }

    func write(_ bytes: [UInt8]) throws -> Int {
        let fd = try #require(fd)
        return bytes.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }
    }

    deinit { closeOwned() }
}

/// Fake native object: only this lease ever closes its endpoint. The data
/// pump borrows synchronously and should never close it inside the borrow.
private final class FakeNative: RouteLabNativeLease {
    private let socket: Peer
    private(set) var borrowed = 0
    private(set) var closed = 0
    private var inBorrow = false

    init(_ socket: Peer) { self.socket = socket }

    func withBorrowed(_ body: (Int32) -> Void) -> Bool {
        guard let fd = socket.fd else { return false }
        #expect(!inBorrow)
        inBorrow = true
        borrowed += 1
        body(fd)
        inBorrow = false
        return true
    }

    func closeNative() {
        #expect(!inBorrow)
        guard socket.fd != nil else { return }
        closed += 1
        socket.closeOwned()
    }
}

private func fixturePump(
    _ queue: DispatchQueue, binding: Exact, now: DispatchTime
) throws -> (RouteLabDataPump<Exact>, Peer) {
    let (data, peer) = try Peer.pair()
    let owner = try RouteLabOwnedDataSocket(taking: data.take())
    let pump = try RouteLabDataPump(queue: queue, binding: binding, data: owner,
                                   acceptedAt: now, setupDeadline: now + .seconds(2),
                                   finalDeadline: now + .seconds(60))
    return (pump, peer)
}

struct RouteLabDataPumpTests {
    @Test func bidirectionalOnlyAfterExactActivationAndEOFBothSidesBeforeAck() throws {
        let queue = DispatchQueue(label: "route-test-duplex")
        try queue.sync {
            let binding = Exact(attempt: 1, epoch: 7)
            let stale = Exact(attempt: 1, epoch: 6)
            let clock = DispatchTime(uptimeNanoseconds: 1)
            let (pump, parent) = try fixturePump(queue, binding: binding, now: clock)
            let (connection, guest) = try Peer.pair()
            let native = FakeNative(connection)
            let (control, controller) = try Peer.pair()
            #expect(pump.installNative(native, for: binding))
            let borrowedAtInstallation = native.borrowed
            #expect(try guest.write([1, 2, 3]) == 3)
            #expect(try parent.write([4, 5]) == 2)
            #expect(!pump.activate(for: stale, now: clock))
            #expect(try pump.pollOnce { clock } == .gated)
            #expect(native.borrowed == borrowedAtInstallation)
            #expect(try guest.read() == .waiting)
            #expect(try parent.read() == .waiting)
            #expect(pump.activate(for: binding, now: clock))
            #expect(try pump.pollOnce { clock } == .progressed)
            #expect(try pump.pollOnce { clock } == .progressed)
            #expect(try guest.read() == .bytes([4, 5]))
            #expect(try parent.read() == .bytes([1, 2, 3]))
            #expect(try guest.write([0xDE]) == 1)
            #expect(try parent.write([0xAD]) == 1)
            #expect(try pump.pollOnce { clock } == .progressed) // both pending
            var acked = 0
            #expect(pump.fence(for: stale) { _ in acked += 1 } == nil)
            let fenced = pump.fence(for: binding) { actual in
                #expect(actual == binding)
                #expect(native.closed == 1)
                #expect((try? guest.read()) == .eof)
                #expect((try? parent.read()) == .eof)
                // Data cleanup never touches this separately held channel.
                #expect((try? control.write([0xCC])) == 1)
                acked += 1
            }
            #expect(fenced == .nativeClosed)
            #expect(try controller.read() == .bytes([0xCC]))
            #expect(try pump.pollOnce { clock } == .closed)
            #expect(pump.fence(for: binding) { _ in acked += 1 } == nil)
            #expect(acked == 1 && native.closed == 1)
        }
    }

    @Test func actualLateNativeSettlementAfterLocalTimeoutAndFence() throws {
        let queue = DispatchQueue(label: "route-test-late")
        try queue.sync {
            let binding = Exact(attempt: 2, epoch: 7)
            let other = Exact(attempt: 2, epoch: 8)
            let clock = DispatchTime(uptimeNanoseconds: 2)
            let (pump, parent) = try fixturePump(queue, binding: binding, now: clock)
            #expect(pump.nativeDialBegan(for: binding))
            #expect(try pump.pollOnce { clock + .seconds(2) } == .closed)
            #expect((try? parent.read()) == .eof)
            let (late, guest) = try Peer.pair()
            let native = FakeNative(late)
            var acks = 0
            let fenced = pump.fence(for: binding) { actual in
                #expect(actual == binding)
                #expect(native.closed == 1)
                #expect((try? guest.read()) == .eof)
                acks += 1
            }
            #expect(fenced == .dataFenced)
            #expect(acks == 0)
            let (foreign, foreignPeer) = try Peer.pair()
            #expect(!pump.nativeDialSettled(for: other, connected: FakeNative(foreign)))
            #expect(try foreignPeer.read() == .eof)
            #expect(acks == 0)
            #expect(!pump.nativeDialSettled(for: binding, connected: native))
            #expect(acks == 1)
            let (duplicate, duplicatePeer) = try Peer.pair()
            #expect(!pump.nativeDialSettled(for: binding, connected: FakeNative(duplicate)))
            #expect(try duplicatePeer.read() == .eof)
            #expect(!pump.activate(for: binding, now: clock))
            #expect(acks == 1)
        }
    }

    @Test func controlLossCancelsAnyPendingNativeAckAndDisablesAllData() throws {
        let queue = DispatchQueue(label: "route-test-control-loss")
        try queue.sync {
            let binding = Exact(attempt: 3, epoch: 7)
            let clock = DispatchTime(uptimeNanoseconds: 3)
            let (pump, parent) = try fixturePump(queue, binding: binding, now: clock)
            #expect(pump.nativeDialBegan(for: binding))
            var acks = 0
            #expect(pump.fence(for: binding) { _ in acks += 1 } == .dataFenced)
            pump.controlLost()
            let (late, peer) = try Peer.pair()
            #expect(!pump.nativeDialSettled(for: binding, connected: FakeNative(late)))
            #expect(try peer.read() == .eof)
            #expect((try? parent.read()) == .eof)
            #expect(acks == 0)
            #expect(pump.fence(for: binding) { _ in acks += 1 } == nil)
        }
    }

    @Test func blockedSocketHoldsOneUserChunkAndNeverLeaksMarkerAfterFence() throws {
        let queue = DispatchQueue(label: "route-test-backpressure")
        try queue.sync {
            let binding = Exact(attempt: 4, epoch: 7)
            let clock = DispatchTime(uptimeNanoseconds: 4)
            let (data, parent) = try Peer.pair()
            let (connection, guest) = try Peer.pair()
            let seed = [UInt8](repeating: 0x41, count: 4096)
            var saturated = false
            var seeded = 0
            for _ in 0..<1024 {
                let sent = try data.write(seed)
                if sent > 0 { seeded += sent; continue }
                let last = try data.write([0x41])
                if last > 0 { seeded += last; continue }
                saturated = true
                break
            }
            try #require(saturated && seeded > 0)
            let local = try RouteLabOwnedDataSocket(taking: data.take())
            let pump = try RouteLabDataPump(queue: queue, binding: binding, data: local,
                                            acceptedAt: clock, setupDeadline: clock + .seconds(2),
                                            finalDeadline: clock + .seconds(60))
            let native = FakeNative(connection)
            #expect(pump.installNative(native, for: binding))
            #expect(pump.activate(for: binding, now: clock))
            #expect(try guest.write([0x58]) == 1)
            #expect(try pump.pollOnce { clock } == .progressed) // marker leaves guest kernel queue
            for _ in 0..<24 { #expect(try pump.pollOnce { clock } == .idle) }
            var eof = false
            var delivered = 0
            let fenced = pump.fence(for: binding) { _ in
                for _ in 0..<1024 {
                    switch try? parent.read() {
                    case .bytes(let bytes):
                        #expect(bytes.allSatisfy { $0 == 0x41 })
                        delivered += bytes.count
                    case .eof: eof = true
                    default: Issue.record("unexpected socket state while draining")
                    }
                    if eof { break }
                }
                #expect((try? guest.read()) == .eof)
            }
            #expect(fenced == .nativeClosed)
            #expect(eof && delivered <= seeded && native.closed == 1)
        }
    }
    @Test func finalDeadlineStopsActiveDataBeforeAnotherIO() throws {
        let queue = DispatchQueue(label: "route-test-deadline")
        try queue.sync {
            let binding = Exact(attempt: 5, epoch: 7)
            let clock = DispatchTime(uptimeNanoseconds: 5)
            let (pump, parent) = try fixturePump(queue, binding: binding, now: clock)
            let (connection, guest) = try Peer.pair()
            let native = FakeNative(connection)
            #expect(pump.installNative(native, for: binding))
            #expect(pump.activate(for: binding, now: clock))
            #expect(try guest.write([0x99]) == 1)
            #expect(try pump.pollOnce { clock } == .progressed) // staged, never written
            let before = native.borrowed
            #expect(try pump.pollOnce { clock + .seconds(60) } == .closed)
            #expect(native.borrowed == before && native.closed == 1)
            #expect(try parent.read() == .eof)
            #expect(try guest.read() == .eof)
        }
    }
    @Test func blockingNativeDescriptorIsRefusedBeforeDataPoll() throws {
        let queue = DispatchQueue(label: "route-test-reject-blocking")
        try queue.sync {
            let binding = Exact(attempt: 6, epoch: 7)
            let clock = DispatchTime(uptimeNanoseconds: 6)
            let (pump, parent) = try fixturePump(queue, binding: binding, now: clock)
            let (connection, guest) = try Peer.pair()
            let fd = try #require(connection.fd)
            let flags = fcntl(fd, F_GETFL)
            try #require(flags >= 0)
            try #require(fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0)
            let native = FakeNative(connection)
            #expect(!pump.installNative(native, for: binding))
            #expect(native.closed == 1)
            #expect(!pump.activate(for: binding, now: clock))
            #expect(try parent.read() == .eof)
            #expect(try guest.read() == .eof)
        }
    }
    @Test func reborrowRefusesIfSharedDescriptionWasMadeBlocking() throws {
        for changesNative in [true, false] {
            let queue = DispatchQueue(label: "route-test-reborrow-mode")
            try queue.sync {
                let binding = Exact(attempt: 7, epoch: 7)
                let clock = DispatchTime(uptimeNanoseconds: 7)
                let (data, parent) = try Peer.pair()
                let (connection, guest) = try Peer.pair()
                let local = try RouteLabOwnedDataSocket(taking: data.take())
                let pump = try RouteLabDataPump(queue: queue, binding: binding, data: local,
                                                acceptedAt: clock, setupDeadline: clock + .seconds(2),
                                                finalDeadline: clock + .seconds(60))
                let native = FakeNative(connection)
                #expect(pump.installNative(native, for: binding))
                #expect(pump.activate(for: binding, now: clock))
                let original = try #require(changesNative ? connection.fd : local.withBorrowed { $0 })
                let alias = dup(original)
                try #require(alias >= 0)
                defer { close(alias) }
                let flags = fcntl(alias, F_GETFL)
                try #require(flags >= 0)
                try #require(fcntl(alias, F_SETFL, flags & ~O_NONBLOCK) == 0)
                // Real adapter never exposes dup. The hostile fixture
                // illustrates that O_NONBLOCK is shared across descriptors.
                #expect(try parent.write([0x54]) == 1)
                #expect(try guest.write([0x61]) == 1)
                #expect(try pump.pollOnce { clock } == .closed)
                #expect(native.closed == 1)
                #expect(try parent.read() == .eof)
                #expect(try guest.read() == .eof)
            }
        }
    }
}
#endif
