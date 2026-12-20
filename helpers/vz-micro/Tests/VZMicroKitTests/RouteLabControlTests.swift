#if VELTILE_ROUTE_LAB
import Darwin
import Testing
@testable import VZMicroKit

@Suite @MainActor struct RouteLabControlTests {
    let attempt = "0123456789abcdef0123456789abcdef"

    private func socketPair() throws -> [Int32] {
        var pair = [Int32](repeating: -1, count: 2)
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        try RouteLabDescriptorInspection.harden(pair[0])
        return pair
    }

    private func readFrame(_ fd: Int32) async throws -> [UInt8] {
        var result: [UInt8] = []
        for _ in 0..<100 {
            var piece = [UInt8](repeating: 0, count: 44 - result.count)
            let count = piece.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, $0.count, MSG_DONTWAIT) }
            if count > 0 {
                result.append(contentsOf: piece.prefix(count))
                if result.count == 44 { return result }
            } else if count == 0 { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        try #require(result.count == 44)
        return result
    }

    private func sendBytes(_ bytes: [UInt8], to fd: Int32) throws {
        let wrote = bytes.withUnsafeBytes { send(fd, $0.baseAddress!, $0.count, MSG_DONTWAIT) }
        try #require(wrote == bytes.count)
    }

    @Test func exactControlOfferAndFragmentedBindRefuseMissingRoleEpochAuthority() async throws {
        let control = try socketPair()
        let data = try socketPair()
        defer { (control + data).forEach { _ = close($0) } }
        var checked = 0
        var ended = false
        let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt,
            ownsExactAttempt: { checked += 1; return true }, didEnd: { ended = true })
        defer { endpoint.invalidate() }
        endpoint.start()
        let offer = try await readFrame(control[1])
        #expect(Array(offer[0..<4]) == [43, 2, 10, 0])
        #expect(offer[4..<12].allSatisfy { $0 == 0 })
        #expect(offer[12..<28].elementsEqual(try #require(RouteLabControlWire.attemptBytes(attempt))))
        #expect(checked == 0)
        var proposed = offer
        proposed[2] = RouteLabControlWire.bind
        proposed[3] = 2
        proposed[11] = 7
        try sendBytes(Array(proposed.prefix(9)), to: control[1])
        try await Task.sleep(nanoseconds: 5_000_000)
        #expect(checked == 0)
        try sendBytes(Array(proposed.dropFirst(9)), to: control[1])
        let refusal = try await readFrame(control[1])
        var expected = offer
        expected[2] = RouteLabControlWire.roleEpochUnavailable
        #expect(refusal == expected)
        #expect(ended && checked == 1)
        var byte: UInt8 = 0
        #expect(recv(data[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
    }

    @Test func foreignAttemptIsTerminalWithoutRevalidationOrReply() async throws {
        let control = try socketPair()
        defer { control.forEach { _ = close($0) } }
        var checked = false
        var ended = false
        let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt,
            ownsExactAttempt: { checked = true; return true }, didEnd: { ended = true })
        defer { endpoint.invalidate() }
        endpoint.start()
        var frame = try await readFrame(control[1])
        frame[2] = RouteLabControlWire.bind
        frame[3] = 1
        frame[11] = 7
        frame[12] ^= 1
        try sendBytes(frame, to: control[1])
        for _ in 0..<100 {
            if ended { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        #expect(ended && !checked)
        var byte: UInt8 = 0
        #expect(recv(control[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
    }

    @Test func strictV2DeadlineEqualityRefuses() throws {
        let attempt = try #require(RouteLabControlWire.attemptBytes(attempt))
        let frame = RouteLabControlWire.encode(opcode: RouteLabControlWire.bind, role: 2,
                                               epoch: 7, attempt: attempt, issued: 3, deadline: 5)
        #expect(RouteLabControlWire.exactBind(frame, attempt: attempt, issued: 3, deadline: 5, now: 4))
        #expect(!RouteLabControlWire.exactBind(frame, attempt: attempt, issued: 3, deadline: 5, now: 5))
        #expect(!RouteLabControlWire.exactBind(Array(frame.prefix(28)), attempt: attempt,
                                             issued: 3, deadline: 5, now: 4))
    }
}
#endif
