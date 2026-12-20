#if VELTILE_ROUTE_LAB
import Darwin
import Foundation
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

    private func readFrame(_ fd: Int32, length: Int) async throws -> [UInt8] {
        var result: [UInt8] = []
        for _ in 0..<100 {
            var piece = [UInt8](repeating: 0, count: length - result.count)
            let count = piece.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, $0.count, MSG_DONTWAIT) }
            if count > 0 {
                result.append(contentsOf: piece.prefix(count))
                if result.count == length { return result }
            } else if count == 0 { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        try #require(result.count == length)
        return result
    }

    private func sendBytes(_ bytes: [UInt8], to fd: Int32) throws {
        let wrote = bytes.withUnsafeBytes { send(fd, $0.baseAddress!, $0.count, MSG_DONTWAIT) }
        try #require(wrote == bytes.count)
    }

    private func grant(_ offer: [UInt8], role: RouteLabBundleRole) -> [UInt8] {
        [43, 0xb1, 2] + Array(offer[3..<35]) + [role.rawValue] + RouteLabControlWire.epoch
    }

    @Test func exactFreshOfferAndFragmentedGrantAckUnarmedThenDuplicateRefuses() async throws {
        let control = try socketPair()
        let data = try socketPair()
        defer { (control + data).forEach { _ = close($0) } }
        var checked = 0
        var ended = false
        let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt, role: .destination,
            ownsExactAttempt: { checked += 1; return true }, didEnd: { ended = true })
        defer { endpoint.invalidate() }
        endpoint.start()
        let offer = try await readFrame(control[1], length: 35)
        #expect(Array(offer[0..<3]) == [34, 0xb1, 1])
        #expect(offer[3..<19].elementsEqual(try #require(RouteLabControlWire.attemptBytes(attempt))))
        #expect(checked == 0 && !endpoint.boundUnarmed)
        let proposed = grant(offer, role: .destination)
        try sendBytes(Array(proposed.prefix(9)), to: control[1])
        try await Task.sleep(nanoseconds: 5_000_000)
        #expect(checked == 0 && !endpoint.boundUnarmed)
        try sendBytes(Array(proposed.dropFirst(9)), to: control[1])
        let ack = try await readFrame(control[1], length: 44)
        var expectedAck = proposed
        expectedAck[2] = 3
        #expect(ack == expectedAck)
        #expect(!ended && checked >= 3 && endpoint.boundUnarmed)
        var byte: UInt8 = 0
        #expect(recv(data[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
        try sendBytes(proposed, to: control[1])
        for _ in 0..<100 {
            if ended { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        #expect(ended && !endpoint.boundUnarmed)
    }

    @Test func foreignRoleIDAttemptOrEpochAndPipeliningNeverAck() async throws {
        var offers: [[UInt8]] = []
        for variant in [3, 19, 35, 43, 44, 45] {
            let control = try socketPair()
            defer { control.forEach { _ = close($0) } }
            var checked = false
            var ended = false
            let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt, role: .source,
                ownsExactAttempt: { checked = true; return true }, didEnd: { ended = true })
            defer { endpoint.invalidate() }
            endpoint.start()
            let offer = try await readFrame(control[1], length: 35)
            offers.append(Array(offer[19..<35]))
            var frame = grant(offer, role: .source)
            if variant == 44 { frame.append(0) }
            else if variant == 45 { frame[1] = 2 }
            else { frame[variant] ^= 1 }
            try sendBytes(frame, to: control[1])
            for _ in 0..<100 {
                if ended { break }
                try await Task.sleep(nanoseconds: 2_000_000)
            }
            #expect(ended && !checked && !endpoint.boundUnarmed)
            var byte: UInt8 = 0
            #expect(recv(control[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
        }
        #expect(Set(offers).count == offers.count)
    }

    @Test func staleOwnedAttemptNeverAcknowledges() async throws {
        let control = try socketPair()
        defer { control.forEach { _ = close($0) } }
        var ended = false
        let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt, role: .source,
            ownsExactAttempt: { false }, didEnd: { ended = true })
        defer { endpoint.invalidate() }
        endpoint.start()
        let offer = try await readFrame(control[1], length: 35)
        try sendBytes(grant(offer, role: .source), to: control[1])
        for _ in 0..<100 {
            if ended { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        #expect(ended && !endpoint.boundUnarmed)
        var byte: UInt8 = 0
        #expect(recv(control[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
    }

    @Test func exactRustCoordinatorFrozenB1Vectors() {
        let vectors: [(RouteLabBundleRole, UInt8, RouteLabBundleRole?, String)] = [
            (.source, RouteLabControlWire.offer, nil,
             "22b101333333333333333333333333333333336f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f"),
            (.source, RouteLabControlWire.grant, .source,
             "2bb102333333333333333333333333333333336f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f010000000000000001"),
            (.source, RouteLabControlWire.ack, .source,
             "2bb103333333333333333333333333333333336f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f010000000000000001"),
            (.destination, RouteLabControlWire.offer, nil,
             "22b1013434343434343434343434343434343470707070707070707070707070707070"),
            (.destination, RouteLabControlWire.grant, .destination,
             "2bb1023434343434343434343434343434343470707070707070707070707070707070020000000000000001"),
            (.destination, RouteLabControlWire.ack, .destination,
             "2bb1033434343434343434343434343434343470707070707070707070707070707070020000000000000001")
        ]
        let hex = Array("0123456789abcdef".utf8)
        for (identity, opcode, granted, expected) in vectors {
            let a = identity == .source
            let got = RouteLabControlWire.encode(opcode: opcode,
                attempt: [UInt8](repeating: a ? 0x33 : 0x34, count: 16),
                offerID: [UInt8](repeating: a ? 0x6f : 0x70, count: 16), role: granted)
            #expect(String(decoding: got.flatMap { [hex[Int($0 >> 4)], hex[Int($0 & 15)]] },
                           as: UTF8.self) == expected)
        }
    }

    @Test func partialGrantCannotAckAfterCountdownExpiry() async throws {
        let control = try socketPair()
        defer { control.forEach { _ = close($0) } }
        var checked = false
        var ended = false
        let endpoint = try RouteLabControlEndpoint(fd: control[0], attempt: attempt, role: .source,
            ownsExactAttempt: { checked = true; return true }, didEnd: { ended = true })
        defer { endpoint.invalidate() }
        endpoint.start()
        let offer = try await readFrame(control[1], length: 35)
        let proposed = grant(offer, role: .source)
        try sendBytes(Array(proposed.dropLast()), to: control[1])
        for _ in 0..<300 {
            if ended { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(ended && !checked && !endpoint.boundUnarmed)
        // The real didEnd closes the pair; this fixture leaves it open to
        // show a late trailing byte still cannot cause an ACK.
        try sendBytes(Array(proposed.suffix(1)), to: control[1])
        try await Task.sleep(nanoseconds: 5_000_000)
        var byte: UInt8 = 0
        #expect(recv(control[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN)
    }

    @Test func bundlePinsAreNotRolesFromNamesAndOnlyFreshSafeProfileIsAllowed() throws {
        let a = "sha256:7597c3f8d95172cb31563bdb82ee20c3ced5950ee2869e5d77819674f9399829"
        let b = "sha256:a2a08e4e218d09f5eaa7351e09f4906895be1f4929282094eb6931850d135ea9"
        func spec(_ diff: [String: Any]) throws -> SpawnSpec {
            let base: [String: Any] = [
                "intent": "create", "image_digest": a, "name": "unrelated-name",
                "overlay": "/fixture/overlay.img", "kernel": "/fixture/kernel", "rootfs": "/fixture/root",
                "cpu": 1, "memory_mb": 512
            ]
            return try JSONDecoder().decode(SpawnSpec.self, from: JSONSerialization.data(
                withJSONObject: base.merging(diff) { _, new in new }))
        }
        #expect(try RouteLabBundleRole.preflight(spec([:])) == .source)
        #expect(try RouteLabBundleRole.preflight(spec(["image_digest": b])) == .destination)
        for diff: [String: Any] in [
            ["image_digest": "foreign"], ["intent": "resume"], ["initrd": "/fixture/foreign"],
            ["network_enabled": true], ["port_forwards": [8080]], ["overlay": NSNull()],
            ["expected_disk_id": String(repeating: "a", count: 32)], ["intent": NSNull()]
        ] {
            #expect(throws: RouteLabRefusal.labBundleProfile) {
                try RouteLabBundleRole.preflight(spec(diff))
            }
        }
    }
}
#endif
