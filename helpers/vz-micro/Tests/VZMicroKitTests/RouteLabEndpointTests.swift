#if VELTILE_ROUTE_LAB
import Darwin
import Foundation
import Testing
@testable import VZMicroKit

@Suite struct RouteLabEndpointTests {
    private func socketPair(type: Int32 = SOCK_STREAM) throws -> [Int32] {
        var pair = [Int32](repeating: -1, count: 2)
        try #require(socketpair(AF_UNIX, type, 0, &pair) == 0)
        return pair
    }

    @Test func presenceRequiresBothInheritedSlotsAndDoesNotSilentlyDowngrade() throws {
        #expect(try !RouteLabLaunchPair.requested(.absent, .absent))
        #expect(try RouteLabLaunchPair.requested(.present, .present))
        for (control, data): (RouteLabLaunchPair.Presence, RouteLabLaunchPair.Presence) in [
            (.present, .absent), (.absent, .present), (.invalid, .absent),
            (.absent, .invalid), (.present, .invalid), (.invalid, .present), (.invalid, .invalid)
        ] {
            #expect(throws: RouteLabRefusal.invalidDescriptors) {
                try RouteLabLaunchPair.requested(control, data)
            }
        }
    }

    @Test func acceptsOnlyIndependentConnectedUnixStreamsAndHardensBoth() throws {
        let a = try socketPair()
        let b = try socketPair()
        defer { (a + b).forEach { _ = close($0) } }
        try RouteLabDescriptorInspection.check(a[0], b[0])
        try RouteLabDescriptorInspection.harden(a[0])
        try RouteLabDescriptorInspection.harden(b[0])
        for fd in [a[0], b[0]] {
            #expect(fcntl(fd, F_GETFD) & FD_CLOEXEC != 0)
            #expect(fcntl(fd, F_GETFL) & O_NONBLOCK != 0)
        }
    }

    @Test func rejectsAliasedAndOppositeEndsOfSameSocketPair() throws {
        let pair = try socketPair()
        let alias = dup(pair[0])
        defer { (pair + [alias]).forEach { _ = close($0) } }
        try #require(alias >= 3)
        #expect(throws: RouteLabRefusal.sameSocketPair) {
            try RouteLabDescriptorInspection.check(pair[0], alias)
        }
        #expect(throws: RouteLabRefusal.sameSocketPair) {
            try RouteLabDescriptorInspection.check(pair[0], pair[1])
        }
        #expect(fcntl(alias, F_GETFD) >= 0)
        #expect(fcntl(pair[0], F_GETFD) >= 0)
    }

    @Test func rejectsUnconnectedWrongTypeNonSocketAndDeadPeer() throws {
        let a = try socketPair()
        let b = try socketPair(type: SOCK_DGRAM)
        let unconnected = socket(AF_UNIX, SOCK_STREAM, 0)
        let nonSocket = open("/dev/null", O_RDONLY)
        let dead = try socketPair()
        close(dead[1])
        defer { (a + b + [unconnected, nonSocket, dead[0]]).forEach { _ = close($0) } }
        for fd in [b[0], unconnected, nonSocket, dead[0], STDIN_FILENO] {
            #expect(throws: RouteLabRefusal.invalidDescriptors) {
                try RouteLabDescriptorInspection.check(a[0], fd)
            }
        }
    }

    @Test func rejectsPendingBytesWithoutConsumingThem() throws {
        let a = try socketPair()
        let b = try socketPair()
        defer { (a + b).forEach { _ = close($0) } }
        var octet: UInt8 = 0x76
        try #require(send(b[1], &octet, 1, 0) == 1)
        #expect(throws: RouteLabRefusal.unexpectedData) {
            try RouteLabDescriptorInspection.check(a[0], b[0])
        }
        octet = 0
        #expect(recv(b[0], &octet, 1, MSG_DONTWAIT) == 1)
        #expect(octet == 0x76)
    }

    @Test func exactResolvedAttemptRefusesLegacyForeignAndStaleProof() throws {
        let attempt = String(repeating: "a", count: 32)
        let disk = String(repeating: "d", count: 32)
        let claim = String(repeating: "c", count: 32)
        let overlay = "/fixture/overlay.img"
        let socket = "/fixture/relay.sock"
        let spec = try JSONDecoder().decode(SpawnSpec.self, from: Data(
            """
            {"kernel":"/fixture/kernel","rootfs":"/fixture/base","overlay":"\(overlay)",
             "name":"probe","cpu":1,"memory_mb":512,"generation":"12ab",
             "owner_run_id":"owner","attempt_id":"\(attempt)"}
            """.utf8
        ))
        let reservation = try JSONDecoder().decode(SpawnReservation.self, from: Data(
            """
            {"schema":2,"claim_id":"\(claim)","created_unix":1,
             "binding":{"name":"probe","generation":"12ab","owner_run_id":"owner",
                        "attempt_id":"\(attempt)","disk_id":"\(disk)"}}
            """.utf8
        ))
        let resolved = ResolvedSpawn(
            spec: spec, name: "probe", socketPath: socket, vsockPort: 1024, bootDisk: overlay,
            bootDiskReadOnly: false, instanceDir: "/fixture", generation: "12ab", reservation: reservation
        )
        func record(pid: UInt32 = 17, birth: UInt64 = 70, owner: String? = "owner",
                    attemptID: String? = attempt, diskID: String? = disk,
                    claimID: String? = claim) -> InstanceRecord {
            InstanceRecord(
                pid: pid, socket_path: socket, image: overlay, created_unix: 1,
                generation: "12ab", attempt_id: attemptID, owner_run_id: owner,
                proc_start: birth, disk_id: diskID, spawn_claim_id: claimID
            )
        }
        let binding = try RouteLabAttemptBinding(resolved: resolved, record: record(), pid: 17, birth: 70)
        #expect(binding.attempt == attempt)
        for bad in [
            record(pid: 18), record(birth: 71), record(owner: "foreign"),
            record(attemptID: String(repeating: "b", count: 32)),
            record(diskID: nil), record(claimID: nil)
        ] {
            #expect(throws: RouteLabRefusal.uncommittedAttempt) {
                try RouteLabAttemptBinding(resolved: resolved, record: bad, pid: 17, birth: 70)
            }
        }
    }

    @Test func protectedSnapshotRequiresPublishedDiskAndNoPendingLifecycleEvidence() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            "route-lab-snapshot-\(UUID().uuidString)", isDirectory: true
        )
        let fm = FileManager.default
        try fm.createDirectory(at: root, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let name = "probe"
        let instance = root.appendingPathComponent(name, isDirectory: true)
        for dir in [
            instance,
            root.appendingPathComponent("locks", isDirectory: true),
            root.appendingPathComponent("reservations", isDirectory: true),
        ] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: false,
                                   attributes: [.posixPermissions: 0o700])
        }
        func write<T: Encodable>(_ value: T, to url: URL) throws {
            try JSONEncoder().encode(value).write(to: url)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        try write(1, to: root.appendingPathComponent("locks/probe.lifecycle"))
        let overlay = instance.appendingPathComponent("overlay.img")
        try write(1, to: overlay)
        let digest = "sha256:7597c3f8d95172cb31563bdb82ee20c3ced5950ee2869e5d77819674f9399829"
        let attempt = String(repeating: "a", count: 32)
        let disk = String(repeating: "d", count: 32)
        let claim = String(repeating: "c", count: 32)
        let socket = instance.appendingPathComponent("relay.sock").path
        let spec = try JSONDecoder().decode(SpawnSpec.self, from: JSONSerialization.data(withJSONObject: [
            "intent": "create", "kernel": "/fixture/kernel", "rootfs": "/fixture/rootfs", "overlay": overlay.path,
            "name": name, "cpu": 1, "memory_mb": 512, "generation": "12ab",
            "owner_run_id": "owner", "attempt_id": attempt, "image_digest": digest
        ]))
        let reservation = try JSONDecoder().decode(SpawnReservation.self, from: Data(
            """
            {"schema":2,"claim_id":"\(claim)","created_unix":1,
             "binding":{"name":"probe","generation":"12ab","owner_run_id":"owner",
                        "attempt_id":"\(attempt)","disk_id":"\(disk)"}}
            """.utf8
        ))
        let resolved = ResolvedSpawn(
            spec: spec, name: name, socketPath: socket, vsockPort: 1024, bootDisk: overlay.path,
            bootDiskReadOnly: false, instanceDir: instance.path, generation: "12ab", reservation: reservation
        )
        let pid = UInt32(getpid())
        let birth = try #require(StateStore.processStartToken(pid: pid))
        let marker = InstanceRecord(
            pid: pid, socket_path: socket, image: overlay.path, created_unix: 1,
            generation: "12ab", attempt_id: attempt, owner_run_id: "owner",
            proc_start: birth, disk_id: disk, spawn_claim_id: claim
        )
        try write(marker, to: instance.appendingPathComponent("instance.json"))
        let diskURL = instance.appendingPathComponent("disk.json")
        try write(DiskRecord(disk_id: disk, image_digest: digest), to: diskURL)
        let pending = root.appendingPathComponent("reservations/probe.json")
        let archive = root.appendingPathComponent("route-lab-handoffs/\(attempt).json")
        let exactBytes = try JSONEncoder().encode(reservation) + Data([0x0a, 0x20])
        func bytes(_ bytes: Data, at path: URL) throws {
            try bytes.write(to: path)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        }

        #expect(throws: RouteLabRefusal.protectedState) {
            try RouteLabCommittedSnapshot.prove(resolved, state: root)
        }
        do {
            let lock = open(root.appendingPathComponent("locks/probe.lifecycle").path, O_RDWR | O_CLOEXEC)
            try #require(lock >= 0)
            defer { close(lock) }
            try #require(flock(lock, LOCK_EX | LOCK_NB) == 0)
            #expect(throws: RouteLabRefusal.protectedState) {
                try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root)
            }
        }
        for invalid in [
            Data(exactBytes.prefix(12)), Data("{}".utf8),
            Data("{\"schema\":2,".utf8) + exactBytes.dropFirst(),
            Data(String(decoding: exactBytes, as: UTF8.self).replacingOccurrences(of: attempt,
                    with: String(repeating: "b", count: 32)).utf8)
        ] {
            try bytes(invalid, at: pending)
            #expect(throws: RouteLabRefusal.uncommittedAttempt) {
                try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root)
            }
            #expect(try Data(contentsOf: pending) == invalid)
            #expect(!fm.fileExists(atPath: archive.path))
        }
        try bytes(exactBytes, at: pending)
        #expect(throws: RouteLabRefusal.handoffUncertain) {
            try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root, fault: .beforePublish)
        }
        #expect(try Data(contentsOf: pending) == exactBytes)
        #expect(!fm.fileExists(atPath: archive.path))
        let stage = root.appendingPathComponent("route-lab-handoffs/\(attempt).pending")
        #expect(try Data(contentsOf: stage) == exactBytes)
        #expect(throws: RouteLabRefusal.handoffUncertain) {
            try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root)
        }
        #expect(try Data(contentsOf: stage) == exactBytes)
        // Clear only scratch evidence to test the independent next cut.
        try fm.removeItem(at: stage)
        #expect(throws: RouteLabRefusal.handoffUncertain) {
            try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root, fault: .beforeRelease)
        }
        #expect(try Data(contentsOf: pending) == exactBytes)
        #expect(try Data(contentsOf: archive) == exactBytes)
        #expect(throws: RouteLabRefusal.uncommittedAttempt) {
            try RouteLabCommittedSnapshot.prove(resolved, state: root)
        }
        #expect(throws: RouteLabRefusal.uncommittedAttempt) {
            try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root)
        }
        #expect(try Data(contentsOf: archive) == exactBytes)
        #expect(try Data(contentsOf: pending) == exactBytes)

        // Reset only the fixture's failed-publish artifact for a distinct
        // healthy sequence; production never deletes or retries it.
        try fm.removeItem(at: archive)
        try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved, state: root)
        #expect(!fm.fileExists(atPath: pending.path))
        #expect(try Data(contentsOf: archive) == exactBytes)
        #expect(try RouteLabCommittedSnapshot.prove(resolved, state: root).attempt == attempt)
        try bytes(Data(exactBytes.prefix(12)), at: archive)
        #expect(throws: RouteLabRefusal.uncommittedAttempt) {
            try RouteLabCommittedSnapshot.prove(resolved, state: root)
        }
        try bytes(exactBytes, at: archive)
        try write(DiskRecord(disk_id: claim, image_digest: digest), to: diskURL)
        #expect(throws: RouteLabRefusal.uncommittedAttempt) {
            try RouteLabCommittedSnapshot.prove(resolved, state: root)
        }
    }
}
#endif
