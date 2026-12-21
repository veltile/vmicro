import Foundation
import Testing
@testable import VZMicroKit
import Virtualization

@Suite struct VZConfigTests {
    private func spec(extra: [String: Any] = [:], kernel: String = "/img/vmlinux", rootfs: String = "/img/rootfs.img", overlay: String = "/img/overlay.img") throws -> SpawnSpec {
        var object: [String: Any] = [
            "kernel": kernel, "rootfs": rootfs,
            "overlay": overlay, "cpu": 2, "memory_mb": 1024,
            "name": "strict-project",
        ]
        for (key, value) in extra { object[key] = value }
        return try JSONDecoder().decode(SpawnSpec.self, from: JSONSerialization.data(withJSONObject: object))
    }

    @Test func strictProjectConfigurationContainsOnlyControlAndBootDevices() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vzconfig-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let kernel = dir.appendingPathComponent("vmlinux").path
        let rootfs = dir.appendingPathComponent("rootfs.dmg").path
        let overlay = dir.appendingPathComponent("overlay.dmg").path
        try Data([0]).write(to: URL(fileURLWithPath: kernel))
        // VZDiskImageStorageDeviceAttachment accepts a raw disk image. Use a
        // deterministic in-memory-sized fixture instead of asking hdiutil to
        // create a host filesystem whose support varies across test hosts.
        let rawDisk = Data(repeating: 0, count: 8 * 1024 * 1024)
        for path in [rootfs, overlay] {
            try rawDisk.write(to: URL(fileURLWithPath: path))
        }
        let spawn = try spec(kernel: kernel, rootfs: rootfs, overlay: overlay)
        try spawn.validate()
        let preparedClaim = Data(#"""
        {"schema":2,"claim_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","created_unix":1,
         "binding":{"name":"strict-project","generation":"aabbccdd","disk_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
        """#.utf8)
        let reservation = try JSONDecoder().decode(SpawnReservation.self, from: preparedClaim)
        let resolved = ResolvedSpawn(
            spec: spawn,
            name: "strict-project",
            socketPath: "/tmp/strict-project.sock",
            vsockPort: SpawnSpec.defaultVsockPort,
            bootDisk: overlay,
            bootDiskReadOnly: false,
            instanceDir: "/tmp/strict-project",
            generation: "aabbccdd", reservation: reservation
        )
        let config = try VMConfiguration.make(resolved: resolved)
        #expect(config.networkDevices.isEmpty)
        #expect(config.directorySharingDevices.isEmpty)
        #expect(config.storageDevices.count == 1)
        #expect(config.serialPorts.count == 1) // diagnostics console
        #expect(config.socketDevices.count == 1) // sole control channel
    }

    @Test func strictProjectSpecRejectsNicAndPortForwardAdditions() throws {
        let nic = try spec(extra: ["network_enabled": true])
        #expect(throws: Error.self) { try nic.validate() }
        let forwards = try spec(extra: ["port_forwards": [8080]])
        #expect(throws: Error.self) { try forwards.validate() }
    }
}
