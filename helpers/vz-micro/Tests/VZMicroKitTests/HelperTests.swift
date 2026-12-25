import CryptoKit
import Foundation
import Testing

@testable import VZMicroKit

/// Serialized: several tests mutate the process-wide VMICRO_STATE_DIR.
@Suite(.serialized)
struct HelperTests {
    private func writeEvidence(_ bytes: Data, at url: URL) throws {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        try #require(fd >= 0)
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try handle.write(contentsOf: bytes)
        try handle.synchronize()
        try handle.close()
    }

    private func makeSpec(
        kernel: String = "/img/vmlinux",
        rootfs: String = "/img/rootfs.img",
        cpu: Int = 2,
        memoryMb: Int = 1024,
        name: String? = nil,
        overlay: String? = "/img/overlay.img",
        vsockSocket: String? = nil,
        vsockPort: UInt32? = nil,
        generation: String? = nil,
        ownerRunId: String? = nil,
        attemptID: String? = nil,
        intent: String? = nil,
        expectedDiskID: String? = nil,
        imageDigest: String? = nil,
        resumeFromAttemptID: String? = nil
    ) throws -> SpawnSpec {
        var object: [String: Any] = [
            "kernel": kernel,
            "rootfs": rootfs,
            "cpu": cpu,
            "memory_mb": memoryMb,
        ]
        if let name { object["name"] = name }
        if let overlay { object["overlay"] = overlay }
        if let vsockSocket { object["vsock_socket"] = vsockSocket }
        if let vsockPort { object["vsock_port_id"] = vsockPort }
        if let generation { object["generation"] = generation }
        if let ownerRunId { object["owner_run_id"] = ownerRunId }
        if let attemptID { object["attempt_id"] = attemptID }
        if let intent { object["intent"] = intent }
        if let expectedDiskID { object["expected_disk_id"] = expectedDiskID }
        if let imageDigest { object["image_digest"] = imageDigest }
        if let resumeFromAttemptID { object["resume_from_attempt_id"] = resumeFromAttemptID }
        let data = try JSONSerialization.data(withJSONObject: object)
        return try JSONDecoder().decode(SpawnSpec.self, from: data)
    }

    // MARK: spec validation

    @Test func validSpecPasses() throws {
        try makeSpec().validate()
        try makeSpec(overlay: nil).validate()
        try makeSpec(vsockPort: 4096).validate()
    }

    @Test func capabilitiesAdvertiseIdentityAndResumeContracts() throws {
        let value = try #require(JSONSerialization.jsonObject(with: Data(HelperCapabilities.json().utf8)) as? [String: Any])
        #expect(value["schema_version"] as? Int == 1)
        #expect(value["process_identity"] as? Bool == true)
        #expect(value["disk_id"] as? Bool == true)
        #expect(value["intent"] as? Bool == true)
    }

    @Test func rejectsBadResources() throws {
        #expect(throws: Error.self) { try makeSpec(cpu: 0).validate() }
        #expect(throws: Error.self) { try makeSpec(cpu: -1).validate() }
        #expect(throws: Error.self) { try makeSpec(memoryMb: 127).validate() }
        #expect(throws: Error.self) { try makeSpec(vsockPort: 0).validate() }
    }

    @Test func intentResumeRefusesWithoutPreviousDisk() throws {
        let spec = try makeSpec(overlay: nil, intent: "resume")
        #expect(throws: Error.self) { try spec.validate() }
        #expect(throws: Error.self) { try makeSpec(intent: "replace").validate() }
    }

    @Test func swiftStopIdentityStatesFailClosed() throws {
        let pid = UInt32(ProcessInfo.processInfo.processIdentifier)
        let data = try #require(StateStore.processStartToken(pid: pid))
        #expect(StateStore.processIdentity(pid: pid, expectedStart: data) == .alive)
        #expect(StateStore.processIdentity(pid: pid, expectedStart: data + 1) == .unknown)
        #expect(StateStore.processIdentity(pid: pid, expectedStart: nil) == .unknown)
        #expect(StateStore.processIdentity(pid: UInt32.max, expectedStart: 1) == .finished)
    }

    @Test func rejectsRelativePaths() throws {
        #expect(throws: Error.self) { try makeSpec(kernel: "vmlinux").validate() }
        #expect(throws: Error.self) { try makeSpec(rootfs: "rootfs.img").validate() }
        #expect(throws: Error.self) { try makeSpec(overlay: "overlay.img").validate() }
        #expect(throws: Error.self) { try makeSpec(vsockSocket: "relay.sock").validate() }
    }

    @Test func rejectsOverlayEqualToRootfs() throws {
        #expect(throws: Error.self) { try makeSpec(overlay: "/img/rootfs.img").validate() }
    }

    @Test func instanceNameRulesMatchVmicroRegistry() throws {        try SpawnSpec.validateInstanceName("demo-1_2.3")
        try SpawnSpec.validateInstanceName(String(repeating: "a", count: 128))
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("") }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName(".") }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("..") }
        #expect(throws: Error.self) {
            try SpawnSpec.validateInstanceName(String(repeating: "a", count: 129))
        }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("a/b") }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("a b") }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("Ümlaut") }
        #expect(throws: Error.self) { try SpawnSpec.validateInstanceName("ok:NAME_1.x-y") }
        for name in ["locks", "receipts", "images", "reservations", "terminals"] {
            #expect(throws: Error.self) { try SpawnSpec.validateInstanceName(name) }
        }
    }

    // MARK: resolver defaults

    @Test func bootArtifactsFailClosedOnMissingFiles() throws {
        let missing = try makeSpec(kernel: "/img/definitely-not-here-vmlinux")
        #expect(throws: Error.self) { try missing.checkBootArtifacts() }

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-artifacts-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let kernel = dir.appendingPathComponent("vmlinux").path
        let rootfs = dir.appendingPathComponent("rootfs.img").path
        try Data("kernel".utf8).write(to: URL(fileURLWithPath: kernel))
        try Data("rootfs".utf8).write(to: URL(fileURLWithPath: rootfs))

        try makeSpec(kernel: kernel, rootfs: rootfs).checkBootArtifacts()
        try makeSpec(kernel: kernel, rootfs: rootfs, overlay: nil).checkBootArtifacts()
        // initrd, when given, is also a required artifact.
        #expect(throws: Error.self) {
            let data = try JSONSerialization.data(withJSONObject: [
                "kernel": kernel, "rootfs": rootfs, "cpu": 2, "memory_mb": 1024,
                "initrd": dir.appendingPathComponent("missing-initrd").path,
            ])
            let spec = try JSONDecoder().decode(SpawnSpec.self, from: data)
            try spec.checkBootArtifacts()
        }
    }

    @Test func resolveAppliesDocumentedDefaults() throws {
        let resolved = try SpawnResolver.resolve(spec: makeSpec())
        #expect(resolved.vsockPort == SpawnSpec.defaultVsockPort)
        #expect(SpawnSpec.defaultVsockPort == 1024)
        #expect(resolved.bootDisk == "/img/overlay.img")
        #expect(!resolved.bootDiskReadOnly) // overlay boots read-write
        #expect(resolved.socketPath == resolved.instanceDir + "/relay.sock")
    }

    @Test func resolveWithoutOverlayBootsBaseReadOnly() throws {
        let resolved = try SpawnResolver.resolve(spec: makeSpec(overlay: nil))
        #expect(resolved.bootDisk == "/img/rootfs.img")
        #expect(resolved.bootDiskReadOnly)
    }

    @Test func resolveHonorsExplicitSocketPathAndPort() throws {
        let resolved = try SpawnResolver.resolve(
            spec: makeSpec(vsockSocket: "/run/demo.sock", vsockPort: 4096)
        )
        #expect(resolved.socketPath == "/run/demo.sock")
        #expect(resolved.vsockPort == 4096)
    }

    @Test func resolveRejectsExistingInstanceAndGeneratesFreeNames() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        try FileManager.default.createDirectory(
            at: dir.appendingPathComponent("taken"),
            withIntermediateDirectories: true
        )
        try Data("{}".utf8).write(
            to: dir.appendingPathComponent("taken").appendingPathComponent("instance.json")
        )
        #expect(throws: Error.self) { try SpawnResolver.resolve(spec: makeSpec(name: "taken")) }
        let generated = try SpawnResolver.resolve(spec: makeSpec())
        #expect(generated.name != "taken")
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: instance registry round-trip

    @Test func instanceRecordRoundTripMatchesVmicroSchema() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        let record = InstanceRecord(
            pid: 4242,
            socket_path: dir.appendingPathComponent("demo")
                .appendingPathComponent("relay.sock").path,
            image: "/img/overlay.img",
            created_unix: 1_700_000_000,
            proc_start: 123456789
        )
        try StateStore.writeInstance(record, dir: dir.appendingPathComponent("demo"))

        // The file must decode exactly as the Rust vmicro registry expects:
        // keys pid, socket_path, image, created_unix — nothing more.
        let raw = try Data(
            contentsOf: dir.appendingPathComponent("demo").appendingPathComponent("instance.json")
        )
        let object = try #require(
            try JSONSerialization.jsonObject(with: raw) as? [String: Any]
        )
        #expect(Set(object.keys) == ["pid", "socket_path", "image", "created_unix", "proc_start"])
        #expect(object["proc_start"] as? Int == 123456789)
        #expect(object["pid"] as? Int == 4242)
        #expect(object["created_unix"] as? Int == 1_700_000_000)

        let read = try StateStore.readInstance(name: "demo").record
        #expect(read == record)
        #expect(StateStore.processAlive(UInt32(ProcessInfo.processInfo.processIdentifier)))
        #expect(!StateStore.processAlive(UInt32.max))

        try StateStore.writeTerminalEvent(TerminalEvent(schema: 1, name: "demo", generation: record.generation, attempt_id: record.attempt_id, monotonic_ns: 1, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped), root: dir)

        _ = StateStore.cleanupInstance(
            dir: dir.appendingPathComponent("demo"),
            socketPath: record.socket_path,
            generation: record.generation,
            attemptID: record.attempt_id
        )
        #expect(!StateStore.instanceExists("demo"))
        try? FileManager.default.removeItem(at: dir)
    }

    @Test func publishedInstanceRecordCarriesProcessStartIdentity() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-publish-\(UUID().uuidString)")
        let name = "published"
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR"); try? FileManager.default.removeItem(at: root) }
        let dir = StateStore.instanceDir(root: root, name: name)
        let record = InstanceRecord(pid: 4242, socket_path: dir.appendingPathComponent("relay.sock").path,
            image: "/img/rootfs", created_unix: 1, generation: "aaaa1111bbbb", proc_start: 1_700_000_000_123_000)
        try StateStore.writeInstance(record, dir: dir)
        let read = try StateStore.readInstance(name: name).record
        #expect(read.proc_start != nil)
        #expect(read.proc_start! > 0)
    }

    @Test func diskOverlayRefusesFreshCloneWhenInstanceRecordExists() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-overlay-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR"); try? FileManager.default.removeItem(at: root) }
        let name = "existing"
        try StateStore.writeInstance(InstanceRecord(pid: 123, socket_path: "/tmp/socket", image: "/tmp/old-overlay",
            created_unix: 1, generation: "aaaa1111bbbb", proc_start: 99), dir: StateStore.instanceDir(root: root, name: name))
        let overlay = root.appendingPathComponent("missing-overlay").path
        #expect(throws: Error.self) {
            try DiskOverlay.prepare(base: "/no/such/base", overlay: overlay, instanceExists: StateStore.instanceExists(name))
        }
        #expect(!FileManager.default.fileExists(atPath: overlay))
    }

    @Test func diskOverlayResumeRefusalAndCreateMetadata() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-disk-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR"); try? FileManager.default.removeItem(at: root) }
        let base = root.appendingPathComponent("base.img")
        let instance = root.appendingPathComponent("demo")
        let overlay = instance.appendingPathComponent("overlay.img")
        try Data("base-disk".utf8).write(to: base)
        #expect(throws: Error.self) {
            try DiskOverlay.prepare(base: base.path, overlay: overlay.path, intent: "resume", instanceDir: instance.path)
        }
        let plannedDiskID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let create = try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb",
                                            attemptID: "cccccccccccccccccccccccccccccccc", diskID: plannedDiskID)
        try FileManager.default.createDirectory(at: instance, withIntermediateDirectories: true)
        let attached = try DiskOverlay.prepare(
            base: base.path, overlay: overlay.path, intent: "create", instanceDir: instance.path,
            imageDigest: "sha256:test", creationDiskID: create.diskID
        )
        #expect(attached == plannedDiskID)
        let raw = try Data(contentsOf: instance.appendingPathComponent("disk.json"))
        let disk = try JSONDecoder().decode(DiskRecord.self, from: raw)
        #expect(disk.disk_id == plannedDiskID)
        #expect(StateStore.releaseReservation(create))
        #expect(disk.image_digest == "sha256:test")
        #expect(FileManager.default.fileExists(atPath: root.appendingPathComponent("locks/demo.lifecycle").path))
        let receipts = root.appendingPathComponent("receipts")
        try #require(mkdir(receipts.path, 0o700) == 0)
        let legacy = receipts.appendingPathComponent("demo.json")
        try writeEvidence(try JSONSerialization.data(withJSONObject: [
            "schema": 1, "name": "demo", "generation": "aaaa1111bbbb",
            "attempt_id": "cccccccccccccccccccccccccccccccc", "disk_id": disk.disk_id,
            "stopped_unix": 1, "flush": "confirmed"
        ]), at: legacy)
        let resume = try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb",
                                            attemptID: "dddddddddddddddddddddddddddddddd", diskID: disk.disk_id, resuming: true)
        let resumed = try DiskOverlay.prepare(
            base: base.path, overlay: overlay.path, intent: "resume", instanceDir: instance.path,
            imageDigest: "sha256:test", expectedDiskID: resume.diskID
        )
        #expect(resumed == attached)
        #expect(StateStore.releaseReservation(resume))
        #expect(throws: Error.self) {
            try DiskOverlay.prepare(base: base.path, overlay: overlay.path, intent: "resume", instanceDir: instance.path, imageDigest: "sha256:test")
        }
        #expect(throws: Error.self) {
            try DiskOverlay.prepare(base: base.path, overlay: overlay.path, intent: "resume", instanceDir: instance.path, expectedDiskID: String(repeating: "0", count: 32))
        }
    }

    // MARK: name reservation and generations

    @Test func pendingPurgeNameIsRefusedBeforeAReservationIsPublished() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzp-fence-\(UUID().uuidString)")
        try #require(mkdir(root.path, 0o700) == 0)
        let previous = ProcessInfo.processInfo.environment["VMICRO_STATE_DIR"]
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer {
            if let previous { setenv("VMICRO_STATE_DIR", previous, 1) }
            else { unsetenv("VMICRO_STATE_DIR") }
            try? FileManager.default.removeItem(at: root)
        }
        let locks = root.appendingPathComponent("locks")
        try #require(mkdir(locks.path, 0o700) == 0)
        let file = locks.appendingPathComponent("file.purge-pending")
        let directory = locks.appendingPathComponent("directory.purge-pending")
        let link = locks.appendingPathComponent("dangling.purge-pending")
        let opaque = Data("retained prepared fence; not interpreted by reserve".utf8)
        try opaque.write(to: file)
        try #require(mkdir(directory.path, 0o700) == 0)
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "never-created")

        for name in ["file", "directory", "dangling"] {
            #expect(throws: Error.self) { try StateStore.reserve(name: name, generation: "aaaa1111bbbb") }
            #expect(!FileManager.default.fileExists(atPath: StateStore.reservationURL(root: root, name: name).path))
        }
        #expect(try Data(contentsOf: file) == opaque)
        #expect(FileManager.default.fileExists(atPath: directory.path))
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link.path) == "never-created")
        let unrelated = try StateStore.reserve(name: "unrelated", generation: "aaaa1111bbbb")
        #expect(StateStore.releaseReservation(unrelated))
    }

    @Test func reserveRejectsAnAliasedLockDirectoryBeforeItCreatesALock() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzp-alias-\(UUID().uuidString)")
        try #require(mkdir(root.path, 0o700) == 0)
        let previous = ProcessInfo.processInfo.environment["VMICRO_STATE_DIR"]
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer {
            if let previous { setenv("VMICRO_STATE_DIR", previous, 1) }
            else { unsetenv("VMICRO_STATE_DIR") }
            try? FileManager.default.removeItem(at: root)
        }
        let target = root.appendingPathComponent("alias-target")
        try #require(mkdir(target.path, 0o700) == 0)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("locks"), withDestinationURL: target)
        #expect(throws: Error.self) { try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb") }
        #expect(try FileManager.default.contentsOfDirectory(atPath: target.path).isEmpty)
        #expect(!FileManager.default.fileExists(atPath: StateStore.reservationURL(root: root, name: "demo").path))
    }

    /// Synthetic linked prior-stop data for reservation admission tests.
    /// Does not assert that a guest was actually quiesced or powered off.
    private func linkedResumeFixture(root: URL, slot: URL, name: String, owner: String,
                                     generation: String, diskID: String, attempt: String,
                                     scenario: String) throws -> [String: Any] {
        let control = slot.appendingPathComponent("ctl")
        try #require(mkdir(control.path, 0o700) == 0)
        func identity(_ path: URL) throws -> [String: UInt64] {
            var info = stat()
            try #require(lstat(path.path, &info) == 0)
            return ["device":UInt64(bitPattern:Int64(info.st_dev)), "inode":UInt64(info.st_ino)]
        }
        var instanceID = try identity(slot)
        let ctlID = try identity(control)
        try #require(rmdir(control.path) == 0)
        if scenario == "owned-wrong-scope" {
            instanceID["inode"] = try #require(instanceID["inode"]) &+ 1
        }
        let custody: [String: Any] = ["instance":instanceID, "control":ctlID]
        let terminals = root.appendingPathComponent("terminals")
        let witnessRoot = root.appendingPathComponent("vz-stop")
        let terminalScope = terminals.appendingPathComponent(name)
        let witnessScope = witnessRoot.appendingPathComponent(name)
        for dir in [terminals, terminalScope, witnessRoot, witnessScope] {
            try #require(mkdir(dir.path, 0o700) == 0)
        }
        let claim = String(repeating: "c", count: 32)
        let request = String(repeating: "d", count: 32)
        let terminal = try JSONSerialization.data(withJSONObject: [
            "schema":1, "name":name, "generation":generation, "attempt_id":attempt,
            "monotonic_ns":1, "stop_reason":"requested", "provider_state":"stopped",
            "spawn_claim_id":claim, "stop_control_claim_id":claim, "flush_outcome":"unknown"
        ])
        try writeEvidence(terminal, at: terminalScope.appendingPathComponent(attempt + ".json"))
        func witness(_ phase: String) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "schema":1, "phase":phase, "name":name, "generation":generation,
                "owner_run_id":phase == "intent" && scenario == "owned-mismatched-intent" ? "other" : owner,
                "attempt_id":attempt, "disk_id":diskID, "spawn_claim_id":claim,
                "helper_pid":999, "helper_proc_start":10,
                "guest_shutdown_request_id":request, "control_scope":custody
            ])
        }
        let intent = try witness("intent")
        let flush = try witness("confirmed")
        try writeEvidence(intent, at: witnessScope.appendingPathComponent(attempt + ".intent.json"))
        try writeEvidence(flush, at: witnessScope.appendingPathComponent(attempt + ".flush.json"))
        func digest(_ data: Data) -> String {
            SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
        return ["schema":1, "spawn_claim_id":claim, "helper_pid":999, "helper_proc_start":10,
            "terminal_sha256":scenario == "owned-digest" ? String(repeating:"0", count:64) : digest(terminal),
            "stop_intent_sha256":digest(intent), "flush_witness_sha256":digest(flush)]
    }

    @Test func implicitStandaloneResumeCarriesPriorGenerationAndNewAttempt() throws {
        let firstAttempt = String(repeating: "a", count: 32)
        let nextAttempt = String(repeating: "b", count: 32)
        for scenario in ["exact", "owned-exact", "owned-foreign", "owned-wrong-generation",
                         "owned-unlinked", "owned-skipped", "owned-missing-pin", "owned-stale-pin",
                         "owned-digest", "owned-wrong-scope", "owned-mismatched-intent", "owned-ctl",
                         "foreign-owner", "wrong-disk", "same-attempt", "no-pointer", "bad-flush",
                         "aliased-pointer", "aliased-overlay", "no-attempt"] {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzp-generation-\(UUID().uuidString)")
            try #require(mkdir(root.path, 0o700) == 0)
            let oldRoot = ProcessInfo.processInfo.environment["VMICRO_STATE_DIR"]
            setenv("VMICRO_STATE_DIR", root.path, 1)
            defer {
                if let oldRoot { setenv("VMICRO_STATE_DIR", oldRoot, 1) }
                else { unsetenv("VMICRO_STATE_DIR") }
                try? FileManager.default.removeItem(at: root)
            }
            let slot = root.appendingPathComponent("demo")
            try #require(mkdir(slot.path, 0o700) == 0)
            let overlay = slot.appendingPathComponent("overlay.img")
            try Data("owned inactive overlay".utf8).write(to: overlay)
            let owner = scenario.hasPrefix("owned-") ? "project" : nil
            let create = try SpawnResolver.resolve(spec: makeSpec(name: "demo", overlay: overlay.path,
                ownerRunId: owner, attemptID: firstAttempt))
            let diskID = try #require(create.reservation.diskID)
            #expect(StateStore.releaseReservation(create.reservation))
            try StateStore.writeDiskRecord(DiskRecord(disk_id: diskID, image_digest: "sha256:fixture"),
                url: slot.appendingPathComponent("disk.json"))
            let receipts = root.appendingPathComponent("receipts")
            let scope = receipts.appendingPathComponent("demo")
            try #require(mkdir(receipts.path, 0o700) == 0)
            try #require(mkdir(scope.path, 0o700) == 0)

            var evidence: [String: Any] = ["name":"demo", "schema":1, "stopped_unix":1,
                "flush": (scenario == "bad-flush" ? "failed" : "skipped"),
                "attempt_id":firstAttempt, "generation":create.generation,
                "disk_id": (scenario == "wrong-disk" ? String(repeating: "0", count: 32) : diskID)]
            if let owner {
                evidence["owner_run_id"] = owner
                if scenario != "owned-unlinked" {
                    evidence["vz_retirement_proof"] = try linkedResumeFixture(root: root, slot: slot,
                        name: "demo", owner: owner, generation: create.generation, diskID: diskID,
                        attempt: firstAttempt, scenario: scenario)
                    evidence["flush"] = scenario == "owned-skipped" ? "skipped" : "confirmed"
                }
                if scenario == "owned-ctl" {
                    try #require(mkdir(slot.appendingPathComponent("ctl").path, 0o700) == 0)
                }
            }
            if scenario == "foreign-owner" || scenario == "owned-foreign" { evidence["owner_run_id"] = "other" }
            let receipt = scope.appendingPathComponent(firstAttempt + ".json")
            let receiptBytes = try JSONSerialization.data(withJSONObject: evidence)
            try writeEvidence(receiptBytes, at: receipt)
            let pointer = scope.appendingPathComponent("resume.json")
            if scenario == "aliased-pointer" {
                let staged = scope.appendingPathComponent("some-pointer.json")
                try writeEvidence(Data("{\"attempt_id\":\"\(firstAttempt)\"}".utf8), at: staged)
                try FileManager.default.createSymbolicLink(at: pointer, withDestinationURL: staged)
            } else if scenario != "no-pointer" {
                try writeEvidence(Data("{\"attempt_id\":\"\(firstAttempt)\"}".utf8), at: pointer)
            }
            if scenario == "aliased-overlay" {
                let retained = slot.appendingPathComponent("retained-overlay.img")
                try FileManager.default.moveItem(at: overlay, to: retained)
                try FileManager.default.createSymbolicLink(at: overlay, withDestinationURL: retained)
            }
            let spec = try makeSpec(name: "demo", overlay: overlay.path,
                generation: scenario == "owned-wrong-generation" ? "1234" : (owner == nil ? nil : create.generation),
                ownerRunId: owner,
                attemptID: scenario == "no-attempt" ? nil : (scenario == "same-attempt" ? firstAttempt : nextAttempt),
                intent: "resume", expectedDiskID: diskID,
                resumeFromAttemptID: owner == nil || scenario == "owned-missing-pin" ? nil :
                    (scenario == "owned-stale-pin" ? String(repeating:"f", count:32) : firstAttempt))
            if scenario == "exact" || scenario == "owned-exact" {
                let resumed = try SpawnResolver.resolve(spec: spec)
                #expect(resumed.generation == create.generation)
                #expect(resumed.spec.attempt_id == nextAttempt)
                #expect(resumed.reservation.claim_id != create.reservation.claim_id)
                #expect(resumed.reservation.diskID == diskID)
                #expect(StateStore.releaseReservation(resumed.reservation))
            } else {
                #expect(throws: Error.self) { try SpawnResolver.resolve(spec: spec) }
            }
            #expect(!FileManager.default.fileExists(atPath: StateStore.reservationURL(root: root, name: "demo").path))
            #expect(try Data(contentsOf: receipt) == receiptBytes)
            #expect(try Data(contentsOf: overlay) == Data("owned inactive overlay".utf8))
        }
    }

    @Test func directHelperResumeRequiresTheExistingLifecycleLock() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzp-resume-\(UUID().uuidString)")
        try #require(mkdir(root.path, 0o700) == 0)
        let previous = ProcessInfo.processInfo.environment["VMICRO_STATE_DIR"]
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer {
            if let previous { setenv("VMICRO_STATE_DIR", previous, 1) }
            else { unsetenv("VMICRO_STATE_DIR") }
            try? FileManager.default.removeItem(at: root)
        }
        let spec = try makeSpec(name: "demo", overlay: root.appendingPathComponent("demo/overlay.img").path,
                                generation: "aaaa1111bbbb", attemptID: String(repeating: "b", count: 32), intent: "resume",
                                expectedDiskID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        let locks = root.appendingPathComponent("locks")
        #expect(throws: Error.self) { try SpawnResolver.resolve(spec: spec) }
        #expect(!FileManager.default.fileExists(atPath: locks.path))
        try #require(mkdir(locks.path, 0o700) == 0)
        #expect(throws: Error.self) { try SpawnResolver.resolve(spec: spec) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: locks.path).isEmpty)
        #expect(!FileManager.default.fileExists(atPath: StateStore.reservationURL(root: root, name: "demo").path))
        let fresh = try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb")
        try #require(StateStore.releaseReservation(fresh))
        // A lifecycle lock without terminal evidence is not a resume grant.
        #expect(throws: Error.self) { try SpawnResolver.resolve(spec: spec) }
        #expect(!FileManager.default.fileExists(atPath: StateStore.reservationURL(root: root, name: "demo").path))
    }

    @Test func reservedNamesRejectAsciiCaseAliasesWithoutRewritingOrdinaryNames() throws {
        for name in ["LOCKS", "Receipts", "Images", "Reservations", "Terminals"] {
            #expect(throws: Error.self) { try SpawnSpec.validateInstanceName(name) }
        }
        try SpawnSpec.validateInstanceName("Ordinary-VM")
    }

    @Test func reservationIsExclusiveAndRetriesHaveDistinctClaimIDs() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR"); try? FileManager.default.removeItem(at: dir) }

        func reserve() throws -> SpawnReservation {
            try StateStore.reserve(
                name: "demo", generation: "aaaa1111bbbb", ownerRunID: "project",
                attemptID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", diskID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
        }
        let first = try reserve()
        let url = StateStore.reservationURL(root: dir, name: first.name)
        let saved = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let binding = try #require(saved["binding"] as? [String: Any])
        #expect(saved["generation"] == nil) // flat legacy generation is never authorization
        #expect(saved["schema"] as? Int == 2)
        #expect(binding["owner_run_id"] as? String == "project")
        #expect(binding["generation"] as? String == "aaaa1111bbbb")
        #expect(binding["attempt_id"] as? String == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        #expect(binding["disk_id"] as? String == first.diskID)
        #expect(throws: Error.self) { try reserve() }

        #expect(StateStore.releaseReservation(first))
        let second = try reserve()
        #expect(first.claim_id != second.claim_id)
        #expect(!StateStore.releaseReservation(first))
        #expect(StateStore.reservationGeneration(name: "demo") == "aaaa1111bbbb")
        #expect(StateStore.releaseReservation(second))
        #expect(StateStore.reservationGeneration(name: "demo") == nil)
    }

    @Test func anUnversionedReservationIsRetainedForReconciliation() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR"); try? FileManager.default.removeItem(at: dir) }
        let first = try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb")
        #expect(StateStore.releaseReservation(first))
        let file = StateStore.reservationURL(root: dir, name: first.name)
        let legacy = Data(#"{"name":"demo","generation":"aaaa1111bbbb","created_unix":1}"#.utf8)
        try legacy.write(to: file)
        #expect(!StateStore.releaseReservation(first))
        #expect(throws: Error.self) { try StateStore.reserve(name: "demo", generation: "aaaa1111bbbb") }
        #expect(try Data(contentsOf: file) == legacy)
    }

    @Test func resolveReservesTheNameAndReportsTheGeneration() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        let resolved = try SpawnResolver.resolve(spec: makeSpec(name: "reserved-demo"))
        #expect(!resolved.generation.isEmpty)
        #expect(StateStore.reservationGeneration(name: "reserved-demo") == resolved.generation)
        // A concurrent resolver of the same name loses on the reservation.
        #expect(throws: Error.self) {
            try SpawnResolver.resolve(spec: makeSpec(name: "reserved-demo"))
        }
        StateStore.releaseReservation(resolved.reservation)
        try? FileManager.default.removeItem(at: dir)
    }

    @Test func resolveUsesExplicitGenerationAndRejectsInvalidBeforeReservation() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }
        let resolved = try SpawnResolver.resolve(spec: makeSpec(name: "explicit-gen", generation: "a1B2"))
        #expect(resolved.generation == "a1B2")
        let instanceDir = URL(fileURLWithPath: resolved.instanceDir)
        try StateStore.writeInstance(InstanceRecord(pid: 1, socket_path: resolved.socketPath, image: "img", created_unix: 1, generation: resolved.generation), dir: instanceDir)
        #expect(try StateStore.readInstance(name: "explicit-gen").record.generation == "a1B2")
        StateStore.releaseReservation(resolved.reservation)
        #expect(throws: Error.self) { try SpawnResolver.resolve(spec: makeSpec(name: "bad-gen", generation: "not/hex")) }
        #expect(StateStore.reservationGeneration(name: "bad-gen") == nil)
        try? FileManager.default.removeItem(at: dir)
    }

    @Test func ownerRunIdRoundTripsIntoInstanceJson() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }
        let resolved = try SpawnResolver.resolve(spec: makeSpec(name: "owner-demo", ownerRunId: "run_123"))
        let record = InstanceRecord(
            pid: 7, socket_path: resolved.socketPath, image: "img", created_unix: 1,
            generation: resolved.generation, owner_run_id: resolved.spec.owner_run_id,
            proc_start: 1, disk_id: resolved.reservation.diskID,
            spawn_claim_id: resolved.reservation.claim_id
        )
        try StateStore.writeInstance(record, dir: URL(fileURLWithPath: resolved.instanceDir),
                                     reservation: resolved.reservation)
        #expect(try StateStore.readInstance(name: "owner-demo").record == record)
        #expect(StateStore.releaseReservation(resolved.reservation))
        try? FileManager.default.removeItem(at: dir)
    }

    /// A late teardown of an older generation must never delete a newer
    /// generation's record; the owner's teardown removes exactly its own.
    @Test func cleanupMatchingGenerationRemovesSocketAndRecord() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        let instanceDir = StateStore.instanceDir(root: StateStore.stateRoot(), name: "gen-demo")
        let socket = dir.appendingPathComponent("stray.sock")
        try StateStore.writeInstance(
            InstanceRecord(
                pid: 1, socket_path: socket.path, image: "img", created_unix: 1,
                generation: "aaaa1111bbbb", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            dir: instanceDir
        )
        try Data().write(to: socket)
        try StateStore.writeTerminalEvent(TerminalEvent(schema: 1, name: "gen-demo", generation: "aaaa1111bbbb", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 1, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped), root: dir)
        let result = StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: "aaaa1111bbbb", attemptID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        #expect(result == .confirmed)
        #expect(!FileManager.default.fileExists(atPath: socket.path))
        #expect(!StateStore.instanceExists("gen-demo"))
        try? FileManager.default.removeItem(at: dir)
    }

    @Test func cleanupForeignGenerationLeavesSocketAndRecord() throws {
        try assertCleanupPreservesFiles(recordBytes: try JSONEncoder().encode(InstanceRecord(pid: 1, socket_path: "", image: "img", created_unix: 1, generation: "aaaa")), generation: "bbbb", expected: .generationMismatch)
    }

    @Test func cleanupLegacyRecordDoesNotMatchBoundGeneration() throws {
        try assertCleanupPreservesFiles(recordBytes: try JSONEncoder().encode(InstanceRecord(pid: 1, socket_path: "", image: "img", created_unix: 1)), generation: "aaaa", expected: .generationMismatch)
    }

    @Test func cleanupCorruptRecordLeavesSocketAndRecord() throws {
        try assertCleanupPreservesFiles(recordBytes: Data("invalid json".utf8), generation: "aaaa", expected: .recordUnreadable)
    }

    @Test func cleanupAbsentRecordLeavesStraySocket() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        let socket = dir.appendingPathComponent("stray.sock")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data().write(to: socket)
        #expect(StateStore.cleanupInstance(dir: dir, socketPath: socket.path, generation: "aaaa") == .recordAbsent)
        #expect(FileManager.default.fileExists(atPath: socket.path))
        try? FileManager.default.removeItem(at: dir)
    }

    private func assertCleanupPreservesFiles(recordBytes: Data, generation: String, expected: StateStore.CleanupOutcome) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let record = dir.appendingPathComponent("instance.json")
        let socket = dir.appendingPathComponent("relay.sock")
        try recordBytes.write(to: record)
        try Data().write(to: socket)
        #expect(StateStore.cleanupInstance(dir: dir, socketPath: socket.path, generation: generation) == expected)
        #expect(FileManager.default.fileExists(atPath: record.path))
        #expect(FileManager.default.fileExists(atPath: socket.path))
        try? FileManager.default.removeItem(at: dir)
    }

    @Test func terminalProofMustPrecedeCleanupAndSurvivesHelperExit() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-proof-\(UUID().uuidString)")
        let name = "proof-demo"
        let instanceDir = StateStore.instanceDir(root: root, name: name)
        let socket = root.appendingPathComponent("relay.sock")
        try StateStore.writeInstance(InstanceRecord(pid: 1, socket_path: socket.path, image: "img", created_unix: 1, generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), dir: instanceDir)
        try Data().write(to: socket)
        #expect(StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: "g1", attemptID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == .cleanupFailed)
        let proof = TerminalEvent(schema: 1, name: name, generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 42, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped)
        try StateStore.writeTerminalEvent(proof, root: root)
        #expect(StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: "g1", attemptID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == .confirmed)
        let retained = try JSONDecoder().decode(TerminalEvent.self, from: Data(contentsOf: StateStore.terminalURL(root: root, name: name, attemptID: proof.attempt_id)))
        #expect(retained == proof)
        try? FileManager.default.removeItem(at: root)
    }

    @Test func terminalProofCannotBeDowngradedAndTwoAttemptsKeepSeparateProofs() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-proof-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let strong = TerminalEvent(schema: 1, name: "proof-demo", generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 42, stop_reason: .requested, flush_outcome: .confirmed, provider_state: .stopped)
        try StateStore.writeTerminalEvent(strong, root: root)
        try StateStore.writeTerminalEvent(TerminalEvent(schema: 1, name: "proof-demo", generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 43, stop_reason: .unknown, flush_outcome: .unknown), root: root)
        let oldPath = try StateStore.terminalURL(root: root, name: strong.name, attemptID: strong.attempt_id)
        let resumed = TerminalEvent(schema: 1, name: strong.name, generation: strong.generation, attempt_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", monotonic_ns: 44, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped)
        let instanceDir = StateStore.instanceDir(root: root, name: strong.name)
        let socket = root.appendingPathComponent("second.sock")
        try StateStore.writeInstance(InstanceRecord(pid: 1, socket_path: socket.path, image: "img", created_unix: 2, generation: resumed.generation, attempt_id: resumed.attempt_id), dir: instanceDir)
        try Data().write(to: socket)
        #expect(StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: resumed.generation, attemptID: resumed.attempt_id) == .cleanupFailed)
        try StateStore.writeTerminalEvent(resumed, root: root)
        #expect(StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: resumed.generation, attemptID: resumed.attempt_id) == .confirmed)
        let newPath = try StateStore.terminalURL(root: root, name: resumed.name, attemptID: resumed.attempt_id)
        #expect(newPath != oldPath)
        #expect(try JSONDecoder().decode(TerminalEvent.self, from: Data(contentsOf: oldPath)) == strong)
        #expect(try JSONDecoder().decode(TerminalEvent.self, from: Data(contentsOf: newPath)) == resumed)
    }

    @Test func terminalDirectorySyncFailureKeepsProofAndRetrySyncsAncestors() throws {
        struct StorageSyncFailure: Error {}
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-sync-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let event = TerminalEvent(schema: 1, name: "proof-demo", generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 42, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped)
        let url = try StateStore.terminalURL(root: root, name: event.name, attemptID: event.attempt_id)
        var visited: [String] = []
        #expect(throws: StorageSyncFailure.self) {
            try StateStore.writeTerminalEvent(event, root: root) { _, directory in
                visited.append(directory.lastPathComponent)
                if directory.lastPathComponent == "terminals" { throw StorageSyncFailure() }
            }
        }
        #expect(visited == [event.name, "terminals"])
        let firstBytes = try Data(contentsOf: url)

        let retry = TerminalEvent(schema: 1, name: event.name, generation: event.generation, attempt_id: event.attempt_id, monotonic_ns: 43, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped)
        visited.removeAll()
        try StateStore.writeTerminalEvent(retry, root: root) { _, directory in
            visited.append(directory.lastPathComponent)
        }
        #expect(visited == [event.name, "terminals", root.lastPathComponent])
        #expect(try Data(contentsOf: url) == firstBytes)
    }

    @Test func malformedExactTerminalFileIsPreserved() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-proof-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let event = TerminalEvent(schema: 1, name: "malformed-proof", generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", monotonic_ns: 42, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped)
        let path = try StateStore.terminalURL(root: root, name: event.name, attemptID: event.attempt_id)
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        let contents = Data(#"{"fixture":"ordinary file with the wrong schema"}"#.utf8)
        try contents.write(to: path)
        #expect(throws: (any Error).self) {
            try StateStore.writeTerminalEvent(event, root: root)
        }
        #expect(try Data(contentsOf: path) == contents)
    }

    @Test func cleanupRejectsForeignAttemptEvenWithTerminalProof() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-proof-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let instanceDir = StateStore.instanceDir(root: root, name: "proof-demo")
        let socket = root.appendingPathComponent("relay.sock")
        try StateStore.writeInstance(InstanceRecord(pid: 1, socket_path: socket.path, image: "img", created_unix: 1, generation: "g1", attempt_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), dir: instanceDir)
        try Data().write(to: socket)
        try StateStore.writeTerminalEvent(TerminalEvent(schema: 1, name: "proof-demo", generation: "g1", attempt_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", monotonic_ns: 42, stop_reason: .requested, flush_outcome: .unknown, provider_state: .stopped), root: root)
        #expect(StateStore.cleanupInstance(dir: instanceDir, socketPath: socket.path, generation: "g1", attemptID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == .generationMismatch)
        #expect(FileManager.default.fileExists(atPath: socket.path))
        #expect(FileManager.default.fileExists(atPath: instanceDir.appendingPathComponent("instance.json").path))
    }

    /// A crashed previous run's record is never destroyed to make room: the
    /// refusal is the failure mode, the file stays for reconciliation.
    @Test func writeInstanceRefusesToOverwrite() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        let instanceDir = dir.appendingPathComponent("overwrite-demo")
        let record = InstanceRecord(pid: 1, socket_path: "", image: "img", created_unix: 1)
        try StateStore.writeInstance(record, dir: instanceDir)
        #expect(throws: Error.self) {
            try StateStore.writeInstance(record, dir: instanceDir)
        }
        let read = try StateStore.readInstance(name: "overwrite-demo").record
        #expect(read == record)
        try? FileManager.default.removeItem(at: dir)
    }

    /// Generation round-trips through the registry JSON and stays absent
    /// when unset, keeping the file byte-compatible with the Rust vmicro.
    @Test func generationRoundTripsAndStaysOptional() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-tests-\(UUID().uuidString)")
        setenv("VMICRO_STATE_DIR", dir.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }

        let instanceDir = dir.appendingPathComponent("gen-roundtrip")
        try StateStore.writeInstance(
            InstanceRecord(
                pid: 2, socket_path: "", image: "img", created_unix: 1,
                generation: "aaaa1111bbbb"
            ),
            dir: instanceDir
        )
        let raw = try Data(
            contentsOf: instanceDir.appendingPathComponent("instance.json")
        )
        let object = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
        #expect(object["generation"] as? String == "aaaa1111bbbb")
        #expect(try StateStore.readInstance(name: "gen-roundtrip").record.generation == "aaaa1111bbbb")

        // A legacy record without the key decodes with a nil generation.
        let legacyDir = dir.appendingPathComponent("legacy")
        try FileManager.default.createDirectory(at: legacyDir, withIntermediateDirectories: true)
        try Data(#"{"pid":3,"socket_path":"","image":"img","created_unix":1}"#.utf8)
            .write(to: legacyDir.appendingPathComponent("instance.json"))
        let legacy = try StateStore.readInstance(name: "legacy").record
        #expect(legacy.generation == nil)
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: AF_UNIX listener

    @Test func unixEndpointDecisionTableFailsClosed() {
        #expect(UnixSocket.decision(for: .missing) == .bindFresh)
        #expect(UnixSocket.decision(for: .confirmedOwnedStale) == .adoptStale)
        for state in [UnixSocket.EndpointState.ownActive, .unknown, .nonSocket, .identityChanged] {
            if case .refuse = UnixSocket.decision(for: state) {} else { Issue.record("foreign endpoint must be refused") }
        }
    }

    @Test func unixListenerPreservesNonSocketEndpoint() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("vzmicro-foreign-\(UUID().uuidString)")
        try Data("foreign".utf8).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(throws: Error.self) { try UnixSocket.listen(at: url.path) }
        #expect(try Data(contentsOf: url) == Data("foreign".utf8))
    }

    @Test func unixListenerAdoptsOnlyRecordLinkedDeadSocket() throws {
        let root = URL(fileURLWithPath: "/tmp/vzo-\(UUID().uuidString.prefix(8))", isDirectory: true)
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }
        let instance = root.appendingPathComponent("demo", isDirectory: true)
        try FileManager.default.createDirectory(at: instance, withIntermediateDirectories: true)
        let path = instance.appendingPathComponent("relay.sock").path
        let stale = try UnixSocket.listen(at: path)
        close(stale) // leaves the filesystem socket node, as a crashed owner would
        try StateStore.writeInstance(
            InstanceRecord(pid: UInt32.max, socket_path: path, image: "image", created_unix: 1),
            dir: instance
        )
        let adopted = try UnixSocket.listen(at: path)
        defer { close(adopted); unlink(path); try? FileManager.default.removeItem(at: root) }
        #expect(FileManager.default.fileExists(atPath: path))
        #expect(StateStore.provesStaleSocketOwnership(path))
    }

    @Test func unixListenerPreservesUnprovenStaleSocket() throws {
        let path = "/tmp/vzu-\(UUID().uuidString.prefix(8)).sock"
        let stale = try UnixSocket.listen(at: path)
        close(stale)
        defer { unlink(path) }
        #expect(throws: Error.self) { try UnixSocket.listen(at: path) }
        #expect(FileManager.default.fileExists(atPath: path))
    }

    @Test func unixListenerRefusesIdentityChangedLiveEndpoint() throws {
        let root = URL(fileURLWithPath: "/tmp/vzi-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let instance = root.appendingPathComponent("demo", isDirectory: true)
        try FileManager.default.createDirectory(at: instance, withIntermediateDirectories: true)
        let path = instance.appendingPathComponent("relay.sock").path
        let active = try UnixSocket.listen(at: path)
        defer { close(active); unlink(path); try? FileManager.default.removeItem(at: root) }
        try StateStore.writeInstance(
            InstanceRecord(pid: UInt32(ProcessInfo.processInfo.processIdentifier), socket_path: path + ".changed", image: "image", created_unix: 1),
            dir: instance
        )
        #expect(throws: Error.self) { try UnixSocket.listen(at: path) }
        #expect(FileManager.default.fileExists(atPath: path))
        #expect(StateStore.socketOwnership(path) == .identityChanged)
    }

    @Test func unixListenerIdentifiesRecordLinkedLiveOwner() throws {
        let root = URL(fileURLWithPath: "/tmp/vxa-\(UUID().uuidString.prefix(8))", isDirectory: true)
        setenv("VMICRO_STATE_DIR", root.path, 1)
        defer { unsetenv("VMICRO_STATE_DIR") }
        let instance = root.appendingPathComponent("demo", isDirectory: true)
        try FileManager.default.createDirectory(at: instance, withIntermediateDirectories: true)
        let path = instance.appendingPathComponent("relay.sock").path
        let active = try UnixSocket.listen(at: path)
        defer { close(active); unlink(path); try? FileManager.default.removeItem(at: root) }
        let pid = UInt32(ProcessInfo.processInfo.processIdentifier)
        try StateStore.writeInstance(
            InstanceRecord(pid: pid, socket_path: path, image: "image", created_unix: 1,
                proc_start: StateStore.processStartToken(pid: pid)),
            dir: instance
        )
        #expect(StateStore.socketOwnership(path) == .active)
        #expect(throws: Error.self) { try UnixSocket.listen(at: path) }
        #expect(FileManager.default.fileExists(atPath: path))
    }

    @Test func unixListenerBindsAndRefusesLivePeer() throws {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("vzmicro-\(UUID().uuidString).sock").path

        let first = try UnixSocket.listen(at: path)
        defer {
            close(first)
            unlink(path)
        }
        // A second listener on the same live endpoint must fail closed.
        #expect(throws: Error.self) { try UnixSocket.listen(at: path) }
    }

    @Test func unixListenerRejectsOverlongPath() throws {
        let long = "/" + String(repeating: "a", count: 200)
        #expect(throws: Error.self) { try UnixSocket.listen(at: long) }
    }

    // MARK: version

    @Test func versionLineShape() {
        let line = Version.line(executablePath: "/nonexistent/vz-micro")
        let fields = line.split(separator: " ")
        #expect(fields.count == 3)
        #expect(fields[0] == "vz-micro")
        #expect(fields[1] == vzMicroSemVer)
        #expect(fields[2].hasPrefix("sha256-"))
        let hex = String(fields[2].dropFirst("sha256-".count))
        #expect(hex.count == 64)
        #expect(hex.allSatisfy { $0.isHexDigit && !$0.isUppercase })
    }

    /// The helper version stays in lockstep with the workspace vmicro
    /// crate version in the repository's Cargo.toml: this test fails when
    /// the two drift apart.
    @Test func versionMatchesTheWorkspaceCrateVersion() throws {
        // HelperTests.swift sits five path components below the
        // repository root: helpers/vz-micro/Tests/VZMicroKitTests/
        // HelperTests.swift.
        let cargoPath = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Cargo.toml")
        let cargo = try String(contentsOf: cargoPath, encoding: .utf8)
        var inWorkspacePackage = false
        var workspaceVersion: String?
        for line in cargo.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                inWorkspacePackage = trimmed == "[workspace.package]"
                continue
            }
            guard inWorkspacePackage, workspaceVersion == nil,
                  trimmed.hasPrefix("version") else { continue }
            let parts = trimmed.split(separator: "=", maxSplits: 1)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2, parts[0] == "version",
               parts[1].hasPrefix("\""), parts[1].hasSuffix("\"") {
                workspaceVersion = String(parts[1].dropFirst().dropLast())
            }
        }
        let expected = try #require(
            workspaceVersion,
            "Cargo.toml [workspace.package] carries no version key"
        )
        #expect(
            vzMicroSemVer == expected,
            "vzMicroSemVer (\(vzMicroSemVer)) drifted from the workspace crate version (\(expected))"
        )
    }
}
