import CryptoKit
import Darwin
import Foundation

/// Read only: prove the last completed attempt for the named disk. Resolve an
/// omitted generation for ownerless resumes. Never grants STOP/retirement or rewrites
/// receipts. The caller already owns the exact lifecycle lock; do not reacquire.
enum ResumeEvidence {
    private struct Pointer: Decodable { let attempt_id: String }
    private struct Receipt: Decodable {
        let schema: UInt8
        let name, generation, attempt_id, disk_id, flush: String
        let owner_run_id: String?
        let stopped_unix: UInt64
        let vz_retirement_proof: RetirementProof?
    }

    private struct RetirementProof: Decodable {
        let schema: UInt8
        let spawn_claim_id: String
        let helper_pid: UInt32
        let helper_proc_start: UInt64
        let terminal_sha256, stop_intent_sha256, flush_witness_sha256: String
    }

    private struct Terminal: Decodable {
        let schema: UInt8
        let name, generation, attempt_id, stop_reason, provider_state: String
        let monotonic_ns: UInt64
        let spawn_claim_id, stop_control_claim_id, flush_outcome: String
    }

    private struct ControlScope: Decodable, Equatable {
        let instance, control: HistoryIdentity
    }

    private struct StopWitness: Decodable {
        let schema: UInt8
        let phase, name, owner_run_id, generation, attempt_id, disk_id: String
        let spawn_claim_id, guest_shutdown_request_id: String
        let helper_pid: UInt32
        let helper_proc_start: UInt64
        let control_scope: ControlScope
    }

    private struct Identity: Equatable {
        let device: dev_t
        let inode: ino_t
    }

    private struct HistoryIdentity: Decodable, Equatable {
        let device: UInt64
        let inode: UInt64

        init(_ value: Identity) {
            device = UInt64(bitPattern: Int64(value.device))
            inode = UInt64(value.inode)
        }
    }

    private struct JournalContext: Decodable, Equatable {
        let root, locks, lifecycleGuard, receipts, machine: HistoryIdentity

        enum CodingKeys: String, CodingKey {
            case root, locks, receipts, machine
            case lifecycleGuard = "guard"
        }
    }

    private struct JournalBinding: Decodable, Equatable {
        let name, owner_run_id, generation, attempt_id, disk_id: String
    }

    private struct JournalStamp: Decodable, Equatable {
        let binding: JournalBinding
        let state_root, directory: HistoryIdentity
    }

    private struct JournalRecord: Decodable {
        let schema: UInt8
        let phase: String
        let context: JournalContext
        let stamp: JournalStamp
    }

    private static let directories = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    private static let leaves = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK

    private static func refuse(_ reason: String) -> HelperError {
        .runtime("resume evidence: " + reason)
    }

    private final class ScopedFD {
        let fd: Int32
        init(_ fd: Int32) throws {
            guard fd >= 0 else { throw ResumeEvidence.refuse("required scoped artifact is unavailable") }
            self.fd = fd
        }
        deinit { close(fd) }
    }

    private static func inspect(
        _ fd: Int32, type: mode_t, device: dev_t? = nil, exactPermissions: mode_t? = nil
    ) throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_ino != 0,
            info.st_mode & mode_t(S_IFMT) == type,
            device == nil || info.st_dev == device,
            info.st_mode & 0o022 == 0,
            exactPermissions == nil || info.st_mode & 0o777 == exactPermissions,
            type != mode_t(S_IFREG) || info.st_nlink == 1 else {
            throw refuse("required scoped artifact identity is unknown")
        }
        return info
    }

    private static func identity(_ info: stat) -> Identity {
        Identity(device: info.st_dev, inode: info.st_ino)
    }

    private struct PinnedLeaf {
        let fd: ScopedFD
        let id: Identity
        let bytes: Data
    }

    private static func pin(_ directory: ScopedFD, _ leaf: String, device: dev_t) throws -> PinnedLeaf {
        let descriptor = try ScopedFD(openat(directory.fd, leaf, leaves))
        let info = try inspect(descriptor.fd, type: mode_t(S_IFREG), device: device, exactPermissions: 0o600)
        guard info.st_size > 0, info.st_size <= 4096 else { throw refuse("proof has an invalid size") }
        var buffer = [UInt8](repeating: 0, count: 4097)
        var used = 0
        while used < buffer.count {
            let amount = buffer.withUnsafeMutableBytes {
                pread(descriptor.fd, $0.baseAddress!.advanced(by: used), $0.count - used, off_t(used))
            }
            if amount < 0 && errno == EINTR { continue }
            guard amount >= 0 else { throw refuse("proof is not readable") }
            if amount == 0 { break }
            used += amount
        }
        guard used == info.st_size else { throw refuse("proof size changed") }
        return PinnedLeaf(fd: descriptor, id: identity(info), bytes: Data(buffer.prefix(used)))
    }

    private static func isHex(_ text: String, count: ClosedRange<Int>) -> Bool {
        count.contains(text.utf8.count) && text.utf8.allSatisfy {
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }
    }

    private static func requireAbsent(_ directory: ScopedFD, _ leaf: String) throws {
        var info = stat()
        guard fstatat(directory.fd, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
            throw refuse("lifecycle artifact exists or cannot be inspected")
        }
    }

    /// Scoped history permits a new owned generation only after the most
    /// recent exact stop has matching durable preparation and completion.
    /// Recheck everything under the same lock used to publish the new claim.
    static func verifyCreateHistory(root: URL, name: String, owner: String?, generation: String,
                                    attempt: String?, heldLock: Int32) throws {
        let base = try ScopedFD(open(root.path, directories))
        let baseID = try identity(inspect(base.fd, type: mode_t(S_IFDIR)))
        let namespaceFD = openat(base.fd, "receipts", directories)
        if namespaceFD < 0 {
            guard errno == ENOENT else { throw refuse("receipt namespace cannot be inspected") }
            return
        }
        let namespace = try ScopedFD(namespaceFD)
        let namespaceID = try identity(inspect(namespace.fd, type: mode_t(S_IFDIR), device: baseID.device, exactPermissions: 0o700))
        let scopeFD = openat(namespace.fd, name, directories)
        if scopeFD < 0 {
            guard errno == ENOENT else { throw refuse("receipt scope cannot be inspected") }
            try requireAbsent(namespace, "\(name).json")
            return
        }
        let scope = try ScopedFD(scopeFD)
        _ = try inspect(base.fd, type: mode_t(S_IFDIR), exactPermissions: 0o700)
        let scopeID = try identity(inspect(scope.fd, type: mode_t(S_IFDIR), device: baseID.device, exactPermissions: 0o700))
        let locks = try ScopedFD(openat(base.fd, "locks", directories))
        let locksID = try identity(inspect(locks.fd, type: mode_t(S_IFDIR), device: baseID.device))
        let lock = try ScopedFD(openat(locks.fd, "\(name).lifecycle", leaves))
        let lockID = try identity(inspect(lock.fd, type: mode_t(S_IFREG), device: baseID.device, exactPermissions: 0o600))
        guard try identity(inspect(heldLock, type: mode_t(S_IFREG), device: baseID.device)) == lockID,
              let owner, let attempt, isHex(attempt, count: 32...32), isHex(generation, count: 1...64) else {
            throw refuse("retained history requires the exact owned create binding")
        }
        try requireAbsent(locks, "\(name).purge-pending")
        try requireAbsent(scope, "purge.prepared.json")
        try requireAbsent(scope, "purge.completed.json")
        try requireAbsent(scope, "purge.\(generation).prepared.json")
        try requireAbsent(scope, "purge.\(generation).completed.json")
        let index = try pin(scope, "resume.json", device: baseID.device)
        let oldAttempt = try JSONDecoder().decode(Pointer.self, from: index.bytes).attempt_id
        guard isHex(oldAttempt, count: 32...32), oldAttempt.lowercased() != attempt.lowercased() else {
            throw refuse("new create attempt conflicts with retained history")
        }
        let receiptFile = try pin(scope, "\(oldAttempt).json", device: baseID.device)
        let receipt = try JSONDecoder().decode(Receipt.self, from: receiptFile.bytes)
        guard receipt.schema == 1, receipt.name == name, receipt.owner_run_id == owner,
              receipt.attempt_id == oldAttempt, receipt.stopped_unix > 0,
              isHex(receipt.generation, count: 1...64), receipt.generation.lowercased() != generation.lowercased(),
              isHex(receipt.disk_id, count: 32...32), ["confirmed", "skipped"].contains(receipt.flush) else {
            throw refuse("retained stop does not belong to this new owned generation")
        }
        let preparedName = "purge.\(receipt.generation).prepared.json"
        let completedName = "purge.\(receipt.generation).completed.json"
        let preparedFile = try pin(scope, preparedName, device: baseID.device)
        let completedFile = try pin(scope, completedName, device: baseID.device)
        let prepared = try JSONDecoder().decode(JournalRecord.self, from: preparedFile.bytes)
        let completed = try JSONDecoder().decode(JournalRecord.self, from: completedFile.bytes)
        let expectedContext = JournalContext(root: HistoryIdentity(baseID), locks: HistoryIdentity(locksID),
            lifecycleGuard: HistoryIdentity(lockID), receipts: HistoryIdentity(namespaceID), machine: HistoryIdentity(scopeID))
        let expectedBinding = JournalBinding(name: name, owner_run_id: owner, generation: receipt.generation,
            attempt_id: oldAttempt, disk_id: receipt.disk_id)
        guard prepared.schema == 2, completed.schema == 2, prepared.phase == "prepared", completed.phase == "completed",
              prepared.context == expectedContext, completed.context == expectedContext,
              prepared.stamp == completed.stamp, completed.stamp.binding == expectedBinding,
              completed.stamp.state_root == expectedContext.root,
              completed.stamp.directory.device == expectedContext.root.device, completed.stamp.directory.inode != 0,
              ![expectedContext.root, expectedContext.locks, expectedContext.lifecycleGuard, expectedContext.receipts, expectedContext.machine].contains(completed.stamp.directory) else {
            throw refuse("retained purge completion does not match its preparation and scope")
        }
        let verifySlot = { () throws -> HistoryIdentity? in
            let descriptor = openat(base.fd, name, directories)
            if descriptor < 0 {
                guard errno == ENOENT else { throw refuse("new create slot cannot be inspected") }
                return nil
            }
            let slot = try ScopedFD(descriptor)
            let id = HistoryIdentity(try identity(inspect(slot.fd, type: mode_t(S_IFDIR), device: baseID.device, exactPermissions: 0o700)))
            guard id != completed.stamp.directory else { throw refuse("retired directory is still present") }
            let names = try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent(name).path)
            guard names.allSatisfy({ $0 == "instance.conf" }) else { throw refuse("new slot contains unexpected payload") }
            if names.contains("instance.conf") {
                let registry = try ScopedFD(openat(slot.fd, "instance.conf", leaves))
                _ = try inspect(registry.fd, type: mode_t(S_IFREG), device: baseID.device, exactPermissions: 0o600)
            }
            let named = try ScopedFD(openat(base.fd, name, directories))
            guard HistoryIdentity(try identity(inspect(named.fd, type: mode_t(S_IFDIR), device: baseID.device))) == id else {
                throw refuse("new slot identity changed")
            }
            return id
        }
        let slot = try verifySlot()
        let currentBase = try ScopedFD(open(root.path, directories))
        let currentLocks = try ScopedFD(openat(currentBase.fd, "locks", directories))
        let currentNamespace = try ScopedFD(openat(currentBase.fd, "receipts", directories))
        let currentScope = try ScopedFD(openat(currentNamespace.fd, name, directories))
        let currentLock = try ScopedFD(openat(currentLocks.fd, "\(name).lifecycle", leaves))
        let reread = try [pin(currentScope, "resume.json", device: baseID.device), pin(currentScope, "\(oldAttempt).json", device: baseID.device),
                          pin(currentScope, preparedName, device: baseID.device), pin(currentScope, completedName, device: baseID.device)]
        guard try identity(inspect(currentBase.fd, type: mode_t(S_IFDIR))) == baseID,
              try identity(inspect(currentLocks.fd, type: mode_t(S_IFDIR), device: baseID.device)) == locksID,
              try identity(inspect(currentNamespace.fd, type: mode_t(S_IFDIR), device: baseID.device)) == namespaceID,
              try identity(inspect(currentScope.fd, type: mode_t(S_IFDIR), device: baseID.device)) == scopeID,
              try identity(inspect(currentLock.fd, type: mode_t(S_IFREG), device: baseID.device)) == lockID,
              zip([index, receiptFile, preparedFile, completedFile], reread).allSatisfy({ $0.id == $1.id && $0.bytes == $1.bytes }),
              try verifySlot() == slot else { throw refuse("retirement scope changed during create admission") }
        try requireAbsent(currentLocks, "\(name).purge-pending")
    }

    private struct ManagedSnapshot {
        // Retain original directories while checking the named view.
        let directories: [ScopedFD]
        let identities: [Identity]
        let leaves: [PinnedLeaf]

        func matches(_ current: ManagedSnapshot) -> Bool {
            identities == current.identities &&
            zip(leaves, current.leaves).allSatisfy { $0.id == $1.id && $0.bytes == $1.bytes }
        }
    }

    private static func sha256(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private static func exactKeys(_ bytes: Data, _ keys: Set<String>,
                                  nested: [String: Set<String>] = [:]) throws {
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              Set(object.keys) == keys else { throw refuse("managed stop evidence has an unknown or missing field") }
        for (key, expected) in nested {
            guard let child = object[key] as? [String: Any], Set(child.keys) == expected else {
                throw refuse("managed stop evidence has an unknown or missing nested field")
            }
            if key == "control_scope" {
                for identity in ["instance", "control"] {
                    guard let value = child[identity] as? [String: Any],
                          Set(value.keys) == ["device", "inode"] else {
                        throw refuse("managed stop custody identity has unknown fields")
                    }
                }
            }
        }
    }

    private static func verifyManagedSlot(base: ScopedFD, locks: ScopedFD, scope: ScopedFD,
                                          slot: ScopedFD, name: String, generation: String,
                                          device: dev_t) throws {
        _ = try inspect(base.fd, type: mode_t(S_IFDIR), exactPermissions: 0o700)
        _ = try inspect(scope.fd, type: mode_t(S_IFDIR), device: device, exactPermissions: 0o700)
        _ = try inspect(slot.fd, type: mode_t(S_IFDIR), device: device, exactPermissions: 0o700)
        try requireAbsent(slot, "ctl")
        try requireAbsent(slot, "instance.json")
        try requireAbsent(locks, "\(name).purge-pending")
        for leaf in ["purge.prepared.json", "purge.completed.json",
                     "purge.\(generation).prepared.json", "purge.\(generation).completed.json"] {
            try requireAbsent(scope, leaf)
        }
        let reservationsFD = openat(base.fd, "reservations", directories)
        if reservationsFD < 0 {
            guard errno == ENOENT else { throw refuse("reservation namespace cannot be inspected") }
        } else {
            let reservations = try ScopedFD(reservationsFD)
            _ = try inspect(reservations.fd, type: mode_t(S_IFDIR), device: device, exactPermissions: 0o700)
            try requireAbsent(reservations, "\(name).json")
        }
    }

    private static func linkedManagedStop(
        base: ScopedFD, locks: ScopedFD, scope: ScopedFD, slot: ScopedFD,
        name: String, owner: String, generation: String, diskID: String,
        oldAttempt: String, nextAttempt: String, receipt: PinnedLeaf, device: dev_t
    ) throws -> ManagedSnapshot {
        try verifyManagedSlot(base: base, locks: locks, scope: scope, slot: slot,
                              name: name, generation: generation, device: device)
        try requireAbsent(scope, "\(nextAttempt).json")
        try exactKeys(receipt.bytes, ["schema", "name", "generation", "attempt_id", "disk_id",
                                     "flush", "owner_run_id", "stopped_unix", "vz_retirement_proof"],
                      nested: ["vz_retirement_proof": ["schema", "spawn_claim_id", "helper_pid",
                          "helper_proc_start", "terminal_sha256", "stop_intent_sha256", "flush_witness_sha256"]])
        let stop = try JSONDecoder().decode(Receipt.self, from: receipt.bytes)
        guard let proof = stop.vz_retirement_proof, stop.schema == 1, stop.name == name,
              stop.owner_run_id == owner, stop.generation == generation, stop.disk_id == diskID,
              isHex(generation, count: 1...64), generation == generation.lowercased(),
              SpawnSpec.validManagedAttempt(diskID),
              stop.attempt_id == oldAttempt, stop.flush == "confirmed", stop.stopped_unix > 0,
              proof.schema == 1, SpawnSpec.validManagedAttempt(proof.spawn_claim_id),
              proof.helper_pid > 1, proof.helper_pid <= UInt32(Int32.max), proof.helper_proc_start > 0 else {
            throw refuse("managed Resume requires positive linked stop evidence")
        }
        let terminalRoot = try ScopedFD(openat(base.fd, "terminals", directories))
        let terminalScope = try ScopedFD(openat(terminalRoot.fd, name, directories))
        let witnessRoot = try ScopedFD(openat(base.fd, "vz-stop", directories))
        let witnessScope = try ScopedFD(openat(witnessRoot.fd, name, directories))
        let retained = [terminalRoot, terminalScope, witnessRoot, witnessScope]
        let identities = try retained.map {
            identity(try inspect($0.fd, type: mode_t(S_IFDIR), device: device, exactPermissions: 0o700))
        }
        try requireAbsent(terminalRoot, "\(name).json")
        try requireAbsent(witnessRoot, "\(name).json")
        try requireAbsent(terminalScope, "\(nextAttempt).json")
        try requireAbsent(witnessScope, "\(nextAttempt).intent.json")
        try requireAbsent(witnessScope, "\(nextAttempt).flush.json")
        let terminal = try pin(terminalScope, "\(oldAttempt).json", device: device)
        let intent = try pin(witnessScope, "\(oldAttempt).intent.json", device: device)
        let flush = try pin(witnessScope, "\(oldAttempt).flush.json", device: device)
        guard sha256(terminal.bytes) == proof.terminal_sha256,
              sha256(intent.bytes) == proof.stop_intent_sha256,
              sha256(flush.bytes) == proof.flush_witness_sha256 else {
            throw refuse("managed stop evidence digest mismatch")
        }
        try exactKeys(terminal.bytes, ["schema", "name", "generation", "attempt_id", "monotonic_ns",
                                      "stop_reason", "spawn_claim_id", "flush_outcome", "provider_state", "stop_control_claim_id"])
        let event = try JSONDecoder().decode(Terminal.self, from: terminal.bytes)
        guard event.schema == 1, event.name == name, event.generation == generation,
              event.attempt_id == oldAttempt, event.monotonic_ns > 0, event.stop_reason == "requested",
              event.provider_state == "stopped", event.flush_outcome == "unknown",
              event.spawn_claim_id == proof.spawn_claim_id, event.stop_control_claim_id == proof.spawn_claim_id else {
            throw refuse("managed stop terminal is not exact and requested")
        }
        var witnesses = [StopWitness]()
        for (leaf, phase) in [(intent, "intent"), (flush, "confirmed")] {
            try exactKeys(leaf.bytes, ["schema", "phase", "name", "owner_run_id", "generation", "attempt_id",
                                      "disk_id", "spawn_claim_id", "helper_pid", "helper_proc_start",
                                      "guest_shutdown_request_id", "control_scope"],
                          nested: ["control_scope": ["instance", "control"]])
            let witness = try JSONDecoder().decode(StopWitness.self, from: leaf.bytes)
            guard witness.schema == 1, witness.phase == phase, witness.name == name,
                  witness.owner_run_id == owner, witness.generation == generation,
                  witness.attempt_id == oldAttempt, witness.disk_id == diskID,
                  witness.helper_pid == proof.helper_pid, witness.helper_proc_start == proof.helper_proc_start,
                  witness.spawn_claim_id == proof.spawn_claim_id,
                  SpawnSpec.validManagedAttempt(witness.guest_shutdown_request_id) else {
                throw refuse("managed stop witness does not bind the exact attempt")
            }
            witnesses.append(witness)
        }
        let control = witnesses[0].control_scope
        let slotID = HistoryIdentity(try identity(inspect(slot.fd, type: mode_t(S_IFDIR), device: device)))
        guard witnesses[0].guest_shutdown_request_id == witnesses[1].guest_shutdown_request_id,
              control == witnesses[1].control_scope, control.instance == slotID,
              control.control.device == slotID.device, control.control.inode != 0,
              control.control != slotID else {
            throw refuse("managed stop control custody does not bind the held slot")
        }
        return ManagedSnapshot(directories: retained, identities: identities, leaves: [terminal, intent, flush])
    }

    static func generation(root: URL, name: String, owner: String?, expectedGeneration: String?,
                           diskID: String, nextAttempt: String, previousAttempt: String?,
                           heldLock: Int32) throws -> String {
        guard isHex(nextAttempt, count: 32...32) else { throw refuse("a fresh attempt is required") }
        if owner != nil {
            guard let previousAttempt, expectedGeneration != nil,
                  SpawnSpec.validManagedAttempt(previousAttempt), SpawnSpec.validManagedAttempt(nextAttempt),
                  previousAttempt != nextAttempt else {
                throw refuse("managed resume requires a pinned predecessor and fresh attempt")
            }
        } else if previousAttempt != nil {
            throw refuse("managed predecessor not valid for standalone resume")
        }
        let base = try ScopedFD(open(root.path, directories))
        let baseID = try identity(inspect(base.fd, type: mode_t(S_IFDIR)))
        let locks = try ScopedFD(openat(base.fd, "locks", directories))
        let locksID = try identity(inspect(locks.fd, type: mode_t(S_IFDIR), device: baseID.device))
        let namedLock = try ScopedFD(openat(locks.fd, "\(name).lifecycle", leaves))
        let lockID = try identity(inspect(namedLock.fd, type: mode_t(S_IFREG), device: baseID.device))
        guard try identity(inspect(heldLock, type: mode_t(S_IFREG), device: baseID.device)) == lockID else {
            throw refuse("not the scope of the held lifecycle lock")
        }
        let namespace = try ScopedFD(openat(base.fd, "receipts", directories))
        let scopeFD = openat(namespace.fd, name, directories)
        let scope: ScopedFD?
        if scopeFD >= 0 {
            scope = try ScopedFD(scopeFD)
        } else {
            guard errno == ENOENT else { throw refuse("receipt scope cannot be inspected") }
            scope = nil
        }
        let slot = try ScopedFD(openat(base.fd, name, directories))
        let namespaceID = try identity(inspect(namespace.fd, type: mode_t(S_IFDIR), device: baseID.device))
        if owner != nil {
            _ = try inspect(namespace.fd, type: mode_t(S_IFDIR), device: baseID.device, exactPermissions: 0o700)
            try requireAbsent(namespace, "\(name).json")
            _ = try inspect(namedLock.fd, type: mode_t(S_IFREG), device: baseID.device, exactPermissions: 0o600)
            _ = try inspect(heldLock, type: mode_t(S_IFREG), device: baseID.device, exactPermissions: 0o600)
        }
        let scopeID = try scope.map { identity(try inspect($0.fd, type: mode_t(S_IFDIR), device: baseID.device)) }
        let slotID = try identity(inspect(slot.fd, type: mode_t(S_IFDIR), device: baseID.device))
        let index = try scope.map { try pin($0, "resume.json", device: baseID.device) }
        let receipt: PinnedLeaf
        let oldAttempt: String
        if let scope, let index {
            oldAttempt = try JSONDecoder().decode(Pointer.self, from: index.bytes).attempt_id
            guard isHex(oldAttempt, count: 32...32) else { throw refuse("resume pointer malformed") }
            receipt = try pin(scope, "\(oldAttempt).json", device: baseID.device)
        } else {
            guard owner == nil else { throw refuse("managed resume requires scoped linked evidence") }
            // A compatibility receipt must contain its exact attempt. A
            // partial modern scope never falls back to this path.
            guard expectedGeneration != nil else { throw refuse("implicit resume requires scoped receipt evidence") }
            receipt = try pin(namespace, "\(name).json", device: baseID.device)
            oldAttempt = try JSONDecoder().decode(Receipt.self, from: receipt.bytes).attempt_id
        }
        guard isHex(oldAttempt, count: 32...32), oldAttempt.lowercased() != nextAttempt.lowercased() else {
            throw refuse("attempt already consumed or resume pointer malformed")
        }
        if owner != nil && previousAttempt != oldAttempt {
            throw refuse("managed resume predecessor is no longer current")
        }
        let disk = try pin(slot, "disk.json", device: baseID.device)
        let overlay = try ScopedFD(openat(slot.fd, "overlay.img", leaves))
        let overlayInfo = try inspect(overlay.fd, type: mode_t(S_IFREG), device: baseID.device)
        guard overlayInfo.st_size > 0 else { throw refuse("overlay is empty") }
        let proof = try JSONDecoder().decode(Receipt.self, from: receipt.bytes)
        let diskRecord = try JSONDecoder().decode(DiskRecord.self, from: disk.bytes)
        guard proof.schema == 1, proof.name == name, proof.stopped_unix > 0,
            proof.attempt_id == oldAttempt, proof.owner_run_id == owner,
            expectedGeneration == nil || proof.generation == expectedGeneration,
            proof.disk_id == diskID, diskRecord.disk_id == diskID,
            isHex(proof.generation, count: 1...64), ["confirmed", "skipped"].contains(proof.flush) else {
            throw refuse("previous attempt does not prove this owner and disk generation")
        }
        let managed: ManagedSnapshot?
        if let owner, let scope {
            managed = try linkedManagedStop(base: base, locks: locks, scope: scope, slot: slot,
                name: name, owner: owner, generation: proof.generation, diskID: diskID,
                oldAttempt: oldAttempt, nextAttempt: nextAttempt, receipt: receipt, device: baseID.device)
        } else {
            managed = nil
        }
        // Prove the named view preserves the held lock, directory and proof
        // identities. Under the cooperative existing lock no concurrent
        // normal resume/stop/purge writes can change the selected history.
        let namedBase = try ScopedFD(open(root.path, directories))
        let currentLocks = try ScopedFD(openat(namedBase.fd, "locks", directories))
        let currentLock = try ScopedFD(openat(currentLocks.fd, "\(name).lifecycle", leaves))
        let currentNamespace = try ScopedFD(openat(namedBase.fd, "receipts", directories))
        let currentSlot = try ScopedFD(openat(namedBase.fd, name, directories))
        let currentOverlay = try ScopedFD(openat(currentSlot.fd, "overlay.img", leaves))
        var previous = [receipt, disk]
        var reread = [try pin(currentSlot, "disk.json", device: baseID.device)]
        if let scopeID, let index {
            let currentScope = try ScopedFD(openat(currentNamespace.fd, name, directories))
            guard try identity(inspect(currentScope.fd, type: mode_t(S_IFDIR), device: baseID.device)) == scopeID else {
                throw refuse("receipt scope changed during resolution")
            }
            previous.append(index)
            reread.insert(try pin(currentScope, "\(oldAttempt).json", device: baseID.device), at: 0)
            reread.append(try pin(currentScope, "resume.json", device: baseID.device))
            if let managed, let owner {
                _ = try inspect(currentNamespace.fd, type: mode_t(S_IFDIR), device: baseID.device, exactPermissions: 0o700)
                try requireAbsent(currentNamespace, "\(name).json")
                _ = try inspect(currentLock.fd, type: mode_t(S_IFREG), device: baseID.device, exactPermissions: 0o600)
                let current = try linkedManagedStop(base: namedBase, locks: currentLocks,
                    scope: currentScope, slot: currentSlot, name: name, owner: owner,
                    generation: proof.generation, diskID: diskID, oldAttempt: oldAttempt,
                    nextAttempt: nextAttempt, receipt: reread[0], device: baseID.device)
                guard managed.matches(current) else { throw refuse("managed stop evidence changed during resolution") }
            }
        } else {
            var info = stat()
            guard fstatat(currentNamespace.fd, name, &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
                throw refuse("receipt scope changed during resolution")
            }
            reread.insert(try pin(currentNamespace, "\(name).json", device: baseID.device), at: 0)
        }
        guard try identity(inspect(namedBase.fd, type: mode_t(S_IFDIR))) == baseID,
            try identity(inspect(currentLocks.fd, type: mode_t(S_IFDIR))) == locksID,
            try identity(inspect(currentLock.fd, type: mode_t(S_IFREG))) == lockID,
            try identity(inspect(currentNamespace.fd, type: mode_t(S_IFDIR))) == namespaceID,
            try identity(inspect(currentSlot.fd, type: mode_t(S_IFDIR))) == slotID,
            try identity(inspect(currentOverlay.fd, type: mode_t(S_IFREG), device: baseID.device)) == identity(overlayInfo),
            zip(previous, reread).allSatisfy({ $0.id == $1.id && $0.bytes == $1.bytes }) else {
            throw refuse("scope or previous attempt changed during resolution")
        }
        return proof.generation
    }
}
