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

    static func generation(root: URL, name: String, owner: String?, expectedGeneration: String?,
                           diskID: String, nextAttempt: String, heldLock: Int32) throws -> String {
        guard isHex(nextAttempt, count: 32...32) else { throw refuse("a fresh attempt is required") }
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
            // A compatibility receipt must contain its exact attempt. A
            // partial modern scope never falls back to this path.
            guard expectedGeneration != nil else { throw refuse("implicit resume requires scoped receipt evidence") }
            receipt = try pin(namespace, "\(name).json", device: baseID.device)
            oldAttempt = try JSONDecoder().decode(Receipt.self, from: receipt.bytes).attempt_id
        }
        guard isHex(oldAttempt, count: 32...32), oldAttempt.lowercased() != nextAttempt.lowercased() else {
            throw refuse("attempt already consumed or resume pointer malformed")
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
