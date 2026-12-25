import Foundation
import Darwin

/// Instance registry bookkeeping, byte-compatible with the `vmicro` Rust
/// binary (crates/vmicro/src/main.rs): `$VMICRO_STATE_DIR/<name>/instance.json`
/// (or `/tmp/vmicro/<name>/instance.json`) holding `pid`, `socket_path`,
/// `image`, `created_unix`. Field names and types must stay identical so
/// `vmicro status/exec/stop` operate on helper-spawned VMs unchanged.
public struct InstanceRecord: Codable, Equatable {
    /// Helper process id. The helper puts itself in its own process group
    /// (setpgid(0, 0)), so this pid doubles as the pgid `vmicro stop`
    /// signals with kill(-pid, SIGTERM).
    public let pid: UInt32
    /// AF_UNIX socket bridged to the guest vsock control port.
    public let socket_path: String
    /// Disk image the VM actually boots (overlay clone or read-only base).
    public let image: String
    public let created_unix: UInt64
    /// Opaque generation owning this record. Optional for byte
    /// compatibility: records written by the Rust vmicro or older helpers
    /// may omit the key, and a nil generation is never serialized.
    public let generation: String?
    public let attempt_id: String?
    public let owner_run_id: String?
    public let disk_id: String?
    public let spawn_claim_id: String?
    public let proc_start: UInt64?

    public init(
        pid: UInt32, socket_path: String, image: String, created_unix: UInt64,
        generation: String? = nil, attempt_id: String? = nil, owner_run_id: String? = nil,
        proc_start: UInt64? = nil, disk_id: String? = nil, spawn_claim_id: String? = nil
    ) {
        self.pid = pid
        self.socket_path = socket_path
        self.image = image
        self.created_unix = created_unix
        self.generation = generation
        self.attempt_id = attempt_id
        self.owner_run_id = owner_run_id
        self.proc_start = proc_start
        self.disk_id = disk_id
        self.spawn_claim_id = spawn_claim_id
    }
}

extension InstanceRecord {
    /// The standalone helper stop has only a name, not the managed
    /// owner/attempt binding. Treat even a partial managed marker as owned.
    package var permitsStandaloneStopByName: Bool {
        guard owner_run_id == nil, attempt_id == nil else { return false }
        func validHex(_ value: String, lengths: ClosedRange<Int>) -> Bool {
            lengths.contains(value.utf8.count) && value.utf8.allSatisfy {
                (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
            }
        }
        if let generation, !validHex(generation, lengths: 1...64) { return false }
        if let claim = spawn_claim_id {
            // Current standalone creates also have a helper reservation
            // nonce and a generation, but no orchestrator owner/attempt.
            guard generation != nil, validHex(claim, lengths: 32...32) else { return false }
        }
        return true
    }
}

/// A pending spawn claim, distinct from the published runtime record and
/// the persistent disk. Binding is nested deliberately: old readers that
/// only know the flat generation cannot authorize deletion of this claim.
public struct SpawnReservation: Codable, Equatable {
    fileprivate struct Binding: Codable, Equatable {
        let name: String
        let generation: String
        let owner_run_id: String?
        let attempt_id: String?
        let disk_id: String?
    }

    fileprivate let schema: UInt8
    public let claim_id: String
    fileprivate let binding: Binding
    fileprivate let created_unix: UInt64

    public var name: String { binding.name }
    var generation: String { binding.generation }
    public var diskID: String? { binding.disk_id }

    fileprivate func matches(_ record: InstanceRecord) -> Bool {
        record.spawn_claim_id == claim_id
            && record.generation == binding.generation
            && record.owner_run_id == binding.owner_run_id
            && record.attempt_id == binding.attempt_id
            && record.disk_id == binding.disk_id
    }
}

/// Durable helper checkpoint. It records what the helper can prove; flush is
/// deliberately unknown because only the host runner owns guest flush.
struct TerminalEvent: Codable, Equatable {
    enum FlushOutcome: String, Codable { case confirmed, skipped, unknown }
    enum StopReason: String, Codable { case requested, stopped, helperExit = "helper_exit", unknown }
    enum ProviderState: String, Codable { case stopped }
    let schema: UInt8
    let name: String
    let generation: String?
    let attempt_id: String?
    let monotonic_ns: UInt64
    let stop_reason: StopReason
    var spawn_claim_id: String? = nil
    let flush_outcome: FlushOutcome
    var provider_state: ProviderState? = nil
    var stop_control_claim_id: String? = nil
}

public enum StateStore {
    public enum ProcessIdentity: Equatable { case alive, finished, unknown }
    enum SocketOwnership: Equatable { case active, stale, unknown, identityChanged }
    public enum CleanupOutcome: Equatable {
        case confirmed
        case generationMismatch
        case recordUnreadable
        case recordAbsent
        case cleanupFailed
    }
    /// `$VMICRO_STATE_DIR` when set, otherwise `/tmp/vmicro` — the exact
    /// default the Rust vmicro uses.
    public static func stateRoot() -> URL {
        if let custom = ProcessInfo.processInfo.environment["VMICRO_STATE_DIR"], !custom.isEmpty {
            return URL(fileURLWithPath: custom, isDirectory: true)
        }
        return URL(fileURLWithPath: "/tmp/vmicro", isDirectory: true)
    }

    public static func instanceDir(root: URL, name: String) -> URL {
        root.appendingPathComponent(name, isDirectory: true)
    }

    public static func instanceExists(_ name: String) -> Bool {
        FileManager.default.fileExists(
            atPath: instanceDir(root: stateRoot(), name: name)
                .appendingPathComponent("instance.json").path
        )
    }

    /// 12 random hex digits identifying a newly created disk generation.
    public static func freshGeneration() -> String {
        String(
            format: "%06llx%06llx",
            UInt64.random(in: 0...0xFFFFFF),
            UInt64.random(in: 0...0xFFFFFF)
        )
    }

    static func reservationURL(root: URL, name: String) -> URL {
        root.appendingPathComponent("reservations", isDirectory: true)
            .appendingPathComponent("\(name).json")
    }

    static func terminalURL(root: URL, name: String, attemptID: String? = nil) throws -> URL {
        try SpawnSpec.validateInstanceName(name)
        let base = root.appendingPathComponent("terminals", isDirectory: true)
        guard let attemptID else { return base.appendingPathComponent("\(name).json") }
        guard attemptID.utf8.count == 32,
              attemptID.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) else {
            throw HelperError.invalidSpec("attempt_id must be 32 hexadecimal characters")
        }
        return base.appendingPathComponent(name, isDirectory: true)
            .appendingPathComponent("\(attemptID).json")
    }

    /// Only an explicit ENOENT means missing. In particular an existing
    /// symlink, special file, bad schema, or unreadable file is not a free slot.
    private static func readTerminalEvent(
        at url: URL,
        beforeReturning: (TerminalEvent, Int32) throws -> Void
    ) throws -> TerminalEvent? {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else {
            let code = errno
            if code == ENOENT { return nil }
            throw HelperError.runtime("cannot open terminal proof: \(String(cString: strerror(code)))")
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
            throw HelperError.runtime("terminal proof is not a readable regular file")
        }
        // Receipts contain only fixed metadata; bound reads even when the
        // contents are malformed. Do not interpret a read failure as absence.
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let bytes = try handle.read(upToCount: 4097), bytes.count <= 4096 else {
            throw HelperError.runtime("terminal proof is empty or too large")
        }
        let proof = try JSONDecoder().decode(TerminalEvent.self, from: bytes)
        guard proof.schema == 1, proof.monotonic_ns > 0, proof.stop_reason != .unknown else {
            throw HelperError.runtime("terminal proof is not a confirmed helper event")
        }
        try beforeReturning(proof, fd)
        return proof
    }

    private static func syncTerminalDescriptor(_ fd: Int32, subject: String) throws {
        while fsync(fd) != 0 {
            let code = errno
            if code == EINTR { continue }
            throw HelperError.runtime("cannot sync terminal proof \(subject): \(String(cString: strerror(code)))")
        }
    }

    private static func syncTerminalDirectory(_ fd: Int32, directory: URL) throws {
        try syncTerminalDescriptor(fd, subject: "directory \(directory.path)")
    }

    /// Include the new per-name and namespace entries, not just the leaf.
    /// The existing state root is the boundary; paths above it are not synced.
    private static func withTerminalDirectories(
        root: URL, destination: URL, creating: Bool,
        _ body: ([(fd: Int32, url: URL)]) throws -> Void
    ) throws {
        let namespace = root.appendingPathComponent("terminals", isDirectory: true)
        let parent = destination.deletingLastPathComponent()
        var paths = [root, namespace]
        if parent.path != namespace.path { paths.append(parent) }
        var directories: [(fd: Int32, url: URL)] = []
        defer { for entry in directories { close(entry.fd) } }
        for (index, directory) in paths.enumerated() {
            if creating {
                if index == 0 {
                    // Tests and direct helper clients may create the state
                    // root here. The helper never flushes its external parent.
                    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                } else if mkdir(directory.path, 0o700) != 0 {
                    let code = errno
                    guard code == EEXIST else {
                        throw HelperError.runtime("cannot create terminal proof directory: \(String(cString: strerror(code)))")
                    }
                }
            }
            let fd = open(directory.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW)
            guard fd >= 0 else {
                let code = errno
                throw HelperError.runtime("cannot open terminal proof directory \(directory.path): \(String(cString: strerror(code)))")
            }
            directories.append((fd: fd, url: directory))
        }
        try body(directories)
    }

    /// Direct helper stop can find a visible proof from an interrupted
    /// publication. Recheck identity and persistence here as well as on write.
    private static func confirmTerminalProof(
        root: URL, name: String, generation: String?, attemptID: String?, claimID: String?
    ) throws -> Bool {
        let exact = try terminalURL(root: root, name: name, attemptID: attemptID)
        var candidates = [exact]
        if attemptID != nil { candidates.append(try terminalURL(root: root, name: name)) }
        for candidate in candidates {
            let proof = try readTerminalEvent(at: candidate) { proof, fd in
                guard proof.name == name, proof.generation == generation, proof.attempt_id == attemptID,
                      proof.spawn_claim_id == claimID else {
                    throw HelperError.runtime("terminal proof belongs to another attempt")
                }
                try syncTerminalDescriptor(fd, subject: "payload")
                try withTerminalDirectories(root: root, destination: candidate, creating: false) { directories in
                    for directory in directories.reversed() {
                        try syncTerminalDirectory(directory.fd, directory: directory.url)
                    }
                }
            }
            if proof != nil { return true }
        }
        return false
    }

    /// A direct helper client must already have its own exact exit observation.
    /// Never infer a terminal result from an absent marker or socket.
    static func confirmAuthenticatedStop(name: String, record: InstanceRecord) throws {
        guard let claim = record.spawn_claim_id else {
            throw HelperError.runtime("exact stop-control claim is absent")
        }
        let root = stateRoot()
        let url = try terminalURL(root: root, name: name, attemptID: record.attempt_id)
        let event = try readTerminalEvent(at: url) { event, descriptor in
            var file = stat()
            guard fstat(descriptor, &file) == 0, file.st_uid == geteuid(),
                  file.st_nlink == 1, file.st_mode & 0o077 == 0,
                  event.schema == 1, event.name == name, event.generation == record.generation,
                  event.attempt_id == record.attempt_id, event.spawn_claim_id == claim,
                  event.stop_control_claim_id == claim, event.stop_reason == .requested,
                  event.provider_state == .stopped, event.monotonic_ns > 0 else {
                throw HelperError.runtime("authenticated provider terminal proof is unconfirmed")
            }
            try syncTerminalDescriptor(descriptor, subject: "payload")
            try withTerminalDirectories(root: root, destination: url, creating: false) { directories in
                for directory in directories.reversed() {
                    try syncTerminalDirectory(directory.fd, directory: directory.url)
                }
            }
        }
        guard event != nil else {
            throw HelperError.runtime("authenticated provider terminal proof is absent")
        }
    }

    /// Publish once before removing the marker/socket. A matching proof is
    /// idempotent but is synchronized again. Neither malformed evidence nor
    /// another attempt is replaced.
    static func writeTerminalEvent(
        _ event: TerminalEvent, root: URL,
        syncDirectory: (Int32, URL) throws -> Void = syncTerminalDirectory
    ) throws {
        guard event.schema == 1, event.monotonic_ns > 0,
              (event.stop_reason == .requested) == (event.provider_state == .stopped),
              event.stop_control_claim_id == nil ||
                (event.provider_state == .stopped && event.stop_control_claim_id == event.spawn_claim_id) else {
            throw HelperError.runtime("invalid terminal proof")
        }
        let url = try terminalURL(root: root, name: event.name, attemptID: event.attempt_id)
        try withTerminalDirectories(root: root, destination: url, creating: true) { directories in
            let old = try readTerminalEvent(at: url) { proof, fd in
                guard proof.name == event.name, proof.generation == event.generation,
                      proof.attempt_id == event.attempt_id, proof.spawn_claim_id == event.spawn_claim_id else {
                    throw HelperError.runtime("terminal proof belongs to another attempt")
                }
                if event.provider_state != nil,
                   proof.provider_state != event.provider_state || proof.stop_reason != event.stop_reason
                    || proof.stop_control_claim_id != event.stop_control_claim_id {
                    throw HelperError.runtime("cannot upgrade older terminal proof to observed provider stop")
                }
                try syncTerminalDescriptor(fd, subject: "payload")
            }
            if old == nil { try publishTerminalEvent(event, at: url) }
            for directory in directories.reversed() {
                try syncDirectory(directory.fd, directory.url)
            }
        }
    }

    private static func publishTerminalEvent(_ event: TerminalEvent, at url: URL) throws {
        guard event.stop_reason != .unknown else {
            throw HelperError.runtime("cannot publish an unknown terminal event")
        }
        let temp = url.appendingPathExtension("tmp.\(getpid())")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(event)
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            let code = errno
            throw HelperError.runtime("cannot create terminal proof: \(String(cString: strerror(code)))")
        }
        var published = false
        defer {
            close(fd)
            if !published { unlink(temp.path) }
        }
        try bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let count = write(fd, base.advanced(by: offset), raw.count - offset)
                if count < 0 && errno == EINTR { continue }
                if count <= 0 {
                    let code = count == 0 ? EIO : errno
                    throw HelperError.runtime("cannot write terminal proof: \(String(cString: strerror(code)))")
                }
                offset += count
            }
        }
        try syncTerminalDescriptor(fd, subject: "payload")
        if renamex_np(temp.path, url.path, UInt32(RENAME_EXCL)) != 0 {
            let code = errno
            throw HelperError.runtime("cannot publish terminal proof without replacing evidence: \(String(cString: strerror(code)))")
        }
        published = true
    }

    private static func openReservationRoot(_ root: URL, resuming: Bool) throws -> Int32 {
        let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        let existing = open(root.path, flags)
        if existing >= 0 { return existing }
        guard !resuming, errno == ENOENT else { throw HelperError.runtime("instance state root cannot be inspected") }

        // Preserve first use without following a final parent alias or
        // creating an unknown directory chain. /tmp is Darwin's system alias.
        let parentPath = root.deletingLastPathComponent().path
        let parent = open(parentPath == "/tmp" ? "/private/tmp" : parentPath, flags)
        guard parent >= 0 else { throw HelperError.runtime("instance state parent cannot be inspected") }
        defer { close(parent) }
        var info = stat()
        guard fstat(parent, &info) == 0,
              ((info.st_uid == geteuid() && info.st_mode & 0o022 == 0) ||
               (info.st_uid == 0 && (info.st_mode & 0o022 == 0 || info.st_mode & 0o1000 != 0))) else {
            throw HelperError.runtime("instance state parent is not trusted")
        }
        let leaf = root.lastPathComponent
        guard !["", ".", "..", "/"].contains(leaf) else {
            throw HelperError.runtime("invalid instance state root")
        }
        if mkdirat(parent, leaf, 0o700) != 0, errno != EEXIST {
            throw HelperError.runtime("cannot create instance state root")
        }
        let created = openat(parent, leaf, flags)
        guard created >= 0 else { throw HelperError.runtime("instance state root cannot be opened") }
        return created
    }

    /// Acquire the same permanent lock as Rust, using a held namespace for
    /// both the lock inode and the coarse pending-purge admission fence.
    private static func lockReservationLifecycle(name: String, root: URL, resuming: Bool) throws -> Int32 {
        let rootFD = try openReservationRoot(root, resuming: resuming)
        defer { close(rootFD) }
        var rootInfo = stat()
        let owner = geteuid()
        guard fstat(rootFD, &rootInfo) == 0,
              rootInfo.st_uid == owner, rootInfo.st_mode & 0o022 == 0 else {
            throw HelperError.runtime("instance state root is not owner-controlled")
        }
        if !resuming, mkdirat(rootFD, "locks", 0o700) != 0, errno != EEXIST {
            throw HelperError.runtime("cannot create instance lock directory")
        }
        let locksFD = openat(rootFD, "locks", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard locksFD >= 0 else { throw HelperError.runtime("instance lock directory cannot be inspected") }
        defer { close(locksFD) }
        var locksInfo = stat()
        guard fstat(locksFD, &locksInfo) == 0, locksInfo.st_dev == rootInfo.st_dev,
              locksInfo.st_uid == owner, locksInfo.st_mode & 0o022 == 0 else {
            throw HelperError.runtime("instance lock directory is not owner-controlled")
        }

        let lockName = "\(name).lifecycle"
        let lockFlags = O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (resuming ? 0 : O_CREAT)
        let lock = openat(locksFD, lockName, lockFlags, 0o600)
        guard lock >= 0 else { throw HelperError.runtime("instance lifecycle lock cannot be opened") }
        var retained = false
        defer { if !retained { close(lock) } }
        var held = stat()
        guard fstat(lock, &held) == 0, held.st_dev == locksInfo.st_dev, held.st_ino != 0,
              (held.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG), held.st_nlink == 1,
              held.st_uid == owner, held.st_mode & 0o022 == 0 else {
            throw HelperError.runtime("instance lifecycle lock is not owner-controlled")
        }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            throw HelperError.runtime("instance lifecycle is busy")
        }
        var named = stat()
        guard fstatat(locksFD, lockName, &named, AT_SYMLINK_NOFOLLOW) == 0,
              named.st_dev == held.st_dev, named.st_ino == held.st_ino else {
            throw HelperError.runtime("instance lifecycle lock identity changed")
        }
        var pending = stat()
        guard fstatat(locksFD, "\(name).purge-pending", &pending, AT_SYMLINK_NOFOLLOW) != 0 else {
            throw HelperError.runtime("instance purge is pending; refusing to reserve")
        }
        guard errno == ENOENT else { throw HelperError.runtime("instance purge state cannot be inspected") }
        retained = true
        return lock
    }

    /// Reserve an exact spawn before touching a disk or listener. A unique
    /// claim ID also distinguishes retries that present identical inputs.
    @discardableResult
    static func reserve(
        name: String, generation: String?, ownerRunID: String? = nil,
        attemptID: String? = nil, diskID: String? = nil, resuming: Bool = false,
        resumeFromAttemptID: String? = nil
    ) throws -> SpawnReservation {
        try SpawnSpec.validateInstanceName(name)
        let root = stateRoot()
        let lock = try lockReservationLifecycle(name: name, root: root, resuming: resuming)
        defer { close(lock) }
        let marker = instanceDir(root: root, name: name).appendingPathComponent("instance.json")
        var info = stat()
        guard lstat(marker.path, &info) != 0 else {
            throw HelperError.runtime("instance already exists: \(name)")
        }
        guard errno == ENOENT else { throw HelperError.runtime("instance marker availability is unknown") }
        if let attemptID {
            // A fresh claim must not reanimate a completed scoped attempt.
            // Do not move any prior stop/terminal checkpoint out of its slot.
            let terminal = try terminalURL(root: root, name: name, attemptID: attemptID)
            let receipt = root.appendingPathComponent("receipts", isDirectory: true)
                .appendingPathComponent(name, isDirectory: true)
                .appendingPathComponent("\(attemptID).json")
            for proof in [terminal, receipt] {
                guard lstat(proof.path, &info) != 0, errno == ENOENT else {
                    throw HelperError.runtime("attempt already has lifecycle evidence or cannot be inspected")
                }
            }
        }

        let resolvedGeneration: String
        if resuming {
            guard let diskID, let attemptID, ownerRunID == nil || generation != nil else {
                throw HelperError.invalidSpec("resume requires the previous disk, a fresh attempt and its owner binding")
            }
            resolvedGeneration = try ResumeEvidence.generation(root: root, name: name, owner: ownerRunID,
                expectedGeneration: generation, diskID: diskID, nextAttempt: attemptID,
                previousAttempt: resumeFromAttemptID, heldLock: lock)
        } else {
            guard let generation else { throw HelperError.invalidSpec("create requires a generation") }
            resolvedGeneration = generation
            try ResumeEvidence.verifyCreateHistory(root: root, name: name, owner: ownerRunID,
                generation: generation, attempt: attemptID, heldLock: lock)
        }

        let reservation = SpawnReservation(
            schema: 2, claim_id: newOpaqueID(),
            binding: .init(name: name, generation: resolvedGeneration, owner_run_id: ownerRunID,
                           attempt_id: attemptID, disk_id: diskID),
            created_unix: UInt64(Date().timeIntervalSince1970)
        )
        let url = reservationURL(root: root, name: name)
        let directory = url.deletingLastPathComponent()
        if mkdir(directory.path, 0o700) != 0, errno != EEXIST {
            throw HelperError.runtime("cannot create the reservation directory")
        }
        let directoryFD = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        let rootFD = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        defer {
            if directoryFD >= 0 { close(directoryFD) }
            if rootFD >= 0 { close(rootFD) }
        }
        guard directoryFD >= 0, rootFD >= 0 else {
            throw HelperError.runtime("cannot open the reservation directory or state root")
        }
        let staging = url.appendingPathExtension(reservation.claim_id + ".tmp")
        let fd = open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw HelperError.runtime("cannot stage reservation for \(name)") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var published = false
        defer {
            try? handle.close()
            if !published { unlink(staging.path) }
        }
        try handle.write(contentsOf: JSONEncoder().encode(reservation))
        try handle.synchronize()
        if renamex_np(staging.path, url.path, UInt32(RENAME_EXCL)) != 0 {
            if errno == EEXIST { throw HelperError.runtime("instance name is already reserved: \(name)") }
            throw HelperError.runtime("cannot publish reservation for \(name)")
        }
        published = true
        // An ambiguous sync failure retains the claim; no provider work starts.
        guard fsync(directoryFD) == 0, fsync(rootFD) == 0 else {
            throw HelperError.runtime("cannot synchronize reservation for \(name); claim retained")
        }
        return reservation
    }

    static func newOpaqueID() -> String {
        UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    private static func readReservation(root: URL, name: String) throws -> SpawnReservation? {
        let url = reservationURL(root: root, name: name)
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw HelperError.runtime("cannot read reservation for \(name)")
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else {
            throw HelperError.runtime("reservation is not a regular file")
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let data = try handle.read(upToCount: 4097), data.count <= 4096 else {
            throw HelperError.runtime("reservation is empty or too large")
        }
        let claim = try JSONDecoder().decode(SpawnReservation.self, from: data)
        guard claim.schema == 2, claim.name == name, claim.created_unix > 0 else {
            throw HelperError.runtime("reservation is not an exact spawn claim")
        }
        return claim
    }

    /// Release only the exact claimed bytes under the shared lifecycle lock.
    /// Older or unreadable records are evidence to preserve, not free slots.
    @discardableResult
    public static func releaseReservation(_ claim: SpawnReservation) -> Bool {
        let root = stateRoot()
        let lock = lockLifecycle(name: claim.name, root: root)
        guard lock >= 0 else { return false }
        defer { close(lock) }
        guard (try? readReservation(root: root, name: claim.name)) == claim else { return false }
        return unlink(reservationURL(root: root, name: claim.name).path) == 0
    }

    public static func reservationProvablyAbsent(name: String) -> Bool {
        guard (try? SpawnSpec.validateInstanceName(name)) != nil else { return false }
        var info = stat()
        return lstat(reservationURL(root: stateRoot(), name: name).path, &info) != 0
            && errno == ENOENT
    }

    static func reservationGeneration(name: String) -> String? {
        (try? readReservation(root: stateRoot(), name: name))?.binding.generation
    }

    /// Reads and decodes `<root>/<name>/instance.json`.
    public static func readInstance(name: String) throws -> (dir: URL, record: InstanceRecord) {
        try SpawnSpec.validateInstanceName(name)
        let dir = instanceDir(root: stateRoot(), name: name)
        let path = dir.appendingPathComponent("instance.json")
        guard let data = FileManager.default.contents(atPath: path.path) else {
            throw HelperError.absent("unknown instance: \(name)")
        }
        do {
            return (dir, try JSONDecoder().decode(InstanceRecord.self, from: data))
        } catch {
            throw HelperError.runtime("invalid instance metadata: \(error.localizedDescription)")
        }
    }

    /// Writes `<root>/<name>/instance.json` atomically (temp + rename) so
    /// concurrent `vmicro status` never observes a partial file.
    private static func lockLifecycle(name: String, root: URL = stateRoot()) -> Int32 {
        let locks = root.appendingPathComponent("locks", isDirectory: true)
        try? FileManager.default.createDirectory(at: locks, withIntermediateDirectories: true)
        let lock = locks.appendingPathComponent("\(name).lifecycle")
        let fd = open(lock.path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return -1 }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { close(fd); return -1 }
        return fd
    }

    public static func writeInstance(_ record: InstanceRecord, dir: URL, reservation: SpawnReservation? = nil) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let name = dir.lastPathComponent
        let root = dir.deletingLastPathComponent()
        let lock = lockLifecycle(name: name, root: root)
        guard lock >= 0 else { throw HelperError.runtime("instance lifecycle is busy") }
        defer { close(lock) }
        if let reservation {
            guard reservation.name == name, reservation.matches(record),
                  try readReservation(root: root, name: name) == reservation else {
                throw HelperError.runtime("instance does not match the reserved spawn")
            }
        }
        let final = dir.appendingPathComponent("instance.json")
        let stageID = reservation?.claim_id ?? String(getpid())
        let temp = dir.appendingPathComponent(".instance.json.tmp.\(stageID)")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(record)
        try data.write(to: temp)
        var published = false
        defer { if !published { unlink(temp.path) } }
        if reservation != nil {
            let file = try FileHandle(forWritingTo: temp)
            defer { try? file.close() }
            try file.synchronize()
        }
        // Never remove an existing marker to retry publication.
        guard renamex_np(temp.path, final.path, UInt32(RENAME_EXCL)) == 0 else {
            throw HelperError.runtime("cannot publish instance marker without replacing evidence: \(final.path)")
        }
        published = true
        if reservation != nil {
            // A durable marker takes over the name before the pending claim
            // is removed. Checkpoint errors retain the claim for recovery.
            for directory in [dir, root] {
                let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
                guard fd >= 0 else { throw HelperError.runtime("cannot open the instance marker directory") }
                defer { close(fd) }
                guard fsync(fd) == 0 else { throw HelperError.runtime("cannot synchronize the instance marker directory") }
            }
        }
    }


    /// Removes the bridge socket and the instance marker. The marker is
    /// removed only when it still belongs to `generation`: a late teardown
    /// of an older spawn must never delete a newer generation's record.
    /// Legacy records without a generation keep the plain removal.
    /// Best-effort: a missing file is not an error (stop stays idempotent).
    public static func cleanupInstance(
        dir: URL, socketPath: String?, generation: String?, attemptID: String? = nil,
        reservation: SpawnReservation? = nil, expectedRecord: InstanceRecord? = nil
    ) -> CleanupOutcome {
        let root = dir.deletingLastPathComponent()
        let lock = lockLifecycle(name: dir.lastPathComponent, root: root)
        guard lock >= 0 else { return .cleanupFailed }
        defer { close(lock) }
        let final = dir.appendingPathComponent("instance.json")
        let data: Data
        do {
            data = try Data(contentsOf: final)
        } catch {
            return FileManager.default.fileExists(atPath: final.path) ? .recordUnreadable : .recordAbsent
        }
        let current: InstanceRecord
        do {
            current = try JSONDecoder().decode(InstanceRecord.self, from: data)
        } catch {
            return .recordUnreadable
        }
        if current.generation != generation || socketPath != current.socket_path {
            return .generationMismatch
        }
        guard current.attempt_id == attemptID else { return .generationMismatch }
        if let reservation, !reservation.matches(current) { return .generationMismatch }
        if let expectedRecord, expectedRecord != current { return .generationMismatch }
        if current.spawn_claim_id != nil, reservation == nil, expectedRecord == nil { return .cleanupFailed }
        guard (try? confirmTerminalProof(
            root: root, name: dir.lastPathComponent, generation: generation,
            attemptID: attemptID, claimID: current.spawn_claim_id
        )) == true else {
            return .cleanupFailed
        }
        if unlink(current.socket_path) != 0, errno != ENOENT { return .cleanupFailed }
        if unlink(final.path) != 0 { return .cleanupFailed }
        return .confirmed
    }

    /// kill(pid, 0)-style liveness, matching the Rust `process_alive`
    /// (EPERM counts as alive: a process we cannot signal still exists).
    public static func processAlive(_ pid: UInt32) -> Bool {
        guard pid > 0, pid <= UInt32(Int32.max) else { return false }
        return kill(pid_t(pid), 0) == 0 || errno == EPERM
    }

    public static func processIdentity(pid: UInt32, expectedStart: UInt64?) -> ProcessIdentity {
        guard processAlive(pid) else { return .finished }
        guard let expectedStart, let actual = processStartToken(pid: pid), actual == expectedStart else {
            return .unknown
        }
        return .alive
    }

    static func socketOwnership(_ path: String) -> SocketOwnership {
        let url = URL(fileURLWithPath: path)
        let recordURL = url.deletingLastPathComponent().appendingPathComponent("instance.json")
        guard let data = FileManager.default.contents(atPath: recordURL.path),
              let record = try? JSONDecoder().decode(InstanceRecord.self, from: data) else { return .unknown }
        guard record.socket_path == path else { return .identityChanged }
        switch processIdentity(pid: record.pid, expectedStart: record.proc_start) {
        case .alive: return .active
        case .finished: return .stale
        case .unknown: return .unknown
        }
    }

    static func provesStaleSocketOwnership(_ path: String) -> Bool {
        socketOwnership(path) == .stale
    }

    public static func processStartToken(pid: UInt32) -> UInt64? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, Int32(pid)]
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0 else { return nil }
        let start = info.kp_proc.p_starttime
        return UInt64(start.tv_sec) * 1_000_000_000 + UInt64(start.tv_usec) * 1_000
    }

    public static func writeDiskRecord(_ record: DiskRecord, url: URL) throws {
        let name = url.deletingLastPathComponent().lastPathComponent
        let lock = lockLifecycle(name: name)
        guard lock >= 0 else { throw HelperError.runtime("instance lifecycle is busy") }
        defer { close(lock) }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let bytes = try JSONEncoder().encode(record)
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw HelperError.runtime("cannot create disk metadata: \(String(cString: strerror(errno)))")
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try handle.write(contentsOf: bytes)
        try handle.synchronize()
    }
}
