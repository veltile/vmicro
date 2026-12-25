import Darwin
import Foundation

/// A separate local control channel, never bridged to the guest. The launch
/// claim binds an attempt, not a privilege boundary between same-UID processes.
public final class StopControl {
    private static let scope = "ctl"
    private static let leaf = "stop"
    private static let acknowledgment = Array("VZCT1|ACCEPTED\n".utf8)
    private static let armedAcknowledgment = Array("VZCT2|ARMED\n".utf8)
    private let request: [UInt8]
    private let managed: Bool
    private let listener: Int32
    private let directory: Int32
    private let device: dev_t
    private let inode: ino_t
    private let queue = DispatchQueue(label: "vz-micro.stop-control")
    private var source: DispatchSourceRead?
    private var accepted = false

    package static func requestBytes(name: String, record: InstanceRecord) throws -> [UInt8] {
        try SpawnSpec.validateInstanceName(name)
        if let owner = record.owner_run_id { try SpawnSpec.validateInstanceName(owner) }
        func hex(_ value: String, _ length: ClosedRange<Int>) -> Bool {
            length.contains(value.utf8.count) && value.utf8.allSatisfy {
                (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
            }
        }
        guard let generation = record.generation, hex(generation, 1...64),
              let claim = record.spawn_claim_id, hex(claim, 32...32),
              claim.utf8.contains(where: { $0 != 48 }),
              let birth = record.proc_start, birth != 0,
              record.pid > 1, record.pid <= UInt32(Int32.max),
              record.attempt_id.map({ hex($0, 32...32) }) ?? true,
              record.disk_id.map({ hex($0, 32...32) }) ?? true else {
            throw HelperError.runtime("exact stop-control launch binding is absent or invalid")
        }
        let managed = record.owner_run_id != nil
        if managed {
            guard let attempt = record.attempt_id, record.disk_id != nil,
                  validShutdownBootIdentity(attempt), validShutdownBootIdentity(claim) else {
                throw HelperError.runtime("incomplete managed stop-control launch identity")
            }
        } else if record.attempt_id != nil {
            throw HelperError.runtime("partial managed stop-control identity")
        }
        return Array([
            managed ? "VZCT2" : "VZCT1", managed ? "ARM" : "STOP", name, generation, record.owner_run_id ?? "",
            record.attempt_id ?? "", record.disk_id ?? "", claim, String(record.pid), String(birth)
        ].joined(separator: "|").appending("\n").utf8)
    }

    package static func validShutdownBootIdentity(_ value: String) -> Bool {
        value.utf8.count == 32 && value.utf8.allSatisfy {
            (48...57).contains($0) || (97...102).contains($0)
        } && value.utf8.contains { $0 != 48 }
    }

    package static func matchesExactFrame(_ received: [UInt8], expected: [UInt8]) -> Bool {
        received == expected
    }

    package static func permitsManagedArm(
        ownedLaunch: Bool, vmRunning: Bool, activePair: Bool, alreadyStopping: Bool
    ) -> Bool {
        ownedLaunch && vmRunning && activePair && !alreadyStopping
    }

    package static func confirmedGuestStop(
        sameMachine: Bool, acceptedControl: Bool, guestDidStop: Bool, stopped: Bool, failed: Bool
    ) -> Bool {
        sameMachine && acceptedControl && guestDidStop && stopped && !failed
    }

    package static func retainRunnerState(managed: Bool, controlled: Bool) -> Bool {
        managed && controlled
    }

    private static func endpoint(_ instanceDir: String) -> String {
        URL(fileURLWithPath: instanceDir, isDirectory: true)
            .appendingPathComponent(scope, isDirectory: true).appendingPathComponent(leaf).path
    }

    private static func openPrivateDirectory(_ path: String, create: Bool) throws -> Int32 {
        let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        let instance = open(path, flags)
        guard instance >= 0 else { throw channelFailure() }
        defer { close(instance) }
        var owner = stat()
        guard fstat(instance, &owner) == 0, owner.st_uid == geteuid(),
              owner.st_mode & 0o022 == 0 else { throw channelFailure() }
        if create, mkdirat(instance, scope, 0o700) != 0, errno != EEXIST {
            throw HelperError.runtime("cannot create private stop-control namespace")
        }
        let fd = openat(instance, scope, flags)
        guard fd >= 0 else { throw channelFailure() }
        var status = stat()
        guard fstat(fd, &status) == 0, status.st_uid == geteuid(), status.st_dev == owner.st_dev,
              status.st_mode & 0o777 == 0o700 else {
            close(fd)
            throw HelperError.runtime("stop-control requires an owner-private namespace")
        }
        return fd
    }

    public init(name: String, instanceDir: String, record: InstanceRecord) throws {
        request = try Self.requestBytes(name: name, record: record)
        managed = record.owner_run_id != nil
        var address = try Self.address(Self.endpoint(instanceDir))
        let parent = try Self.openPrivateDirectory(instanceDir, create: true)
        var keepDirectory = false
        defer { if !keepDirectory { close(parent) } }
        let fd = try Self.openSocket()
        var keepListener = false
        defer { if !keepListener { close(fd) } }
        guard Self.withSocketAddress(&address, { Darwin.bind(fd, $0, $1) }) == 0 else {
            // No unlink or adoption, even if a dial says it is inactive.
            throw HelperError.runtime("cannot bind fresh stop-control endpoint")
        }
        var status = stat()
        guard fstatat(parent, Self.leaf, &status, AT_SYMLINK_NOFOLLOW) == 0,
              status.st_mode & S_IFMT == S_IFSOCK, status.st_uid == geteuid(),
              Darwin.listen(fd, 4) == 0 else {
            throw HelperError.runtime("cannot verify stop-control endpoint")
        }
        listener = fd
        directory = parent
        device = status.st_dev
        inode = status.st_ino
        keepListener = true
        keepDirectory = true
    }

    deinit {
        if let source { source.cancel() } else { close(listener) }
        close(directory)
    }

    /// The handler receives neither wire bytes nor a caller-selected target.
    /// It is dispatched once at most and only on the helper main queue.
    public func arm(onAccepted: @escaping () -> Void, armManaged: @escaping () -> Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard source == nil else { return }
        let newSource = DispatchSource.makeReadSource(fileDescriptor: listener, queue: queue)
        newSource.setCancelHandler { [listener] in _ = close(listener) }
        newSource.setEventHandler { [weak self] in
            self?.acceptOne(onAccepted: onAccepted, armManaged: armManaged)
        }
        source = newSource
        newSource.resume()
    }

    private func acceptOne(onAccepted: @escaping () -> Void, armManaged: @escaping () -> Bool) {
        let peer = accept(listener, nil, nil)
        guard peer >= 0 else { return }
        defer { close(peer) }
        guard !accepted, Self.configure(peer), Self.peerUID(peer) == geteuid() else { return }
        let deadline = DispatchTime.now().uptimeNanoseconds + 2_000_000_000
        do {
            let bytes = try Self.read(peer, length: request.count, deadline: deadline)
            guard Self.matchesExactFrame(bytes, expected: request) else { return }
            try Self.requireEOF(peer, deadline: deadline)
            if managed {
                // The observer must actually be latched before ARMED can be
                // sent. No provider stop, signal, or guest command is sent here.
                let armed = DispatchQueue.main.sync {
                    DispatchTime.now().uptimeNanoseconds < deadline && armManaged()
                }
                guard armed else { return }
                // If ACK cannot be delivered, preserve the armed HOLD.
                accepted = true
                try Self.write(peer, bytes: Self.armedAcknowledgment, deadline: deadline)
                return
            }
            // An unwritable ACK does not authorize a provider effect. A
            // client that loses a written ACK cannot assume no effect.
            try Self.write(peer, bytes: Self.acknowledgment, deadline: deadline)
            accepted = true
            DispatchQueue.main.async(execute: onAccepted)
        } catch {
            return
        }
    }

    /// Called only after the independently recorded terminal outcome.
    func removeAfterTerminal() {
        dispatchPrecondition(condition: .onQueue(.main))
        source?.cancel()
        var current = stat()
        guard fstatat(directory, Self.leaf, &current, AT_SYMLINK_NOFOLLOW) == 0,
              current.st_dev == device, current.st_ino == inode,
              current.st_mode & S_IFMT == S_IFSOCK, current.st_uid == geteuid() else { return }
        _ = unlinkat(directory, Self.leaf, 0)
    }

    /// Direct helper client. No numeric signal and no pathname cleanup.
    /// Requires invocation ACK, independent exact process exit and the
    /// saved authenticated provider terminal checkpoint, in that order.
    public static func requestStop(name: String, instanceDir: String, record: InstanceRecord) throws {
        guard record.owner_run_id == nil, record.attempt_id == nil else { throw channelFailure() }
        let bytes = try requestBytes(name: name, record: record)
        let heldDirectory = try openPrivateDirectory(instanceDir, create: false)
        defer { close(heldDirectory) }
        let fd = try openSocket()
        defer { close(fd) }
        let deadline = DispatchTime.now().uptimeNanoseconds + 2_000_000_000
        var target = try address(endpoint(instanceDir))
        let connected = withSocketAddress(&target) { Darwin.connect(fd, $0, $1) }
        if connected != 0 {
            guard errno == EINPROGRESS || errno == EAGAIN else { throw channelFailure() }
            try wait(fd, for: Int16(POLLOUT), deadline: deadline)
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0,
                  Int(length) == MemoryLayout<Int32>.size, error == 0 else { throw channelFailure() }
        }
        func requirePeer() throws {
            guard peerUID(fd) == geteuid(), peerPID(fd) == pid_t(record.pid),
                  StateStore.processIdentity(pid: record.pid, expectedStart: record.proc_start) == .alive,
                  peerPID(fd) == pid_t(record.pid) else { throw channelFailure() }
        }
        try requirePeer()
        let watch = try observeExit(pid: record.pid)
        defer { close(watch) }
        try requirePeer()
        try write(fd, bytes: bytes, deadline: deadline)
        guard shutdown(fd, SHUT_WR) == 0,
              try read(fd, length: acknowledgment.count, deadline: deadline) == acknowledgment else {
            throw channelFailure()
        }
        try requireEOF(fd, deadline: deadline)
        try waitForExit(watch, pid: record.pid,
                        deadline: DispatchTime.now().uptimeNanoseconds + 8_000_000_000)
        try StateStore.confirmAuthenticatedStop(name: name, record: record)
    }

    private static func observeExit(pid: UInt32) throws -> Int32 {
        let watch = kqueue()
        guard watch >= 0 else { throw channelFailure() }
        var registration = kevent64_s()
        registration.ident = UInt64(pid)
        registration.filter = Int16(EVFILT_PROC)
        registration.flags = UInt16(EV_ADD | EV_ENABLE | EV_ONESHOT)
        registration.fflags = UInt32(NOTE_EXIT)
        if fcntl(watch, F_SETFD, FD_CLOEXEC) != 0 ||
            kevent64(watch, &registration, 1, nil, 0, 0, nil) != 0 {
            close(watch)
            throw channelFailure()
        }
        return watch
    }

    private static func waitForExit(_ watch: Int32, pid: UInt32, deadline: UInt64) throws {
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw channelFailure() }
            let left = deadline - now
            var timer = timespec(tv_sec: Int(left / 1_000_000_000), tv_nsec: Int(left % 1_000_000_000))
            var event = kevent64_s()
            let count = kevent64(watch, nil, 0, &event, 1, 0, &timer)
            if count < 0 && errno == EINTR { continue }
            guard count == 1, event.ident == UInt64(pid), event.filter == Int16(EVFILT_PROC),
                  event.flags & UInt16(EV_ERROR) == 0, event.fflags & UInt32(NOTE_EXIT) != 0 else {
                throw channelFailure()
            }
            return
        }
    }

    private static func openSocket() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw channelFailure() }
        guard configure(fd) else { close(fd); throw channelFailure() }
        return fd
    }

    private static func configure(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFL)
        var yes: Int32 = 1
        return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
            && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
            && setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) == 0
    }

    private static func peerUID(_ fd: Int32) -> uid_t? {
        var uid: uid_t = 0
        var group: gid_t = 0
        return getpeereid(fd, &uid, &group) == 0 ? uid : nil
    }

    private static func peerPID(_ fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0,
              Int(length) == MemoryLayout<pid_t>.size, pid > 1 else { return nil }
        return pid
    }

    private static func address(_ path: String) throws -> sockaddr_un {
        let bytes = Array(path.utf8)
        guard path.hasPrefix("/"), !bytes.contains(0), bytes.count <= UnixSocket.maxPathBytes else {
            throw HelperError.runtime("invalid stop-control endpoint")
        }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return address
    }

    private static func withSocketAddress<Result>(
        _ value: inout sockaddr_un, _ use: (UnsafePointer<sockaddr>, socklen_t) -> Result
    ) -> Result {
        withUnsafePointer(to: &value) { address in
            address.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                use($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    private static func channelFailure() -> HelperError {
        HelperError.runtime("exact stop-control exchange failed or timed out; no terminal confirmation")
    }

    private static func wait(_ fd: Int32, for operation: Int16, deadline: UInt64) throws {
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw channelFailure() }
            let remaining = (deadline - now + 999_999) / 1_000_000
            var descriptor = pollfd(fd: fd, events: operation, revents: 0)
            let result = poll(&descriptor, 1, Int32(remaining))
            if result < 0 && errno == EINTR { continue }
            guard result > 0, descriptor.revents & (operation | Int16(POLLHUP)) != 0 else {
                throw channelFailure()
            }
            return
        }
    }

    private static func read(_ fd: Int32, length: Int, deadline: UInt64) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: length)
        var used = 0
        while used < length {
            try wait(fd, for: Int16(POLLIN), deadline: deadline)
            let count = bytes.withUnsafeMutableBytes {
                recv(fd, $0.baseAddress!.advanced(by: used), length - used, 0)
            }
            if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard count > 0 else { throw channelFailure() }
            used += count
        }
        return bytes
    }

    private static func requireEOF(_ fd: Int32, deadline: UInt64) throws {
        while true {
            try wait(fd, for: Int16(POLLIN), deadline: deadline)
            var byte: UInt8 = 0
            let count = recv(fd, &byte, 1, 0)
            if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard count == 0 else { throw channelFailure() }
            return
        }
    }

    private static func write(_ fd: Int32, bytes: [UInt8], deadline: UInt64) throws {
        var used = 0
        while used < bytes.count {
            try wait(fd, for: Int16(POLLOUT), deadline: deadline)
            let count = bytes.withUnsafeBytes {
                send(fd, $0.baseAddress!.advanced(by: used), bytes.count - used, 0)
            }
            if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard count > 0 else { throw channelFailure() }
            used += count
        }
    }
}
