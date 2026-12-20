#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch
import Foundation
import Virtualization

// The private helper retains a neutral control endpoint; it does not arm,
// forward, change capabilities, or accept a public launch mode.
enum RouteLabRefusal: Error, Equatable {
    case protectedState, uncommittedAttempt, invalidDescriptors, sameSocketPair
    case unexpectedData, descriptorFlags, wrongVMOrPort, inheritedPairAlreadyClaimed, controlClock, parentLineage, controlEntropy, labBundleProfile, handoffUncertain
}

struct RouteLabAttemptBinding: Equatable {
    let name: String
    let owner: String
    let generation: String
    let attempt: String
    let disk: String
    let claim: String

    init(resolved: ResolvedSpawn, record: InstanceRecord, pid: UInt32, birth: UInt64) throws {
        func hex(_ token: String?, sizes: ClosedRange<Int>) -> Bool {
            guard let token, sizes.contains(token.utf8.count) else { return false }
            return token.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }

        let spec = resolved.spec
        guard (try? spec.validate()) != nil,
              let owner = spec.owner_run_id, let attempt = spec.attempt_id,
              let disk = resolved.reservation.diskID,
              spec.name == resolved.name, spec.generation == resolved.generation,
              spec.overlay == resolved.bootDisk, !resolved.bootDiskReadOnly,
              resolved.reservation.name == resolved.name,
              resolved.reservation.generation == resolved.generation,
              hex(resolved.generation, sizes: 1...64), hex(attempt, sizes: 32...32),
              hex(disk, sizes: 32...32), hex(resolved.reservation.claim_id, sizes: 32...32),
              record.pid == pid, pid > 1, birth > 0, record.proc_start == birth,
              record.created_unix > 0,
              record.socket_path == resolved.socketPath, record.image == resolved.bootDisk,
              record.attempt_id == attempt, record.generation == resolved.generation,
              record.owner_run_id == owner, record.disk_id == disk,
              resolved.reservation.matchesRouteLabRecord(record) else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        name = resolved.name
        self.owner = owner
        generation = resolved.generation
        self.attempt = attempt
        self.disk = disk
        claim = resolved.reservation.claim_id
    }
}

enum RouteLabCommittedSnapshot {
    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
    private static let readFlags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK

    private static func noExtendedACL(_ fd: Int32) -> Bool {
        errno = 0
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else { return errno == ENOENT }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        errno = 0
        let result = acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry)
        return result == -1 && errno == EINVAL
    }

    private static func exactMode(_ fd: Int32, _ mode: mode_t) -> Bool {
        var info = stat()
        return fstat(fd, &info) == 0 && info.st_mode & 0o7777 == mode
    }

    private static func checked(_ fd: Int32, type: mode_t, privateRoot: Bool = false) throws -> Int32 {
        guard fd >= 0 else { throw RouteLabRefusal.protectedState }
        var opened = stat()
        guard fstat(fd, &opened) == 0, opened.st_mode & S_IFMT == type,
              opened.st_uid == geteuid(), noExtendedACL(fd),
              opened.st_mode & (privateRoot ? 0o077 : 0o022) == 0,
              type != S_IFREG || opened.st_nlink == 1 else {
            close(fd)
            throw RouteLabRefusal.protectedState
        }
        return fd
    }

    private static func absent(_ root: Int32, path: ArraySlice<String>) throws {
        guard let first = path.first else { throw RouteLabRefusal.protectedState }
        if path.count == 1 {
            var marker = stat()
            guard fstatat(root, first, &marker, AT_SYMLINK_NOFOLLOW) < 0, errno == ENOENT else {
                throw RouteLabRefusal.uncommittedAttempt
            }
        } else {
            let fd = openat(root, first, directoryFlags)
            if fd < 0 && errno == ENOENT { return }
            let directory = try checked(fd, type: S_IFDIR)
            defer { close(directory) }
            try absent(directory, path: path.dropFirst())
        }
    }

    private static func readRecord<T: Decodable>(
        _ type: T.Type, from instance: Int32, leaf: String
    ) throws -> T {
        let fd = try checked(openat(instance, leaf, readFlags), type: S_IFREG)
        defer { close(fd) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let bytes = try handle.read(upToCount: 4097), !bytes.isEmpty, bytes.count <= 4096,
              let record = try? JSONDecoder().decode(type, from: bytes) else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        return record
    }

    private static func withLifecycle<T>(
        _ resolved: ResolvedSpawn, state: URL, exclusive: Bool,
        body: (Int32, String, RouteLabAttemptBinding) throws -> T
    ) throws -> T {
        let name = resolved.name
        let pid = UInt32(getpid())
        guard (try? SpawnSpec.validateInstanceName(name)) != nil,
              let attempt = resolved.spec.attempt_id,
              attempt.utf8.count == 32,
              attempt.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let digest = resolved.spec.image_digest,
              digest.hasPrefix("sha256:"), digest.utf8.count == 71,
              digest.utf8.dropFirst(7).allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              StateStore.instanceDir(root: state, name: name).path == resolved.instanceDir,
              resolved.bootDisk == URL(fileURLWithPath: resolved.instanceDir, isDirectory: true)
                .appendingPathComponent("overlay.img").path,
              let birth = StateStore.processStartToken(pid: pid), birth > 0 else {
            throw RouteLabRefusal.uncommittedAttempt
        }

        let root = try checked(open(state.path, directoryFlags), type: S_IFDIR, privateRoot: true)
        defer { close(root) }
        let locks = try checked(openat(root, "locks", directoryFlags), type: S_IFDIR)
        defer { close(locks) }
        let lock = try checked(openat(locks, "\(name).lifecycle", readFlags), type: S_IFREG)
        defer { close(lock) }
        guard flock(lock, (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) == 0
        else { throw RouteLabRefusal.protectedState }
        try absent(root, path: ["terminals", name, "\(attempt).json"][...])
        try absent(root, path: ["terminals", "\(name).json"][...])
        try absent(root, path: ["receipts", name, "\(attempt).json"][...])

        let instance = try checked(openat(root, name, directoryFlags), type: S_IFDIR)
        defer { close(instance) }
        let record = try readRecord(InstanceRecord.self, from: instance, leaf: "instance.json")
        let binding = try RouteLabAttemptBinding(resolved: resolved, record: record, pid: pid, birth: birth)
        let disk = try readRecord(DiskRecord.self, from: instance, leaf: "disk.json")
        guard disk.disk_id == binding.disk, disk.image_digest == digest else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        let overlay = try checked(openat(instance, "overlay.img", readFlags), type: S_IFREG)
        close(overlay)
        return try body(root, attempt, binding)
    }

    static func prove(
        _ resolved: ResolvedSpawn, state: URL = StateStore.stateRoot()
    ) throws -> RouteLabAttemptBinding {
        try withLifecycle(resolved, state: state, exclusive: false) { root, attempt, binding in
            try absent(root, path: ["reservations", "\(resolved.name).json"][...])
            let handoffs = try checked(openat(root, "route-lab-handoffs", directoryFlags),
                                       type: S_IFDIR, privateRoot: true)
            defer { close(handoffs) }
            guard exactMode(handoffs, 0o700) else { throw RouteLabRefusal.protectedState }
            try absent(handoffs, path: ["\(attempt).pending"][...])
            let archive = try checked(openat(handoffs, "\(attempt).json", readFlags), type: S_IFREG,
                                      privateRoot: true)
            defer { close(archive) }
            let data = try reservationBytes(archive, expected: resolved.reservation)
            guard !data.isEmpty else { throw RouteLabRefusal.uncommittedAttempt }
            return binding
        }
    }

    // Internal deterministic fault points used only by tests. Public startup
    // cannot request them and never retries a failed transaction.
    enum HandoffTestFault { case beforePublish, beforeRelease }

    /// Schema 2 is emitted by the helper with these nine unescaped ASCII
    /// keys. JSONDecoder alone could collapse duplicate object keys; reject
    /// those before parsing. Values remain the decoder's responsibility.
    private static func exactReservationKeys(_ bytes: Data) -> Bool {
        let expected: Set<String> = ["schema", "claim_id", "created_unix", "binding", "name",
                                    "generation", "owner_run_id", "attempt_id", "disk_id"]
        let octets = Array(bytes)
        var verified: Set<String> = []
        var cursor = 0
        while cursor < octets.count {
            guard octets[cursor] == 34 else { cursor += 1; continue }
            cursor += 1
            let start = cursor
            var escaped = false
            while cursor < octets.count && octets[cursor] != 34 {
                if octets[cursor] == 92 { escaped = true; cursor += 1 }
                cursor += 1
            }
            guard cursor < octets.count else { return false }
            let end = cursor
            cursor += 1
            var next = cursor
            while next < octets.count && [UInt8(9), 10, 13, 32].contains(octets[next]) { next += 1 }
            if next < octets.count && octets[next] == 58 {
                guard !escaped, let key = String(bytes: octets[start..<end], encoding: .utf8),
                      expected.contains(key), verified.insert(key).inserted else { return false }
            }
        }
        return verified == expected
    }

    private static func reservationBytes(_ fd: Int32, expected: SpawnReservation) throws -> Data {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & 0o7777 == 0o600,
              lseek(fd, 0, SEEK_SET) == 0
        else { throw RouteLabRefusal.uncommittedAttempt }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let bytes = try file.read(upToCount: 4097), !bytes.isEmpty, bytes.count <= 4096,
              exactReservationKeys(bytes), let claim = try? JSONDecoder().decode(SpawnReservation.self, from: bytes),
              claim.isRouteLabSchema2, claim == expected else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        return bytes
    }

    private static func stillExact(_ fd: Int32, in directory: Int32, leaf: String) -> Bool {
        var a = stat(), b = stat()
        return fstat(fd, &a) == 0 && fstatat(directory, leaf, &b, AT_SYMLINK_NOFOLLOW) == 0
            && a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_nlink == 1
            && a.st_mode == b.st_mode && a.st_uid == b.st_uid
    }

    static func publishHandoffAndRelease(
        _ resolved: ResolvedSpawn, state: URL = StateStore.stateRoot(),
        fault: HandoffTestFault? = nil
    ) throws {
        _ = try RouteLabBundleRole.preflight(resolved.spec)
        guard resolved.name.lowercased() != "route-lab-handoffs" else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        try withLifecycle(resolved, state: state, exclusive: true) { root, attempt, _ in
            let reservations = try checked(openat(root, "reservations", directoryFlags), type: S_IFDIR)
            defer { close(reservations) }
            let leaf = "\(resolved.name).json"
            let active = try checked(openat(reservations, leaf, readFlags), type: S_IFREG,
                                     privateRoot: true)
            defer { close(active) }
            let bytes = try reservationBytes(active, expected: resolved.reservation)

            guard mkdirat(root, "route-lab-handoffs", 0o700) == 0 || errno == EEXIST
            else { throw RouteLabRefusal.handoffUncertain }
            let handoffs = try checked(openat(root, "route-lab-handoffs", directoryFlags),
                                       type: S_IFDIR, privateRoot: true)
            defer { close(handoffs) }
            guard exactMode(handoffs, 0o700) else { throw RouteLabRefusal.protectedState }
            let final = "\(attempt).json"
            try absent(handoffs, path: [final][...])
            let stage = "\(attempt).pending"
            let out = openat(handoffs, stage, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
            guard out >= 0 else { throw RouteLabRefusal.handoffUncertain }
            defer { close(out) }
            // A staged/published file is retained on any uncertain failure.
            guard fchmod(out, 0o600) == 0, noExtendedACL(out) else { throw RouteLabRefusal.handoffUncertain }
            let output = FileHandle(fileDescriptor: out, closeOnDealloc: false)
            try output.write(contentsOf: bytes)
            guard fsync(out) == 0, fault != .beforePublish,
                  renameatx_np(handoffs, stage, handoffs, final, UInt32(RENAME_EXCL)) == 0,
                  fsync(handoffs) == 0, fsync(root) == 0
            else { throw RouteLabRefusal.handoffUncertain }
            guard fault != .beforeRelease, stillExact(active, in: reservations, leaf: leaf),
                  try reservationBytes(active, expected: resolved.reservation) == bytes,
                  unlinkat(reservations, leaf, 0) == 0,
                  fsync(reservations) == 0, fsync(root) == 0
            else { throw RouteLabRefusal.handoffUncertain }
        }
    }
}

extension StateStore {
    package static func publishRouteLabHandoffAndRelease(_ resolved: ResolvedSpawn) throws {
        try RouteLabCommittedSnapshot.publishHandoffAndRelease(resolved)
    }
}

enum RouteLabDescriptorInspection {
    private struct Endpoints {
        let socket: UInt64
        let peer: UInt64
    }

    private static func endpoints(_ fd: Int32) throws -> Endpoints {
        let size = Int32(MemoryLayout<socket_fdinfo>.size)
        var inspected = socket_fdinfo()
        // Same process, kernel socket object identities only. These values
        // are not peer PID evidence, do not leave this function, and are not
        // stored, compared across reopen, or accepted from any caller.
        guard proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &inspected, size) == size,
              inspected.psi.soi_family == AF_UNIX,
              inspected.psi.soi_type == SOCK_STREAM,
              inspected.psi.soi_kind == SOCKINFO_UN,
              inspected.psi.soi_so != 0,
              inspected.psi.soi_proto.pri_un.unsi_conn_so != 0 else {
            throw RouteLabRefusal.invalidDescriptors
        }
        return Endpoints(socket: inspected.psi.soi_so, peer: inspected.psi.soi_proto.pri_un.unsi_conn_so)
    }

    /// Pure inspection: does not close or consume any supplied descriptors.
    /// Internal arbitrary-number entry aids native fixture tests; adoption
    /// itself accepts only the two fixed child-local roles.
    static func check(_ control: Int32, _ data: Int32) throws {
        guard control >= 3, data >= 3 else { throw RouteLabRefusal.invalidDescriptors }
        let a = try endpoints(control)
        let b = try endpoints(data)
        guard Set([a.socket, a.peer, b.socket, b.peer]).count == 4 else {
            throw RouteLabRefusal.sameSocketPair
        }
        for fd in [control, data] {
            var byte: UInt8 = 0
            let n = recv(fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK)
            if n > 0 { throw RouteLabRefusal.unexpectedData }
            guard n < 0, errno == EAGAIN || errno == EWOULDBLOCK else {
                throw RouteLabRefusal.invalidDescriptors
            }
        }
    }

    static func harden(_ fd: Int32) throws {
        let descriptor = fcntl(fd, F_GETFD)
        let status = fcntl(fd, F_GETFL)
        guard descriptor >= 0, status >= 0,
              fcntl(fd, F_SETFD, descriptor | FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, status | O_NONBLOCK) == 0 else {
            throw RouteLabRefusal.descriptorFlags
        }
    }
}

/// Child-local launch capabilities, captured before spawn-side work can
/// recycle a slot. A compiled lab helper does not infer intent from JSON,
/// process environment, or a flag. Both slots absent means no lab request.
package final class RouteLabLaunchPair {
    enum Presence: Equatable {
        case absent
        case present
        case invalid
    }

    private static var captured = false // helper's main thread; never reset
    private var control: Int32?
    private var data: Int32?
    private var bound = false
    private var handoffStarted = false
    private var handoffDurable = false
    private let parentLineage: RouteLabParentLineage

    private init(control: Int32, data: Int32, parentLineage: RouteLabParentLineage) {
        self.control = control
        self.data = data
        self.parentLineage = parentLineage
    }

    static func requested(_ control: Presence, _ data: Presence) throws -> Bool {
        switch (control, data) {
        case (.absent, .absent): return false
        case (.present, .present): return true
        default: throw RouteLabRefusal.invalidDescriptors
        }
    }

    private static func presence(_ fd: Int32) -> Presence {
        if fcntl(fd, F_GETFD) >= 0 { return .present }
        return errno == EBADF ? .absent : .invalid
    }

    package static func captureInherited() throws -> RouteLabLaunchPair? {
        precondition(Thread.isMainThread)
        guard !captured else { throw RouteLabRefusal.inheritedPairAlreadyClaimed }
        captured = true
        let control: Int32 = 3
        let data: Int32 = 4
        guard try requested(presence(control), presence(data)) else { return nil }
        try RouteLabDescriptorInspection.check(control, data)
        let lineage = try RouteLabParentLineage.prove(controlFD: control, dataFD: data)
        try RouteLabDescriptorInspection.harden(control)
        try RouteLabDescriptorInspection.harden(data)
        try lineage.revalidate(controlFD: control, dataFD: data)
        return RouteLabLaunchPair(control: control, data: data, parentLineage: lineage)
    }

    package func requirePinnedFreshBundle(_ spec: SpawnSpec) throws {
        precondition(Thread.isMainThread)
        _ = try RouteLabBundleRole.preflight(spec)
    }

    package func publishHandoffAndRelease(_ resolved: ResolvedSpawn) throws {
        precondition(Thread.isMainThread)
        guard !handoffStarted, !bound, let control, let data
        else { throw RouteLabRefusal.handoffUncertain }
        handoffStarted = true
        try parentLineage.revalidate(controlFD: control, dataFD: data)
        try StateStore.publishRouteLabHandoffAndRelease(resolved)
        try parentLineage.revalidate(controlFD: control, dataFD: data)
        handoffDurable = true
    }

    fileprivate func claimControlForRetainedEndpoint() throws -> Int32 {
        dispatchPrecondition(condition: .onQueue(.main))
        guard handoffDurable, !bound, let control, let data else { throw RouteLabRefusal.handoffUncertain }
        // Refuse input that arrived before the committed VM can be retained.
        try RouteLabDescriptorInspection.check(control, data)
        try parentLineage.revalidate(controlFD: control, dataFD: data)
        bound = true
        return control
    }

    fileprivate func proveHeldParentLineage() throws {
        dispatchPrecondition(condition: .onQueue(.main))
        guard let control, let data else { throw RouteLabRefusal.parentLineage }
        try parentLineage.revalidate(controlFD: control, dataFD: data)
    }

    fileprivate func requireQuiescentDataFD() throws {
        dispatchPrecondition(condition: .onQueue(.main))
        guard let data else { throw RouteLabRefusal.invalidDescriptors }
        var status = pollfd(fd: data, events: Int16(POLLIN), revents: 0)
        // Never consume, inspect, or relay payload. Even early pending data
        // or hangup disqualifies this still-unarmed handoff.
        guard poll(&status, 1, 0) == 0 else { throw RouteLabRefusal.unexpectedData }
    }

    fileprivate func closeOwnedPair() {
        let controlOwner = control
        let dataOwner = data
        control = nil
        data = nil
        if let controlOwner { close(controlOwner) }
        if let dataOwner { close(dataOwner) }
    }

    func invalidate() {
        dispatchPrecondition(condition: .onQueue(.main))
        closeOwnedPair()
    }

    // Also handles a preboot throw while Helper.spawn is still on the main
    // thread. No VZ connection can be owned before Retained... is constructed.
    deinit {
        precondition(Thread.isMainThread)
        closeOwnedPair()
    }
}

/// Main-queue owner for the still-dormant private route endpoint. No
/// descriptor accessor or arming operation is exposed pending the parent's
/// launch/handshake contract.
final class RetainedRouteLabEndpoint {
    let binding: RouteLabAttemptBinding
    private var transport: VZRouteTransport?
    private var pair: RouteLabLaunchPair?
    private var controlSession: RouteLabControlEndpoint?

    private init(binding: RouteLabAttemptBinding, transport: VZRouteTransport, pair: RouteLabLaunchPair) {
        self.binding = binding
        self.transport = transport
        self.pair = pair
    }

    static func retain(
        resolved: ResolvedSpawn, machine: VZVirtualMachine, device: VZVirtioSocketDevice,
        inherited pair: RouteLabLaunchPair
    ) throws -> RetainedRouteLabEndpoint {
        dispatchPrecondition(condition: .onQueue(.main))
        let role = try RouteLabBundleRole.preflight(resolved.spec)
        let binding = try RouteLabCommittedSnapshot.prove(resolved)
        guard machine.state == .running,
              let route = VZRouteTransport(
                retainedMachine: machine, retainedDevice: device, managementPort: resolved.vsockPort
              ) else { throw RouteLabRefusal.wrongVMOrPort }
        let fd = try pair.claimControlForRetainedEndpoint()
        let endpoint = RetainedRouteLabEndpoint(binding: binding, transport: route, pair: pair)
        do {
            let control = try RouteLabControlEndpoint(fd: fd, attempt: binding.attempt, role: role,
                ownsExactAttempt: { [weak machine, weak pair] in
                    guard let pair, machine?.state == .running else { return false }
                    do {
                        try pair.proveHeldParentLineage()
                        try pair.requireQuiescentDataFD()
                        guard try RouteLabCommittedSnapshot.prove(resolved) == binding else { return false }
                        try pair.proveHeldParentLineage()
                        try pair.requireQuiescentDataFD()
                        return machine?.state == .running
                    } catch {
                        return false
                    }
                },
                didEnd: { [weak endpoint] in endpoint?.invalidateBeforeVMStops() })
            endpoint.controlSession = control
            control.start()
        } catch {
            endpoint.invalidateBeforeVMStops()
            throw error
        }
        return endpoint
    }

    func invalidateBeforeVMStops() {
        dispatchPrecondition(condition: .onQueue(.main))
        controlSession?.invalidate()
        controlSession = nil
        transport?.invalidate()
        transport = nil
        pair?.invalidate()
        pair = nil
    }

    deinit {
        dispatchPrecondition(condition: .onQueue(.main))
        precondition(transport == nil, "invalidate the route lab endpoint on the VM queue")
    }
}
#endif
