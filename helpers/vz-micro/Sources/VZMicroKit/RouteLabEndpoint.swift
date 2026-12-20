#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch
import Foundation
import Virtualization

// The private helper retains a neutral control endpoint; it does not arm,
// forward, change capabilities, or accept a public launch mode.
enum RouteLabRefusal: Error, Equatable {
    case protectedState, uncommittedAttempt, invalidDescriptors, sameSocketPair
    case unexpectedData, descriptorFlags, wrongVMOrPort, inheritedPairAlreadyClaimed, controlClock, parentLineage, controlEntropy, labBundleProfile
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

    private static func checked(_ fd: Int32, type: mode_t, privateRoot: Bool = false) throws -> Int32 {
        guard fd >= 0 else { throw RouteLabRefusal.protectedState }
        var opened = stat()
        guard fstat(fd, &opened) == 0, opened.st_mode & S_IFMT == type,
              opened.st_uid == geteuid(),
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

    static func prove(
        _ resolved: ResolvedSpawn, state: URL = StateStore.stateRoot()
    ) throws -> RouteLabAttemptBinding {
        // No pathname is accepted from the inherited route carrier; these
        // are already resolved lifecycle resources in an owner-private root.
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
        guard flock(lock, LOCK_SH | LOCK_NB) == 0 else { throw RouteLabRefusal.protectedState }
        try absent(root, path: ["reservations", "\(name).json"][...])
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
        return binding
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

    fileprivate func claimControlForRetainedEndpoint() throws -> Int32 {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !bound, let control, let data else { throw RouteLabRefusal.inheritedPairAlreadyClaimed }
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
