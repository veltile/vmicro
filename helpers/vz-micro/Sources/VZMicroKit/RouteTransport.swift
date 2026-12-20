import Darwin
import Dispatch
import Foundation
import Virtualization

// Internal transport numbers, not a public protocol/configuration promise.
// This file has no VMRuntime call site; neither listener nor connect is armed.
enum VZRoutePorts {
    static let ingress: UInt32 = 1025
    static let service: UInt32 = 1026

    static func isSeparate(from management: UInt32) -> Bool {
        management != ingress && management != service
    }
}

/// An opaque, transport-local connection identifier. It grants no route
/// permission; the broker must validate and fence the existing wire protocol.
struct VZRouteSocketID: Hashable {
    fileprivate let key = UUID()
}

/// Host-local monotonic timestamps, not wall clock or guest-provided input.
struct VZRouteInboundOffer {
    let id: VZRouteSocketID
    let acceptedAt: DispatchTime
    let deadline: DispatchTime
}

enum VZRouteSetupBudget {
    static func inboundDeadline(acceptedAt: DispatchTime) -> DispatchTime {
        acceptedAt + .seconds(2)
    }

    static func outboundDeadline(now: DispatchTime, requested: DispatchTime) -> DispatchTime? {
        let deadline = min(requested, now + .seconds(5))
        return isLive(deadline, at: now) ? deadline : nil
    }

    static func isLive(_ deadline: DispatchTime, at now: DispatchTime) -> Bool {
        now < deadline
    }
}

/// Queue-confined slots. A timed-out dial holds its capacity until the
/// framework actually completes: not cancelling VZ's dial is not permission
/// to accumulate more of them.
final class VZRouteSlots<Connection> {
    enum Direction {
        case inbound
        case outbound
    }

    private struct OpenSocket {
        let connection: Connection
        let direction: Direction
    }

    private let capacity: Int
    private let close: (Connection) -> Void
    private var sockets: [VZRouteSocketID: OpenSocket] = [:]
    private var offers: [VZRouteInboundOffer] = []
    private var dialing: Set<VZRouteSocketID> = []
    private var closed = false

    init(capacity: Int, close: @escaping (Connection) -> Void) {
        precondition(capacity > 0 && capacity <= 8)
        self.capacity = capacity
        self.close = close
    }

    private var hasSlot: Bool {
        !closed && sockets.count + dialing.count < capacity
    }

    func offer(_ connection: Connection, acceptedAt: DispatchTime, now: DispatchTime) -> Bool {
        let deadline = VZRouteSetupBudget.inboundDeadline(acceptedAt: acceptedAt)
        guard hasSlot, acceptedAt <= now, VZRouteSetupBudget.isLive(deadline, at: now)
        else { return false }
        let id = VZRouteSocketID()
        sockets[id] = OpenSocket(connection: connection, direction: .inbound)
        offers.append(VZRouteInboundOffer(id: id, acceptedAt: acceptedAt, deadline: deadline))
        return true
    }

    func takeOffer(now: DispatchTime) -> VZRouteInboundOffer? {
        expireOffers(now: now)
        guard !offers.isEmpty else { return nil }
        return offers.removeFirst()
    }

    func expireOffers(now: DispatchTime) {
        let expired = offers.filter { !VZRouteSetupBudget.isLive($0.deadline, at: now) }.map(\.id)
        offers.removeAll { !VZRouteSetupBudget.isLive($0.deadline, at: now) }
        for id in expired { release(id) }
    }

    func beginDial() -> VZRouteSocketID? {
        guard hasSlot else { return nil }
        let id = VZRouteSocketID()
        dialing.insert(id)
        return id
    }

    func completeDial(
        _ id: VZRouteSocketID,
        connection: Connection?,
        usable: Bool
    ) -> VZRouteSocketID? {
        let known = dialing.remove(id) != nil
        guard let connection else { return nil }
        guard known, !closed, usable else {
            close(connection)
            return nil
        }
        sockets[id] = OpenSocket(connection: connection, direction: .outbound)
        return id
    }

    func withSocket<T>(
        _ id: VZRouteSocketID,
        _ body: (Connection, Direction) throws -> T
    ) rethrows -> T? {
        guard !offers.contains(where: { $0.id == id }), let socket = sockets[id] else {
            return nil
        }
        return try body(socket.connection, socket.direction)
    }

    func release(_ id: VZRouteSocketID) {
        offers.removeAll { $0.id == id }
        if let socket = sockets.removeValue(forKey: id) { close(socket.connection) }
    }

    func invalidate() {
        guard !closed else { return }
        closed = true
        let retained = sockets
        sockets.removeAll()
        offers.removeAll()
        dialing.removeAll()
        for socket in retained.values { close(socket.connection) }
    }
}

/// Only one transport can own the data listener on a retained device.
final class VZRouteListenerOwners {
    private var claims: [ObjectIdentifier: VZRouteSocketID] = [:]

    func claim(_ device: AnyObject, as owner: VZRouteSocketID) -> Bool {
        let key = ObjectIdentifier(device)
        guard claims[key] == nil else { return false }
        claims[key] = owner
        return true
    }

    func surrender(_ device: AnyObject, as owner: VZRouteSocketID) -> Bool {
        let key = ObjectIdentifier(device)
        guard claims[key] == owner else { return false }
        claims.removeValue(forKey: key)
        return true
    }
}

enum VZRouteTransportError: Error, Equatable {
    case notArmed
    case capacity
    case unavailable
    case deadline
}

/// One dormant data-plane endpoint for one exact retained VM attempt.
///
/// Construct on the VM's main queue, with the same socket device used by the
/// existing management bridge. A future broker must explicitly arm the
/// internal ingress port and invalidate this object *before* the VM ends. The
/// broker owns authorization, route and revocation epochs, relay I/O budgets,
/// and connection release. No order or identity is derived from guest data.
final class VZRouteTransport: NSObject, VZVirtioSocketListenerDelegate {
    private struct PendingDial {
        let deadline: DispatchTime
        let completion: (Result<VZRouteSocketID, VZRouteTransportError>) -> Void
    }

    // Retain both objects; no later lookup by VM name, socket path, or port
    // supplied by a caller. This class is internal and unused by VMRuntime.
    private let machine: VZVirtualMachine
    private let device: VZVirtioSocketDevice
    private static let ingressOwners = VZRouteListenerOwners() // main queue only
    private let owner = VZRouteSocketID()
    private let listener = VZVirtioSocketListener()
    private let slots = VZRouteSlots<VZVirtioSocketConnection>(capacity: 8) { $0.close() }
    private var pending: [VZRouteSocketID: PendingDial] = [:]
    private var timer: DispatchSourceTimer?
    private var armed = false
    private var invalidated = false

    init?(
        retainedMachine: VZVirtualMachine,
        retainedDevice: VZVirtioSocketDevice,
        managementPort: UInt32
    ) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard VZRoutePorts.isSeparate(from: managementPort),
              retainedMachine.socketDevices.contains(where: { $0 === retainedDevice })
        else { return nil }
        machine = retainedMachine
        device = retainedDevice
        super.init()
    }

    /// Deliberately explicit and single-use. Never changes the management
    /// listener, even if construction or arming is refused.
    func armIngress() -> Bool {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !invalidated, !armed, machine.state == .running,
              Self.ingressOwners.claim(device, as: owner)
        else { return false }
        armed = true
        listener.delegate = self
        device.setSocketListener(listener, forPort: VZRoutePorts.ingress)
        let sweep = DispatchSource.makeTimerSource(queue: .main)
        sweep.setEventHandler { [weak self] in self?.expire(now: .now()) }
        sweep.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
        timer = sweep
        sweep.resume()
        return true
    }

    private static func prepareDescriptor(_ connection: VZVirtioSocketConnection) -> Bool {
        let fd = connection.fileDescriptor
        let status = fcntl(fd, F_GETFL)
        let flags = fcntl(fd, F_GETFD)
        guard status >= 0, flags >= 0,
              fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, status | O_NONBLOCK) == 0
        else { return false }
        return true
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        dispatchPrecondition(condition: .onQueue(.main))
        let acceptedAt = DispatchTime.now()
        guard armed, !invalidated, machine.state == .running,
              listener === self.listener, socketDevice === device,
              connection.destinationPort == VZRoutePorts.ingress,
              Self.prepareDescriptor(connection)
        else { return false }
        let now = DispatchTime.now()
        slots.expireOffers(now: now)
        // Acceptance retains exactly this connection; returning false leaves
        // the rejected connection and its descriptor under VZ ownership.
        return slots.offer(connection, acceptedAt: acceptedAt, now: now)
    }

    /// Poll bounded ingress offers on the VM queue. The delegate never calls
    /// broker code synchronously while Virtualization is accepting a socket.
    /// The broker must consume the returned deadline unchanged (or earlier).
    /// Claiming an offer never restarts setup; the broker releases a claimed
    /// socket if setup expires. Established streams use their own relay budgets.
    func takeInboundOffer() -> VZRouteInboundOffer? {
        dispatchPrecondition(condition: .onQueue(.main))
        guard armed, !invalidated, machine.state == .running else { return nil }
        return slots.takeOffer(now: .now())
    }

    /// The caller supplies the already-running, same-host setup deadline.
    func connectGuestService(
        deadline requested: DispatchTime,
        completion: @escaping (Result<VZRouteSocketID, VZRouteTransportError>) -> Void
    ) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard armed, !invalidated, machine.state == .running else {
            completion(.failure(.notArmed))
            return
        }
        let now = DispatchTime.now()
        slots.expireOffers(now: now)
        guard let deadline = VZRouteSetupBudget.outboundDeadline(now: now, requested: requested)
        else {
            completion(.failure(.deadline))
            return
        }
        guard let id = slots.beginDial() else {
            completion(.failure(.capacity))
            return
        }
        pending[id] = PendingDial(deadline: deadline, completion: completion)
        device.connect(toPort: VZRoutePorts.service) { [weak self] result in
            dispatchPrecondition(condition: .onQueue(.main))
            guard let self else {
                if case .success(let connection) = result { connection.close() }
                return
            }
            self.dialCompleted(id, result: result)
        }
    }

    private func dialCompleted(
        _ id: VZRouteSocketID, result: Result<VZVirtioSocketConnection, Error>
    ) {
        let request = pending.removeValue(forKey: id)
        let connection = try? result.get()
        let timelyBeforePreparation = request.map {
            VZRouteSetupBudget.isLive($0.deadline, at: .now())
        } ?? false
        let prepared = timelyBeforePreparation && !invalidated && machine.state == .running
            && connection?.destinationPort == VZRoutePorts.service
            && connection.map(Self.prepareDescriptor) == true
        let timely = request.map { VZRouteSetupBudget.isLive($0.deadline, at: .now()) } ?? false
        let usable = prepared && timely
        let accepted = slots.completeDial(id, connection: connection, usable: usable)
        if let accepted {
            request?.completion(.success(accepted))
        } else {
            request?.completion(.failure(timely ? .unavailable : .deadline))
        }
    }

    private func expire(now: DispatchTime) {
        slots.expireOffers(now: now)
        let expired = pending.filter { $0.value.deadline <= now }.map { $0.key }
        let completions = expired.compactMap { pending.removeValue(forKey: $0)?.completion }
        for complete in completions { complete(.failure(.deadline)) }
    }

    /// Synchronously borrow the fd for short, nonblocking I/O on the VM
    /// queue. The caller must neither close, duplicate, store, nor pass the fd
    /// to another queue, or reenter this transport while borrowing. The
    /// retained VZ connection owns the descriptor.
    func withBorrowedDescriptor(
        _ id: VZRouteSocketID,
        _ body: (Int32, VZRouteSlots<VZVirtioSocketConnection>.Direction) -> Void
    ) -> Bool {
        dispatchPrecondition(condition: .onQueue(.main))
        guard armed, !invalidated, machine.state == .running else { return false }
        return slots.withSocket(id) { connection, direction in
            body(connection.fileDescriptor, direction)
            return true
        } ?? false
    }

    func release(_ id: VZRouteSocketID) {
        dispatchPrecondition(condition: .onQueue(.main))
        slots.release(id)
    }

    func invalidate() {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !invalidated else { return }
        invalidated = true
        timer?.cancel()
        timer = nil
        if armed {
            armed = false
            listener.delegate = nil
            if Self.ingressOwners.surrender(device, as: owner) {
                device.removeSocketListener(forPort: VZRoutePorts.ingress)
            }
        }
        slots.invalidate()
        let completions = pending.values.map { $0.completion }
        pending.removeAll()
        for complete in completions { complete(.failure(.notArmed)) }
    }

    deinit {
        dispatchPrecondition(condition: .onQueue(.main))
        // Invalidation is explicit to avoid removing another attempt's
        // listener accidentally from a late deinit or leaking retained FDs.
        precondition(!armed, "invalidate the route transport on the VM queue")
    }
}
