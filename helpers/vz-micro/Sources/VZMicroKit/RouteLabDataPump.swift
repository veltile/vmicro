#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch

enum RouteLabDataError: Error, Equatable {
    case invalidSocket, unsafeSend, syscall(Int32), invalidBudget
}

/// The only local socket this component owns. Control stays with the parent
/// session so it can acknowledge drain after native settlement. Adoption
/// consumes a unique descriptor, including on error; never pass a borrow.
final class RouteLabOwnedDataSocket {
    private var fd: Int32?

    init(taking fd: Int32) throws {
        // Stdio is never an owned route capability.
        guard fd >= 3 else { throw RouteLabDataError.invalidSocket }
        var keep = false
        defer { if !keep { close(fd) } }
        var type: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        var peer = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0,
              type == SOCK_STREAM,
              withUnsafeMutablePointer(to: &peer, {
                  $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                      getpeername(fd, $0, &length)
                  }
              }) == 0, peer.ss_family == AF_UNIX else {
            throw RouteLabDataError.invalidSocket
        }
        try RouteLabDescriptorInspection.harden(fd)
        try RouteLabDataIO.disableSigpipe(fd)
        self.fd = fd
        keep = true
    }

    /// The body is synchronous and may not retain or close the fd.
    func withBorrowed<T>(_ body: (Int32) throws -> T) rethrows -> T? {
        guard let fd else { return nil }
        return try body(fd)
    }

    func fence() {
        guard let fd else { return }
        self.fd = nil
        _ = shutdown(fd, SHUT_RDWR)
        _ = close(fd)
    }

    deinit { fence() }
}

/// An already-retained connection. The supplied implementation owns its VZ
/// object, not a duplicated raw fd. Both operations run on the VM queue.
protocol RouteLabNativeLease: AnyObject {
    func withBorrowed(_ body: (Int32) -> Void) -> Bool
    func closeNative()
}

/// Concrete narrow adapter; no call site is installed or listener armed.
/// Construct only for the exact accepted/dialed slot from the trusted flow.
final class RouteLabVZLease: RouteLabNativeLease {
    private struct Claim: Hashable {
        let transport: ObjectIdentifier
        let socket: VZRouteSocketID
    }

    private static var claims = Set<Claim>() // VM main queue only
    private let transport: VZRouteTransport
    private var id: VZRouteSocketID?

    init?(transport: VZRouteTransport, socket: VZRouteSocketID) {
        dispatchPrecondition(condition: .onQueue(.main))
        let claim = Claim(transport: ObjectIdentifier(transport), socket: socket)
        guard !Self.claims.contains(claim),
              transport.withBorrowedDescriptor(socket, { _, _ in }) else { return nil }
        Self.claims.insert(claim)
        self.transport = transport
        id = socket
    }

    func withBorrowed(_ body: (Int32) -> Void) -> Bool {
        guard let id else { return false }
        return transport.withBorrowedDescriptor(id) { fd, _ in body(fd) }
    }

    func closeNative() {
        guard let id else { return }
        dispatchPrecondition(condition: .onQueue(.main))
        self.id = nil
        transport.release(id) // the retained VZ object, never Darwin.close(fd)
        Self.claims.remove(Claim(transport: ObjectIdentifier(transport), socket: id))
    }

    deinit { closeNative() }
}

private enum RouteLabDataIO {
    static func disableSigpipe(_ fd: Int32) throws {
        var enabled: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw RouteLabDataError.unsafeSend
        }
    }

    static func isNonblocking(_ fd: Int32) -> Bool {
        let status = fcntl(fd, F_GETFL)
        return status >= 0 && status & O_NONBLOCK != 0
    }

    static func wouldWait(_ error: Int32) -> Bool {
        error == EAGAIN || error == EWOULDBLOCK || error == EINTR
    }
}

private struct RouteLabDataHalf {
    private var storage = [UInt8](repeating: 0, count: 16 * 1024)
    private var readOffset = 0
    private var writeOffset = 0
    private var remaining = 4 * 1024 * 1024

    enum Turn { case progressed, waiting, closed }

    mutating func step(from source: Int32, to destination: Int32) throws -> Turn {
        guard remaining > 0 else { return .closed }
        if readOffset < writeOffset {
            let written = storage.withUnsafeBytes {
                send(destination, $0.baseAddress!.advanced(by: readOffset),
                     writeOffset - readOffset, MSG_DONTWAIT)
            }
            if written < 0 {
                let error = errno
                if RouteLabDataIO.wouldWait(error) { return .waiting }
                throw RouteLabDataError.syscall(error)
            }
            guard written > 0 else { return .closed }
            readOffset += written
            remaining -= written
            return .progressed
        }
        let limit = min(storage.count, remaining)
        let read = storage.withUnsafeMutableBytes {
            recv(source, $0.baseAddress, limit, MSG_DONTWAIT)
        }
        if read < 0 {
            let error = errno
            if RouteLabDataIO.wouldWait(error) { return .waiting }
            throw RouteLabDataError.syscall(error)
        }
        guard read > 0 else { return .closed } // no native half-close promise
        readOffset = 0
        writeOffset = read
        return .progressed
    }

    mutating func discard() {
        storage.removeAll(keepingCapacity: false)
        readOffset = 0
        writeOffset = 0
        remaining = 0
    }
}

/// Owner-queue, single-flow, single-use data component. The production
/// specialization receives the attempt and route epoch already proven by
/// its caller. Equatable is used only to reject a foreign or stale control event;
/// this component grants no role, derives no identity and accepts no wire input.
final class RouteLabDataPump<Binding: Equatable> {
    enum Poll: Equatable { case gated, idle, progressed, closed }
    enum Fence: Equatable { case dataFenced, nativeClosed }
    private enum Phase { case gated, active, closed }

    private let queue: DispatchQueue
    private let binding: Binding
    private let accepted: DispatchTime
    private let setupDeadline: DispatchTime
    private let finalDeadline: DispatchTime
    private var previous: DispatchTime
    private var phase = Phase.gated
    private var local: RouteLabOwnedDataSocket?
    private var native: RouteLabNativeLease?
    private var dialPending = false
    private var controlLive = true
    private var fenceRequested = false
    private var receipt: ((Binding) -> Void)?
    private var toLocal = RouteLabDataHalf()
    private var toNative = RouteLabDataHalf()

    init(queue: DispatchQueue = .main, binding: Binding, data: RouteLabOwnedDataSocket,
         acceptedAt: DispatchTime, setupDeadline: DispatchTime, finalDeadline: DispatchTime) throws {
        dispatchPrecondition(condition: .onQueue(queue))
        let setup = setupDeadline.uptimeNanoseconds.subtractingReportingOverflow(acceptedAt.uptimeNanoseconds)
        let final = finalDeadline.uptimeNanoseconds.subtractingReportingOverflow(acceptedAt.uptimeNanoseconds)
        guard !setup.overflow, !final.overflow, setup.partialValue > 0,
              setup.partialValue <= 2_000_000_000, final.partialValue > setup.partialValue,
              final.partialValue <= 60_000_000_000 else {
            data.fence()
            throw RouteLabDataError.invalidBudget
        }
        self.queue = queue
        self.binding = binding
        self.setupDeadline = setupDeadline
        self.finalDeadline = finalDeadline
        self.accepted = acceptedAt
        self.previous = acceptedAt
        local = data
    }

    /// Consumes a real native lease. Do not call this with guessed identity;
    /// the parent adapter supplies the existing exact typed binding.
    @discardableResult
    func installNative(_ lease: RouteLabNativeLease, for exact: Binding) -> Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard exact == binding, phase == .gated, !dialPending, native == nil else {
            if native !== lease { lease.closeNative() }
            return false
        }
        return prepareNative(lease)
    }

    private func prepareNative(_ lease: RouteLabNativeLease) -> Bool {
        var safe = false
        // SO_NOSIGPIPE is required on the borrowed socket before send. This
        // is not an assertion about real VZ fd readiness or half-close.
        let borrowed = lease.withBorrowed { fd in
            // Do not rely on MSG_DONTWAIT alone on Darwin.
            guard RouteLabDataIO.isNonblocking(fd) else { return }
            do { try RouteLabDataIO.disableSigpipe(fd); safe = true } catch {}
        }
        guard borrowed, safe else {
            lease.closeNative()
            closeData()
            return false
        }
        native = lease
        return true
    }

    func nativeDialBegan(for exact: Binding) -> Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard exact == binding, phase == .gated, !dialPending, native == nil else { return false }
        dialPending = true
        return true
    }

    /// Native settlement only: invoke from the actual VZ completion, not
    /// from RouteTransport's earlier deadline/invalidated notification.
    /// Foreign or late native sockets always close and cannot reopen.
    @discardableResult
    func nativeDialSettled(for exact: Binding, connected lease: RouteLabNativeLease?) -> Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard exact == binding, dialPending else {
            lease?.closeNative()
            return false
        }
        dialPending = false
        guard phase == .gated, let lease else {
            lease?.closeNative()
            closeData()
            deliverNativeReceipt()
            return false
        }
        return prepareNative(lease)
    }

    /// Trusted parent activation: only after the exact route is admitted
    /// and both ends have completed the separate bounded negotiation.
    func activate(for exact: Binding, now: DispatchTime = .now()) -> Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard exact == binding, phase == .gated, native != nil else { return false }
        guard live(now, before: setupDeadline) else {
            closeData()
            return false
        }
        phase = .active
        return true
    }

    /// Run after processing control. One nonblocking I/O action per
    /// direction, each guarded by the monotonic cutoff. No FD is stored.
    /// The clock and adapter are synchronous; neither may reenter this pump.
    func pollOnce(clock: () -> DispatchTime = { .now() }) throws -> Poll {
        dispatchPrecondition(condition: .onQueue(queue))
        guard phase != .closed else { return .closed }
        let cutoff = phase == .gated ? setupDeadline : finalDeadline
        guard live(clock(), before: cutoff) else { closeData(); return .closed }
        guard phase == .active, let local, let native else { return .gated }
        var turn: Result<Poll, Error> = .success(.closed)
        let borrowed = native.withBorrowed { nativeFD in
            turn = Result {
                guard let result = try local.withBorrowed({ localFD in
                    // O_NONBLOCK belongs to the file description, not to
                    // this integer fd. Recheck mode on the current borrow;
                    // the holder must not permit aliases or concurrent F_SETFL.
                    guard RouteLabDataIO.isNonblocking(nativeFD),
                          RouteLabDataIO.isNonblocking(localFD),
                          live(clock(), before: cutoff) else { return Poll.closed }
                    let a = try toLocal.step(from: nativeFD, to: localFD)
                    guard a != .closed, live(clock(), before: cutoff) else { return .closed }
                    let b = try toNative.step(from: localFD, to: nativeFD)
                    guard b != .closed else { return .closed }
                    return a == .progressed || b == .progressed ? .progressed : .idle
                }) else { return .closed }
                return result
            }
        }
        // Close only after the borrowed descriptor closure returns.
        do {
            let result = try (borrowed ? turn.get() : .closed)
            if result == .closed { closeData() }
            return result
        } catch {
            closeData()
            throw error
        }
    }

    /// DataFenced is not native drain while the framework callback is
    /// unresolved. Keep the control holder alive outside this component.
    func fence(for exact: Binding, didCloseNative: @escaping (Binding) -> Void) -> Fence? {
        dispatchPrecondition(condition: .onQueue(queue))
        guard exact == binding, controlLive, !fenceRequested else { return nil }
        fenceRequested = true
        closeData()
        if dialPending {
            receipt = didCloseNative
            return .dataFenced
        }
        didCloseNative(binding)
        return .nativeClosed
    }

    func controlLost() {
        dispatchPrecondition(condition: .onQueue(queue))
        controlLive = false
        receipt = nil
        closeData()
    }

    private func live(_ now: DispatchTime, before deadline: DispatchTime) -> Bool {
        guard accepted <= now, previous <= now, now < deadline else { return false }
        previous = now
        return true
    }

    private func deliverNativeReceipt() {
        guard controlLive, !dialPending else { return }
        let completion = receipt
        receipt = nil
        completion?(binding)
    }

    private func closeData() {
        guard phase != .closed else { return }
        phase = .closed
        let data = local
        let guest = native
        local = nil
        native = nil
        toLocal.discard()
        toNative.discard()
        data?.fence()
        guest?.closeNative()
    }

    deinit {
        dispatchPrecondition(condition: .onQueue(queue))
        closeData()
    }
}

/// Value supplied by the future trusted controller; this does not mint or
/// validate route policy or derive the epoch from transport connection data.
struct RouteLabRetainedFlowBinding: Equatable {
    let attempt: RouteLabAttemptBinding
    let epoch: UInt64
}

typealias RetainedRouteLabDataPump = RouteLabDataPump<RouteLabRetainedFlowBinding>
#endif
