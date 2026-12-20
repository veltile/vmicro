#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch

/// Private V2 boot handshake only. OFFER carries no route permission, and
/// both role and epoch are zero. Opcode 12 means no authoritative role/epoch.
enum RouteLabControlWire {
    static let length = 44
    static let offer: UInt8 = 10
    static let bind: UInt8 = 11
    static let roleEpochUnavailable: UInt8 = 12
    static let limit: UInt64 = 2_000_000_000

    static func attemptBytes(_ text: String) -> [UInt8]? {
        let chars = Array(text.utf8)
        guard chars.count == 32 else { return nil }
        func nibble(_ b: UInt8) -> UInt8? {
            switch b {
            case 48...57: return b - 48
            case 97...102: return b - 87
            default: return nil
            }
        }
        var result: [UInt8] = []
        for index in stride(from: 0, to: 32, by: 2) {
            guard let hi = nibble(chars[index]), let lo = nibble(chars[index + 1]) else { return nil }
            result.append(hi << 4 | lo)
        }
        return result
    }

    static func encode(
        opcode: UInt8, role: UInt8 = 0, epoch: UInt64 = 0, attempt: [UInt8],
        issued: UInt64, deadline: UInt64
    ) -> [UInt8] {
        func bytes(_ value: UInt64) -> [UInt8] {
            (0..<8).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        }
        precondition(attempt.count == 16)
        return [43, 2, opcode, role] + bytes(epoch) + attempt + bytes(issued) + bytes(deadline)
    }

    static func exactBind(
        _ frame: [UInt8], attempt: [UInt8], issued: UInt64, deadline: UInt64, now: UInt64
    ) -> Bool {
        func read(_ field: ArraySlice<UInt8>) -> UInt64 {
            field.reduce(0) { ($0 << 8) | UInt64($1) }
        }
        return frame.count == length && frame[0] == 43 && frame[1] == 2 && frame[2] == bind
            && (frame[3] == 1 || frame[3] == 2) && read(frame[4..<12]) != 0
            && frame[12..<28].elementsEqual(attempt) && read(frame[28..<36]) == issued
            && read(frame[36..<44]) == deadline && issued <= now && now < deadline
    }
}

/// One main-queue boot handshake on the already-held control fd. No operation
/// borrows the data fd, binds a route, arms ingress, or starts a VZ dial.
final class RouteLabControlEndpoint {
    private let fd: Int32
    private let attempt: [UInt8]
    private let issued: UInt64
    private let deadline: UInt64
    private let ownsExactAttempt: () -> Bool
    private let didEnd: () -> Void
    private var pollRead: DispatchSourceRead?
    private var pollWrite: DispatchSourceWrite?
    private var timer: DispatchSourceTimer?
    private var readBuffer: [UInt8] = []
    private var writeBuffer: [UInt8] = []
    private var sent = 0
    private var replying = false
    private var ended = false

    init(fd: Int32, attempt: String, ownsExactAttempt: @escaping () -> Bool,
         didEnd: @escaping () -> Void) throws {
        dispatchPrecondition(condition: .onQueue(.main))
        // The caller already owns and validates this inherited control fd.
        guard let bytes = RouteLabControlWire.attemptBytes(attempt) else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        let (until, overflow) = now.addingReportingOverflow(RouteLabControlWire.limit)
        guard now > 0, !overflow else { throw RouteLabRefusal.controlClock }
        var enabled: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
        else { throw RouteLabRefusal.descriptorFlags }
        self.fd = fd
        self.attempt = bytes
        issued = now
        deadline = until
        self.ownsExactAttempt = ownsExactAttempt
        self.didEnd = didEnd
    }

    func start() {
        dispatchPrecondition(condition: .onQueue(.main))
        precondition(timer == nil && !ended)
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.setEventHandler { [weak self] in self?.finish() }
        timer.schedule(deadline: DispatchTime(uptimeNanoseconds: deadline))
        self.timer = timer
        timer.resume()
        write(RouteLabControlWire.offer)
    }

    private func write(_ opcode: UInt8) {
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: .main)
        writeBuffer = RouteLabControlWire.encode(opcode: opcode, attempt: attempt,
                                                issued: issued, deadline: deadline)
        sent = 0
        source.setEventHandler { [weak self] in self?.writeTurn() }
        pollWrite = source
        source.resume()
    }

    private var live: Bool {
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        return !ended && issued <= now && now < deadline
    }

    private func writeTurn() {
        guard pollWrite != nil, sent < writeBuffer.count else { return }
        guard live else { finish(); return }
        let amount = writeBuffer.withUnsafeBytes { bytes in
            send(fd, bytes.baseAddress!.advanced(by: sent), bytes.count - sent, MSG_DONTWAIT)
        }
        if amount < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { return }
        guard amount > 0, live else { finish(); return }
        sent += amount
        guard sent == writeBuffer.count else { return }
        pollWrite?.cancel()
        pollWrite = nil
        if replying { finish(); return }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setEventHandler { [weak self] in self?.readTurn() }
        pollRead = source
        source.resume()
    }

    private func readTurn() {
        guard pollRead != nil else { return }
        guard live else { finish(); return }
        // Refuse a malformed prefix without reading the body. No read can
        // pull bytes belonging to a second frame from this control stream.
        var bytes = [UInt8](repeating: 0, count: readBuffer.isEmpty ? 1
                            : RouteLabControlWire.length - readBuffer.count)
        let amount = bytes.withUnsafeMutableBytes { raw in
            recv(fd, raw.baseAddress!, raw.count, MSG_DONTWAIT)
        }
        if amount < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { return }
        guard amount > 0, live else { finish(); return }
        readBuffer.append(contentsOf: bytes.prefix(amount))
        guard readBuffer[0] == 43 else { finish(); return }
        guard readBuffer.count == RouteLabControlWire.length else { return }

        pollRead?.cancel()
        pollRead = nil
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        guard RouteLabControlWire.exactBind(readBuffer, attempt: attempt, issued: issued,
                                            deadline: deadline, now: now),
              ownsExactAttempt(), live
        else { finish(); return }

        // The durable spawn record proves this VM attempt, not a lab route
        // grant. No role/epoch is assigned from wire proposals, names or env.
        replying = true
        write(RouteLabControlWire.roleEpochUnavailable)
    }

    func invalidate() {
        dispatchPrecondition(condition: .onQueue(.main))
        ended = true
        pollRead?.cancel()
        pollRead = nil
        pollWrite?.cancel()
        pollWrite = nil
        timer?.cancel()
        timer = nil
    }

    private func finish() {
        guard !ended else { return }
        invalidate()
        didEnd()
    }
}
#endif
