#if VELTILE_ROUTE_LAB
import Darwin
import Dispatch
import Security

/// Dedicated LAB grant dialect, not V1/V2 setup or route policy.
enum RouteLabBundleRole: UInt8 {
    case source = 1, destination = 2

    static func preflight(_ spec: SpawnSpec) throws -> Self {
        guard spec.intent == "create", spec.expected_disk_id == nil,
              spec.overlay != nil, spec.initrd == nil, spec.network_enabled != true,
              spec.port_forwards?.isEmpty != false
        else { throw RouteLabRefusal.labBundleProfile }
        // Metadata only. The trusted foreground coordinator checks boot
        // artifacts against the pin before launching this direct child.
        switch spec.image_digest {
        case "sha256:7597c3f8d95172cb31563bdb82ee20c3ced5950ee2869e5d77819674f9399829":
            return .source
        case "sha256:a2a08e4e218d09f5eaa7351e09f4906895be1f4929282094eb6931850d135ea9":
            return .destination
        default: throw RouteLabRefusal.labBundleProfile
        }
    }
}

enum RouteLabControlWire {
    static let grantLength = 44
    static let offer: UInt8 = 1
    static let grant: UInt8 = 2
    static let ack: UInt8 = 3
    static let limit: UInt64 = 2_000_000_000
    static let epoch: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 1]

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

    static func encode(opcode: UInt8, attempt: [UInt8], offerID: [UInt8],
                       role: RouteLabBundleRole? = nil) -> [UInt8] {
        precondition(attempt.count == 16 && offerID.count == 16)
        let header: [UInt8] = [role == nil ? 34 : 43, 0xb1, opcode]
        return header + attempt + offerID + (role.map { [$0.rawValue] + epoch } ?? [])
    }
}

/// One main-queue boot handshake on the already-held control fd. No operation
/// borrows the data fd, binds a route, arms ingress, or starts a VZ dial.
final class RouteLabControlEndpoint {
    private let fd: Int32
    private let attempt: [UInt8]
    private let role: RouteLabBundleRole
    private let offerID: [UInt8]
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
    private(set) var boundUnarmed = false
    private var ended = false

    init(fd: Int32, attempt: String, role: RouteLabBundleRole, ownsExactAttempt: @escaping () -> Bool,
         didEnd: @escaping () -> Void) throws {
        dispatchPrecondition(condition: .onQueue(.main))
        // The caller already owns and validates this inherited control fd.
        guard let bytes = RouteLabControlWire.attemptBytes(attempt) else {
            throw RouteLabRefusal.uncommittedAttempt
        }
        var correlation = [UInt8](repeating: 0, count: 16)
        let status = correlation.withUnsafeMutableBytes { raw in
            SecRandomCopyBytes(kSecRandomDefault, raw.count, raw.baseAddress!)
        }
        guard status == errSecSuccess else { throw RouteLabRefusal.controlEntropy }
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        let (until, overflow) = now.addingReportingOverflow(RouteLabControlWire.limit)
        guard now > 0, !overflow else { throw RouteLabRefusal.controlClock }
        var enabled: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
        else { throw RouteLabRefusal.descriptorFlags }
        self.fd = fd
        self.attempt = bytes
        self.role = role
        offerID = correlation
        issued = now
        deadline = until
        self.ownsExactAttempt = ownsExactAttempt
        self.didEnd = didEnd
    }

    func start() {
        dispatchPrecondition(condition: .onQueue(.main))
        precondition(timer == nil && !ended)
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.setEventHandler { [weak self] in
            guard let self, !self.boundUnarmed else { return }
            self.finish()
        }
        timer.schedule(deadline: DispatchTime(uptimeNanoseconds: deadline))
        self.timer = timer
        timer.resume()
        write(RouteLabControlWire.offer)
    }

    private func write(_ opcode: UInt8) {
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: .main)
        writeBuffer = RouteLabControlWire.encode(opcode: opcode, attempt: attempt, offerID: offerID,
                                                role: opcode == RouteLabControlWire.ack ? role : nil)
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
        guard live, !replying || (ownsExactAttempt() && live) else { finish(); return }
        let amount = writeBuffer.withUnsafeBytes { bytes in
            send(fd, bytes.baseAddress!.advanced(by: sent), bytes.count - sent, MSG_DONTWAIT)
        }
        if amount < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { return }
        guard amount > 0, live else { finish(); return }
        sent += amount
        guard sent == writeBuffer.count else { return }
        pollWrite?.cancel()
        pollWrite = nil
        if replying {
            guard ownsExactAttempt(), live else { finish(); return }
            boundUnarmed = true
            timer?.cancel()
            timer = nil
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setEventHandler { [weak self] in self?.readTurn() }
        pollRead = source
        source.resume()
    }

    private func readTurn() {
        guard pollRead != nil, !ended else { return }
        // Once bound, nothing else is permitted. Read one byte solely to
        // distinguish an actual event from an already-drained readiness turn.
        guard live || boundUnarmed else { finish(); return }
        var bytes = [UInt8](repeating: 0, count: boundUnarmed || readBuffer.isEmpty ? 1
                            : RouteLabControlWire.grantLength - readBuffer.count)
        let amount = bytes.withUnsafeMutableBytes { raw in
            recv(fd, raw.baseAddress!, raw.count, MSG_DONTWAIT)
        }
        if amount < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { return }
        guard !boundUnarmed, amount > 0, live else { finish(); return }
        readBuffer.append(contentsOf: bytes.prefix(amount))
        guard readBuffer[0] == 43 else { finish(); return }
        guard readBuffer.count == RouteLabControlWire.grantLength else { return }

        pollRead?.cancel()
        pollRead = nil
        let expected = RouteLabControlWire.encode(opcode: RouteLabControlWire.grant,
                                                   attempt: attempt, offerID: offerID, role: role)
        // Reject pipelined/duplicate bytes before ACK; the retained read
        // source also refuses a later attempt after entering unarmed state.
        var trailing: UInt8 = 0
        let peek = recv(fd, &trailing, 1, MSG_DONTWAIT | MSG_PEEK)
        guard readBuffer == expected, peek < 0, errno == EAGAIN || errno == EWOULDBLOCK,
              ownsExactAttempt(), live
        else { finish(); return }
        replying = true
        write(RouteLabControlWire.ack)
    }

    func invalidate() {
        dispatchPrecondition(condition: .onQueue(.main))
        ended = true
        boundUnarmed = false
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
