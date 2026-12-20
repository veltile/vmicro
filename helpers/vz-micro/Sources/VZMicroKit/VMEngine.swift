import Darwin
import Foundation
import Virtualization

/// Builds the `VZVirtualMachineConfiguration` for a resolved spawn spec.
///
/// Device model (docs/vz-helper.md):
/// - `VZLinuxBootLoader` with the guest kernel (+ optional initrd).
/// - One virtio block device for the boot disk (writable APFS overlay clone
///   of the base rootfs, or the base rootfs read-only when no overlay was
///   requested).
/// - One virtio-console serial port mirrored to the helper's stderr: it is
///   diagnostics only, never the control channel.
/// - One virtio-socket device: the control path. The helper listens on the
///   guest-visible vsock port (fixed default 1024) and bridges accepted
///   connections to its AF_UNIX socket. No NIC is configured.
public enum VMConfiguration {
    /// Kernel command line. VZ's `VZVirtioConsoleDeviceSerialPortConfiguration`
    /// enumerates in the Linux guest as /dev/hvc0 (virtio console), not as a
    /// 16550A ttyS0 and not "hls0"; `init=/vmagent` therefore puts the guest
    /// agent's stdio on hvc0. `root=/dev/vda` is the virtio block device.
    public static let kernelCommandLine = "console=hvc0 quiet root=/dev/vda rw init=/vmagent --vsock"

    public static func make(resolved: ResolvedSpawn) throws -> VZVirtualMachineConfiguration {
        let configuration = VZVirtualMachineConfiguration()
        configuration.cpuCount = resolved.spec.cpu
        configuration.memorySize = UInt64(resolved.spec.memory_mb) * 1_048_576

        let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: resolved.spec.kernel))
        if let initrd = resolved.spec.initrd {
            bootLoader.initialRamdiskURL = URL(fileURLWithPath: initrd)
        }
        bootLoader.commandLine = Self.kernelCommandLine
        configuration.bootLoader = bootLoader

        let disk = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: resolved.bootDisk),
            readOnly: resolved.bootDiskReadOnly
        )
        configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]

        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        // Diagnostics-only attachment: guest console output goes to the
        // helper's stderr; guest console input is never delivered (nil read
        // side), so the console cannot become a shadow control channel.
        serial.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: nil,
            fileHandleForWriting: FileHandle.standardError
        )
        configuration.serialPorts = [serial]

        configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        return configuration
    }
}

/// Bridges accepted AF_UNIX clients to guest vsock connections: one client
/// at a time, raw bytes, both directions. Each side is a plain file
/// descriptor (`VZVirtioSocketConnection` exposes its socket fd directly),
/// so the pump is fd-to-fd with poll() ticks as the teardown backstop.
final class BridgePair {
    private let clientFd: Int32
    private let connection: VZVirtioSocketConnection
    private let guestFd: Int32
    private let onFinish: () -> Void
    private let lock = NSLock()
    private var done = false
    private var closed = false
    private let group = DispatchGroup()
    private static let chunkBytes = 65_536
    /// poll() timeout in ms; bounds how long a direction can miss the done
    /// flag after the other side died.
    private static let pollTimeoutMs: Int32 = 500

    init(clientFd: Int32, connection: VZVirtioSocketConnection, onFinish: @escaping () -> Void) {
        self.clientFd = clientFd
        self.connection = connection
        self.guestFd = connection.fileDescriptor
        self.onFinish = onFinish
    }

    func start() {
        group.enter()
        group.enter()
        relay(clientFd, guestFd)
        relay(guestFd, clientFd)
        group.notify(queue: DispatchQueue.global()) { [weak self] in
            self?.closeAll()
        }
    }

    private func relay(_ from: Int32, _ to: Int32) {
        DispatchQueue.global().async { [self] in
            var buffer = [UInt8](repeating: 0, count: Self.chunkBytes)
            while !isDone() {
                var poller = pollfd(fd: from, events: Int16(POLLIN), revents: 0)
                let ready = poll(&poller, 1, Self.pollTimeoutMs)
                if ready == 0 { continue } // tick: re-check the done flag
                if ready < 0 {
                    if errno == EINTR { continue }
                    break
                }
                let count = read(from, &buffer, buffer.count)
                if count <= 0 {
                    if count < 0 && errno == EINTR { continue }
                    break // EOF or error: stop this direction
                }
                if !writeAll(to, buffer, count) { break }
            }
            requestStop()
            group.leave()
        }
    }

    private func writeAll(_ fd: Int32, _ buffer: [UInt8], _ count: Int) -> Bool {
        var offset = 0
        while offset < count {
            if isDone() { return false }
            let written = buffer.withUnsafeBytes { raw -> Int in
                write(fd, raw.baseAddress!.advanced(by: offset), count - offset)
            }
            if written <= 0 {
                if written < 0 && errno == EINTR { continue }
                return false
            }
            offset += written
        }
        return true
    }

    private func isDone() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return done
    }

    /// Flags the pair dead and best-effort shuts both fds down so the peer
    /// loop's blocking poll/read wakes immediately.
    private func requestStop() {
        lock.lock()
        if done {
            lock.unlock()
            return
        }
        done = true
        lock.unlock()
        shutdown(clientFd, SHUT_RDWR)
        if guestFd >= 0 { shutdown(guestFd, SHUT_RDWR) }
    }

    /// Runs exactly once, after both direction loops drained.
    private func closeAll() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        close(clientFd)
        // VZ connection lifecycle is kept on the main queue even though the
        // byte pump and its teardown detection run on worker queues.
        DispatchQueue.main.async { [connection, onFinish] in
            connection.close() // the connection owns its fd
            onFinish()
        }
    }
}

/// `VZVirtioSocketListener` delegate; the listener holds it weakly, so the
/// runtime keeps a strong reference. The runtime back-reference is wired
/// after `VMRuntime.init` completes (two-phase initialization).
final class GuestAcceptDelegate: NSObject, VZVirtioSocketListenerDelegate {
    weak var runtime: VMRuntime?

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        runtime?.offerGuestConnection(connection) ?? false
    }
}

/// Owns the VM and the bridge for the helper process lifetime: signal
/// handling, AF_UNIX accept loop, guest connection pairing, and the single
/// idempotent exit path (`finish`) that always cleans the registry entry
/// and the socket file.
public final class VMRuntime: NSObject, VZVirtualMachineDelegate {
    private let resolved: ResolvedSpawn
    private let listenerFd: Int32
    private let onReady: () -> Void

    private let workQueue = DispatchQueue(label: "vmicro.vz-micro.work")
    private let shutdownQueue = DispatchQueue(label: "vmicro.vz-micro.shutdown")
    private let stateLock = NSLock()
    private let guestListener = VZVirtioSocketListener()
    private let guestDelegate: GuestAcceptDelegate

    private var finished = false
    private var requestedStopProof = RequestedVZStopProof()
    private weak var requestedStopMachine: VZVirtualMachine?
    private var lastError: String?
    private var vm: VZVirtualMachine?
    private var observation: NSKeyValueObservation?
    private var acceptSource: DispatchSourceRead?
    private var signalSources: [DispatchSourceSignal] = []
    #if VELTILE_ROUTE_LAB
    // Only the VM main queue reads or releases these after construction.
    private var routeLabRequested = false
    private var inheritedRoutePair: RouteLabLaunchPair?
    private var routeLabEndpoint: RetainedRouteLabEndpoint?
    private var routeLabBootRefused = false
    #endif

    // Bridge pairing state (guarded by stateLock).
    private var activePair: BridgePair?
    private static let maxWaitingClients = 8
    private var waitingClients: [Int32] = []
    private var pendingConnection: VZVirtioSocketConnection?

    public init(resolved: ResolvedSpawn, listenerFd: Int32, onReady: @escaping () -> Void) {
        self.resolved = resolved
        self.listenerFd = listenerFd
        self.onReady = onReady
        self.guestDelegate = GuestAcceptDelegate()
        super.init()
    }

    #if VELTILE_ROUTE_LAB
    package convenience init(
        resolved: ResolvedSpawn, listenerFd: Int32, inheritedRoutePair: RouteLabLaunchPair?,
        onReady: @escaping () -> Void
    ) {
        self.init(resolved: resolved, listenerFd: listenerFd, onReady: onReady)
        self.routeLabRequested = inheritedRoutePair != nil
        self.inheritedRoutePair = inheritedRoutePair
    }

    private func invalidateRouteLab() {
        dispatchPrecondition(condition: .onQueue(.main))
        routeLabEndpoint?.invalidateBeforeVMStops()
        routeLabEndpoint = nil
        inheritedRoutePair?.invalidate()
        inheritedRoutePair = nil
    }

    private func preserveRejectedRouteLabBoot() -> Never {
        invalidateRouteLab()
        // The checked provider stop did not complete. Exit without claiming
        // terminal proof or deleting the marker/socket; an independent
        // reconciliation of this exact attempt owns the remaining evidence.
        Self.log("route lab endpoint refused; VM stop uncertain, preserving instance evidence")
        exit(ExitCode.generic)
    }

    private func rejectRouteLabBoot(_ machine: VZVirtualMachine) {
        dispatchPrecondition(condition: .onQueue(.main))
        routeLabBootRefused = true
        invalidateRouteLab()
        // This VM is the direct, retained machine which just started.
        // No readiness signal and no name/PID-based stop on refusal.
        switch machine.state {
        case .running, .paused:
            machine.stop { [weak self, weak machine] error in
                guard let self, let machine else { return }
                if machine.state == .stopped {
                    self.finish(ExitCode.generic, message: "route lab endpoint refused")
                }
                if error != nil { self.preserveRejectedRouteLabBoot() }
                // Wait for the owner queue's actual .stopped observation.
            }
        case .stopped:
            finish(ExitCode.generic, message: "route lab endpoint refused before readiness")
        case .stopping:
            break // existing provider stop is already in flight
        default:
            preserveRejectedRouteLabBoot()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(5)) { [weak self, weak machine] in
            guard let self else { return }
            if machine?.state == .stopped {
                self.finish(ExitCode.generic, message: "route lab endpoint refused")
            }
            self.preserveRejectedRouteLabBoot()
        }
    }
    #endif

    /// Installs signal handlers, arms the AF_UNIX accept loop, and boots the
    /// VM. On a successful start the vsock listener is armed and `onReady`
    /// fires. Must be called on the main queue; the helper runs its main loop.
    public func boot(configuration: VZVirtualMachineConfiguration) {
        dispatchPrecondition(condition: .onQueue(.main))
        do {
            try configuration.validate()
        } catch {
            fputs("vz-micro: configuration invalid: \(error)\n", stderr)
            finish(ExitCode.usage, message: nil)
        }

        let bootLoader = configuration.bootLoader as? VZLinuxBootLoader
        let consoleAttached = !configuration.serialPorts.isEmpty
        let vsockAttached = !configuration.socketDevices.isEmpty
        fputs(
            "vz-micro: config cpu=\(configuration.cpuCount) memory=\(configuration.memorySize)B " +
                "kernel=\(resolved.spec.kernel) rootfs=\(resolved.bootDisk) readonly=\(resolved.bootDiskReadOnly) " +
                "devices(bootLoader=\(bootLoader == nil ? "no" : "yes"),memoryDevice=none,cpuCount=\(configuration.cpuCount),console=\(consoleAttached ? "yes" : "no"),vsock=\(vsockAttached ? "yes" : "no")) " +
                "kernelCommandLine=\(bootLoader?.commandLine ?? "<none>")\n",
            stderr
        )

        guestDelegate.runtime = self // weak back-reference, post-init
        installSignalHandlers()
        armAcceptSource()

        let machine = VZVirtualMachine(
            configuration: configuration,
            queue: .main
        )
        stateLock.lock()
        vm = machine
        stateLock.unlock()
        machine.delegate = self

        observation = machine.observe(\.state, options: [.new], changeHandler: { [weak self] observed, _ in
            DispatchQueue.main.async { [weak self, weak observed] in
                guard let observed else { return }
                self?.stateChanged(observed)
            }
        })

        machine.start { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.finish(
                    ExitCode.generic,
                    message: "vm start failed: \(Self.describe(error))"
                )
            case .success:
                self.attachVsockBridge(machine)
            }
        }
    }

    // MARK: vsock bridge

    private func attachVsockBridge(_ machine: VZVirtualMachine) {
        guard let device = machine.socketDevices.first(where: { $0 is VZVirtioSocketDevice })
            as? VZVirtioSocketDevice
        else {
            finish(ExitCode.generic, message: "vsock device missing after boot")
        }
        #if VELTILE_ROUTE_LAB
        dispatchPrecondition(condition: .onQueue(.main))
        stateLock.lock()
        let canPublish = !finished && !requestedStopProof.requested && vm === machine
        stateLock.unlock()
        guard canPublish else { return }
        if routeLabRequested {
            // A stale boot completion must not turn a canceled lab launch
            // into an ordinary ready helper after its pair was invalidated.
            guard let pair = inheritedRoutePair else { return }
            do {
                routeLabEndpoint = try RetainedRouteLabEndpoint.retain(
                    resolved: resolved, machine: machine, device: device, inherited: pair
                )
                inheritedRoutePair = nil
            } catch {
                rejectRouteLabBoot(machine)
                return
            }
        }
        #endif
        guestListener.delegate = guestDelegate // weak: kept alive by self
        device.setSocketListener(guestListener, forPort: resolved.vsockPort)
        Self.log(
            "vsock listener armed on port \(resolved.vsockPort); bridge socket \(resolved.socketPath)"
        )
        onReady()
    }

    /// Delegate callback: accept a guest connection unless the bridge is
    /// busy. Returning false leaves the guest connection unestablished so
    /// the agent can retry.
    func offerGuestConnection(_ connection: VZVirtioSocketConnection) -> Bool {
        stateLock.lock()
        let busy = finished || activePair != nil || pendingConnection != nil
        if !busy { pendingConnection = connection }
        stateLock.unlock()
        if busy {
            Self.log("rejected guest connection: bridge busy (one client at a time in v1)")
            return false
        }
        tryPair()
        return true
    }

    /// Preserve the order of bounded local requests. The next request can
    /// arrive after its predecessor got a reply but before both relay halves
    /// have closed. Dropping it here loses a legitimate exec or flush; it
    /// must wait, not be retried by the caller.
    private func registerClient(_ fd: Int32) {
        stateLock.lock()
        let accept = !finished && waitingClients.count < Self.maxWaitingClients
        if accept { waitingClients.append(fd) }
        stateLock.unlock()
        if !accept {
            Self.log("rejected bridge client: queue full or shutting down")
            shutdown(fd, SHUT_RDWR)
            close(fd)
            return
        }
        tryPair()
    }

    private func tryPair() {
        stateLock.lock()
        guard !finished, activePair == nil, !waitingClients.isEmpty,
              let connection = pendingConnection else {
            stateLock.unlock()
            return
        }
        let clientFd = waitingClients.removeFirst()
        pendingConnection = nil
        let pair = BridgePair(clientFd: clientFd, connection: connection) { [weak self] in
            self?.pairFinished()
        }
        activePair = pair
        stateLock.unlock()
        Self.log("bridge established: client <-> vsock port \(resolved.vsockPort)")
        pair.start()
    }

    private func pairFinished() {
        stateLock.lock()
        activePair = nil
        stateLock.unlock()
        Self.log("bridge pair closed; accepting the next client")
        tryPair()
    }

    private func armAcceptSource() {
        let source = DispatchSource.makeReadSource(fileDescriptor: listenerFd, queue: workQueue)
        source.setEventHandler { [weak self] in self?.acceptOneClient() }
        source.setCancelHandler { [listenerFd] in
            close(listenerFd)
            // Keep no stale socket file behind: finish() also unlinks the
            // path, but the cancel handler owns the fd lifetime.
        }
        source.resume()
        acceptSource = source
    }

    private func acceptOneClient() {
        var address = sockaddr()
        var length = socklen_t(MemoryLayout<sockaddr>.size)
        let fd = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                accept(listenerFd, socketAddress, &length)
            }
        }
        guard fd >= 0 else { return } // EWOULDBLOCK/EINTR: wait for the next event
        registerClient(fd)
    }

    // MARK: lifecycle

    private func installSignalHandlers() {
        // The helper is its own process group leader (setpgid(0, 0) in the
        // spawn verb), so `vmicro stop` reaches it with kill(-pid, SIGTERM).
        for number in [SIGTERM, SIGINT] {
            signal(number, SIG_IGN) // route through dispatch, not the C handler
            let source = DispatchSource.makeSignalSource(signal: number, queue: shutdownQueue)
            source.setEventHandler { [weak self] in
                DispatchQueue.main.async { self?.gracefulStop() }
            }
            source.resume()
            signalSources.append(source)
        }
        signal(SIGPIPE, SIG_IGN)
    }

    /// SIGTERM/SIGINT requests one provider stop. Only a successful,
    /// same-object completion plus positively observed VZ .stopped can
    /// issue the requested-stop terminal checkpoint.
    private func gracefulStop() {
        dispatchPrecondition(condition: .onQueue(.main))
        #if VELTILE_ROUTE_LAB
        invalidateRouteLab()
        // The private boot-refusal path has its own disposition.
        guard !routeLabBootRefused else { return }
        #endif
        stateLock.lock()
        let already = finished
        let machine = vm
        stateLock.unlock()
        guard !already else { parkForever() }
        let decision = requestedStopProof.begin(
            observation: stopObservation(machine), now: DispatchTime.now().uptimeNanoseconds
        )
        switch decision {
        case .wait: return // another signal cannot repeat the provider call
        case .preserve, .observedStopped: preserveUnconfirmedRequestedStop()
        case .callStop: break
        }
        guard let machine else { preserveUnconfirmedRequestedStop() }
        requestedStopMachine = machine
        DispatchQueue.main.asyncAfter(deadline: .now() + .nanoseconds(
            Int(RequestedVZStopProof.timeoutNanoseconds)
        )) { [weak self] in
            guard let self else { return }
            if self.requestedStopProof.expire(now: DispatchTime.now().uptimeNanoseconds) == .preserve {
                self.preserveUnconfirmedRequestedStop()
            }
        }
        machine.stop { [weak self, weak machine] error in
            guard let self, let machine else { return }
            dispatchPrecondition(condition: .onQueue(.main))
            let decision = self.requestedStopProof.callback(
                matchesOwner: self.requestedStopMachine === machine && self.vm === machine,
                succeeded: error == nil, observation: self.stopObservation(machine),
                now: DispatchTime.now().uptimeNanoseconds
            )
            self.resolveRequestedStop(decision, machine: machine)
        }
    }

    private func stopObservation(_ machine: VZVirtualMachine?) -> RequestedVZStopProof.Observation {
        guard let machine else { return .unavailable }
        switch machine.state {
        case .running, .paused: return .runningOrPaused
        case .stopping: return .stopping
        case .stopped: return .stopped
        default: return .unavailable
        }
    }

    private func resolveRequestedStop(_ decision: RequestedVZStopProof.Decision, machine: VZVirtualMachine) {
        switch decision {
        case .observedStopped:
            guard requestedStopMachine === machine, vm === machine, machine.state == .stopped else {
                preserveUnconfirmedRequestedStop()
            }
            finishWithTerminal(ExitCode.ok, message: nil, providerState: .stopped)
        case .preserve: preserveUnconfirmedRequestedStop()
        case .callStop, .wait: break
        }
    }

    private func preserveUnconfirmedRequestedStop() -> Never {
        dispatchPrecondition(condition: .onQueue(.main))
        #if VELTILE_ROUTE_LAB
        invalidateRouteLab()
        #endif
        Self.log("requested VM stop unconfirmed; preserving marker, socket and attempt")
        // Do not synthesize a terminal checkpoint or remove any durable
        // state. Natural helper exit is not provider-state evidence.
        exit(ExitCode.generic)
    }

    private func stateChanged(_ machine: VZVirtualMachine) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard vm === machine else { return }
        let state = machine.state
        switch state {
        case .starting: Self.log("vm state: starting")
        case .restoring: Self.log("vm state: restoring")
        case .running: Self.log("vm state: running")
        case .paused: Self.log("vm state: paused")
        case .pausing: Self.log("vm state: pausing")
        case .resuming: Self.log("vm state: resuming")
        case .saving: Self.log("vm state: saving")
        case .error: Self.log("vm state: error")
        case .stopping: Self.log("vm state: stopping")
        case .stopped: Self.log("vm state: stopped")
        @unknown default: Self.log("vm state: unknown")
        }
        stateLock.lock()
        let already = finished
        stateLock.unlock()
        guard !already else { return }
        #if VELTILE_ROUTE_LAB
        switch state {
        case .stopping, .stopped, .error:
            invalidateRouteLab()
        default: break
        }
        if routeLabBootRefused {
            if state == .stopped { finish(ExitCode.generic, message: "route lab endpoint refused") }
            if state == .error { preserveRejectedRouteLabBoot() }
        }
        #endif
        if requestedStopProof.requested {
            let decision = requestedStopProof.observe(
                matchesOwner: requestedStopMachine === machine,
                observation: stopObservation(machine), now: DispatchTime.now().uptimeNanoseconds
            )
            resolveRequestedStop(decision, machine: machine)
            return
        }
        switch state {
        case .stopped:
            finish(
                ExitCode.generic,
                message: "guest stopped unexpectedly; instance state cleaned up"
            )
        case .error:
            Self.log("vm error state; waiting for diagnostic...")
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                guard let self else { return }
                let detail = self.lastError.map { ": \($0)" } ?? ""
                self.finish(
                    ExitCode.generic,
                    message: "virtual machine entered the error state\(detail)"
                )
            }
        default:
            break
        }
    }

    public func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        dispatchPrecondition(condition: .onQueue(.main))
        if requestedStopProof.requested, requestedStopMachine === virtualMachine && vm === virtualMachine {
            preserveUnconfirmedRequestedStop()
        }
        #if VELTILE_ROUTE_LAB
        invalidateRouteLab()
        #endif
        let description = Self.describe(error)
        lastError = description
        Self.log("vm stopped with error: \(description)")
    }

    /// The single exit path. Idempotent: later callers park (the first one
    /// is about to exit the process). Removes the bridge socket file and
    /// instance registry entry only after the terminal checkpoint succeeds.
    public func finish(_ code: Int32, message: String?) -> Never {
        dispatchPrecondition(condition: .onQueue(.main))
        if requestedStopProof.requested {
            preserveUnconfirmedRequestedStop()
        }
        finishWithTerminal(code, message: message, providerState: nil)
    }

    private func finishWithTerminal(
        _ code: Int32, message: String?, providerState: TerminalEvent.ProviderState?
    ) -> Never {
        dispatchPrecondition(condition: .onQueue(.main))
        #if VELTILE_ROUTE_LAB
        invalidateRouteLab()
        #endif
        stateLock.lock()
        if finished {
            stateLock.unlock()
            parkForever()
        }
        finished = true
        stateLock.unlock()

        if let message {
            Self.log(message)
        }
        acceptSource?.cancel() // closes listenerFd via the cancel handler
        observation?.invalidate()
        dropPendingPairState()
        let terminal = TerminalEvent(
            schema: 1,
            name: resolved.name,
            generation: resolved.generation,
            attempt_id: resolved.spec.attempt_id,
            monotonic_ns: DispatchTime.now().uptimeNanoseconds,
            stop_reason: providerState == .stopped ? .requested : (code == ExitCode.ok ? .stopped : .helperExit),
            spawn_claim_id: resolved.reservation.claim_id,
            flush_outcome: .unknown,
            provider_state: providerState
        )
        do {
            try StateStore.writeTerminalEvent(terminal, root: StateStore.stateRoot())
        } catch {
            Self.log("terminal proof could not be saved; preserving marker and socket: \(error)")
            exit(ExitCode.generic)
        }
        let cleanup = StateStore.cleanupInstance(
            dir: URL(fileURLWithPath: resolved.instanceDir, isDirectory: true),
            socketPath: resolved.socketPath,
            generation: resolved.generation,
            attemptID: resolved.spec.attempt_id,
            reservation: resolved.reservation
        )
        switch cleanup {
        case .confirmed: break
        case .generationMismatch: Self.log("instance cleanup skipped: generation mismatch")
        case .recordUnreadable: Self.log("instance cleanup skipped: record unreadable")
        case .recordAbsent: Self.log("instance cleanup skipped: record absent")
        case .cleanupFailed:
            Self.log("instance cleanup could not be confirmed; reconciliation required")
            exit(ExitCode.generic)
        }
        exit(code)
    }

    private func dropPendingPairState() {
        stateLock.lock()
        for fd in waitingClients {
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        waitingClients.removeAll()
        pendingConnection?.close()
        pendingConnection = nil
        stateLock.unlock()
    }

    private static func describe(_ error: Error) -> String {
        let nsError = error as NSError
        return "\(nsError.localizedDescription) (\(nsError.domain)/\(nsError.code))"
    }

    private func parkForever() -> Never {
        // The first finish() caller is inside exit(); block this thread
        // until the process dies.
        while true {
            DispatchSemaphore(value: 0).wait()
        }
    }

    static func log(_ message: String) {
        FileHandle.standardError.write(Data("vz-micro: \(message)\n".utf8))
    }
}
