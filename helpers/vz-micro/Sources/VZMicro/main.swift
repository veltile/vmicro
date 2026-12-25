import Foundation
import VZMicroKit
import Darwin

private func processStartNanos() -> UInt64? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.size
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0 else { return nil }
    let start = info.kp_proc.p_starttime
    return UInt64(start.tv_sec) * 1_000_000_000 + UInt64(start.tv_usec) * 1_000
}

/// vz-micro — macOS Virtualization.framework helper for vmicro.
///
/// Verbs (README.md#command-contract): `spawn` (JSON spec on stdin), `status <name>`,
/// `stop <name>`, plus `--version`. Human-readable diagnostics on stderr,
/// machine-readable results on stdout. Exit codes: 0 success, 2 usage/spec
/// error, 1 runtime failure, 129 unknown instance (status), matching the
/// contract's reserved table where applicable.
enum Helper {
    static func run(arguments: [String]) throws -> Int32 {
        guard let verb = arguments.first else {
            throw HelperError.usage("usage: vz-micro spawn|status <name>|stop <name>|--version")
        }
        switch verb {
        case "capabilities":
            print(HelperCapabilities.json())
            return ExitCode.ok
        case "spawn":
            try spawn()
        case "status":
            guard arguments.count == 2 else {
                throw HelperError.usage("usage: vz-micro status <name>")
            }
            return status(name: arguments[1])
        case "stop":
            guard arguments.count == 2 else {
                throw HelperError.usage("usage: vz-micro stop <name>")
            }
            return stop(name: arguments[1])
        default:
            throw HelperError.usage("unknown verb: \(verb)")
        }
    }

    // MARK: spawn

    /// Boots the VM on the main queue and keeps the main run loop alive for
    /// Virtualization callbacks. Never returns on success.
    static func spawn() throws -> Never {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        guard !data.isEmpty else {
            throw HelperError.usage("spawn expects a JSON spec on stdin")
        }
        let spec: SpawnSpec
        do {
            spec = try JSONDecoder().decode(SpawnSpec.self, from: data)
        } catch {
            throw HelperError.invalidSpec("invalid spawn spec JSON: \(error.localizedDescription)")
        }
        try spec.checkBootArtifacts()
        let resolved = try SpawnResolver.resolve(spec: spec)
        let listenerFd: Int32
        let stopControl: StopControl?
        var mayHaveCreatedDisk = false
        var mayHavePublishedMarker = false
        do {
            var attachedDiskID: String?

            // Overlay first: fail before any durable state exists. The base
            // rootfs is never written; the clone becomes the writable boot disk.
            if let overlay = resolved.spec.overlay {
                mayHaveCreatedDisk = resolved.spec.resolvedIntent == "create"
                attachedDiskID = try DiskOverlay.prepare(
                    base: resolved.spec.rootfs, overlay: overlay,
                    instanceExists: StateStore.instanceExists(resolved.name),
                    intent: resolved.spec.resolvedIntent,
                    instanceDir: resolved.instanceDir,
                    imageDigest: resolved.spec.image_digest,
                    expectedDiskID: resolved.spec.expected_disk_id,
                    creationDiskID: mayHaveCreatedDisk ? resolved.reservation.diskID : nil
                )
            }

            listenerFd = try UnixSocket.listen(at: resolved.socketPath)
            let instanceDir = URL(fileURLWithPath: resolved.instanceDir, isDirectory: true)
            do {
                mayHavePublishedMarker = true
                let record = InstanceRecord(
                    pid: UInt32(ProcessInfo.processInfo.processIdentifier),
                    socket_path: resolved.socketPath,
                    image: resolved.bootDisk,
                    created_unix: UInt64(Date().timeIntervalSince1970),
                    generation: resolved.generation,
                    attempt_id: resolved.spec.attempt_id,
                    owner_run_id: resolved.spec.owner_run_id,
                    proc_start: processStartNanos(),
                    disk_id: attachedDiskID,
                    spawn_claim_id: resolved.reservation.claim_id
                )
                try StateStore.writeInstance(record, dir: instanceDir, reservation: resolved.reservation)
                do {
                    stopControl = try StopControl(name: resolved.name, instanceDir: resolved.instanceDir, record: record)
                } catch {
                    // Existing preview remains usable without granting authenticated
                    // stop or retirement authority to this launch.
                    stopControl = nil
                    FileHandle.standardError.write(Data("vz-micro: exact stop-control unavailable; no authenticated stop proof\n".utf8))
                }
            } catch {
                close(listenerFd)
                // The marker may have become visible before the sync failed.
                // Leave its resources to an exact, later reconciliation.
                throw error
            }
        } catch {
            // A partial create is not an empty slot. Preserve its claim
            // and disk evidence for reconciliation instead of freeing it.
            if !mayHaveCreatedDisk && !mayHavePublishedMarker {
                StateStore.releaseReservation(resolved.reservation)
            }
            throw error
        }
        // Publication is authoritative. Even here, only the exact claim
        // can be released; a failed handoff leaves the marker for recovery.
        guard StateStore.releaseReservation(resolved.reservation) else {
            close(listenerFd)
            throw HelperError.runtime("instance marker published but exact reservation handoff failed")
        }

        // Own process group: `vmicro stop` signals kill(-pid, SIGTERM).
        if setpgid(0, 0) != 0 {
            FileHandle.standardError.write(Data(
                "vz-micro: setpgid failed (\(String(cString: strerror(errno)))); vmicro stop may not reach this process\n".utf8
            ))
        }

        let runtime = VMRuntime(resolved: resolved, listenerFd: listenerFd, stopControl: stopControl) {
            // The contract's spawn success line: instance id + bridge socket.
            let out = FileHandle.standardOutput
            out.write(Data("\(resolved.name) \(resolved.socketPath)\n".utf8))
            out.closeFile()
        }
        DispatchQueue.main.async {
            do {
                // VZ configuration and VM objects are created on main, as are
                // VM start and all framework callbacks.
                let configuration = try VMConfiguration.make(resolved: resolved)
                runtime.boot(configuration: configuration)
            } catch {
                // Fail closed: no half-registered instances.
                runtime.finish(ExitCode.generic, message: "vm configuration rejected: \(error)")
            }
        }
        RunLoop.main.run()
        dispatchMain() // RunLoop.main.run() is expected to be permanent.
    }

    // MARK: status

    static func status(name: String) -> Int32 {
        let record: InstanceRecord
        do {
            record = try StateStore.readInstance(name: name).record
        } catch HelperError.absent(let message) {
            FileHandle.standardError.write(Data("vz-micro: \(message)\n".utf8))
            return ExitCode.unknownInstance
        } catch {
            // An unreadable record is not absence: report the reason and
            // keep the record for reconciliation.
            FileHandle.standardError.write(Data("vz-micro: \(error)\n".utf8))
            return ExitCode.generic
        }
        // The helper can only vouch for its own process; authoritative RPC
        // liveness probing stays with `vmicro status` (PING over the bridge).
        let state = StateStore.processAlive(record.pid) ? "running" : "stopped"
        var payload: [String: Any] = [
            "name": name,
            "state": state,
            "pid": Int(record.pid),
            "image": record.image,
        ]
        if let generation = record.generation {
            payload["generation"] = generation
        }
        do {
            let data = try JSONSerialization.data(
                withJSONObject: payload,
                options: [.sortedKeys, .withoutEscapingSlashes]
            )
            print(String(decoding: data, as: UTF8.self))
        } catch {
            FileHandle.standardError.write(Data("vz-micro: \(error)\n".utf8))
            return ExitCode.generic
        }
        return ExitCode.ok
    }

    // MARK: stop

    static func stop(name: String) -> Int32 {
        do {
            let instance = try StateStore.readInstance(name: name)
            guard StateStore.reservationProvablyAbsent(name: name),
                  instance.record.permitsStandaloneStopByName else {
                throw HelperError.runtime("managed or ambiguous instance; state preserved")
            }
            try StopControl.requestStop(name: name, instanceDir: instance.dir.path,
                                        record: instance.record)
            return ExitCode.ok
        } catch HelperError.absent {
            FileHandle.standardError.write(Data("vz-micro: no committed stop target; no terminal confirmation\n".utf8))
            return ExitCode.unknownInstance
        } catch {
            FileHandle.standardError.write(Data("vz-micro: \(error); stop unconfirmed\n".utf8))
            return ExitCode.generic
        }
    }
}

do {
    let arguments = Array(CommandLine.arguments.dropFirst())
    if arguments.contains("--version") || arguments.contains("-V") {
        print(Version.line())
        exit(ExitCode.ok)
    }
    let code = try Helper.run(arguments: arguments)
    exit(code)
} catch {
    FileHandle.standardError.write(Data("vz-micro: \(error)\n".utf8))
    exit(ExitCode.code(for: error))
}
