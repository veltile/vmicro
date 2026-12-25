import Foundation

public enum HelperCapabilities {
    public static func json() -> String {
        #"{"schema_version":1,"owner_generation":true,"process_identity":true,"disk_id":true,"intent":true}"#
    }
}

/// Errors surfaced by the helper. Exit-code mapping lives in `ExitCode`:
/// usage and spec errors are the caller's input and exit `2`; every other
/// failure exits `1`.
public enum HelperError: Error, CustomStringConvertible {
    case usage(String)
    case invalidSpec(String)
    case runtime(String)
    /// The registry provably has no such instance (a missing record file).
    /// Absence is distinct from an unreadable record: stop treats absence
    /// as idempotent success, while a read failure preserves the record for
    /// reconciliation.
    case absent(String)

    public var description: String {
        switch self {
        case .usage(let message), .invalidSpec(let message), .runtime(let message),
            .absent(let message):
            message
        }
    }
}

/// Reserved exit-code table mirroring `README.md#command-contract`. The helper only
/// uses a subset directly (usage/generic/unknown instance); the 126-130
/// transport codes belong to `vmicro exec` over the bridge.
public enum ExitCode {
    public static let ok: Int32 = 0
    public static let generic: Int32 = 1
    public static let usage: Int32 = 2
    public static let protocolViolation: Int32 = 126
    public static let dial: Int32 = 127
    public static let deadline: Int32 = 128
    public static let unknownInstance: Int32 = 129
    public static let cancelled: Int32 = 130

    public static func code(for error: Error) -> Int32 {
        switch error {
        case HelperError.usage, HelperError.invalidSpec: usage
        case HelperError.absent: unknownInstance
        default: generic
        }
    }
}

/// Spawn spec, read as one JSON object from stdin (never argv, per the
/// contract, so parameters stay out of process listings).
///
/// ```json
/// {
///   "kernel": "/absolute/path/vmlinux",
///   "initrd": "/absolute/path/initrd",
///   "rootfs": "/absolute/path/rootfs.img",
///   "cpu": 2,
///   "memory_mb": 1024,
///   "name": "demo",
///   "overlay": "/absolute/path/rootfs-overlay.img",
///   "vsock_socket": "/absolute/path/relay.sock",
///   "vsock_port_id": 1024
/// }
/// ```
public struct SpawnSpec: Decodable {
    /// `create` may materialize a fresh overlay; `resume` only reattaches a
    /// previously recorded disk and never clones a replacement.
    public let intent: String?
    public var resolvedIntent: String { intent ?? "create" }
    /// Guest kernel image (required).
    public let kernel: String
    /// Optional initramfs mapped before boot.
    public let initrd: String?
    /// Base rootfs disk image (required). Never written to directly: the
    /// helper boots either a `clonefile(2)` overlay of it or attaches it
    /// read-only.
    public let rootfs: String
    /// vCPU count (required, >= 1).
    public let cpu: Int
    /// Guest memory in MiB (required, >= 128).
    public let memory_mb: Int
    /// Instance name for the `vmicro` registry (`$VMICRO_STATE_DIR/<name>`).
    /// Optional; generated when absent.
    public let name: String?
    /// Optional writable APFS clone of `rootfs` to boot instead of the base.
    /// When absent the base rootfs is attached read-only.
    public let overlay: String?
    /// Optional AF_UNIX path the helper creates and bridges to the guest
    /// vsock port. Defaults to `<state root>/<name>/relay.sock`.
    public let vsock_socket: String?
    /// Guest vsock port the helper listens on. Optional; fixed default 1024.
    public let vsock_port_id: UInt32?
    /// Optional orchestrator run identifier persisted with the instance.
    public let owner_run_id: String?
    /// Optional caller-owned generation token. Create allocates one when
    /// omitted; implicit standalone resume preserves the last proven value.
    public let generation: String?
    public let attempt_id: String?
    /// Optional expected identity for the prior writable disk on resume.
    public let expected_disk_id: String?
    /// Internal predecessor pin from managed host admission. The helper
    /// must independently verify the identical current receipt.
    public let resume_from_attempt_id: String?
    /// Optional pinned digest of the booted base image.
    public let image_digest: String?
    /// Explicit network additions are rejected: the project profile has no NIC.
    public let network_enabled: Bool?
    /// Explicit host port forwarding is outside the strict project profile.
    public let port_forwards: [Int]?

    /// The vsock port bridged to the AF_UNIX socket unless the spec
    /// overrides it. Documented in README.md#build-and-configure.
    public static let defaultVsockPort: UInt32 = 1024
}

extension SpawnSpec {
    static func validManagedAttempt(_ value: String) -> Bool {
        value.utf8.count == 32 &&
            value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } &&
            value.utf8.contains { $0 != 48 }
    }

    public func validate() throws {
        guard resolvedIntent == "create" || resolvedIntent == "resume" else {
            throw HelperError.invalidSpec("intent must be create or resume")
        }
        if resolvedIntent == "resume" && (overlay == nil || expected_disk_id == nil) {
            throw HelperError.invalidSpec("resume requires the previous disk and its expected disk_id")
        }
        if resolvedIntent == "resume" && owner_run_id != nil {
            guard let prior = resume_from_attempt_id, let next = attempt_id,
                  Self.validManagedAttempt(prior), Self.validManagedAttempt(next),
                  prior != next else {
                throw HelperError.invalidSpec("managed resume requires an exact previous and fresh attempt")
            }
        } else if resume_from_attempt_id != nil {
            throw HelperError.invalidSpec("resume predecessor is only valid for managed resume")
        }
        if network_enabled == true {
            throw HelperError.invalidSpec("network devices are forbidden by the strict project profile")
        }
        if let port_forwards, !port_forwards.isEmpty {
            throw HelperError.invalidSpec("port forwards are forbidden by the strict project profile")
        }
        if let expected_disk_id {
            guard expected_disk_id.count == 32,
                expected_disk_id.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }) else {
                throw HelperError.invalidSpec("disk_id must be 32 lowercase hexadecimal characters")
            }
        }
        if let attempt_id { guard attempt_id.count == 32, attempt_id.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }) else { throw HelperError.invalidSpec("attempt_id must be 32 hexadecimal characters") } }
        guard cpu > 0 else {
            throw HelperError.invalidSpec("cpu must be positive")
        }
        guard memory_mb >= 128 else {
            throw HelperError.invalidSpec("memory_mb must be at least 128")
        }
        if let port = vsock_port_id {
            guard port > 0 else {
                throw HelperError.invalidSpec("vsock_port_id must be positive")
            }
        }
        for path in [kernel, rootfs] + optionalPaths {
            guard path.hasPrefix("/") else {
                throw HelperError.invalidSpec("all image and socket paths must be absolute: \(path)")
            }
        }
        guard rootfs != overlay else {
            throw HelperError.invalidSpec("overlay must not replace the base rootfs")
        }
        if let name {
            try Self.validateInstanceName(name)
        }
        if let owner_run_id { try Self.validateInstanceName(owner_run_id) }
        if let generation {
            guard !generation.isEmpty, generation.utf8.count <= 64,
                generation.utf8.allSatisfy({ b in
                    (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
                }) else {
                throw HelperError.invalidSpec("generation must be 1-64 hexadecimal characters")
            }
        }
    }

    /// Paths that are validated only when present.
    public var optionalPaths: [String] {
        [initrd, overlay, vsock_socket].compactMap { $0 }
    }

    /// Fail-closed filesystem check for the boot artifacts: kernel, rootfs
    /// (and initrd when given) must exist and be readable before the helper
    /// touches the registry, the socket, or the overlay clone. `overlay` is
    /// intentionally not checked — it is created here by clonefile(2).
    public func checkBootArtifacts() throws {
        for path in [kernel, rootfs] + (initrd.map { [$0] } ?? []) {
            guard FileManager.default.isReadableFile(atPath: path) else {
                throw HelperError.invalidSpec(
                    "spawn artifact missing or unreadable: \(path)"
                )
            }
        }
    }

    /// Instance names must match the vmicro registry rules exactly
    /// (crates/vmicro/src/main.rs): 1-128 ASCII letters/digits/`-`/`_`/`.`,
    /// excluding `.` and `..`.
    public static func validateInstanceName(_ name: String) throws {
        if ["locks", "receipts", "images", "reservations", "terminals"].contains(name.lowercased()) { throw HelperError.invalidSpec("reserved instance name: \(name)") }
        if name.isEmpty || name.utf8.count > 128 || name == "." || name == ".." {
            throw HelperError.invalidSpec("invalid instance name: \(name)")
        }
        let ascii = name.utf8.allSatisfy { b in
            (b >= 0x61 && b <= 0x7A) || (b >= 0x41 && b <= 0x5A) || (b >= 0x30 && b <= 0x39)
                || b == 0x2D || b == 0x5F || b == 0x2E
        }
        guard ascii else {
            throw HelperError.invalidSpec(
                "instance name must be 1-128 ASCII letters, digits, '-', '_', or '.'"
            )
        }
    }
}

/// A validated spawn spec with every optional field resolved to concrete
/// values. Produced by `SpawnResolver.resolve`.
public struct ResolvedSpawn {
    public let spec: SpawnSpec
    /// Registry instance name (provided or generated).
    public let name: String
    /// Absolute AF_UNIX path the helper binds and bridges to the vsock port.
    public let socketPath: String
    /// Guest vsock port the host listens on (default 1024).
    public let vsockPort: UInt32
    /// Disk actually attached to the VM (overlay clone when requested).
    public let bootDisk: String
    /// True when the boot disk is the base rootfs attached read-only
    /// (no overlay requested).
    public let bootDiskReadOnly: Bool
    /// State directory for this instance (`<root>/<name>`).
    public let instanceDir: String
    /// Opaque generation this spawn owns. The name reservation, the
    /// registry record, and every teardown decision are keyed by it, so a
    /// late cleanup of an older generation never touches a newer one.
    public let generation: String
    public let reservation: SpawnReservation
}

/// Resolves validated specs against the environment (state root, defaults).
public enum SpawnResolver {
    public static func resolve(spec: SpawnSpec) throws -> ResolvedSpawn {
        try spec.validate()

        let root = StateStore.stateRoot()
        // Allocate the mutable disk identity before any clone. Resume
        // instead carries the caller's expected durable disk identity.
        let resuming = spec.resolvedIntent == "resume"
        let generation: String? = resuming ? spec.generation : spec.generation ?? StateStore.freshGeneration()
        if resuming {
            guard let name = spec.name, spec.attempt_id != nil,
                spec.owner_run_id == nil || generation != nil,
                spec.overlay == StateStore.instanceDir(root: root, name: name).appendingPathComponent("overlay.img").path else {
                throw HelperError.invalidSpec("resume requires its named overlay, a fresh attempt and its owner binding")
            }
        }
        let diskID = resuming ? spec.expected_disk_id
            : (spec.overlay == nil ? nil : StateStore.newOpaqueID())
        let reservation: SpawnReservation
        if let provided = spec.name {
            reservation = try StateStore.reserve(
                name: provided, generation: generation, ownerRunID: spec.owner_run_id,
                attemptID: spec.attempt_id, diskID: diskID, resuming: resuming,
                resumeFromAttemptID: spec.resume_from_attempt_id
            )
        } else {
            guard let generation else { throw HelperError.invalidSpec("resume requires its exact named instance") }
            reservation = try generateAndReserve(
                generation: generation, ownerRunID: spec.owner_run_id,
                attemptID: spec.attempt_id, diskID: diskID, resuming: resuming
            )
        }
        let name = reservation.name
        let socketPath = spec.vsock_socket ?? StateStore.instanceDir(root: root, name: name)
            .appendingPathComponent("relay.sock").path
        let bootDisk = spec.overlay ?? spec.rootfs
        return ResolvedSpawn(
            spec: spec,
            name: name,
            socketPath: socketPath,
            vsockPort: spec.vsock_port_id ?? SpawnSpec.defaultVsockPort,
            bootDisk: bootDisk,
            bootDiskReadOnly: spec.overlay == nil,
            instanceDir: StateStore.instanceDir(root: root, name: name).path,
            generation: reservation.generation, reservation: reservation
        )
    }

    /// `vz-` + 12 random hex digits; the exclusive reservation decides
    /// ownership, so a losing concurrent candidate simply retries.
    static func generateAndReserve(
        generation: String, ownerRunID: String?, attemptID: String?, diskID: String?, resuming: Bool
    ) throws -> SpawnReservation {
        for _ in 0..<8 {
            let candidate = "vz-\(String(format: "%06llx%06llx", UInt64.random(in: 0...0xFFFFFF), UInt64.random(in: 0...0xFFFFFF)))"
            do {
                return try StateStore.reserve(
                    name: candidate, generation: generation, ownerRunID: ownerRunID,
                    attemptID: attemptID, diskID: diskID, resuming: resuming
                )
            } catch {
                // Another client won this candidate between the read and
                // the exclusive create: try the next one.
                continue
            }
        }
        throw HelperError.runtime("could not generate a free instance name")
    }
}
