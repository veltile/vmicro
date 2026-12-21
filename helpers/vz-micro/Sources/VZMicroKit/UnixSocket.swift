import Darwin
import Foundation
import CryptoKit

/// AF_UNIX listener management for the vsock bridge endpoint.
///
/// Layout contract (docs/contract.md + docs/vz-helper.md): the helper binds
/// one AF_UNIX path per VM (by default `<state root>/<name>/relay.sock`),
/// accepts one client at a time, and pumps raw bytes bidirectionally between
/// the accepted connection and the guest vsock port. It speaks no framing of
/// its own — protocol peers are vmicro and the guest agent.
public enum UnixSocket {
    enum EndpointState: Equatable { case missing, ownActive, confirmedOwnedStale, unknown, nonSocket, identityChanged }
    enum Decision: Equatable { case bindFresh, adoptStale, refuse(String) }

    static func decision(for state: EndpointState) -> Decision {
        switch state {
        case .missing: return .bindFresh
        case .confirmedOwnedStale: return .adoptStale
        case .ownActive: return .refuse("socket is already served by this process")
        case .unknown: return .refuse("socket ownership cannot be proven; refusing to rebind")
        case .nonSocket: return .refuse("endpoint exists and is not a Unix socket; refusing to remove it")
        case .identityChanged: return .refuse("socket ownership identity changed; refusing to rebind")
        }
    }
    /// macOS `sockaddr_un.sun_path` limit including the NUL terminator.
    static let maxPathBytes = 103

    /// Creates, binds and listens on an AF_UNIX stream socket at `path`,
    /// removing the file at process exit time (see VMRuntime cleanup).
    ///
    /// A leftover socket file from a crashed helper is adopted only when the
    /// endpoint is dead (connect(2) refused): the helper is fail-closed about
    /// a live peer and refuses to steal an in-use socket.
    public static func listen(at path: String) throws -> Int32 {
        let bytes = Array(path.utf8)
        guard bytes.count <= maxPathBytes else {
            throw HelperError.invalidSpec(
                "socket path is longer than \(maxPathBytes) bytes (sun_path limit): \(path)"
            )
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw HelperError.runtime("socket(AF_UNIX): \(String(cString: strerror(errno)))")
        }

        var bound = false
        var boundIdentity: (dev_t, ino_t)?
        do {
            bound = try bindSocket(fd, path)
            if bound {
                var st = stat()
                if lstat(path, &st) == 0 { boundIdentity = (st.st_dev, st.st_ino) }
            }
            guard Darwin.listen(fd, 8) == 0 else {
                throw HelperError.runtime(
                    "listen(\(path)): \(String(cString: strerror(errno)))"
                )
            }
            return fd
        } catch {
            close(fd)
            if bound, let boundIdentity {
                var current = stat()
                if lstat(path, &current) == 0,
                   current.st_dev == boundIdentity.0, current.st_ino == boundIdentity.1 {
                    unlink(path)
                }
            }
            throw error
        }
    }

    /// Bind with stale-socket adoption; returns whether the file is now ours.
    private static func bindSocket(_ fd: Int32, _ path: String) throws -> Bool {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.baseAddress!.copyMemory(from: bytes, byteCount: bytes.count)
        }
        let result = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result == 0 { return true }

        guard errno == EADDRINUSE else {
            throw HelperError.runtime(
                "bind(\(path)): \(String(cString: strerror(errno)))"
            )
        }
        // EADDRINUSE: either a live helper or a stale file. Probe once.
        let state: EndpointState
        var st = stat()
        let statResult = lstat(path, &st)
        if statResult != 0 && errno == ENOENT { state = .missing }
        else if statResult != 0 { state = .unknown }
        else if (st.st_mode & S_IFMT) != S_IFSOCK { state = .nonSocket }
        else {
            switch probeConnect(path: path) {
            case .connected:
                switch StateStore.socketOwnership(path) {
                case .active: state = .ownActive
                case .stale: state = .identityChanged // alive probe contradicts the stale record
                case .unknown: state = .unknown
                case .identityChanged: state = .identityChanged
                }
            case .refused, .missing:
                switch StateStore.socketOwnership(path) {
                case .stale: state = .confirmedOwnedStale
                case .active, .unknown: state = .unknown
                case .identityChanged: state = .identityChanged
                }
            }
        }
        switch decision(for: state) {
        case .adoptStale:
            var current = stat()
            guard lstat(path, &current) == 0,
                  current.st_dev == st.st_dev, current.st_ino == st.st_ino,
                  StateStore.provesStaleSocketOwnership(path) else {
                throw HelperError.runtime("socket \(path): socket ownership identity changed; refusing to rebind")
            }
            guard unlink(path) == 0 else {
                throw HelperError.runtime("cannot remove confirmed stale socket \(path): \(String(cString: strerror(errno)))")
            }
            let retry = withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard retry == 0 else { throw HelperError.runtime("bind(\(path)) after owned stale-socket adoption: \(String(cString: strerror(errno)))") }
            return true
        case .bindFresh:
            let retry = withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard retry == 0 else {
                throw HelperError.runtime(
                    "bind(\(path)) after stale-socket cleanup: \(String(cString: strerror(errno)))"
                )
            }
            return true
        case .refuse(let reason): throw HelperError.runtime("socket \(path): \(reason)")
        }
    }

    enum ProbeResult { case connected, refused, missing }

    private static func probeConnect(path: String) -> ProbeResult {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .refused }
        defer { close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8)
        if bytes.count > maxPathBytes { return .refused }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.baseAddress!.copyMemory(from: bytes, byteCount: bytes.count)
        }
        let result = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result == 0 { return .connected }
        switch errno {
        case ECONNREFUSED, ENOENT:
            // Refusal covers both a dead listener behind a leftover file and
            // the (macOS) case where connect to an orphaned socket node fails.
            return .refused
        case EACCES:
            // A file we cannot even probe: treat as live to stay fail-closed.
            return .connected
        default:
            return .refused
        }
    }
}

/// APFS clonefile(2) overlay preparation. Copy-on-write only: if the clone
/// is refused, spawn fails explicitly instead of falling back to a full
/// copy, which would silently change disk-usage semantics.
public enum DiskOverlay {
    public static func prepare(
        base: String, overlay: String, instanceExists: Bool = false,
        intent: String = "create", instanceDir: String? = nil,
        imageDigest: String? = nil, expectedDiskID: String? = nil, creationDiskID: String? = nil
    ) throws -> String {
        let metadataURL = instanceDir.map { URL(fileURLWithPath: $0).appendingPathComponent("disk.json") }
        let fm = FileManager.default
        if intent == "resume" {
            guard expectedDiskID != nil else { throw HelperError.runtime("resume requires expected disk_id") }
            guard fm.fileExists(atPath: overlay),
                let attrs = try? fm.attributesOfItem(atPath: overlay),
                let size = attrs[.size] as? NSNumber, size.int64Value > 0,
                let metadataURL, let data = fm.contents(atPath: metadataURL.path),
                let record = try? JSONDecoder().decode(DiskRecord.self, from: data),
                record.disk_id.count == 32,
                expectedDiskID == nil || expectedDiskID == record.disk_id,
                imageDigest == nil || imageDigest == record.image_digest else {
                throw HelperError.runtime("resume requires the previous disk")
            }
            return record.disk_id
        }
        guard intent == "create" else { throw HelperError.invalidSpec("intent must be create or resume") }
        if instanceExists {
            throw HelperError.runtime("overlay missing for an existing instance; refusing to create a fresh disk")
        }
        if fm.fileExists(atPath: overlay) {
            throw HelperError.runtime("create refuses an existing overlay; use resume")
        }
        let result = base.withCString { source in overlay.withCString { destination in clonefile(source, destination, 0) } }
        guard result == 0 else {
            let reason = String(cString: strerror(errno))
            throw HelperError.runtime("clonefile(\(base) -> \(overlay)) failed: \(reason); fallback copy is disabled")
        }
        guard let metadataURL else { throw HelperError.runtime("disk metadata directory is required") }
        let digest = try imageDigest ?? Self.sha256(file: base)
        let record = DiskRecord(disk_id: creationDiskID ?? StateStore.newOpaqueID(), image_digest: digest)
        try StateStore.writeDiskRecord(record, url: metadataURL)
        return record.disk_id
    }

    private static func sha256(file: String) throws -> String {
        let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: file))
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try handle.read(upToCount: 1024 * 1024), !chunk.isEmpty { hash.update(data: chunk) }
        return "sha256:" + hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

public struct DiskRecord: Codable, Equatable {
    public let disk_id: String
    public let image_digest: String

    public init(disk_id: String, image_digest: String) {
        self.disk_id = disk_id
        self.image_digest = image_digest
    }
}
