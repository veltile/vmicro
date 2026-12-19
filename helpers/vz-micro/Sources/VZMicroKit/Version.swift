import CommonCrypto
import Darwin
import Foundation

/// Component version of the helper (kept in lockstep with the workspace
/// vmicro crate version it ships inside). `--version` prints
/// `vz-micro <semver> sha256-<hex>` where the digest is SHA-256 of the
/// running executable, mirroring `vmicro --version` so consumers can pin
/// both binaries the same way.
let vzMicroSemVer = "0.1.0-rc.1"

public enum Version {
    public static func line(executablePath: String? = nil) -> String {
        "vz-micro \(vzMicroSemVer) sha256-\(selfDigest(path: executablePath))"
    }

    /// SHA-256 of the running executable; 64 zeros when the image cannot be
    /// read (never a wrong hash).
    public static func selfDigest(path: String? = nil) -> String {
        let resolved: String
        if let path {
            resolved = path
        } else {
            var size: UInt32 = 0
            _ = _NSGetExecutablePath(nil, &size)
            guard size > 0 else { return String(repeating: "0", count: 64) }
            var buffer = [CChar](repeating: 0, count: Int(size))
            guard _NSGetExecutablePath(&buffer, &size) == 0 else {
                return String(repeating: "0", count: 64)
            }
            resolved = String(cString: buffer)
        }
        guard let data = FileManager.default.contents(atPath: resolved) else {
            return String(repeating: "0", count: 64)
        }
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_SHA256(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
