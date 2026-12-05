// The Team ID the executable was signed with (ruling B12), read from its own
// entitlements through the security task, and the paths of the two lock
// files. Both move here (review 3, I8) so tests reach them through injected
// inputs: a test never reads a real signature or the real container, and the
// live shims are compiled but never called.

import Foundation
import Security

/// Why the wiring refused to start. The error carries no value: the Team ID
/// is never part of a message, a log line or an exit status.
public enum WiringError: Error {
    case teamID
    case lockPath
}

/// Where the helper reads its own entitlements (ruling B12). The live value
/// is this process's security task; tests inject a reader.
public protocol EntitlementReading: Sendable {
    func value(forEntitlement name: String) -> String?
}

/// The live entitlement reader: SecTaskCreateFromSelf and one entitlement.
/// No test calls it.
public struct SecurityTaskEntitlements: EntitlementReading {
    public init() {}

    public func value(forEntitlement name: String) -> String? {
        guard let task = SecTaskCreateFromSelf(nil) else {
            return nil
        }
        return SecTaskCopyValueForEntitlement(task, name as CFString, nil) as? String
    }
}

/// The Team ID this copy was signed with (ruling B12).
public enum TeamID {
    public static let entitlementName = "com.apple.developer.team-identifier"

    /// read takes the Team ID only from the signed entitlement. A build that
    /// carries none — or an empty one — is not signed for use, and the caller
    /// exits 66.
    public static func read(with reader: EntitlementReading) throws -> String {
        guard let value = reader.value(forEntitlement: entitlementName), !value.isEmpty else {
            throw WiringError.teamID
        }
        return value
    }
}

/// The lock files one helper uses (ruling B12 and review 2, I2): state.lock
/// guards every state update and session.lock serialises approve and setup
/// launches across processes. Both live in the sandbox container's
/// Application Support, and the directory is injected so a test can place
/// them in a temporary folder.
public struct LockPaths: Sendable {
    public let state: String
    public let session: String

    /// init places both locks under the given directory.
    public init(support: URL) {
        state = support.appendingPathComponent("state.lock").path
        session = support.appendingPathComponent("session.lock").path
    }

    /// init takes the container's Application Support directory, creating it
    /// 0700 when it is missing — nothing else makes it, and both locks need
    /// it (review 4, N-2). With none, or when even the creation fails, the
    /// wiring refuses rather than guessing a path.
    public init() throws {
        guard let support = FileManager.default.urls(
            for: .applicationSupportDirectory, in: .userDomainMask
        ).first else {
            throw WiringError.lockPath
        }
        try self.init(creatingIn: support)
    }

    /// init places both locks under the given base directory, creating it
    /// 0700 when it is missing. It is the injected form of the live init's
    /// folder creation, so a test can watch the directory being made
    /// (review 5, N-2 residue).
    public init(creatingIn base: URL) throws {
        var isDirectory: ObjCBool = false
        let present = FileManager.default.fileExists(atPath: base.path, isDirectory: &isDirectory)
        if !(present && isDirectory.boolValue) {
            do {
                try FileManager.default.createDirectory(
                    at: base,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                throw WiringError.lockPath
            }
        }
        self.init(support: base)
    }
}
