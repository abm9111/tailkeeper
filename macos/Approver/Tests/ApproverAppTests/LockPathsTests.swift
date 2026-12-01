// The lock paths (ruling B12 and review 2, I2): state.lock guards every
// state update and session.lock serialises approve and setup launches, and
// both live in the sandbox container's Application Support. The directory is
// injected, so no test touches the real container.

import Foundation
import XCTest

@testable import ApproverApp

final class LockPathsTests: XCTestCase {
    func testBothLocksLiveUnderTheInjectedApplicationSupport() throws {
        let support = FileManager.default.temporaryDirectory
            .appendingPathComponent("lock-paths-\(UUID().uuidString)")
        let paths = LockPaths(support: support)
        XCTAssertEqual(paths.state, support.appendingPathComponent("state.lock").path)
        XCTAssertEqual(paths.session, support.appendingPathComponent("session.lock").path)
    }

    func testTheLivePathsComeFromApplicationSupport() throws {
        guard let support = FileManager.default.urls(
            for: .applicationSupportDirectory, in: .userDomainMask
        ).first else {
            throw XCTSkip("no Application Support directory is available")
        }
        let paths = try LockPaths()
        XCTAssertTrue(paths.state.hasPrefix(support.path), "state.lock is not under Application Support")
        XCTAssertTrue(paths.state.hasSuffix("state.lock"), "the state lock is not named state.lock")
        XCTAssertTrue(paths.session.hasPrefix(support.path), "session.lock is not under Application Support")
        XCTAssertTrue(paths.session.hasSuffix("session.lock"), "the session lock is not named session.lock")
    }

    /// The injected base directory is created 0700 when it is missing —
    /// nothing else makes it, and both locks need it (review 5, N-2
    /// residue): the live init does the same thing over Application Support,
    /// and the injected form lets a test watch the directory being made.
    func testAnInjectedBaseDirectoryIsCreated0700WhenMissing() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("lock-paths-create-\(UUID().uuidString)")
        let paths = try LockPaths(creatingIn: base)
        XCTAssertEqual(paths.state, base.appendingPathComponent("state.lock").path)
        var isDirectory: ObjCBool = false
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: base.path, isDirectory: &isDirectory)
                && isDirectory.boolValue,
            "the missing base directory was not created"
        )
        let attributes = try FileManager.default.attributesOfItem(atPath: base.path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.int16Value ?? 0
        XCTAssertEqual(permissions, 0o700, "the created base directory is not 0700")
    }

    /// A base directory that cannot be created — a plain file is in the
    /// way — refuses instead of guessing a path.
    func testAnInjectedBaseThatCannotBeCreatedThrows() throws {
        let holder = FileManager.default.temporaryDirectory
            .appendingPathComponent("lock-paths-file-\(UUID().uuidString)")
        FileManager.default.createFile(atPath: holder.path, contents: Data())
        let base = holder.appendingPathComponent("deeper")
        do {
            _ = try LockPaths(creatingIn: base)
            XCTFail("a base directory under a plain file was created anyway")
        } catch {
            XCTAssertTrue(
                error is WiringError,
                "the refusal was not the wiring's lock-path error: \(error)"
            )
        }
    }

    /// A base directory that already exists is kept, not recreated.
    func testAnExistingInjectedBaseDirectoryIsKept() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("lock-paths-keep-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: base, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755]
        )
        _ = try LockPaths(creatingIn: base)
        let attributes = try FileManager.default.attributesOfItem(atPath: base.path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.int16Value ?? 0
        XCTAssertEqual(permissions, 0o755, "an existing base directory had its permissions changed")
    }
}
