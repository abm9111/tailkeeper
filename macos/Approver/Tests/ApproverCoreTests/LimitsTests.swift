import Foundation
import XCTest

@testable import ApproverCore

private let limitsBase = Date(timeIntervalSince1970: 1_000)

final class LimitsTests: XCTestCase {
    func testThreeInTenMinutes() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        limits.end(approved: true, now: limitsBase)
        try limits.begin(now: limitsBase.addingTimeInterval(1))
        limits.end(approved: true, now: limitsBase.addingTimeInterval(1))
        try limits.begin(now: limitsBase.addingTimeInterval(2))
        limits.end(approved: true, now: limitsBase.addingTimeInterval(2))
        XCTAssertThrowsError(try limits.begin(now: limitsBase.addingTimeInterval(3))) { error in
            guard case let .rateLimited(until)? = error as? Refusal else {
                return XCTFail("want rateLimited, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(Limits.window))
        }
        try limits.begin(now: limitsBase.addingTimeInterval(Limits.window))
    }

    func testOneAtATime() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        XCTAssertThrowsError(try limits.begin(now: limitsBase)) { error in
            XCTAssertEqual(error as? Refusal, .busy)
        }
        limits.end(approved: true, now: limitsBase)
        try limits.begin(now: limitsBase)
    }

    func testDenySuppressesAllForTenMinutes() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        limits.end(approved: false, now: limitsBase)
        XCTAssertThrowsError(try limits.begin(now: limitsBase.addingTimeInterval(1))) { error in
            guard case let .suppressedAfterDeny(until)? = error as? Refusal else {
                return XCTFail("want suppressedAfterDeny, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(Limits.suppression))
        }
        XCTAssertThrowsError(try limits.begin(now: limitsBase.addingTimeInterval(Limits.suppression - 1))) { error in
            guard case .suppressedAfterDeny? = error as? Refusal else {
                return XCTFail("want suppressedAfterDeny, got \(error)")
            }
        }
        try limits.begin(now: limitsBase.addingTimeInterval(Limits.suppression))
    }

    func testDailyCap() throws {
        var limits = Limits()
        for step in 0..<20 {
            let now = limitsBase.addingTimeInterval(Double(step) * 601)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        let last = limitsBase.addingTimeInterval(20 * 601)
        XCTAssertThrowsError(try limits.begin(now: last)) { error in
            XCTAssertEqual(error as? Refusal, .dailyCap)
        }
    }

    func testRoundTripsThroughCodable() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        limits.end(approved: false, now: limitsBase)
        let data = try JSONEncoder().encode(limits)
        let decoded = try JSONDecoder().decode(Limits.self, from: data)
        XCTAssertEqual(decoded, limits)
    }
}
