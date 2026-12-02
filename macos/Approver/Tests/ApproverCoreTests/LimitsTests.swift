import Foundation
import XCTest

@testable import ApproverCore

private let limitsBase = Date(timeIntervalSince1970: 1_000)

final class LimitsTests: XCTestCase {
    func testThreeInTenMinutes() throws {
        var limits = Limits()
        for offset in [0.0, 1.0, 2.0] {
            let now = limitsBase.addingTimeInterval(offset)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        XCTAssertThrowsError(try limits.begin(now: limitsBase.addingTimeInterval(599))) { error in
            guard case let .rateLimited(until)? = error as? Refusal else {
                return XCTFail("want rateLimited, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(600))
        }
        try limits.begin(now: limitsBase.addingTimeInterval(601))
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
        XCTAssertThrowsError(try limits.begin(now: limitsBase.addingTimeInterval(599))) { error in
            guard case let .suppressedAfterDeny(until)? = error as? Refusal else {
                return XCTFail("want suppressedAfterDeny, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(600))
        }
        try limits.begin(now: limitsBase.addingTimeInterval(600))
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

    func testWindowIsTenMinutesLiteral() throws {
        var limits = Limits()
        for offset in [0.0, 1.0, 2.0] {
            let now = limitsBase.addingTimeInterval(offset)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        XCTAssertThrowsError(try limits.check(now: limitsBase.addingTimeInterval(599))) { error in
            guard case let .rateLimited(until)? = error as? Refusal else {
                return XCTFail("want rateLimited, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(600), "599 s is inside the ten-minute window")
        }
        XCTAssertNoThrow(try limits.check(now: limitsBase.addingTimeInterval(601)), "601 s is outside it")
    }

    func testSuppressionIsTenMinutesLiteral() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        limits.end(approved: false, now: limitsBase)
        XCTAssertThrowsError(try limits.check(now: limitsBase.addingTimeInterval(599))) { error in
            guard case let .suppressedAfterDeny(until)? = error as? Refusal else {
                return XCTFail("want suppressedAfterDeny, got \(error)")
            }
            XCTAssertEqual(until, limitsBase.addingTimeInterval(600), "599 s after a deny is still silent")
        }
        XCTAssertNoThrow(try limits.check(now: limitsBase.addingTimeInterval(601)), "601 s after a deny is not")
    }

    func testDailyCapRollsOffAfter24h() throws {
        var limits = Limits()
        for step in 0..<20 {
            let now = limitsBase.addingTimeInterval(Double(step) * 601)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        XCTAssertThrowsError(try limits.check(now: limitsBase.addingTimeInterval(20 * 601))) { error in
            XCTAssertEqual(error as? Refusal, .dailyCap)
        }
        let afterFirstExpires = limitsBase.addingTimeInterval(24 * 3600 + 1)
        XCTAssertNoThrow(try limits.check(now: afterFirstExpires), "the first popup is older than 24 h")
        try limits.begin(now: afterFirstExpires)
    }

    func testDailyCapBoundary() throws {
        var limits = Limits()
        for step in 0..<20 {
            let now = limitsBase.addingTimeInterval(Double(step) * 601)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        let exactlyADayLater = limitsBase.addingTimeInterval(24 * 3600)
        XCTAssertNoThrow(try limits.check(now: exactlyADayLater), "an entry at exactly -24 h no longer counts")
        try limits.begin(now: exactlyADayLater)
    }

    func testCheckRecordsNothing() throws {
        var limits = Limits()
        for offset in [0.0, 1.0, 2.0, 3.0, 4.0] {
            try limits.check(now: limitsBase.addingTimeInterval(offset))
        }
        for offset in [0.0, 1.0, 2.0] {
            let now = limitsBase.addingTimeInterval(offset)
            try limits.begin(now: now)
            limits.end(approved: true, now: now)
        }
        XCTAssertThrowsError(try limits.check(now: limitsBase.addingTimeInterval(3))) { error in
            XCTAssertEqual(error as? Refusal, .rateLimited(until: limitsBase.addingTimeInterval(600)))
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

    func testBusyIsNotPersisted() throws {
        var limits = Limits()
        try limits.begin(now: limitsBase)
        let data = try JSONEncoder().encode(limits)
        let encoded = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(encoded.contains("busy"), "the in-flight mark reached the saved state: \(encoded)")
        var decoded = try JSONDecoder().decode(Limits.self, from: data)
        try decoded.begin(now: limitsBase)
    }

    func testMergedUnionsPopupsKeepsLaterSuppressionAndDailyWindow() throws {
        var older = Limits()
        for offset in [0.0, 10.0] {
            let now = limitsBase.addingTimeInterval(offset)
            try older.begin(now: now)
            older.end(approved: true, now: now)
        }
        var newer = Limits()
        for offset in [10.0, 20.0] {
            let now = limitsBase.addingTimeInterval(offset)
            try newer.begin(now: now)
            newer.end(approved: true, now: now)
        }
        var combined = newer.merged(with: older)
        XCTAssertThrowsError(try combined.check(now: limitsBase.addingTimeInterval(599))) { error in
            XCTAssertEqual(error as? Refusal, .rateLimited(until: limitsBase.addingTimeInterval(600)))
        }
        XCTAssertNoThrow(
            try combined.check(now: limitsBase.addingTimeInterval(601)),
            "a shared popup timestamp was counted twice"
        )

        var earlySilence = Limits()
        try earlySilence.begin(now: limitsBase)
        earlySilence.end(approved: false, now: limitsBase)
        var lateSilence = Limits()
        let lateDeny = limitsBase.addingTimeInterval(50)
        try lateSilence.begin(now: lateDeny)
        lateSilence.end(approved: false, now: lateDeny)
        let expectedUntil = lateDeny.addingTimeInterval(Limits.suppression)
        let mergedForward = earlySilence.merged(with: lateSilence)
        let mergedBackward = lateSilence.merged(with: earlySilence)
        let mergedFromEmpty = Limits().merged(with: lateSilence)
        for candidate in [mergedForward, mergedBackward, mergedFromEmpty] {
            var copy = candidate
            XCTAssertThrowsError(try copy.check(now: lateDeny.addingTimeInterval(599))) { error in
                XCTAssertEqual(error as? Refusal, .suppressedAfterDeny(until: expectedUntil))
            }
        }

        var fullDay = Limits()
        for step in 0..<20 {
            let now = limitsBase.addingTimeInterval(Double(step) * 601)
            try fullDay.begin(now: now)
            fullDay.end(approved: true, now: now)
        }
        var sparse = Limits()
        let overlap = limitsBase.addingTimeInterval(601)
        try sparse.begin(now: overlap)
        sparse.end(approved: true, now: overlap)
        var mergedDay = sparse.merged(with: fullDay)
        XCTAssertThrowsError(try mergedDay.check(now: limitsBase.addingTimeInterval(20 * 601))) { error in
            XCTAssertEqual(error as? Refusal, .dailyCap)
        }
    }
}
