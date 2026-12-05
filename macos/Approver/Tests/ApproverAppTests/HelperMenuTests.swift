// The minimal main menu (review 3, I4): every mode installs it before any
// window, because an accessory app without a menu bar has no route for Quit,
// Cut, Copy, Paste or Select All — those are menu key equivalents. The menu
// is plain objects, so the tests need no window server.

import AppKit
import XCTest

@testable import ApproverApp

@MainActor
final class HelperMenuTests: XCTestCase {
    func testTheAppMenuOffersQuitWithCommandQ() {
        let menu = HelperMenu.makeMenu()
        let quit = menu.items.first?.submenu?.items.first { item in
            item.action == #selector(NSApplication.terminate(_:))
        }
        XCTAssertNotNil(quit, "the App menu has no Quit item")
        XCTAssertEqual(quit?.keyEquivalent, "q", "Quit does not carry ⌘Q")
        XCTAssertTrue(quit?.keyEquivalentModifierMask.contains(.command) == true, "Quit's ⌘Q lost its command modifier")
    }

    func testTheEditMenuOffersCutCopyPasteAndSelectAllWithCommandEquivalents() {
        let editMenu = HelperMenu.makeMenu().items.last?.submenu
        XCTAssertNotNil(editMenu, "the menu has no Edit submenu")
        let expected: [(Selector, String)] = [
            (#selector(NSText.cut(_:)), "x"),
            (#selector(NSText.copy(_:)), "c"),
            (#selector(NSText.paste(_:)), "v"),
            (#selector(NSText.selectAll(_:)), "a"),
        ]
        for (action, key) in expected {
            let item = editMenu?.items.first { $0.action == action }
            XCTAssertNotNil(item, "the Edit menu has no item for \(action)")
            XCTAssertEqual(item?.keyEquivalent, key, "the item for \(action) lost its key equivalent")
            XCTAssertTrue(item?.keyEquivalentModifierMask.contains(.command) == true, "the item for \(action) lost its command modifier")
        }
    }

    func testInstallSetsTheMainMenu() {
        let app = NSApplication.shared
        HelperMenu.install(in: app)
        XCTAssertNotNil(app.mainMenu, "installing the menu left the app without one")
        XCTAssertEqual(app.mainMenu?.numberOfItems, 2, "the minimal menu has an App menu and an Edit menu, and nothing else")
    }
}
