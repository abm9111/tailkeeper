// The minimal main menu (review 3, I4): an accessory app without a menu bar
// has no route for Quit, Cut, Copy, Paste or Select All, because those are
// menu key equivalents. Every mode installs this menu before any window, so
// the setup window's two pastes and the review popup's keys work.

import AppKit

@MainActor
public enum HelperMenu {
    /// install sets the app's main menu to the minimal menu.
    public static func install(in app: NSApplication) {
        app.mainMenu = makeMenu()
    }

    /// makeMenu builds the App menu (Quit ⌘Q) and the Edit menu (Cut ⌘X,
    /// Copy ⌘C, Paste ⌘V, Select All ⌘A). The edit items target nil, so they
    /// travel the responder chain to the field editor that holds the paste.
    public static func makeMenu() -> NSMenu {
        let menu = NSMenu()

        let appItem = NSMenuItem()
        menu.addItem(appItem)
        let appMenu = NSMenu(title: "tailkeeper Approver")
        let quit = NSMenuItem(
            title: "Quit tailkeeper Approver",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        quit.keyEquivalentModifierMask = .command
        appMenu.addItem(quit)
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        menu.addItem(editItem)
        let editMenu = NSMenu(title: "Edit")
        let cut = NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        let copy = NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        let paste = NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        let selectAll = NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        for item in [cut, copy, paste, selectAll] {
            item.keyEquivalentModifierMask = .command
            editMenu.addItem(item)
        }
        editItem.submenu = editMenu

        return menu
    }
}
