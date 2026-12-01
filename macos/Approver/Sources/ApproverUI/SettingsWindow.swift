// The settings window (rulings B8 and R5). The toggles and the Remove button
// never touch the state store themselves: every change goes through the
// SettingsSession the model owns, and the model re-reads the state after every
// change. The password-as-presence warning is shown through the model's
// confirm hook, which the executable wires to the alert below before any
// session call is made.

import AppKit
import ApproverCore
import Foundation

@MainActor
public final class SettingsWindowController: NSWindowController {
    public let model: SettingsModel

    private let optInCheckbox = NSButton(
        checkboxWithTitle: SettingsModel.optInToggleTitle,
        target: nil,
        action: nil
    )
    private let changesCheckbox = NSButton(
        checkboxWithTitle: SettingsModel.changesToggleTitle,
        target: nil,
        action: nil
    )
    private let removeButton = NSButton(title: SettingsModel.removeTitle, target: nil, action: nil)
    private let statusLabel = NSTextField(wrappingLabelWithString: "")

    public init(model: SettingsModel) {
        self.model = model
        super.init(window: nil)
        removeButton.bezelStyle = .rounded
        removeButton.target = self
        removeButton.action = #selector(removeClicked(_:))
        optInCheckbox.target = self
        optInCheckbox.action = #selector(optInChanged(_:))
        changesCheckbox.target = self
        changesCheckbox.action = #selector(changesChanged(_:))
        statusLabel.isEditable = false
        statusLabel.preferredMaxLayoutWidth = 380

        let column = NSStackView(views: [optInCheckbox, changesCheckbox, removeButton, statusLabel])
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 10
        column.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        column.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 440, height: 220))
        container.addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: container.topAnchor, constant: 16),
            column.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            column.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            column.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -16),
        ])

        let window = NSWindow(
            contentRect: container.frame,
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "tailkeeper settings"
        window.contentView = container
        self.window = window
    }

    public required init?(coder: NSCoder) {
        fatalError("the settings window is built in code, never from a nib")
    }

    /// show re-reads the state first, so the toggles never show a setting the
    /// session has not stored.
    public func show() async {
        await model.refresh()
        refreshControls()
        window?.makeKeyAndOrderFront(nil)
    }

    @objc private func optInChanged(_ sender: NSButton) {
        Task {
            await model.setPasswordAsPresence(sender.state == .on)
            refreshControls()
        }
    }

    @objc private func changesChanged(_ sender: NSButton) {
        Task {
            await model.setChangesEnabled(sender.state == .on)
            refreshControls()
        }
    }

    @objc private func removeClicked(_ sender: NSButton) {
        guard confirmRemove() else { return }
        Task {
            await model.remove()
            refreshControls()
        }
    }

    /// confirmRemove is the alert ruling B8 requires: it names what is deleted
    /// and what is kept before the session is called.
    private func confirmRemove() -> Bool {
        let alert = NSAlert()
        alert.messageText = SettingsModel.removeTitle
        alert.informativeText = SettingsModel.removeAlert
        alert.addButton(withTitle: "Remove")
        alert.addButton(withTitle: "Cancel")
        alert.alertStyle = .warning
        return alert.runModal() == .alertFirstButtonReturn
    }

    private func refreshControls() {
        optInCheckbox.state = model.passwordAsPresence ? .on : .off
        changesCheckbox.state = model.changesEnabled ? .on : .off
        statusLabel.stringValue = model.message
    }
}
