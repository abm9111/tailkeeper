// The settings window (rulings B8 and R5). The toggles and the Remove button
// never touch the state store themselves: every change goes through the
// SettingsSession the model owns, and the model re-reads the state after every
// change. The password-as-presence warning is shown through the model's
// confirm hook, which the executable wires to the alert below before any
// session call is made. The tier floor popup lists the model's three choices
// and shows the model's warning line; what each choice means and when the
// warning shows are the model's business, not the view's (round 7). When the
// state could not be read the popup is off and selects nothing, and the model's
// error line shows (round 9).

import AppKit
import ApproverCore
import Foundation

/// What asks the person before Remove runs: the alert ruling B8 requires.
/// Tests inject a recorder (review 2, fix round).
@MainActor
public protocol RemoveConfirming: Sendable {
    func confirmRemove() -> Bool
}

/// The live Remove alert: it names what is deleted and what is kept before
/// the session is called.
public struct RemoveAlert: RemoveConfirming {
    public init() {}

    public func confirmRemove() -> Bool {
        let alert = NSAlert()
        alert.messageText = SettingsModel.removeTitle
        alert.informativeText = SettingsModel.removeAlert
        alert.addButton(withTitle: "Remove")
        alert.addButton(withTitle: "Cancel")
        alert.alertStyle = .warning
        return alert.runModal() == .alertFirstButtonReturn
    }
}

@MainActor
public final class SettingsWindowController: NSWindowController {
    public let model: SettingsModel

    let optInCheckbox = NSButton(
        checkboxWithTitle: SettingsModel.optInToggleTitle,
        target: nil,
        action: nil
    )
    let changesCheckbox = NSButton(
        checkboxWithTitle: SettingsModel.changesToggleTitle,
        target: nil,
        action: nil
    )
    let floorPopUp = NSPopUpButton(frame: .zero, pullsDown: false)
    private let floorTitleLabel = NSTextField(labelWithString: SettingsModel.floorTitle)
    let floorWarningLabel = NSTextField(wrappingLabelWithString: "")
    let stateErrorLabel = NSTextField(wrappingLabelWithString: "")
    let removeButton = NSButton(title: SettingsModel.removeTitle, target: nil, action: nil)
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private let removeConfirm: any RemoveConfirming
    private let activator: any AppActivating

    public init(
        model: SettingsModel,
        removeConfirm: any RemoveConfirming = RemoveAlert(),
        activator: any AppActivating = SystemActivator()
    ) {
        self.model = model
        self.removeConfirm = removeConfirm
        self.activator = activator
        super.init(window: nil)
        removeButton.bezelStyle = .rounded
        removeButton.target = self
        removeButton.action = #selector(removeClicked(_:))
        optInCheckbox.target = self
        optInCheckbox.action = #selector(optInChanged(_:))
        changesCheckbox.target = self
        changesCheckbox.action = #selector(changesChanged(_:))
        floorPopUp.addItems(withTitles: FloorChoice.allCases.map(\.label))
        floorPopUp.target = self
        floorPopUp.action = #selector(floorChanged(_:))
        floorWarningLabel.isEditable = false
        floorWarningLabel.preferredMaxLayoutWidth = 380
        floorWarningLabel.isHidden = true
        stateErrorLabel.isEditable = false
        stateErrorLabel.preferredMaxLayoutWidth = 380
        stateErrorLabel.isHidden = true
        statusLabel.isEditable = false
        statusLabel.preferredMaxLayoutWidth = 380

        let floorRow = NSStackView(views: [floorTitleLabel, floorPopUp])
        floorRow.orientation = .horizontal
        floorRow.spacing = 8
        let column = NSStackView(views: [
            stateErrorLabel, optInCheckbox, changesCheckbox, floorRow, floorWarningLabel, removeButton,
            statusLabel,
        ])
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 10
        column.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        column.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 440, height: 300))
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
        window.collectionBehavior.insert(.moveToActiveSpace)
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
        window?.center()
        window?.makeKeyAndOrderFront(nil)
        activator.activate()
    }

    @objc private func optInChanged(_ sender: NSButton) {
        Task {
            await model.setPasswordAsPresence(sender.state == .on)
            refreshControls()
        }
    }

    @objc private func changesChanged(_ sender: NSButton) {
        // The box reads "Turn off changes" (review 2, C2): ticked means the
        // kill switch is on and the changes are off. Ticking turns the
        // changes off — a strengthening change, no prompt; unticking turns
        // them back on, which asks the owner through the session.
        Task {
            await model.setChangesEnabled(sender.state == .off)
            refreshControls()
        }
    }

    @objc private func floorChanged(_ sender: NSPopUpButton) {
        // A floor change always asks the owner through the session, whichever
        // way it moves; when the owner declines, the refresh below puts the
        // popup back on the floor the state still holds. A popup that is off
        // because the state could not be read changes nothing.
        guard model.floorControlEnabled else { return }
        let index = sender.indexOfSelectedItem
        guard FloorChoice.allCases.indices.contains(index) else { return }
        let choice = FloorChoice.allCases[index]
        Task {
            await model.setTierFloor(choice)
            refreshControls()
        }
    }

    @objc private func removeClicked(_ sender: NSButton) {
        guard removeConfirm.confirmRemove() else { return }
        Task {
            await model.remove()
            refreshControls()
        }
    }

    private func refreshControls() {
        optInCheckbox.state = model.passwordAsPresence ? .on : .off
        // The box is "Turn off changes": ticked exactly when the kill switch
        // is on, that is, when the changes are NOT enabled (review 2, C2).
        changesCheckbox.state = model.changesEnabled ? .off : .on
        // A stored floor the popup does not offer (irreversible only) selects
        // nothing, rather than showing a different floor; so does a state that
        // could not be read, and then the popup is off.
        floorPopUp.isEnabled = model.floorControlEnabled
        if let choice = model.floorChoice, let index = FloorChoice.allCases.firstIndex(of: choice) {
            floorPopUp.selectItem(at: index)
        } else {
            floorPopUp.select(nil)
        }
        floorWarningLabel.stringValue = model.floorWarning ?? ""
        floorWarningLabel.isHidden = model.floorWarning == nil
        stateErrorLabel.stringValue = model.stateErrorLine ?? ""
        stateErrorLabel.isHidden = model.stateErrorLine == nil
        statusLabel.stringValue = model.message
    }
}
