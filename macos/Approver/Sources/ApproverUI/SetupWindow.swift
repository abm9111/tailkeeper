// The setup window (ruling B7 and R4). The secret field is an
// NSSecureTextField (secure event input), the clipboard warning is stated in
// the window, and a paste landing in either field clears the pasteboard at
// once through the model's paste hook. The fields report their edits through
// the control-text delegate, because a text field is edited through its field
// editor: the delegate is the one hook the paste always passes.

import AppKit
import ApproverCore
import Foundation

@MainActor
public final class SetupWindowController: NSWindowController, NSWindowDelegate, NSTextFieldDelegate {
    public let model: SetupModel

    let clientField = NSTextField(frame: .zero)
    let secretField = NSSecureTextField(frame: .zero)
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private let setUpButton = NSButton(title: "Set up", target: nil, action: nil)

    public init(model: SetupModel) {
        self.model = model
        super.init(window: nil)
        setUpButton.bezelStyle = .rounded
        setUpButton.target = self
        setUpButton.action = #selector(setUpClicked(_:))
        clientField.delegate = self
        secretField.delegate = self
        clientField.placeholderString = "OAuth client ID (k...)"
        secretField.placeholderString = "OAuth client secret"
        statusLabel.isEditable = false
        statusLabel.preferredMaxLayoutWidth = 420

        let explanation = NSTextField(wrappingLabelWithString: SetupModel.explanation)
        explanation.isEditable = false
        explanation.preferredMaxLayoutWidth = 420
        let warning = NSTextField(wrappingLabelWithString: SetupModel.clipboardWarning)
        warning.isEditable = false
        warning.textColor = .secondaryLabelColor
        warning.preferredMaxLayoutWidth = 420

        let clientRow = Self.labeledRow(title: "Client ID:", field: clientField)
        let secretRow = Self.labeledRow(title: "Secret:", field: secretField)
        let column = NSStackView(views: [
            explanation, warning, clientRow, secretRow, setUpButton, statusLabel,
        ])
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 10
        column.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        column.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 320))
        container.addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: container.topAnchor, constant: 16),
            column.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            column.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            column.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -16),
            clientField.widthAnchor.constraint(equalToConstant: 320),
            secretField.widthAnchor.constraint(equalToConstant: 320),
        ])

        let window = NSWindow(
            contentRect: container.frame,
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "Set up tailkeeper changes"
        window.contentView = container
        window.delegate = self
        self.window = window
    }

    public required init?(coder: NSCoder) {
        fatalError("the setup window is built in code, never from a nib")
    }

    /// controlTextDidChange runs for every edit that lands in a field, the
    /// paste included (the field editor stands in front of the field, so no
    /// paste method on the field itself can catch it). The pasteboard is then
    /// cleared at once (R4); an ordinary keystroke clearing an already-empty
    /// pasteboard costs nothing.
    public func controlTextDidChange(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        model.didPaste(field === secretField ? .secret : .clientID, text: field.stringValue)
    }

    /// windowWillClose is the close path (review 2, I4): the person abandoned
    /// setup, so the run finishes with the cancelled refusal and the runner
    /// stops waiting instead of polling a dead window.
    public func windowWillClose(_ notification: Notification) {
        model.windowClosed()
    }

    @objc private func setUpClicked(_ sender: NSButton) {
        model.clientID = clientField.stringValue
        model.secret = secretField.stringValue
        setUpButton.isEnabled = false
        Task {
            await model.setUp()
            statusLabel.stringValue = model.message
            setUpButton.isEnabled = true
        }
    }

    private static func labeledRow(title: String, field: NSTextField) -> NSView {
        let label = NSTextField(labelWithString: title)
        let row = NSStackView(views: [label, field])
        row.orientation = .horizontal
        row.alignment = .firstBaseline
        row.spacing = 8
        return row
    }
}
