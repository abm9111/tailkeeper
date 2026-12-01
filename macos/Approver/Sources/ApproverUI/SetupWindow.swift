// The setup window (ruling B7 and R4). The secret field is an
// NSSecureTextField (secure event input), the clipboard warning is stated in
// the window, and a paste landing in either field clears the pasteboard at
// once through the model's paste hook. The fields report their edits through
// the field editor's text view delegate, because a text field is edited
// through its field editor and only the delegate's should-change hook carries
// the text an edit inserts — which is what tells a paste from a keystroke,
// even when the paste replaces the whole field (review 4, D-I2). Showing the
// window activates the app through the injected activator (review 4, D-I5).

import AppKit
import ApproverCore
import Foundation

@MainActor
public final class SetupWindowController: NSWindowController, NSWindowDelegate, NSTextFieldDelegate,
    NSTextViewDelegate {
    public let model: SetupModel

    let clientField = NSTextField(frame: .zero)
    let secretField = NSSecureTextField(frame: .zero)
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private let setUpButton = NSButton(title: "Set up", target: nil, action: nil)
    /// The field being edited, so the text view delegate knows which model
    /// field an edit belongs to. The shared field editor serves both fields.
    private weak var activeField: NSTextField?
    /// Brings the app forward when the window is shown (review 4, D-I5).
    private let activator: any AppActivating

    public init(model: SetupModel, activator: any AppActivating = SystemActivator()) {
        self.model = model
        self.activator = activator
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

    /// controlTextDidBeginEditing runs when a field's field editor is
    /// installed, before the first edit: it remembers which field is being
    /// edited and claims the field editor's delegate, whose should-change
    /// hook carries the text an edit inserts (review 4, D-I2).
    public func controlTextDidBeginEditing(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        activeField = field
        if let editor = field.currentEditor() as? NSTextView {
            editor.delegate = self
        }
    }

    /// textView(_:shouldChangeTextIn:replacementString:) is the field editor's
    /// hook for every change, the paste included. It forwards the inserted
    /// text to the model — a change that inserts more than one character is a
    /// paste, whatever it replaces — and allows the change.
    public func textView(
        _ textView: NSTextView,
        shouldChangeTextIn affectedCharRange: NSRange,
        replacementString: String?
    ) -> Bool {
        guard let field = activeField else { return true }
        model.didPaste(field === secretField ? .secret : .clientID, inserted: replacementString ?? "")
        return true
    }

    /// windowWillClose is the close path (review 2, I4): the person abandoned
    /// setup, so the run finishes with the cancelled refusal — after the
    /// model's owned run has been cancelled and its undo awaited (review 4,
    /// D-I1) — and the runner stops waiting instead of polling a dead window.
    public func windowWillClose(_ notification: Notification) {
        Task { await model.windowClosed() }
    }

    public override func showWindow(_ sender: Any?) {
        super.showWindow(sender)
        // The helper is exec'd without window-server focus: the window's
        // app brings itself forward so the person actually sees it (review 4,
        // D-I5).
        activator.activate()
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
