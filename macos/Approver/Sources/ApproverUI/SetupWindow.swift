// The setup window (ruling B7 and R4). The secret field is an
// NSSecureTextField (secure event input), the clipboard warning is stated in
// the window, and a paste landing in either field clears the pasteboard at
// once through the model's paste hook. The fields report their edits through
// controlTextDidChange, and the controller tells a paste from a keystroke by
// diffing the field's new text against its previous text over the common
// prefix and the common suffix — the middle is what the edit inserted. The
// field editor's delegate is never touched: AppKit raises
// NSInternalInconsistencyException when a secure field's editor delegate is
// not an NSSecureTextField (review 5, E-C1). Showing the window activates the
// app through the injected activator (review 4, D-I5).

import AppKit
import ApproverCore
import Foundation

@MainActor
public final class SetupWindowController: NSWindowController, NSWindowDelegate, NSTextFieldDelegate {
    public let model: SetupModel

    let clientField = NSTextField(frame: .zero)
    let secretField = NSSecureTextField(frame: .zero)
    /// Internal so the tests can read what the person was shown.
    let statusLabel = NSTextField(wrappingLabelWithString: "")
    /// Internal so the tests can click the button the person clicks.
    let setUpButton = NSButton(title: "Set up", target: nil, action: nil)
    /// The text each field held after its last change, so controlTextDidChange
    /// can tell the text an edit inserted from the text the field already had
    /// (review 5, E-C1). Keyed by the field's identity; the shared field
    /// editor serves both fields.
    private(set) var previousText: [ObjectIdentifier: String] = [:]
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
        window.level = .normal
        window.collectionBehavior.insert(.moveToActiveSpace)
        self.window = window
        model.onChange = { [weak self] in
            self?.syncFromModel()
        }
    }

    public required init?(coder: NSCoder) {
        fatalError("the setup window is built in code, never from a nib")
    }

    /// controlTextDidBeginEditing runs when a field's field editor is
    /// installed, before the first edit: it snapshots the field's text so the
    /// first change can be diffed against it. The field editor's delegate is
    /// never claimed — AppKit raises NSInternalInconsistencyException for a
    /// secure field whose editor delegate is not an NSSecureTextField
    /// (review 5, E-C1).
    public func controlTextDidBeginEditing(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        previousText[ObjectIdentifier(field)] = field.stringValue
    }

    /// controlTextDidChange sees the field after every change. It diffs the
    /// new text against the field's previous text over the common prefix and
    /// the common suffix — what remains in the middle is the text the edit
    /// inserted — and forwards that to the model: a change that inserts more
    /// than one character is a paste, whatever it replaces, and clears the
    /// pasteboard; a keystroke inserts one character and never clears
    /// (review 5, E-C1).
    public func controlTextDidChange(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        let id = ObjectIdentifier(field)
        let previous = previousText[id] ?? ""
        let current = field.stringValue
        previousText[id] = current
        model.didPaste(
            field === secretField ? .secret : .clientID,
            inserted: Self.insertedText(from: previous, to: current)
        )
    }

    /// insertedText(from:to:) is the text an edit inserted: what remains of
    /// the new text after its common prefix with the old text and its common
    /// suffix are removed (review 5, E-C1). A same-length replace-paste
    /// leaves no prefix or suffix and yields the whole new text; a keystroke
    /// yields one character; a select-all deletion yields nothing and is
    /// never a paste.
    static func insertedText(from previous: String, to current: String) -> String {
        let old = Array(previous)
        let new = Array(current)
        var prefix = 0
        while prefix < old.count, prefix < new.count, old[prefix] == new[prefix] {
            prefix += 1
        }
        var suffix = 0
        while suffix < old.count - prefix, suffix < new.count - prefix,
            old[old.count - 1 - suffix] == new[new.count - 1 - suffix] {
            suffix += 1
        }
        return String(new[prefix ..< new.count - suffix])
    }

    /// windowWillClose is the close path (review 2, I4): the person abandoned
    /// setup, so the run finishes with the cancelled refusal — after the
    /// model's owned run has been cancelled and its undo awaited (review 4,
    /// D-I1) — and the runner stops waiting instead of polling a dead window.
    public func windowWillClose(_ notification: Notification) {
        model.beginClosing()
        Task { [model] in
            await model.windowClosed()
        }
    }

    public override func showWindow(_ sender: Any?) {
        window?.center()
        super.showWindow(sender)
        // The helper is exec'd without window-server focus: the window's
        // app brings itself forward so the person actually sees it (review 4,
        // D-I5).
        activator.activate()
    }

    @objc private func setUpClicked(_ sender: NSButton) {
        guard model.canStart else { return }
        window?.makeFirstResponder(nil)
        model.clientID = clientField.stringValue
        model.secret = secretField.stringValue
        setUpButton.isEnabled = false
        clientField.isEnabled = false
        secretField.isEnabled = false
        Task { [model] in
            await model.setUp()
        }
    }

    private func syncFromModel() {
        // The status label carries the model's message (final F2, M-4's
        // U5). Once closing starts or the run finishes for good, Set up and
        // both fields stay disabled (final F2, M-5), any active field editor
        // is ended, and both fields plus previousText are cleared (VIGIL
        // SEC-001); a recoverable refusal keeps the fields for the retry,
        // refreshes previousText defensively, and re-enables the controls.
        statusLabel.stringValue = model.message
        let canEdit = model.canStart
        if !canEdit {
            window?.makeFirstResponder(nil)
        }
        setUpButton.isEnabled = canEdit
        clientField.isEnabled = canEdit
        secretField.isEnabled = canEdit
        if !canEdit {
            clientField.stringValue = ""
            secretField.stringValue = ""
            previousText.removeAll()
        } else {
            clientField.stringValue = model.clientID
            secretField.stringValue = model.secret
            previousText[ObjectIdentifier(clientField)] = clientField.stringValue
            previousText[ObjectIdentifier(secretField)] = secretField.stringValue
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
