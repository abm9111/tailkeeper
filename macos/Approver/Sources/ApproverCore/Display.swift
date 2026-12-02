// Every string the helper shows goes through Display (ruling R12's sibling rule
// in the global constraints). A device name, a tag or an ID can carry a bidi
// override, a zero-width character or a control byte; sanitise turns each into
// visible ASCII so a system sheet cannot be made to read as another change.

public enum Display {
    public static let maxNameLength = 64
    public static let maxReasonLength = 240

    /// sanitise makes text safe to show: quote becomes "\\\"", backslash
    /// becomes "\\\\", every scalar outside 0x20...0x7E becomes "\\u{HEX}" in
    /// upper-case hexadecimal with no padding, and the result is cut to limit
    /// characters with "...". The braces make an escape unambiguous: U+0001
    /// followed by "2" is "\\u{1}2", never the escape for U+0012. The output is
    /// printable ASCII only, and a cut never leaves half an escape.
    public static func sanitise(_ text: String, limit: Int = maxNameLength) -> String {
        var out = ""
        out.reserveCapacity(text.unicodeScalars.count)
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x22:
                out += "\\\""
            case 0x5C:
                out += "\\\\"
            case 0x20...0x7E:
                out.append(Character(scalar))
            default:
                out += "\\u{" + String(scalar.value, radix: 16, uppercase: true) + "}"
            }
        }
        return cut(out, limit: limit)
    }

    /// tagChange is the change the plan makes, as sorted set difference.
    public static func tagChange(before: [String], after: [String]) -> (added: [String], removed: [String]) {
        let beforeSet = Set(before)
        let afterSet = Set(after)
        return (
            added: afterSet.subtracting(beforeSet).sorted(),
            removed: beforeSet.subtracting(afterSet).sorted()
        )
    }

    /// reason is the system sheet's one line: what changes, and on which device.
    /// The name, the ID and every tag are sanitised; the whole line is at most
    /// maxReasonLength characters, with tags past the limit elided as "and N
    /// more". A plan that adds and removes nothing has no line to show, so the
    /// caller must refuse it rather than show an empty change.
    public static func reason(deviceName: String, deviceID: String, added: [String], removed: [String]) -> String? {
        guard !added.isEmpty || !removed.isEmpty else { return nil }
        let name = sanitise(deviceName)
        let id = sanitise(deviceID)
        // Tags sanitise at ReviewSheet.tagLimit, not the 64-character name
        // cap: a valid tag reaches 68 characters, and the 64 cap turned two
        // tags differing after character 64 into the same "..." line (final
        // review F1, M1).
        let addedTags = added.map { sanitise($0, limit: ReviewSheet.tagLimit) }
        let removedTags = removed.map { sanitise($0, limit: ReviewSheet.tagLimit) }
        let suffix = " on \"\(name)\" (\(id))"
        var addedShown = addedTags.count
        var removedShown = removedTags.count
        while true {
            let text = change(added: addedTags, addedShown: addedShown, removed: removedTags, removedShown: removedShown) + suffix
            if text.utf8.count <= maxReasonLength { return text }
            if addedShown == 0 && removedShown == 0 {
                return cut(text, limit: maxReasonLength)
            }
            if addedShown >= removedShown {
                addedShown = max(0, addedShown - 1)
            } else {
                removedShown = max(0, removedShown - 1)
            }
        }
    }

    private static func change(added: [String], addedShown: Int, removed: [String], removedShown: Int) -> String {
        var parts: [String] = []
        if let part = side("add", tags: added, shown: addedShown) { parts.append(part) }
        if let part = side("remove", tags: removed, shown: removedShown) { parts.append(part) }
        return parts.joined(separator: " and ")
    }

    /// reasonFits reports whether reason can show the whole change: every tag
    /// sanitises whole at ReviewSheet.tagLimit (no tag cut to "...") and the
    /// whole reason fits maxReasonLength with no tag hidden behind "and N
    /// more". The session refuses a plan whose answer is false before the
    /// popup: a sheet that cannot show the change faithfully must not open
    /// (final review F1, M1).
    public static func reasonFits(
        deviceName: String,
        deviceID: String,
        added: [String],
        removed: [String]
    ) -> Bool {
        guard !added.isEmpty || !removed.isEmpty else { return false }
        for tag in added + removed
        where sanitise(tag, limit: ReviewSheet.tagLimit) != sanitise(tag, limit: .max) {
            return false
        }
        let addedTags = added.map { sanitise($0, limit: ReviewSheet.tagLimit) }
        let removedTags = removed.map { sanitise($0, limit: ReviewSheet.tagLimit) }
        let suffix = " on \"\(sanitise(deviceName))\" (\(sanitise(deviceID)))"
        let whole = change(added: addedTags, addedShown: addedTags.count,
            removed: removedTags, removedShown: removedTags.count) + suffix
        return whole.utf8.count <= maxReasonLength
    }

    private static func side(_ verb: String, tags: [String], shown: Int) -> String? {
        guard !tags.isEmpty else { return nil }
        let hidden = tags.count - shown
        if shown == 0 { return "\(verb) and \(hidden) more" }
        let head = verb + " " + tags.prefix(shown).joined(separator: ", ")
        guard hidden > 0 else { return head }
        return head + " and \(hidden) more"
    }

    /// cut never splits an escape: it keeps the longest prefix of whole units
    /// (one printable character, "\\\"", "\\\\" or "\\u{HEX}") that fits in
    /// limit - 3, then appends "...". Every string here is sanitised ASCII, so a
    /// character is a byte.
    private static func cut(_ text: String, limit: Int) -> String {
        guard text.utf8.count > limit else { return text }
        guard limit > 3 else { return String(repeating: ".", count: max(0, limit)) }
        let target = limit - 3
        var kept = ""
        var index = text.startIndex
        while index < text.endIndex {
            let end = unitEnd(text, from: index)
            let width = text.distance(from: index, to: end)
            if kept.utf8.count + width > target { break }
            kept += text[index..<end]
            index = end
        }
        return kept + "..."
    }

    /// unitEnd is the end of the one display unit that starts at start.
    private static func unitEnd(_ text: String, from start: String.Index) -> String.Index {
        var index = text.index(after: start)
        guard text[start] == "\\", index < text.endIndex else { return index }
        if text[index] == "u" {
            index = text.index(after: index)
            guard index < text.endIndex, text[index] == "{" else { return index }
            while index < text.endIndex {
                let next = text.index(after: index)
                if text[index] == "}" { return next }
                index = next
            }
            return index
        }
        return text.index(after: index)
    }
}
