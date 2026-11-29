// Every string the helper shows goes through Display (ruling R12's sibling rule
// in the global constraints). A device name, a tag or an ID can carry a bidi
// override, a zero-width character or a control byte; sanitise turns each into
// visible ASCII so a system sheet cannot be made to read as another change.

public enum Display {
    public static let maxNameLength = 64
    public static let maxReasonLength = 240

    /// sanitise makes text safe to show: backslash becomes "\\", every scalar
    /// outside 0x20...0x7E becomes "\\u" and its upper-case hexadecimal value
    /// with no padding, and the result is cut to limit characters with "...".
    /// The output is printable ASCII only.
    public static func sanitise(_ text: String, limit: Int = maxNameLength) -> String {
        var out = ""
        out.reserveCapacity(text.unicodeScalars.count)
        for scalar in text.unicodeScalars {
            if scalar.value == 0x5C {
                out += "\\\\"
            } else if scalar.value >= 0x20 && scalar.value <= 0x7E {
                out.append(Character(scalar))
            } else {
                out += "\\u" + String(scalar.value, radix: 16, uppercase: true)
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
    /// Every part is sanitised; the whole line is at most maxReasonLength
    /// characters, with tags past the limit elided as "and N more".
    public static func reason(deviceName: String, deviceID: String, added: [String], removed: [String]) -> String {
        let name = sanitise(deviceName)
        let id = sanitise(deviceID)
        let addedTags = added.map { sanitise($0) }
        let removedTags = removed.map { sanitise($0) }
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

    private static func side(_ verb: String, tags: [String], shown: Int) -> String? {
        guard !tags.isEmpty else { return nil }
        let hidden = tags.count - shown
        if shown == 0 { return "\(verb) and \(hidden) more" }
        let head = verb + " " + tags.prefix(shown).joined(separator: ", ")
        guard hidden > 0 else { return head }
        return head + " and \(hidden) more"
    }

    private static func cut(_ text: String, limit: Int) -> String {
        guard text.utf8.count > limit else { return text }
        guard limit > 3 else { return String(repeating: ".", count: max(0, limit)) }
        return String(text.prefix(limit - 3)) + "..."
    }
}
