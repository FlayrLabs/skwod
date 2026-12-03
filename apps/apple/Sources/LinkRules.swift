import SwiftUI

/// Links inside messages. A message is written by someone else, and markdown lets them put any
/// label on any address: `[skwod.io/reset](https://evil.example/x)`. So:
///
/// 1. a link whose label is not its own address is shown WITH its real address beside it;
/// 2. only web and mail links are links at all (a `file:`, `tel:`, `x-apple…:` or custom-scheme
///    link in a message is rendered as plain text);
/// 3. nothing opens on a tap — the full address is shown first and the user confirms.
enum LinkSafety {
    /// Links in a message read as links: blue and underlined, on any theme. (The app's accent is
    /// white, which made a link look exactly like the words around it.)
    static let linkColor = Color(red: 0.40, green: 0.66, blue: 1.0)

    /// Schemes a message may link to.
    static func isOpenable(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        switch scheme {
        case "https", "http": return !(url.host ?? "").isEmpty
        case "mailto": return true
        default: return false
        }
    }

    /// The address exactly as it will be opened, for display. The host is shown in its ASCII
    /// (punycode) form — `URL.host` already is — so a look-alike Unicode domain reads as `xn--…`.
    static func display(_ url: URL) -> String { url.absoluteString }

    /// Does the visible label already say where the link goes?
    static func labelMatches(_ label: String, _ url: URL) -> Bool {
        func norm(_ s: String) -> String {
            var t = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            for prefix in ["https://", "http://", "mailto:"] where t.hasPrefix(prefix) { t.removeFirst(prefix.count) }
            while t.hasSuffix("/") { t.removeLast() }
            return t
        }
        return norm(label) == norm(url.absoluteString)
    }

    /// Inline markdown for a message body, with every link made honest (see the type comment).
    /// Falls back to plain text when the markdown does not parse.
    static func attributed(_ s: String) -> AttributedString {
        guard var text = try? AttributedString(
            markdown: s, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)) else {
            return AttributedString(s)
        }
        // Collect link runs first (merging adjacent runs of one link, e.g. a label with bold in
        // it), then edit back to front so earlier ranges stay valid.
        var links: [(range: Range<AttributedString.Index>, url: URL)] = []
        for run in text.runs {
            guard let url = run.link else { continue }
            if let last = links.last, last.url == url, last.range.upperBound == run.range.lowerBound {
                links[links.count - 1].range = last.range.lowerBound..<run.range.upperBound
            } else {
                links.append((run.range, url))
            }
        }
        for (range, url) in links.reversed() {
            guard isOpenable(url) else {
                text[range].link = nil   // not a link this app will ever open: plain text
                continue
            }
            text[range].foregroundColor = linkColor
            text[range].underlineStyle = .single
            let label = String(text[range].characters)
            if !labelMatches(label, url) {
                var target = AttributedString(" (\(display(url)))")
                target.link = url
                target.foregroundColor = .white.opacity(0.55)
                text.insert(target, at: range.upperBound)
            }
        }
        return text
    }
}

/// A message body with @mentions in it. Each valid mention range becomes one token (built by
/// `token`, which names the account as THIS device knows it); every piece of text between them is
/// rendered by `text` — the same markdown and honest links as a message without mentions (the
/// mention used to throw them away: a link next to an @name was plain text).
enum MentionLayout {
    static func compose(visible: String, mentions: [MentionPayload.Mention],
                        text: (String) -> AttributedString,
                        token: (MentionPayload.Mention) -> AttributedString) -> AttributedString {
        let ns = visible as NSString
        var out = AttributedString()
        var cursor = 0
        // Checked again against exactly the text shown here: only mention tokens are replaced.
        for m in MentionCodec.valid(mentions, in: ns) {
            if m.start > cursor { out += text(ns.substring(with: NSRange(location: cursor, length: m.start - cursor))) }
            out += token(m)
            cursor = m.start + m.length
        }
        if cursor < ns.length { out += text(ns.substring(from: cursor)) }
        return out
    }

    /// "@name", bold, linking to the person's card (`scheme://<user id>`).
    static func token(label: String, userId: String, scheme: String) -> AttributedString {
        var t = AttributedString("@" + label)
        t.inlinePresentationIntent = .stronglyEmphasized
        t.link = URL(string: "\(scheme)://\(userId.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")")
        return t
    }
}
