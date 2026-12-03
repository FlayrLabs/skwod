import Foundation

/// A link preview (build 54): the page's title, description and a small picture, made by the
/// SENDER's device and carried inside the end-to-end encrypted message. Recipients never fetch
/// the page or its picture; they draw the card from the message alone. Foundation only, so the
/// notification extension and the logic tests compile it. Android reads and writes the same.
struct LinkPreview: Hashable, Codable {
    /// The https address the card is for. It must appear in the message's text.
    var url: String
    var title: String
    var summary: String = ""
    /// The site, as the page names itself (`og:site_name`), else empty (the host is shown).
    var site: String = ""
    /// A small JPEG made on the sender's device (≤ 300 px, metadata-free), or nil.
    var image: Data? = nil

    static let maxTitle = 200
    static let maxSummary = 300
    static let maxSite = 80
    static let maxURL = 2048
    /// The picture as sent: bytes, before base64.
    static let maxImageBytes = 9 * 1024
}

/// Where a preview rides in the text, and why there.
///
/// The message format the core seals (channel and direct alike) is a strict binary record
/// whose `text` is opaque to it; a new field there would make every older device refuse the
/// whole message. So the preview rides in the text, in the same invisible form as the @mention
/// trailer (`MentionCodec`): U+2063, then `P1` + compact ASCII JSON written as Unicode TAG
/// characters, which render as nothing everywhere. It sits BEFORE a mention trailer, which
/// stays last:
///
///     visible text␠⁣<tags "P1{…}">⁣<tags "M1{…}">
///
/// (The space keeps an older app's link detection from running on into the trailer.)
/// An older app (≤ 0.53) takes only the LAST trailer: alone, the preview's is not `M1`, so it
/// is stripped and the text shows as written; before a mention trailer it is left in the text,
/// where it is invisible. Either way it never fetches anything. Cost: four bytes per JSON
/// character, which is why the picture is kept to `maxImageBytes`.
///
/// JSON: `{"u":url,"t":title,"d":summary,"s":site,"i":base64 JPEG}` (`d`, `s`, `i` optional).
enum LinkPreviewWire {
    static let prefix = "P1"
    private static let separator: Unicode.Scalar = "\u{2063}"
    private static let tagBase: UInt32 = 0xE0000
    /// Upper bound on the trailer, in tag characters.
    static let maxTrailer = 16 * 1024
    /// The core's limit on a message's text, in UTF-8 bytes (`skwod_sync::MAX_TEXT`).
    static let maxMessageBytes = 150 * 1024
    /// Room kept for a mention trailer after the preview (its cap, 4096 tags, + separator).
    static let mentionRoom = 4096 * 4 + 3

    /// `text` with `preview` appended invisibly (`text` unchanged if the preview can't be carried).
    static func attach(_ text: String, _ preview: LinkPreview) -> String {
        guard let clean = sanitized(preview, in: text) else { return text }
        var obj: [String: Any] = ["u": clean.url, "t": clean.title]
        if !clean.summary.isEmpty { obj["d"] = clean.summary }
        if !clean.site.isEmpty { obj["s"] = clean.site }
        if let image = clean.image { obj["i"] = image.base64EncodedString() }
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]),
              let json = String(data: data, encoding: .utf8) else { return text }
        let ascii = prefix + asciiEscaped(json)
        guard ascii.unicodeScalars.count <= maxTrailer else { return text }
        var out = text
        // A space first: an older app's link detection would otherwise run on into the
        // (invisible) trailer and open a garbled address. Taken off again by `separate`.
        if let last = out.unicodeScalars.last, !CharacterSet.whitespacesAndNewlines.contains(last) { out += " " }
        out.unicodeScalars.append(separator)
        for s in ascii.unicodeScalars { out.unicodeScalars.append(Unicode.Scalar(tagBase + s.value)!) }
        // A preview never costs the message itself: past the limit, the text goes without it.
        guard out.utf8.count + mentionRoom <= maxMessageBytes else { return text }
        return out
    }

    /// Take a preview's trailer out of a received text: `rest` is the text without it (and
    /// without the space before it), any mention trailer kept for `MentionCodec`; `preview` is
    /// what it carried, if readable and for an address in the shown text. The trailer is the
    /// last one, or the one just before a mention trailer. One of ours is always removed, even
    /// unreadable; anything else is left as it came.
    static func separate(_ raw: String) -> (rest: String, preview: LinkPreview?) {
        let scalars = Array(raw.unicodeScalars)
        var end = scalars.endIndex
        // The last two trailers at most, newest first.
        for _ in 0..<2 {
            guard let sep = scalars[..<end].lastIndex(of: separator) else { break }
            let tail = scalars[(sep + 1)..<end]
            guard !tail.isEmpty, tail.allSatisfy({ (tagBase + 0x20...tagBase + 0x7E).contains($0.value) }) else { break }
            let ascii = String(String.UnicodeScalarView(tail.map { Unicode.Scalar($0.value - tagBase)! }))
            if ascii.hasPrefix(prefix) {
                var start = sep
                if start > 0, scalars[start - 1] == " " { start -= 1 }   // the space `attach` put first
                var rest = String.UnicodeScalarView(scalars[..<start])
                rest.append(contentsOf: scalars[end...])
                let restText = String(rest)
                return (restText, read(ascii, shownIn: MentionCodec.decode(restText).visible, size: tail.count))
            }
            end = sep
        }
        return (raw, nil)
    }

    private static func read(_ ascii: String, shownIn text: String, size: Int) -> LinkPreview? {
        guard size <= maxTrailer, let data = ascii.dropFirst(prefix.count).data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let url = obj["u"] as? String, let title = obj["t"] as? String else { return nil }
        var p = LinkPreview(url: url, title: title, summary: obj["d"] as? String ?? "", site: obj["s"] as? String ?? "")
        if let b64 = obj["i"] as? String {
            guard b64.count <= (LinkPreview.maxImageBytes + 2) / 3 * 4, let image = Data(base64Encoded: b64) else { return nil }
            p.image = image
        }
        return sanitized(p, in: text)
    }

    /// The preview as it may be shown: an https address that is in the text, strings trimmed to
    /// their bounds with control characters removed, a picture within its bound. Nil if not.
    ///
    /// The address must be one the message text itself shows and opens as a link: a whole link
    /// token, exactly as the message's link detection finds it (`linkTokens`) — not a substring
    /// of a longer address, not a markdown label pointing elsewhere. Its host must be plain
    /// ASCII (an international name only as punycode), which is what the card names as its
    /// origin (`originHost`). Title, description and site come from the sender: bounded, with
    /// control, format and bidi-override characters removed, and shown as plain text.
    static func sanitized(_ p: LinkPreview, in text: String) -> LinkPreview? {
        guard p.url.count <= LinkPreview.maxURL, let u = URL(string: p.url), u.scheme?.lowercased() == "https",
              originHost(p.url) != nil, u.user == nil, u.password == nil,
              linkTokens(in: text).contains(p.url) else { return nil }
        func clean(_ s: String, _ max: Int) -> String {
            let flat = String(String.UnicodeScalarView(s.unicodeScalars.compactMap { c -> Unicode.Scalar? in
                if c.properties.generalCategory == .format { return nil }   // bidi overrides, zero-width, tags
                return CharacterSet.controlCharacters.contains(c) || CharacterSet.newlines.contains(c) ? " " : c
            }))
            let squeezed = flat.split(whereSeparator: { $0 == " " }).joined(separator: " ")
            return String(squeezed.prefix(max))
        }
        var out = LinkPreview(url: p.url, title: clean(p.title, LinkPreview.maxTitle),
                              summary: clean(p.summary, LinkPreview.maxSummary), site: clean(p.site, LinkPreview.maxSite))
        if let image = p.image, image.count <= LinkPreview.maxImageBytes { out.image = image }
        guard !out.title.isEmpty || !out.summary.isEmpty else { return nil }
        return out
    }

    /// JSON with every non-ASCII UTF-16 unit as `\uXXXX` (tags carry ASCII only). Non-ASCII only
    /// ever occurs inside JSON strings, where the escape is exact.
    static func asciiEscaped(_ json: String) -> String {
        var out = ""
        out.reserveCapacity(json.utf16.count)
        for unit in json.utf16 {
            if unit < 0x80 { out.unicodeScalars.append(Unicode.Scalar(UInt8(unit))) }
            else { out += String(format: "\\u%04x", unit) }
        }
        return out
    }

    /// The https links a message text shows as themselves: what its link detection (inline
    /// markdown, as the message is rendered) makes a link whose visible text IS the address.
    static func linkTokens(in text: String) -> [String] {
        guard let a = try? AttributedString(markdown: text, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)) else { return [] }
        var out: [String] = []
        var current: (url: URL, label: String)?
        func flush() {
            if let c = current, c.label == c.url.absoluteString, c.url.scheme?.lowercased() == "https" { out.append(c.label) }
            current = nil
        }
        for run in a.runs {
            let label = String(a[run.range].characters)
            if let url = run.link {
                if let c = current, c.url == url { current = (url, c.label + label); continue }
                flush(); current = (url, label)
            } else { flush() }
        }
        flush()
        return out
    }

    /// The first https address in the composer's text that the message will show as a link
    /// (`linkTokens`). Only `https://` addresses get a preview.
    static func firstLink(in text: String) -> String? {
        linkTokens(in: text).first { originHost($0) != nil }
    }

    /// The host a card names as its origin: the card's own address's host, lowercased, plain
    /// ASCII only (an international name appears as its punycode `xn--…`); nil otherwise.
    static func originHost(_ url: String) -> String? {
        guard let u = URL(string: url), let host = u.host(percentEncoded: true)?.lowercased(), !host.isEmpty,
              host.unicodeScalars.allSatisfy({ $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || $0 == "-" || $0 == "." || $0 == ":" || $0 == "[" || $0 == "]") })
        else { return nil }
        return host
    }
}
