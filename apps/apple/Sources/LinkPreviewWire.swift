import Foundation

/// A link preview (build 54): the page's title, description and a small picture, made by the
/// SENDER's device and carried inside the end-to-end encrypted message. Recipients never fetch
/// the page or its picture; they draw the card from the message alone. Foundation only, so the
/// notification extension and the logic tests compile it. Android reads and writes the same.
struct LinkPreview: Hashable, Codable {
    /// The https address the card is for. It must appear in the message's text.
    var url: String
    /// The card's title as every app since 0.54 reads it (`t`). For a post with no title of its
    /// own (X, TikTok, Instagram) this is the author line, so an older app still names them.
    var title: String
    /// The text as every app since 0.54 reads it (`d`): one flattened line of at most 300.
    var summary: String = ""
    /// The site, as the page names itself (`og:site_name`), else empty (the host is shown).
    var site: String = ""
    /// A small JPEG made on the sender's device (<= 300 px, metadata-free), or nil.
    var image: Data? = nil
    // Rich previews (after 0.55.1): read only by apps that know them, ignored by older ones.
    // Optional so a value stored before them still decodes.
    /// Who posted it ("Name (@handle)", "r/sub · u/name"), or nil (`a`).
    var author: String? = nil
    /// The title newer apps show instead of `title`, when it differs; "" means none (`h`).
    var heading: String? = nil
    /// The post's full text, line breaks kept, instead of `summary`; "" means none (`b`).
    var body: String? = nil
    /// The link is a video: the picture is its cover (`v`).
    var video: Bool? = nil
    /// Added after the message was sent, by the sender's device (`l`): the edit that carried it
    /// is not shown as "edited" (`LatePreviewRule.showsEdited`).
    var late: Bool? = nil

    static let maxTitle = 200
    static let maxSummary = 300
    static let maxSite = 80
    static let maxURL = 2048
    /// The full text and the author line (rich previews).
    static let maxBody = 4000
    static let maxAuthor = 120
    /// The picture as sent: bytes, before base64.
    static let maxImageBytes = 9 * 1024
    /// The least room a picture is given when the text is long (`LinkPreviewWire.imageBudget`).
    static let minImageBytes = 4 * 1024
}

/// What a card shows, from what the sender sent (pure, so the logic tests cover it). The origin
/// line is always the address's real host (never the page's own name for itself); author, title
/// and text are plain text from the sender, each shown once.
struct LinkPreviewShown: Equatable {
    var host: String
    var author: String
    var title: String
    var body: String
    var video: Bool

    init(_ p: LinkPreview) {
        host = LinkPreviewWire.originHost(p.url) ?? p.url
        author = p.author ?? ""
        let t = p.heading ?? p.title
        title = t == author ? "" : t
        let b = p.body ?? p.summary
        body = b == author || b == title ? "" : b
        video = p.video ?? false
    }

    /// Lines the text gets before "more" (`LinkPreviewCard`).
    static let collapsedLines = 8

    /// Might the text be cut at `collapsedLines`? Counted short (a line as 28 characters, about
    /// what a narrow bubble holds at a large text size or in a wide script), so it errs towards a
    /// "more" that shows nothing new rather than a cut text without one.
    var needsMore: Bool {
        let lines = body.split(separator: "\n", omittingEmptySubsequences: false)
            .reduce(0) { $0 + max(1, ($1.count + 27) / 28) }
        return lines > Self.collapsedLines
    }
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
/// Rich previews (after 0.55.1) also `"a"` author, `"h"` heading, `"b"` full text (line breaks kept), `"v":1` video,
/// all optional: an older app ignores keys it doesn't know and shows `t`/`d` as before, so the
/// trailer stays within the 16 K tags every app since 0.54 accepts (`attach` shortens the full text
/// to fit) and the picture within its bound. `"l":1`: the preview was added after the message
/// went out, by an edit from the sender's device (`LatePreviewRule`).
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
    /// A full text too long for the trailer is shortened (never the card dropped for it); only if
    /// even the short form can't be carried does the picture go, then the card.
    static func attach(_ text: String, _ preview: LinkPreview) -> String {
        guard let clean = sanitized(preview, in: text), let ascii = fitted(clean) else { return text }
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

    /// The trailer's ASCII (`P1{...}`) for a sanitized preview, within `maxTrailer`: as it is, else
    /// with its full text shortened (measured on the escaped form, so any script fits), else
    /// without the full text, then without the picture. Nil if nothing fits.
    static func fitted(_ p: LinkPreview) -> String? {
        if let a = encoded(p), a.unicodeScalars.count <= maxTrailer { return a }
        var variants: [LinkPreview] = [p]
        if p.image != nil { var q = p; q.image = nil; variants.append(q) }
        for v in variants {
            if let body = v.body, !body.isEmpty {
                let chars = Array(body)
                var lo = 0, hi = chars.count - 1
                var best: String?
                while lo <= hi {
                    let mid = (lo + hi) / 2
                    var q = v
                    q.body = shortened(chars, mid)
                    if let a = encoded(q), a.unicodeScalars.count <= maxTrailer { best = a; lo = mid + 1 } else { hi = mid - 1 }
                }
                if let best { return best }
            }
            var q = v
            q.body = nil
            if let a = encoded(q), a.unicodeScalars.count <= maxTrailer { return a }
        }
        return nil
    }

    private static func shortened(_ chars: [Character], _ n: Int) -> String {
        var s = String(chars.prefix(n))
        // At a word if one is near, never mid-word when it can be helped.
        if let space = s.lastIndex(where: { $0 == " " || $0 == "\n" }), s.distance(from: space, to: s.endIndex) < 40 { s = String(s[..<space]) }
        return s.trimmingCharacters(in: .whitespacesAndNewlines) + "\u{2026}"
    }

    /// `P1` + the preview's JSON, ASCII only. The new keys go only where they say something an
    /// older key doesn't (`h` unlike `t`, `b` unlike `d`).
    static func encoded(_ p: LinkPreview) -> String? {
        var obj: [String: Any] = ["u": p.url, "t": p.title]
        if !p.summary.isEmpty { obj["d"] = p.summary }
        if !p.site.isEmpty { obj["s"] = p.site }
        if let image = p.image { obj["i"] = image.base64EncodedString() }
        if let a = p.author, !a.isEmpty { obj["a"] = a }
        if let h = p.heading, h != p.title { obj["h"] = h }
        if let b = p.body, b != p.summary { obj["b"] = b }
        if p.video == true { obj["v"] = 1 }
        if p.late == true { obj["l"] = 1 }
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]),
              let json = String(data: data, encoding: .utf8) else { return nil }
        return prefix + asciiEscaped(json)
    }

    /// How many picture bytes the trailer has room for once the text is in (the sender's
    /// thumbnail is made to fit): at most `maxImageBytes`, at least `minImageBytes` (the full
    /// text is then shortened to make room, `fitted`).
    static func imageBudget(_ p: LinkPreview) -> Int {
        var q = cleaned(p)
        q.image = nil
        guard let a = encoded(q) else { return LinkPreview.maxImageBytes }
        let room = (maxTrailer - a.unicodeScalars.count - 8) / 4 * 3
        return min(LinkPreview.maxImageBytes, max(LinkPreview.minImageBytes, room))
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
        // Rich-preview keys: a value of the wrong type counts as absent, never as a reason to drop the card.
        p.author = obj["a"] as? String
        p.heading = obj["h"] as? String
        p.body = obj["b"] as? String
        if let v = obj["v"] as? NSNumber, v.intValue == 1 { p.video = true }
        if let l = obj["l"] as? NSNumber, l.intValue == 1 { p.late = true }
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
        let out = cleaned(p)
        guard !out.title.isEmpty || !out.summary.isEmpty else { return nil }
        return out
    }

    /// Every string bounded, with control, format and bidi-override characters removed; one line
    /// each, except the full text, which keeps its line breaks (`cleanText`). The picture within its bound.
    static func cleaned(_ p: LinkPreview) -> LinkPreview {
        var out = LinkPreview(url: p.url, title: cleanLine(p.title, LinkPreview.maxTitle),
                              summary: cleanLine(p.summary, LinkPreview.maxSummary), site: cleanLine(p.site, LinkPreview.maxSite))
        if let image = p.image, image.count <= LinkPreview.maxImageBytes { out.image = image }
        if let a = p.author.map({ cleanLine($0, LinkPreview.maxAuthor) }), !a.isEmpty { out.author = a }
        out.heading = p.heading.map { cleanLine($0, LinkPreview.maxTitle) }
        out.body = p.body.map { cleanText($0, LinkPreview.maxBody) }
        out.video = p.video == true ? true : nil
        out.late = p.late == true ? true : nil
        return out
    }

    private static func strip(_ s: String) -> [Unicode.Scalar] {
        s.replacingOccurrences(of: "\r\n", with: "\n").unicodeScalars.compactMap { c -> Unicode.Scalar? in
            if c.properties.generalCategory == .format { return nil }   // bidi overrides, zero-width, tags
            if c == "\n" || c == "\r" || c == "\u{2028}" || c == "\u{2029}" || c == "\u{85}" { return "\n" }
            return CharacterSet.controlCharacters.contains(c) ? " " : c
        }
    }

    /// One line: control characters and line breaks become spaces, runs of spaces one.
    static func cleanLine(_ s: String, _ max: Int) -> String {
        let flat = String(String.UnicodeScalarView(strip(s).map { $0 == "\n" ? " " : $0 }))
        return String(flat.split(whereSeparator: { $0 == " " }).joined(separator: " ").prefix(max))
    }

    /// Several lines: each line's spaces squeezed, at most one empty line in a row, none at the
    /// ends; at most `max` characters.
    static func cleanText(_ s: String, _ max: Int) -> String {
        let text = String(String.UnicodeScalarView(strip(s)))
        var lines: [String] = []
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.split(whereSeparator: { $0 == " " }).joined(separator: " ")
            if line.isEmpty && (lines.last?.isEmpty ?? true) { continue }
            lines.append(line)
        }
        while lines.last?.isEmpty == true { lines.removeLast() }
        return String(lines.joined(separator: "\n").prefix(max))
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
