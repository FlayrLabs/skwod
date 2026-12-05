import Foundation

/// What the sender's device reads from a page for a preview, and which addresses it will ask at
/// all. Pure (Foundation only) so the logic tests cover it; `LinkPreviewFetcher` does the
/// network part. Android's `LinkPreviewRules` is the same.
enum LinkPreviewRules {
    /// Read no more of a page than this.
    static let maxHTMLBytes = 512 * 1024
    /// Read no larger provider answer (oEmbed, a post's JSON) than this; larger is refused.
    static let maxJSONBytes = 128 * 1024
    /// Fetch no larger picture than this.
    static let maxImageBytes = 1024 * 1024
    /// The whole preview (every request it makes, picture included) gives up after this. (5 s
    /// until 0.54; a big site's preview may take two small requests before its picture.)
    static let timeout: TimeInterval = 8
    /// What the device says it is: nothing about this app, this device or its user.
    static let userAgent = "Mozilla/5.0 (compatible; LinkPreview)"

    struct Page: Equatable {
        var title = ""
        var summary = ""
        var site = ""
        var image: String?
        /// Other pictures of the same post, tried in order when `image` can't be fetched or
        /// made small enough (a provider's later answer, a post's other media, its author).
        var fallbacks: [String] = []
        /// Who posted it, "" if not known (rich previews).
        var author = ""
        /// The title to show when it differs from `title` (which older apps read): "" for a post
        /// whose `title` is only its author line; nil: `title` as it is.
        var heading: String?
        /// The full text, line breaks kept (`LinkPreviewRules.tidyText`); nil: `summary`.
        var body: String?
        /// The link is a video (its picture is the cover).
        var video = false
    }

    /// Text that keeps its line breaks: each line's whitespace squeezed, at most one empty line in
    /// a row, none at the ends.
    static func tidyText(_ s: String) -> String {
        var lines: [String] = []
        for raw in s.replacingOccurrences(of: "\r\n", with: "\n").split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r" || $0 == "\u{2028}" || $0 == "\u{2029}" }) {
            let line = raw.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            if line.isEmpty && (lines.last?.isEmpty ?? true) { continue }
            lines.append(line)
        }
        while lines.last?.isEmpty == true { lines.removeLast() }
        return lines.joined(separator: "\n")
    }

    // MARK: addresses

    /// May the device ask this host at all (before any DNS)? Fails closed: a local name, a zone
    /// id, an address the OS would read differently from us (`0177.0.0.1`, `0x7f.1`, `127.1`,
    /// `2130706433`), an unparsable `:` host, or a literal that is not public — all refused.
    /// Passing this is not enough: every address the name resolves to is checked too
    /// (`LinkPreviewFetcher`), literals included.
    static func hostAllowed(_ host: String) -> Bool {
        var h = host.lowercased()
        if h.hasPrefix("[") && h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        while h.hasSuffix(".") { h.removeLast() }
        guard !h.isEmpty, h != "localhost", !h.contains("%") else { return false }
        if h.contains(":") {
            guard let bytes = ipv6(h) else { return false }
            return publicIPv6(bytes)
        }
        for suffix in [".local", ".localhost", ".internal", ".lan", ".home", ".arpa", ".onion"] where h.hasSuffix(suffix) { return false }
        // A bare word (no dot) is a local name.
        guard h.contains(".") else { return false }
        // A last label that is a number (or hex) means an address: only a strict dotted quad is
        // accepted, and judged as one. (No real top-level domain is numeric.)
        let last = h.split(separator: ".").last.map(String.init) ?? ""
        if last.allSatisfy(\.isNumber) || last.hasPrefix("0x") {
            guard let bytes = ipv4(h) else { return false }
            return publicIPv4(bytes)
        }
        return true
    }

    /// Is this resolved address on the public internet? IPv4: not 0/8, 10/8, 100.64/10,
    /// 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15,
    /// 198.51.100/24, 203.0.113/24, 224/4 or 240/4. IPv6: global unicast 2000::/3 only, minus
    /// Teredo 2001::/32, 6to4 2002::/16 and documentation 2001:db8::/32; a mapped
    /// `::ffff:a.b.c.d` and a NAT64 `64:ff9b::a.b.c.d` are judged as their IPv4 address.
    static func publicAddress(_ bytes: [UInt8]) -> Bool {
        switch bytes.count {
        case 4: return publicIPv4(bytes)
        case 16: return publicIPv6(bytes)
        default: return false
        }
    }

    static func publicIPv4(_ b: [UInt8]) -> Bool {
        guard b.count == 4 else { return false }
        switch (b[0], b[1]) {
        case (0, _), (10, _), (127, _): return false
        case (100, 64...127): return false          // shared (CGNAT)
        case (169, 254): return false               // link-local
        case (172, 16...31): return false
        case (192, 168): return false
        case (192, 0) where b[2] == 0 || b[2] == 2: return false
        case (198, 18...19): return false           // benchmarking
        case (198, 51) where b[2] == 100: return false
        case (203, 0) where b[2] == 113: return false
        default: return b[0] < 224                  // not multicast (224/4) or reserved (240/4)
        }
    }

    static func publicIPv6(_ b: [UInt8]) -> Bool {
        guard b.count == 16 else { return false }
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF {         // ::ffff:a.b.c.d
            return publicIPv4(Array(b[12..<16]))
        }
        // NAT64 well-known prefix 64:ff9b::/96 (what DNS64 hands out on an IPv6-only network):
        // judged as the IPv4 address it carries. (The local-use 64:ff9b:1::/48 stays refused.)
        if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4..<12].allSatisfy({ $0 == 0 }) {
            return publicIPv4(Array(b[12..<16]))
        }
        guard b[0] & 0xE0 == 0x20 else { return false }                                  // 2000::/3 only
        if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 { return false } // Teredo 2001::/32
        if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8 { return false } // documentation
        if b[0] == 0x20 && b[1] == 0x02 { return false }                                 // 6to4
        return true
    }

    /// A dotted quad exactly as inet_pton reads it: four decimal parts, 0–255, no leading zeros.
    static func ipv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard !p.isEmpty, p.count <= 3, p.allSatisfy({ $0.isASCII && $0.isNumber }),
                  p == "0" || !p.hasPrefix("0"), let v = UInt8(p) else { return nil }
            out.append(v)
        }
        var addr = in_addr()
        guard inet_pton(AF_INET, s, &addr) == 1 else { return nil }
        return out
    }

    static func ipv6(_ s: String) -> [UInt8]? {
        guard !s.contains("%") else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, s, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    /// An address as a connection reports it (`"93.184.216.34"`, `"2606:…"`), as bytes.
    static func addressBytes(_ s: String) -> [UInt8]? {
        if s.contains(":") { return ipv6(s.hasPrefix("[") ? String(s.dropFirst().dropLast()) : s) }
        return ipv4(s)
    }

    /// May a page (or its picture) be fetched from this address? https, a host that passes
    /// `hostAllowed`, the default port, no credentials.
    static func fetchable(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https", let host = url.host(percentEncoded: true), hostAllowed(host),
              url.user == nil, url.password == nil else { return false }
        if let port = url.port, port != 443 { return false }
        return true
    }

    // MARK: page

    /// Only this much of a page is parsed (the head is at its start; the rest is never read).
    static let maxParsedBytes = 64 * 1024

    /// Title, description, site and picture address from a page's HTML (`og:` tags first, then
    /// `twitter:`, then `<title>` / `description`, then `<link rel="image_src">`). Entities are
    /// decoded and a relative picture address is resolved against `base`; nothing is executed.
    /// `metaOnly` (a big site's page, `LinkPreviewProviders`): only what the page states in its
    /// `og:`/`twitter:` tags counts — never its `<title>`, which on a login wall or a bot check is
    /// just the site's name ("Reddit", "TikTok - Make Your Day") and would make a junk card.
    ///
    /// No regular expressions: only forward index searches over the first `maxParsedBytes`
    /// bytes, cut again at `<body`. Every search starts where the last one ended, and an
    /// unclosed tag ends the parse, so the work is linear in the (capped) input whatever the
    /// page holds (thousands of unclosed `<title>` or `<meta` tags included).
    static func page(html: String, base: URL, metaOnly: Bool = false) -> Page {
        let bytes = Array(html.utf8.prefix(maxParsedBytes))
        let lower = bytes.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
        // The head is enough; stop at the body when it is there.
        let end = HTMLScan.find("<body", in: lower, from: 0, to: lower.count) ?? lower.count
        var metas: [String: String] = [:]
        var pos = 0
        while let open = HTMLScan.tagStart("<meta", in: lower, from: pos, to: end) {
            guard let close = HTMLScan.tagEnd(bytes, from: open + 5, to: end) else { break }
            let attrs = HTMLScan.attributes(bytes, lower, from: open + 5, to: close)
            pos = close + 1
            guard let content = attrs["content"] else { continue }
            // `property` (Open Graph) and `name` (Twitter cards, description) — either, in
            // either order; a tag naming both is read under both.
            for key in [attrs["property"], attrs["name"]].compactMap({ $0?.lowercased() }) where metas[key] == nil {
                metas[key] = decodeEntities(content)
            }
        }
        var imageSrc: String?
        pos = 0
        while imageSrc == nil, let open = HTMLScan.tagStart("<link", in: lower, from: pos, to: end) {
            guard let close = HTMLScan.tagEnd(bytes, from: open + 5, to: end) else { break }
            let attrs = HTMLScan.attributes(bytes, lower, from: open + 5, to: close)
            pos = close + 1
            if attrs["rel"]?.lowercased().split(separator: " ").contains("image_src") == true, let href = attrs["href"] {
                imageSrc = decodeEntities(href)
            }
        }
        var p = Page()
        func first(_ keys: [String]) -> String { keys.lazy.compactMap { metas[$0] }.first { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? "" }
        p.title = first(["og:title", "twitter:title"])
        if p.title.isEmpty, !metaOnly, let open = HTMLScan.tagStart("<title", in: lower, from: 0, to: end),
           let gt = HTMLScan.find(">", in: lower, from: open + 6, to: end),
           let close = HTMLScan.find("</title", in: lower, from: gt + 1, to: end) {
            p.title = decodeEntities(String(decoding: bytes[(gt + 1)..<close], as: UTF8.self))
        }
        p.summary = first(metaOnly ? ["og:description", "twitter:description"] : ["og:description", "twitter:description", "description"])
        p.site = first(["og:site_name"])
        var image = first(["og:image:secure_url", "og:image", "og:image:url", "twitter:image", "twitter:image:src"])
        if image.isEmpty, let imageSrc { image = imageSrc }
        p.image = resolvedImage(image, base: base)
        // Rich previews: the description with its line breaks, who wrote it, and whether it is a video.
        let body = tidyText(p.summary)
        func tidy(_ s: String) -> String { s.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
        p.title = tidy(p.title); p.summary = tidy(p.summary); p.site = tidy(p.site)
        if body != p.summary { p.body = body }
        // A page's `author` / `article:author` name (never an address), else its `twitter:creator` handle.
        let named = first(["author", "article:author"])
        if !named.isEmpty, !named.contains("://") { p.author = tidy(named) }
        else { let creator = tidy(first(["twitter:creator"])); if creator.hasPrefix("@"), creator.count > 1, creator.count <= 40 { p.author = creator } }
        p.video = first(["og:type"]).lowercased().hasPrefix("video") || !first(["og:video", "og:video:url", "og:video:secure_url"]).isEmpty
            || first(["twitter:card"]).lowercased() == "player"
        return p
    }

    /// A picture address as written on a page, resolved against the page's own address; nil
    /// unless the result is fetchable (https, a public-looking host, the default port).
    static func resolvedImage(_ raw: String, base: URL) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, let u = URL(string: s, relativeTo: base)?.absoluteURL, fetchable(u) else { return nil }
        return u.absoluteString
    }

    static func decodeEntities(_ s: String) -> String {
        guard s.contains("&") else { return s }
        let named = ["amp": "&", "lt": "<", "gt": ">", "quot": "\"", "apos": "'", "nbsp": " ", "#39": "'",
                     "ndash": "–", "mdash": "—", "hellip": "…", "rsquo": "’", "lsquo": "‘", "rdquo": "”", "ldquo": "“", "middot": "·",
                     "bull": "•", "laquo": "«", "raquo": "»", "copy": "©", "reg": "®", "trade": "™", "#039": "'"]
        var out = ""
        var i = s.startIndex
        while i < s.endIndex {
            if s[i] == "&", let semi = s[i...].prefix(12).firstIndex(of: ";") {
                let name = String(s[s.index(after: i)..<semi])
                var rep: String?
                if name.hasPrefix("#x") || name.hasPrefix("#X"), let v = UInt32(name.dropFirst(2), radix: 16), let u = Unicode.Scalar(v) { rep = String(u) }
                else if name.hasPrefix("#"), let v = UInt32(name.dropFirst()), let u = Unicode.Scalar(v) { rep = String(u) }
                else { rep = named[name.lowercased()] }
                if let rep { out += rep; i = s.index(after: semi); continue }
            }
            out.append(s[i]); i = s.index(after: i)
        }
        return out
    }
}

/// "Link previews" (per device, on by default). On: a link in a message being composed gets a
/// preview automatically (`ComposerLinkPreview`: fetched after a short pause in typing; the
/// card's × removes it). Off: this device never fetches a page for a preview and sends none.
/// Received previews still show (they were made by the sender).
enum LinkPreviewSetting {
    static let key = "privacy.linkPreviews"

    /// What a preview costs, stated under the setting (Settings → Link previews).
    static let explanation = "Adding a preview loads the page from this device, so that site (or, for some big sites, its preview service) sees your IP address. The people you send it to never load it."

    static func isOn(_ defaults: UserDefaults = .standard) -> Bool {
        defaults.object(forKey: key) as? Bool ?? true
    }
}

/// Forward-only byte searches for `LinkPreviewRules.page` (ASCII-lowercased input).
enum HTMLScan {
    /// The first `needle` (ASCII, lowercase) in `hay[from..<to]`.
    static func find(_ needle: String, in hay: [UInt8], from: Int, to: Int) -> Int? {
        let n = Array(needle.utf8)
        guard !n.isEmpty, from >= 0, to <= hay.count, to - from >= n.count else { return nil }
        var i = from
        let last = to - n.count
        while i <= last {
            if hay[i] == n[0] {
                var k = 1
                while k < n.count && hay[i + k] == n[k] { k += 1 }
                if k == n.count { return i }
            }
            i += 1
        }
        return nil
    }

    /// Where the tag whose attributes start at `from` ends: the first `>` that is not inside a
    /// quoted attribute value (`content="a > b"`). Nil when the tag (or a quote) never closes.
    static func tagEnd(_ bytes: [UInt8], from: Int, to: Int) -> Int? {
        var i = from
        var afterEquals = false
        while i < to {
            let c = bytes[i]
            if c == 0x3E { return i }
            if c == 0x3D { afterEquals = true; i += 1; continue }
            if afterEquals && (c == 0x22 || c == 0x27) {
                var k = i + 1
                while k < to && bytes[k] != c { k += 1 }
                guard k < to else { return nil }
                i = k + 1; afterEquals = false; continue
            }
            if !(c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x0C) { afterEquals = false }
            i += 1
        }
        return nil
    }

    /// The first `<name` that is a whole tag name (followed by space, `/` or `>`).
    static func tagStart(_ open: String, in hay: [UInt8], from: Int, to: Int) -> Int? {
        var pos = from
        while let i = find(open, in: hay, from: pos, to: to) {
            let after = i + open.utf8.count
            if after >= to { return nil }
            let c = hay[after]
            if c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x0C || c == 0x2F || c == 0x3E { return i }
            pos = i + 1
        }
        return nil
    }

    /// `name=value` pairs inside one tag (`bytes[from..<to]`): names lowercased, values as
    /// written (double-, single- or unquoted). One pass.
    static func attributes(_ bytes: [UInt8], _ lower: [UInt8], from: Int, to: Int) -> [String: String] {
        func isSpace(_ c: UInt8) -> Bool { c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x0C }
        func isName(_ c: UInt8) -> Bool {
            (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x5F || c == 0x3A || c == 0x2E || c == 0x2D
        }
        var out: [String: String] = [:]
        var i = from
        while i < to {
            guard isName(lower[i]) else { i += 1; continue }
            let nameStart = i
            while i < to && isName(lower[i]) { i += 1 }
            let name = String(decoding: lower[nameStart..<i], as: UTF8.self)
            var j = i
            while j < to && isSpace(bytes[j]) { j += 1 }
            guard j < to, bytes[j] == 0x3D else { continue }   // no "=": a bare attribute
            j += 1
            while j < to && isSpace(bytes[j]) { j += 1 }
            var value = ""
            if j < to, bytes[j] == 0x22 || bytes[j] == 0x27 {
                let quote = bytes[j]
                let start = j + 1
                var k = start
                while k < to && bytes[k] != quote { k += 1 }
                value = String(decoding: bytes[start..<k], as: UTF8.self)
                j = min(k + 1, to)
            } else {
                let start = j
                while j < to && !isSpace(bytes[j]) && bytes[j] != 0x22 && bytes[j] != 0x27 && bytes[j] != 0x3E { j += 1 }
                value = String(decoding: bytes[start..<j], as: UTF8.self)
            }
            out[name] = value
            i = j
        }
        return out
    }
}
