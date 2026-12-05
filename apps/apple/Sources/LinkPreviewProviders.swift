import Foundation

/// Link previews for the big sites whose pages don't say what they show to a plain request
/// (0.55). Pure (Foundation only) so the logic tests cover all of it; `LinkPreviewFetcher`
/// does the network part, with the same pinned, sender-only fetch as any page. Android's
/// `LinkPreviewProviders` is the same, and both are tested against the same fixtures
/// (`apps/link-preview-fixtures`).
///
/// Measured with the fetcher's own requests (same user agent, headers and limits):
/// - X serves its status pages with `og:` tags (text and the post's picture): the page is asked
///   first. Only if it gives no picture or no text is a third party asked (`api.fxtwitter.com`,
///   a public open-source service that reads a public post), then X's own oEmbed (text only).
/// - YouTube's watch page has no tags in its first 512 KB (it is built by script): its oEmbed
///   gives the title, the channel and a thumbnail.
/// - Reddit answers a plain request with a script challenge, and its `.json` with 403: its oEmbed
///   gives the title and author, its embed page (`embed.reddit.com`) the post's picture.
/// - TikTok's page has no tags, and its oEmbed no title or picture: the page carries both in its
///   own data (`"shareMeta"`, `"cover"`), read as plain JSON strings.
/// - Instagram's post pages carry `og:` tags: the page itself, with its `<title>` ignored.
///
/// Only the hosts in `endpointHosts` are ever asked on a site's behalf, only with the post's
/// id rebuilt into a fixed address (the share link's own query — `?s=`, `?t=`, `?si=`,
/// `?igsh=` — never goes along), and a provider's answer is believed about a picture only on
/// that provider's own image hosts.
enum LinkPreviewProviders {
    enum Provider: String, Equatable, CaseIterable { case x, youtube, reddit, tiktok, instagram }

    enum Kind: String, Equatable {
        /// An HTML page, read for its tags (`LinkPreviewRules.page`, tags only on a provider).
        case page
        /// `api.fxtwitter.com/<user>/status/<id>` (JSON).
        case fxTwitter
        /// `publish.x.com/oembed` (JSON; text only).
        case xOEmbed
        /// `www.youtube.com/oembed` (JSON).
        case youtubeOEmbed
        /// `www.reddit.com/oembed` (JSON; title and author).
        case redditOEmbed
        /// `embed.reddit.com/…` (HTML; the post's picture only).
        case redditEmbed
        /// A TikTok video page (HTML; the page's own data).
        case tiktokPage
        /// A short or share link: one request, and only where it redirects to is used.
        case resolve

        var isJSON: Bool { [.fxTwitter, .xOEmbed, .youtubeOEmbed, .redditOEmbed].contains(self) }
    }

    struct Step: Equatable {
        let kind: Kind
        let url: URL
    }

    struct Match: Equatable {
        let provider: Provider
        let steps: [Step]
    }

    /// Every host a provider step may ask, besides a page of the link's own site (`x.com`,
    /// `www.instagram.com`). Nothing else is ever contacted on a provider's behalf
    /// (`stepAllowed`), and a redirect from one of these may lead only to another of them.
    static let endpointHosts: Set<String> = [
        "x.com", "api.fxtwitter.com", "publish.x.com",
        "www.youtube.com",
        "www.reddit.com", "embed.reddit.com",
        "www.tiktok.com", "vm.tiktok.com", "vt.tiktok.com",
        "www.instagram.com",
    ]

    /// Where a provider's answer may point for the picture. (A page's own `og:image` may be on any
    /// public host, as for every other site.)
    static func imageHostAllowed(_ host: String, for provider: Provider) -> Bool {
        let h = host.lowercased()
        switch provider {
        case .x: return h == "pbs.twimg.com"
        case .youtube: return h == "i.ytimg.com"
        case .reddit: return ["i.redd.it", "preview.redd.it", "external-preview.redd.it"].contains(h)
        case .tiktok: return h.hasSuffix(".tiktokcdn.com") || h.hasSuffix(".tiktokcdn-us.com")
        case .instagram: return h.hasSuffix(".cdninstagram.com") || h.hasSuffix(".fbcdn.net")
        }
    }

    /// May a provider's picture be fetched from `url` — the picture itself AND every redirect it
    /// gives (audit L36): only that provider's image hosts. `provider` nil (a plain link's own
    /// page) means any host the usual checks allow.
    static func pictureHopAllowed(_ url: URL, provider: Provider?) -> Bool {
        guard let provider else { return true }
        return url.host(percentEncoded: true).map { imageHostAllowed($0, for: provider) } ?? false
    }

    /// May this step be fetched at all: a host in `endpointHosts`, and a fetchable address.
    static func stepAllowed(_ step: Step) -> Bool {
        guard let host = step.url.host(percentEncoded: true)?.lowercased() else { return false }
        return endpointHosts.contains(host) && LinkPreviewRules.fetchable(step.url)
    }

    /// May a provider's request (or a redirect it gives) go to `url`? Only to a listed host;
    /// `hosts` nil (a plain link's own page) means any host the usual checks allow.
    static func hostListed(_ url: URL, in hosts: Set<String>?) -> Bool {
        guard let hosts else { return true }
        return url.host(percentEncoded: true).map { hosts.contains($0.lowercased()) } ?? false
    }

    // MARK: which site

    static let xHosts: Set<String> = ["x.com", "www.x.com", "mobile.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"]
    static let youtubeHosts: Set<String> = ["youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com"]
    static let redditHosts: Set<String> = ["reddit.com", "www.reddit.com", "old.reddit.com", "new.reddit.com", "np.reddit.com", "m.reddit.com", "sh.reddit.com"]
    static let tiktokHosts: Set<String> = ["tiktok.com", "www.tiktok.com", "m.tiktok.com"]
    static let instagramHosts: Set<String> = ["instagram.com", "www.instagram.com"]

    /// A big site's host (any page of it): its page is read for tags only, never its `<title>`.
    static func isProviderHost(_ host: String) -> Bool {
        let h = host.lowercased()
        return xHosts.contains(h) || youtubeHosts.contains(h) || h == "youtu.be" || redditHosts.contains(h) || h == "redd.it"
            || tiktokHosts.contains(h) || h == "vm.tiktok.com" || h == "vt.tiktok.com" || instagramHosts.contains(h)
    }

    /// The steps for a link to one of the sites above, or nil (any other link: its page, as
    /// always). `fromRedirect`: the link came from a `resolve` step, which may not lead to
    /// another.
    static func match(_ url: URL, fromRedirect: Bool = false) -> Match? {
        guard url.scheme?.lowercased() == "https", let host = url.host(percentEncoded: true)?.lowercased(),
              url.user == nil, url.password == nil, url.port == nil || url.port == 443 else { return nil }
        let parts = url.path(percentEncoded: true).split(separator: "/").map(String.init)
        func step(_ kind: Kind, _ s: String) -> Step? { URL(string: s).map { Step(kind: kind, url: $0) } }
        func steps(_ list: [Step?]) -> [Step] { list.compactMap { $0 } }

        if xHosts.contains(host) {
            var user = "", id = ""
            if parts.count >= 3, parts[0] == "i", parts[1] == "status" { user = "i"; id = parts[2] }
            else if parts.count >= 4, parts[0] == "i", parts[1] == "web", parts[2] == "status" { user = "i"; id = parts[3] }
            else if parts.count >= 3, ["status", "statuses"].contains(parts[1]), isHandle(parts[0]) { user = parts[0]; id = parts[2] }
            guard isDigits(id, max: 25), !user.isEmpty else { return nil }
            let page = "https://x.com/\(user)/status/\(id)"
            return Match(provider: .x, steps: steps([
                step(.page, page),
                step(.fxTwitter, "https://api.fxtwitter.com/\(user)/status/\(id)"),
                step(.xOEmbed, "https://publish.x.com/oembed?url=\(encoded(page))&omit_script=1&dnt=true"),
            ]))
        }

        if youtubeHosts.contains(host) || host == "youtu.be" {
            var id: String?
            if host == "youtu.be" { id = parts.first }
            else if parts.first == "watch" { id = query(url, "v") }
            else if parts.count >= 2, ["shorts", "live", "embed", "v"].contains(parts[0]) { id = parts[1] }
            guard let id, isYouTubeID(id) else { return nil }
            let watch = "https://www.youtube.com/watch?v=\(id)"
            return Match(provider: .youtube, steps: steps([step(.youtubeOEmbed, "https://www.youtube.com/oembed?format=json&url=\(encoded(watch))")]))
        }

        if redditHosts.contains(host) || host == "redd.it" {
            // Only a link that names its subreddit: Reddit's oEmbed refuses `/comments/<id>` alone
            // and its embed page shows nothing for it (measured), and `redd.it` leads there.
            var sub: String?, id: String?
            if parts.count >= 4, parts[0] == "r", parts[2] == "comments" { sub = parts[1]; id = parts[3] }
            else if parts.count >= 4, parts[0] == "r", parts[2] == "s", isSubreddit(parts[1]), isAlnum(parts[3], max: 20), !fromRedirect {
                return Match(provider: .reddit, steps: steps([step(.resolve, "https://www.reddit.com/r/\(parts[1])/s/\(parts[3])")]))
            }
            guard let id, let sub, isRedditID(id), isSubreddit(sub) else { return nil }
            let path = "r/\(sub)/comments/\(id)/"
            return Match(provider: .reddit, steps: steps([
                step(.redditOEmbed, "https://www.reddit.com/oembed?url=\(encoded("https://www.reddit.com/" + path))"),
                step(.redditEmbed, "https://embed.reddit.com/" + path),
            ]))
        }

        if tiktokHosts.contains(host) {
            if parts.count >= 3, parts[0].hasPrefix("@"), isHandle(String(parts[0].dropFirst()), max: 40, dots: true),
               ["video", "photo"].contains(parts[1]), isDigits(parts[2], max: 25) {
                return Match(provider: .tiktok, steps: steps([step(.tiktokPage, "https://www.tiktok.com/\(parts[0])/\(parts[1])/\(parts[2])")]))
            }
            if parts.count >= 2, parts[0] == "t", isAlnum(parts[1], max: 20), !fromRedirect {
                return Match(provider: .tiktok, steps: steps([step(.resolve, "https://www.tiktok.com/t/\(parts[1])/")]))
            }
            return nil
        }
        if host == "vm.tiktok.com" || host == "vt.tiktok.com" {
            guard parts.count >= 1, isAlnum(parts[0], max: 20), !fromRedirect else { return nil }
            return Match(provider: .tiktok, steps: steps([step(.resolve, "https://\(host)/\(parts[0])/")]))
        }

        if instagramHosts.contains(host) {
            var kind: String?, code: String?
            if parts.count >= 2, ["p", "reel", "reels", "tv"].contains(parts[0]) { kind = parts[0]; code = parts[1] }
            else if parts.count >= 3, ["p", "reel"].contains(parts[1]) { kind = parts[1]; code = parts[2] }
            guard let kind, let code, isShortcode(code) else { return nil }
            let k = kind == "reels" ? "reel" : kind
            return Match(provider: .instagram, steps: steps([step(.page, "https://www.instagram.com/\(k)/\(code)/")]))
        }
        return nil
    }

    // MARK: answers

    /// What one provider answer says. Strings are tidied; the picture only on the provider's own
    /// image hosts (`imageHostAllowed`).
    static func parse(_ kind: Kind, body: Data, url: URL, provider: Provider?) -> LinkPreviewRules.Page {
        var p = LinkPreviewRules.Page()
        switch kind {
        case .page:
            let html = String(data: body, encoding: .utf8) ?? String(decoding: body, as: UTF8.self)
            p = LinkPreviewRules.page(html: html, base: url, metaOnly: provider != nil || url.host().map(isProviderHost) == true)
            // A provider's own page (X, Instagram): its picture only from that provider's image hosts.
            if let provider, let img = p.image, image(img, provider) == nil { p.image = nil }
            if provider == .x { postFromXPage(&p) }
            if provider == .instagram { postFromInstagramPage(&p, url: url) }
            return p
        case .fxTwitter:
            guard let tweet = object(body)?["tweet"] as? [String: Any] else { return p }
            let author = tweet["author"] as? [String: Any]
            let name = string(author?["name"]), handle = string(author?["screen_name"])
            p.title = [name, handle.isEmpty ? "" : "(@\(handle))"].filter { !$0.isEmpty }.joined(separator: " ")
            p.summary = string(tweet["text"])
            p.site = "X"
            p.author = p.title
            p.heading = ""
            p.body = LinkPreviewRules.tidyText(p.summary)
            let media = tweet["media"] as? [String: Any]
            let kinds = ((media?["all"] as? [[String: Any]]) ?? []).map { string($0["type"]) }
            p.video = !((media?["videos"] as? [Any]) ?? []).isEmpty || kinds.contains("video") || kinds.contains("gif")
            let photo = (media?["photos"] as? [[String: Any]])?.first.map { string($0["url"]) }
            let video = (media?["videos"] as? [[String: Any]])?.first.map { string($0["thumbnail_url"]) }
            let any = (media?["all"] as? [[String: Any]])?.first.map { string($0["thumbnail_url"]).isEmpty ? string($0["url"]) : string($0["thumbnail_url"]) }
            let candidates = [photo, video, any, string(author?["avatar_url"])].compactMap { $0 }
            var pictures: [String] = []
            for c in candidates { if let u = image(smallTwitterImage(c), .x), !pictures.contains(u) { pictures.append(u) } }
            p.image = pictures.first
            p.fallbacks = Array(pictures.dropFirst())
        case .xOEmbed:
            guard let o = object(body) else { return p }
            p.title = string(o["author_name"])
            p.summary = firstParagraphText(string(o["html"]))
            p.site = "X"
            p.author = p.title
            p.heading = ""
            p.body = LinkPreviewRules.tidyText(firstParagraphText(string(o["html"]), keepBreaks: true))
        case .youtubeOEmbed:
            guard let o = object(body) else { return p }
            p.title = string(o["title"])
            p.summary = string(o["author_name"])
            p.site = "YouTube"
            p.image = image(string(o["thumbnail_url"]), .youtube)
            // The channel is the author line, not the text; oEmbed has no description.
            p.author = p.summary
            p.body = ""
            p.video = true
        case .redditOEmbed:
            guard let o = object(body) else { return p }
            p.title = string(o["title"])
            let author = string(o["author_name"])
            let target = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "url" }?.value
            let parts = target.flatMap(URL.init(string:))?.path().split(separator: "/").map(String.init) ?? []
            let sub = parts.count >= 2 && parts[0] == "r" ? "r/\(parts[1])" : ""
            p.summary = [sub, author.isEmpty ? "" : "u/\(author)"].filter { !$0.isEmpty }.joined(separator: " · ")
            p.site = "Reddit"
            // The subreddit and poster are the author line; the post's text is in its embed page.
            p.author = p.summary
        case .redditEmbed:
            p.image = redditEmbedImage(body)
            p.body = redditEmbedText(body)
            // A video post's embed has a player (its picture is the poster).
            p.video = HTMLScan.find("<shreddit-player", in: Array(body.prefix(LinkPreviewRules.maxHTMLBytes)), from: 0, to: min(body.count, LinkPreviewRules.maxHTMLBytes)) != nil
        case .tiktokPage:
            let bytes = Array(body)
            if let meta = HTMLScan.find("\"shareMeta\":{", in: bytes, from: 0, to: bytes.count) {
                p.title = jsonString(after: "\"title\":", in: bytes, from: meta, within: 64) ?? ""
                p.summary = jsonString(after: "\"desc\":", in: bytes, from: meta, within: 4096) ?? ""
            }
            if let cover = jsonString(after: "\"cover\":", in: bytes, from: 0, within: bytes.count) {
                p.image = image(cover, .tiktok)
            }
            p.site = "TikTok"
            // "<name> on TikTok" is the author; the handle is the link's own `@user`.
            let parts = url.path(percentEncoded: true).split(separator: "/").map(String.init)
            let name = p.title.hasSuffix(" on TikTok") ? String(p.title.dropLast(" on TikTok".count)) : ""
            let handle = parts.first.flatMap { $0.hasPrefix("@") ? String($0.dropFirst()) : nil } ?? ""
            p.author = authorLine(name: name, handle: handle)
            p.heading = p.author.isEmpty ? nil : ""
            p.body = LinkPreviewRules.tidyText(p.summary)
            p.video = parts.count >= 2 && parts[1] == "video"
        case .resolve:
            return p
        }
        func tidy(_ s: String) -> String { s.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
        p.title = tidy(p.title); p.summary = tidy(p.summary); p.site = tidy(p.site); p.author = tidy(p.author)
        if p.body == p.summary { p.body = nil }
        // A site's name alone says nothing about the post.
        if p.title.isEmpty && p.summary.isEmpty { p.site = ""; p.author = ""; p.heading = nil; if kind != .redditEmbed { p.video = false; p.body = nil } }
        return p
    }

    /// `into` with the empty parts filled from `from` (the earlier answer wins).
    static func merge(_ into: LinkPreviewRules.Page, _ from: LinkPreviewRules.Page) -> LinkPreviewRules.Page {
        var p = into
        if p.title.isEmpty { p.title = from.title }
        if p.summary.isEmpty { p.summary = from.summary }
        if p.site.isEmpty { p.site = from.site }
        if p.author.isEmpty { p.author = from.author }
        if p.heading == nil { p.heading = from.heading }
        if p.body == nil { p.body = from.body }
        p.video = p.video || from.video
        // Every other picture is kept, in order, as a fallback (`pictureCandidates`).
        for img in [from.image].compactMap({ $0 }) + from.fallbacks {
            if p.image == nil { p.image = img }
            else if img != p.image, !p.fallbacks.contains(img) { p.fallbacks.append(img) }
        }
        return p
    }

    /// The pictures to try for a preview, in order: each of the page's pictures (`image`, then
    /// `fallbacks`), an X picture first as its small rendition and then as given. The first one
    /// that can be fetched and made into a thumbnail is used; a failed one never ends the preview.
    static func pictureCandidates(_ p: LinkPreviewRules.Page, provider: Provider?) -> [String] {
        var out: [String] = []
        for img in [p.image].compactMap({ $0 }) + p.fallbacks {
            let forms = provider == .x ? [smallTwitterImage(img), img] : [img]
            for f in forms where !out.contains(f) { out.append(f) }
        }
        return out
    }

    /// Text and a picture: nothing more to ask for.
    static func complete(_ p: LinkPreviewRules.Page) -> Bool {
        (!p.title.isEmpty || !p.summary.isEmpty) && p.image != nil
    }

    /// Where a `resolve` step's redirect leads, if it is a post of the same site (and not
    /// another short link).
    static func resolved(_ location: URL, provider: Provider) -> Match? {
        guard let m = match(location, fromRedirect: true), m.provider == provider,
              !m.steps.contains(where: { $0.kind == .resolve }) else { return nil }
        return m
    }

    // MARK: post text and author (rich previews)

    /// "Name (@handle)", or whichever of them is known.
    static func authorLine(name: String, handle: String) -> String {
        let n = name.trimmingCharacters(in: .whitespaces), h = handle.trimmingCharacters(in: .whitespaces)
        if h.isEmpty { return n }
        if n.isEmpty || n == h { return "@" + h }
        return "\(n) (@\(h))"
    }

    /// X's own page: `og:title` "Name (@handle) on X" is the author line; the post has no title of its own.
    static func postFromXPage(_ p: inout LinkPreviewRules.Page) {
        for suffix in [" on X", " on Twitter"] where p.title.hasSuffix(suffix) {
            p.author = String(p.title.dropLast(suffix.count))
            p.heading = ""
            break
        }
        // A video's or a GIF's cover.
        if let img = p.image, ["/ext_tw_video_thumb/", "/amplify_video_thumb/", "/tweet_video_thumb/"].contains(where: { img.contains($0) }) { p.video = true }
    }

    /// Instagram's own page: `og:title` is `<name> on Instagram: "<caption>"` and its description
    /// `<likes>, <comments> - <handle> on <date>: "<caption>"`. The caption is the text (the longer
    /// of the two), the name and handle the author line; the post has no title of its own.
    static func postFromInstagramPage(_ p: inout LinkPreviewRules.Page, url: URL) {
        func caption(_ s: String) -> String? {
            guard let open = s.range(of: ": \"") else { return nil }
            var c = String(s[open.upperBound...])
            if c.hasSuffix("\"") { c.removeLast() }
            return c
        }
        let rawTitle = p.title, rawText = p.body ?? p.summary
        guard let marker = rawTitle.range(of: " on Instagram: ") else { return }
        let name = String(rawTitle[..<marker.lowerBound])
        var handle = ""
        if let dash = rawText.range(of: " - "), let on = rawText.range(of: " on ", range: dash.upperBound..<rawText.endIndex) {
            let h = String(rawText[dash.upperBound..<on.lowerBound])
            if isHandle(h, max: 30, dots: true) { handle = h }
        }
        p.author = authorLine(name: name, handle: handle)
        p.heading = ""
        let fromText = caption(rawText) ?? "", fromTitle = caption(rawTitle) ?? ""
        let best = fromText.count >= fromTitle.count ? fromText : fromTitle
        if !best.isEmpty { p.body = LinkPreviewRules.tidyText(best) }
        let parts = url.path(percentEncoded: true).split(separator: "/").map(String.init)
        if parts.contains("reel") || parts.contains("reels") || parts.contains("tv") { p.video = true }
    }

    // MARK: helpers

    /// X's original-size picture can be megabytes (a post's `og:image` is `name=large`, up to
    /// 2048 px, often near or past the 1 MB picture cap): its small rendition (≤ 680 px) is
    /// asked. The same for a video's or a GIF's cover. A profile picture is already small.
    static func smallTwitterImage(_ s: String) -> String {
        let renditions = ["/media/", "/ext_tw_video_thumb/", "/amplify_video_thumb/", "/tweet_video_thumb/"]
        guard var c = URLComponents(string: s), c.host == "pbs.twimg.com",
              renditions.contains(where: { c.path.hasPrefix($0) }) else { return s }
        var items = (c.queryItems ?? []).filter { $0.name != "name" }
        items.append(URLQueryItem(name: "name", value: "small"))
        c.queryItems = items
        return c.string ?? s
    }

    /// The post's picture in Reddit's embed page: the first `<img>` after the title whose address
    /// is on Reddit's own image hosts. Forward searches only, over at most `LinkPreviewRules.maxHTMLBytes`.
    static func redditEmbedImage(_ body: Data) -> String? {
        let bytes = Array(body.prefix(LinkPreviewRules.maxHTMLBytes))
        let lower = bytes.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
        var pos = HTMLScan.find("id=\"embed-title\"", in: lower, from: 0, to: lower.count) ?? 0
        while let open = HTMLScan.tagStart("<img", in: lower, from: pos, to: lower.count) {
            guard let close = HTMLScan.tagEnd(bytes, from: open + 4, to: lower.count) else { return nil }
            let attrs = HTMLScan.attributes(bytes, lower, from: open + 4, to: close)
            pos = close + 1
            if let src = attrs["src"], let u = image(LinkPreviewRules.decodeEntities(src), .reddit) { return u }
        }
        return nil
    }

    /// A text post's own text in Reddit's embed page (the `…-post-rtjson-content` block), line
    /// breaks kept, tags removed, entities decoded; nil if there is none. Forward searches only,
    /// over at most `LinkPreviewRules.maxHTMLBytes`, and at most 64 KB of the block.
    static func redditEmbedText(_ body: Data) -> String? {
        let bytes = Array(body.prefix(LinkPreviewRules.maxHTMLBytes))
        let lower = bytes.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
        let needle = "-post-rtjson-content\""
        guard let marker = HTMLScan.find(needle, in: lower, from: 0, to: lower.count),
              let gt = HTMLScan.tagEnd(bytes, from: marker + needle.utf8.count, to: lower.count) else { return nil }
        let end = min(lower.count, gt + 1 + 64 * 1024)
        guard let close = HTMLScan.find("</div", in: lower, from: gt + 1, to: end) else { return nil }
        let text = blockText(String(decoding: bytes[(gt + 1)..<close], as: UTF8.self))
        return text.isEmpty ? nil : text
    }

    /// HTML as plain text: a paragraph or heading ends with an empty line, a line break or list item
    /// with a line break; other tags go, and the page's own line breaks are spaces.
    static func blockText(_ html: String) -> String {
        var out = "", inTag = false, tag = ""
        for c in html {
            if c == "<" { inTag = true; tag = ""; continue }
            if inTag {
                if c == ">" {
                    inTag = false
                    let t = tag.lowercased()
                    if t.hasPrefix("/p") || t.hasPrefix("/h") || t.hasPrefix("/blockquote") { out.append("\n\n") }
                    else if t.hasPrefix("br") || t.hasPrefix("/li") { out.append("\n") }
                    else if t.hasPrefix("li") { out.append("\n• ") }
                    else { out.append(" ") }
                } else if tag.count < 12 { tag.append(c) }
                continue
            }
            // The page's own line breaks are layout, not text.
            out.append(c == "\n" || c == "\r" || c == "\r\n" || c == "\t" ? " " : c)
        }
        return LinkPreviewRules.tidyText(LinkPreviewRules.decodeEntities(out))
    }

    /// The text of an oEmbed `html`'s first `<p>`, tags removed and entities decoded.
    /// `keepBreaks`: a `<br>` becomes a line break (the full text, rich previews).
    static func firstParagraphText(_ html: String, keepBreaks: Bool = false) -> String {
        guard let open = html.range(of: "<p"), let gt = html[open.upperBound...].firstIndex(of: ">"),
              let close = html.range(of: "</p>", range: gt..<html.endIndex) else { return "" }
        var out = "", inTag = false, tag = ""
        for c in html[html.index(after: gt)..<close.lowerBound] {
            if c == "<" { inTag = true; tag = "" }
            else if c == ">" {
                inTag = false
                let name = tag.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
                out.append(keepBreaks && (name == "br" || name.hasPrefix("br ")) ? "\n" : " ")
            }
            else if inTag { if tag.count < 8 { tag.append(c) } }
            else { out.append(c) }
        }
        return LinkPreviewRules.decodeEntities(out)
    }

    /// The JSON string value right after the first `key` at or after `from` (within `within`
    /// bytes of it), decoded. Bounded: at most 8 KB of string is read.
    static func jsonString(after key: String, in bytes: [UInt8], from: Int, within: Int) -> String? {
        guard let k = HTMLScan.find(key, in: bytes, from: from, to: min(bytes.count, from + within + key.utf8.count)) else { return nil }
        var i = k + key.utf8.count
        while i < bytes.count && (bytes[i] == 0x20 || bytes[i] == 0x09) { i += 1 }
        guard i < bytes.count, bytes[i] == 0x22 else { return nil }
        var j = i + 1
        let limit = min(bytes.count, i + 8 * 1024)
        while j < limit && bytes[j] != 0x22 { j += bytes[j] == 0x5C ? 2 : 1 }
        guard j < limit else { return nil }
        let literal = Data(bytes[i...j])
        return (try? JSONSerialization.jsonObject(with: literal, options: .fragmentsAllowed)) as? String
    }

    private static func image(_ s: String, _ provider: Provider) -> String? {
        guard let u = URL(string: s.trimmingCharacters(in: .whitespaces)), LinkPreviewRules.fetchable(u),
              let host = u.host(percentEncoded: true), imageHostAllowed(host, for: provider) else { return nil }
        return u.absoluteString
    }

    private static func object(_ body: Data) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
    }

    private static func string(_ v: Any?) -> String { (v as? String) ?? "" }

    private static func encoded(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    private static func query(_ url: URL, _ name: String) -> String? {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == name }?.value
    }

    private static func ascii(_ s: String, max: Int, _ ok: (Character) -> Bool) -> Bool {
        !s.isEmpty && s.count <= max && s.allSatisfy { $0.isASCII && ok($0) }
    }
    static func isDigits(_ s: String, max: Int) -> Bool { ascii(s, max: max) { $0.isNumber } }
    static func isAlnum(_ s: String, max: Int) -> Bool { ascii(s, max: max) { $0.isLetter || $0.isNumber } }
    static func isHandle(_ s: String, max: Int = 15, dots: Bool = false) -> Bool {
        ascii(s, max: max) { $0.isLetter || $0.isNumber || $0 == "_" || (dots && $0 == ".") }
    }
    static func isYouTubeID(_ s: String) -> Bool { s.count == 11 && ascii(s, max: 11) { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" } }
    static func isRedditID(_ s: String) -> Bool { ascii(s, max: 12) { $0.isLowercase || $0.isNumber } }
    static func isSubreddit(_ s: String) -> Bool { s.count >= 2 && isHandle(s, max: 21) }
    static func isShortcode(_ s: String) -> Bool { s.count >= 5 && ascii(s, max: 40) { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" } }
}
