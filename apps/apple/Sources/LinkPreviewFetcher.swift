import Foundation
import ImageIO
#if canImport(CFNetwork)
import CFNetwork
#endif
import UniformTypeIdentifiers

/// Fetches a page for a link preview, on the SENDER's device only (build 54). Recipients never
/// call this: they draw the card the sender put inside the encrypted message.
///
/// No request is ever sent to an address that wasn't vetted:
/// - The host must pass `LinkPreviewRules.hostAllowed` (an address written as the host is not
///   fetched at all), and is resolved ONCE here (getaddrinfo); every address it gives must be
///   public. The connection is dialed to that vetted address itself (Network.framework), with
///   TLS for the original name — SNI and certificate checked against it — so the system never
///   resolves the name a second time (no rebinding).
/// - When the connection is ready, its remote endpoint is checked again (the vetted address,
///   public) BEFORE a byte is written.
/// - One plain HTTP/1.1 GET (`LinkPreviewHTTP`): Host, a generic user agent, Accept, identity
///   encoding, `Connection: close` — no cookies, no credentials. A compressed body is refused.
/// - Redirects (at most 3, https only) are followed here, each hop resolved, vetted and dialed
///   the same way; the picture too.
/// - With any system proxy configured, nothing is fetched (neither around nor through it).
/// - 8 seconds in all; at most 512 KB of HTML (cut), 128 KB of JSON and 1 MB of picture (refused). The picture
///   is redrawn here as a small JPEG with no metadata (`thumbnail`).
enum LinkPreviewFetcher {
    enum Failure: Error { case refused, tooLarge, notHTML, timeout }

    /// The preview for `link`, or nil (setting off, proxy, refused, nothing usable, too slow).
    /// A link to one of the big sites in `LinkPreviewProviders` is previewed through that site's
    /// own steps (its page, its oEmbed, its embed page; for X a third party only when X's page
    /// gives nothing); any other link through its page. Every request goes through `get`.
    static func preview(for link: String) async -> LinkPreview? {
        guard LinkPreviewSetting.isOn(), !systemProxyConfigured(), let url = URL(string: link), LinkPreviewRules.fetchable(url) else { return nil }
        let dialer = NWPreviewDialer()
        return try? await withDeadline(LinkPreviewRules.timeout) {
            var match = LinkPreviewProviders.match(url)
            var steps = match?.steps ?? [.init(kind: .page, url: url)]
            var got = LinkPreviewRules.Page()
            var i = 0
            while i < steps.count, !LinkPreviewProviders.complete(got) {
                let step = steps[i]; i += 1
                // A provider's steps go only to the allowlisted hosts (a plain link: its own page).
                if let m = match {
                    guard LinkPreviewProviders.stepAllowed(step) else { continue }
                    if step.kind == .resolve {
                        guard let location = try? await redirect(step.url, dialer: dialer),
                              let next = LinkPreviewProviders.resolved(location, provider: m.provider) else { return nil }
                        match = next; steps = next.steps; i = 0
                        continue
                    }
                }
                guard let answer = try? await fetch(step, dialer: dialer, onlyHosts: match == nil ? nil : LinkPreviewProviders.endpointHosts) else { continue }
                got = LinkPreviewProviders.merge(got, LinkPreviewProviders.parse(step.kind, body: answer.body, url: answer.url, provider: match?.provider))
            }
            var p = LinkPreview(url: link, title: got.title, summary: got.summary, site: got.site)
            if let img = got.image, let imageURL = URL(string: img),
               let picture = try? await get(imageURL, cap: LinkPreviewRules.maxImageBytes, truncate: false, accept: "image/*", dialer: dialer,
                                            pictureOf: match?.provider),
               picture.response.contentType.isEmpty || picture.response.contentType.hasPrefix("image/") {
                p.image = thumbnail(picture.response.body)
            }
            guard !p.title.isEmpty || !p.summary.isEmpty else { return nil }
            return p
        }
    }

    /// One step's answer: HTML (cut at 512 KB) or JSON (refused past 128 KB, and only as JSON).
    static func fetch(_ step: LinkPreviewProviders.Step, dialer: PreviewDialer, onlyHosts: Set<String>?) async throws -> (body: Data, url: URL) {
        if step.kind.isJSON {
            let r = try await get(step.url, cap: LinkPreviewRules.maxJSONBytes, truncate: false, accept: "application/json", dialer: dialer, onlyHosts: onlyHosts)
            guard r.response.contentType.contains("json") else { throw Failure.notHTML }
            return (r.response.body, r.url)
        }
        let r = try await get(step.url, cap: LinkPreviewRules.maxHTMLBytes, truncate: true, accept: "text/html,application/xhtml+xml", dialer: dialer, onlyHosts: onlyHosts)
        let type = r.response.contentType
        guard type.isEmpty || type.contains("html") else { throw Failure.notHTML }
        return (r.response.body, r.url)
    }

    /// A short or share link's target: ONE request (vetted and dialed like any), and only its
    /// redirect's address is used — nothing of the answer is read, nothing more is followed.
    static func redirect(_ url: URL, dialer: PreviewDialer) async throws -> URL {
        guard LinkPreviewRules.fetchable(url), let host = url.host(percentEncoded: true),
              !host.contains(":"), LinkPreviewRules.ipv4(host) == nil,
              let address = await vettedAddress(host),
              let request = LinkPreviewHTTP.request(url, accept: "text/html,application/xhtml+xml") else { throw Failure.refused }
        let response = try await exchange(request, host: host, address: address, cap: 64 * 1024, truncate: true, dialer: dialer)
        guard let next = LinkPreviewHTTP.redirectTarget(response, from: url, hop: 0) else { throw Failure.refused }
        return next
    }

    static func systemProxyConfigured() -> Bool {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return true }
        return LinkPreviewHTTP.proxyConfigured(settings)
    }

    // MARK: one fetch, redirects included

    /// GET `start`, following redirects (max 3) — every hop resolved, vetted, dialed and checked.
    /// `onlyHosts`: a provider's endpoint, whose redirects may lead only to another of them.
    /// `pictureOf`: a provider's picture, whose every hop must be on its image hosts (audit L36).
    static func get(_ start: URL, cap: Int, truncate: Bool, accept: String,
                    dialer: PreviewDialer, onlyHosts: Set<String>? = nil,
                    pictureOf: LinkPreviewProviders.Provider? = nil) async throws -> (response: LinkPreviewHTTP.Response, url: URL) {
        var url = start
        for hop in 0...3 {
            guard LinkPreviewProviders.hostListed(url, in: onlyHosts),
                  LinkPreviewProviders.pictureHopAllowed(url, provider: pictureOf) else { throw Failure.refused }
            guard LinkPreviewRules.fetchable(url), let host = url.host(percentEncoded: true),
                  // An address written as the host is not fetched: the name is what TLS checks.
                  !host.contains(":"), LinkPreviewRules.ipv4(host) == nil,
                  let address = await vettedAddress(host),
                  let request = LinkPreviewHTTP.request(url, accept: accept) else { throw Failure.refused }
            let response = try await exchange(request, host: host, address: address, cap: cap, truncate: truncate, dialer: dialer)
            if response.isRedirect {
                guard let next = LinkPreviewHTTP.redirectTarget(response, from: url, hop: hop) else { throw Failure.refused }
                url = next
                continue
            }
            guard (200..<300).contains(response.status) else { throw Failure.refused }
            return (response, url)
        }
        throw Failure.refused
    }

    /// One request on one connection to `address`. The connection's remote endpoint must be
    /// that vetted, public address before anything is sent; otherwise nothing is.
    static func exchange(_ request: Data, host: String, address: [UInt8], cap: Int, truncate: Bool,
                         dialer: PreviewDialer) async throws -> LinkPreviewHTTP.Response {
        guard LinkPreviewRules.publicAddress(address) else { throw Failure.refused }
        let channel = try await dialer.dial(host: host, address: address)
        defer { channel.cancel() }
        guard let remote = channel.remoteAddress, remote == address, LinkPreviewRules.publicAddress(remote) else {
            throw Failure.refused
        }
        try await channel.send(request)
        var parser = LinkPreviewHTTP.Parser(cap: cap, truncateAtCap: truncate)
        while true {
            try Task.checkCancellation()
            guard let chunk = try await channel.receive() else { try parser.finish(); break }
            if try parser.feed(chunk) { break }
        }
        return parser.response
    }

    /// The first of the host's addresses, if EVERY address it resolves to is public.
    static func vettedAddress(_ host: String) async -> [UInt8]? {
        guard LinkPreviewRules.hostAllowed(host) else { return nil }
        let all = await resolve(host)
        guard let first = all.first, all.allSatisfy(LinkPreviewRules.publicAddress) else { return nil }
        return first
    }

    /// Every address the host resolves to is public (and there is at least one).
    static func resolvesPublic(_ url: URL) async -> Bool {
        guard let host = url.host(percentEncoded: true) else { return false }
        return await vettedAddress(host) != nil
    }

    /// getaddrinfo, literals included.
    private static func resolve(_ host: String) async -> [[UInt8]] {
        let name = host.hasPrefix("[") ? String(host.dropFirst().dropLast()) : host
        return await Task.detached(priority: .userInitiated) {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(name, "443", &hints, &res) == 0, let first = res else { return [] }
            defer { freeaddrinfo(first) }
            var out: [[UInt8]] = []
            var p: UnsafeMutablePointer<addrinfo>? = first
            while let ai = p {
                if ai.pointee.ai_family == AF_INET, let sa = ai.pointee.ai_addr {
                    sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                        out.append(withUnsafeBytes(of: sin.pointee.sin_addr) { Array($0) })
                    }
                } else if ai.pointee.ai_family == AF_INET6, let sa = ai.pointee.ai_addr {
                    sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin in
                        out.append(withUnsafeBytes(of: sin.pointee.sin6_addr) { Array($0) })
                    }
                } else {
                    out.append([])   // a family not understood: fails the "every address public" check
                }
                p = ai.pointee.ai_next
            }
            return out
        }.value
    }

    private static func withDeadline<T: Sendable>(_ seconds: TimeInterval, _ work: @escaping @Sendable () async throws -> T?) async throws -> T? {
        try await withThrowingTaskGroup(of: T?.self) { group in
            group.addTask { try await work() }
            group.addTask { try await Task.sleep(for: .seconds(seconds)); throw Failure.timeout }
            defer { group.cancelAll() }
            return try await group.next() ?? nil
        }
    }

    // MARK: picture

    /// The picture as sent: at most 300 px on its long edge, a JPEG (quality about 0.6) made
    /// from pixels only — no metadata from the original survives — and within
    /// `LinkPreview.maxImageBytes`. Nil when it can't be made small enough or isn't a picture.
    static func thumbnail(_ data: Data, maxEdge: Int = 300) -> Data? {
        // What recipients would check, checked here BEFORE anything is decoded: one of the
        // allowed types (by its own header, not the server's Content-Type) and a plausible pixel
        // size (`SafeImage`). The page chooses this picture; only the formats phones make are read.
        guard data.count <= LinkPreviewRules.maxImageBytes, SafeImage.decodable(data) else { return nil }
        for (edge, quality) in [(maxEdge, 0.6), (maxEdge, 0.45), (220, 0.45), (160, 0.4)] {
            // In a generic colour space: no ICC profile of the page's own goes along (M5).
            guard let decoded = SafeImage.decode(data, maxEdge: edge), let image = SafeImage.neutralColor(decoded) else { return nil }
            let out = NSMutableData()
            guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
            CGImageDestinationAddImage(dest, image, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
            guard CGImageDestinationFinalize(dest) else { return nil }
            if out.length <= LinkPreview.maxImageBytes { return out as Data }
        }
        return nil
    }
}
