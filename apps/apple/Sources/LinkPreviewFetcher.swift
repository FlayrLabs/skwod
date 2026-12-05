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
///   is redrawn here as a small JPEG with no metadata (`thumbnail`). A picture that fails is
///   followed by the post's next one (`run`); past the deadline the text alone is sent.
enum LinkPreviewFetcher {
    enum Failure: Error { case refused, tooLarge, notHTML, timeout }

    /// The preview for `link`, or nil (setting off, proxy, refused, nothing usable, too slow).
    /// A link to one of the big sites in `LinkPreviewProviders` is previewed through that site's
    /// own steps (its page, its oEmbed, its embed page; for X a third party only when X's page
    /// gives nothing); any other link through its page. Every request goes through `get`.
    static func preview(for link: String) async -> LinkPreview? {
        guard LinkPreviewSetting.isOn(), !systemProxyConfigured(), let url = URL(string: link), LinkPreviewRules.fetchable(url) else { return nil }
        let dialer = NWPreviewDialer()
        return await run(url, link: link, timeout: LinkPreviewRules.timeout, network: Network(
            fetch: { step, onlyHosts in try await fetch(step, dialer: dialer, onlyHosts: onlyHosts) },
            redirect: { try await redirect($0, dialer: dialer) },
            picture: { url, provider in
                let picture = try await get(url, cap: LinkPreviewRules.maxImageBytes, truncate: false, accept: "image/*", dialer: dialer, pictureOf: provider)
                let type = picture.response.contentType
                guard type.isEmpty || type.hasPrefix("image/") else { throw Failure.notHTML }
                return picture.response.body
            }))
    }

    /// The requests a preview makes, apart from how they are made (`preview` passes the pinned
    /// fetches above; the logic tests pass canned answers).
    struct Network: Sendable {
        var fetch: @Sendable (LinkPreviewProviders.Step, Set<String>?) async throws -> (body: Data, url: URL)
        var redirect: @Sendable (URL) async throws -> URL
        var picture: @Sendable (URL, LinkPreviewProviders.Provider?) async throws -> Data
    }

    /// What a preview has so far: kept outside the deadline so a slow picture costs only the
    /// picture, never the text already read.
    private final class Progress: @unchecked Sendable {
        private let lock = NSLock()
        private var value: LinkPreview?
        func set(_ p: LinkPreview?) { lock.withLock { value = p } }
        func get() -> LinkPreview? { lock.withLock { value } }
    }

    /// The steps of one preview. Text first: the steps run until text and a picture address are
    /// known. Then the picture: every candidate is tried in order (`pictureCandidates`: a post's
    /// small rendition, then as given, then its other media and its author), and when all of them
    /// fail, the next step not yet asked is asked for more. A picture that can't be fetched, is too
    /// large or can't be made into a thumbnail never ends the preview. On the deadline, the text
    /// read so far is the preview (without a picture); nothing at all if no text was read.
    static func run(_ url: URL, link: String, timeout: TimeInterval, network: Network) async -> LinkPreview? {
        let progress = Progress()
        do {
            return try await withDeadline(timeout) {
                var match = LinkPreviewProviders.match(url)
                var steps = match?.steps ?? [.init(kind: .page, url: url)]
                var got = LinkPreviewRules.Page()
                var i = 0
                /// Asks the next step; false when the preview must stop (a short link that leads nowhere).
                func next() async -> Bool {
                    let step = steps[i]; i += 1
                    // A provider's steps go only to the allowlisted hosts (a plain link: its own page).
                    if let m = match {
                        guard LinkPreviewProviders.stepAllowed(step) else { return true }
                        if step.kind == .resolve {
                            guard let location = try? await network.redirect(step.url),
                                  let resolved = LinkPreviewProviders.resolved(location, provider: m.provider) else { return false }
                            match = resolved; steps = resolved.steps; i = 0
                            return true
                        }
                    }
                    guard let answer = try? await network.fetch(step, match == nil ? nil : LinkPreviewProviders.endpointHosts) else { return true }
                    got = LinkPreviewProviders.merge(got, LinkPreviewProviders.parse(step.kind, body: answer.body, url: answer.url, provider: match?.provider))
                    if !got.title.isEmpty || !got.summary.isEmpty {
                        progress.set(LinkPreviewFetcher.preview(link, from: got))
                    }
                    return true
                }
                while i < steps.count, !LinkPreviewProviders.complete(got) {
                    guard await next() else { return nil }
                }
                var p = LinkPreviewFetcher.preview(link, from: got)
                guard !p.title.isEmpty || !p.summary.isEmpty else { return nil }
                var tried: Set<String> = []
                pictures: while true {
                    for candidate in LinkPreviewProviders.pictureCandidates(got, provider: match?.provider) where !tried.contains(candidate) {
                        tried.insert(candidate)
                        guard let pictureURL = URL(string: candidate),
                              let bytes = try? await network.picture(pictureURL, match?.provider),
                              let small = thumbnail(bytes, maxBytes: LinkPreviewWire.imageBudget(p)) else { continue }
                        p.image = small
                        break pictures
                    }
                    // Every picture known so far failed: the next step may know another.
                    guard i < steps.count, await next() else { break }
                }
                return p
            }
        } catch {
            return progress.get()
        }
    }

    /// The preview's text from what the steps read: the fields every app reads, and since rich previews
    /// the author, the title to show, the full text and whether it is a video.
    static func preview(_ link: String, from got: LinkPreviewRules.Page) -> LinkPreview {
        LinkPreview(url: link, title: got.title, summary: got.summary, site: got.site,
                    // The full text: what the steps read with its line breaks, else the description in
                    // full (`summary` goes as one line of 300, `body` up to `LinkPreview.maxBody`).
                    author: got.author.isEmpty ? nil : got.author, heading: got.heading, body: got.body ?? got.summary,
                    video: got.video ? true : nil)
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
              let addresses = await vettedAddresses(host),
              let request = LinkPreviewHTTP.request(url, accept: "text/html,application/xhtml+xml") else { throw Failure.refused }
        let response = try await exchange(request, host: host, addresses: addresses, cap: 64 * 1024, truncate: true, dialer: dialer)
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
                  let addresses = await vettedAddresses(host),
                  let request = LinkPreviewHTTP.request(url, accept: accept) else { throw Failure.refused }
            let response = try await exchange(request, host: host, addresses: addresses, cap: cap, truncate: truncate, dialer: dialer)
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
        try await exchange(request, host: host, addresses: [address], cap: cap, truncate: truncate, dialer: dialer)
    }

    /// The same, dialing the host's vetted addresses in turn until one connects (at most
    /// `maxAddresses`). A host with both kinds of address (X's picture host answers with an IPv6
    /// address too) can't then be lost to the one kind this network can't reach. Every address
    /// must be public; once one is connected, its answer is the answer (no retry elsewhere).
    static func exchange(_ request: Data, host: String, addresses: [[UInt8]], cap: Int, truncate: Bool,
                         dialer: PreviewDialer) async throws -> LinkPreviewHTTP.Response {
        guard !addresses.isEmpty, addresses.allSatisfy(LinkPreviewRules.publicAddress) else { throw Failure.refused }
        var lastError: Error = Failure.refused
        let tried = Array(addresses.prefix(maxAddresses))
        for (n, address) in tried.enumerated() {
            let channel: PreviewChannel
            // An address that never answers must not use up the whole preview while another waits.
            let limit: TimeInterval? = n < tried.count - 1 ? dialCap : nil
            do { channel = try await dial(dialer, host: host, address: address, within: limit) } catch {
                try Task.checkCancellation()
                lastError = error
                continue
            }
            return try await exchange(request, on: channel, address: address, cap: cap, truncate: truncate)
        }
        throw lastError
    }

    /// At most this many of a host's addresses are dialed.
    static let maxAddresses = 4
    /// How long one address may take to connect while another of the host's is still to try.
    static let dialCap: TimeInterval = 2.5

    private struct Dialed: @unchecked Sendable { let channel: PreviewChannel }

    /// `dialer.dial`, given up after `within` seconds (nil: no limit of its own). A connection
    /// that is made after it was given up is closed at once.
    private static func dial(_ dialer: PreviewDialer, host: String, address: [UInt8], within: TimeInterval?) async throws -> PreviewChannel {
        guard let within else { return try await dialer.dial(host: host, address: address) }
        return try await withThrowingTaskGroup(of: Dialed?.self) { group in
            group.addTask { Dialed(channel: try await dialer.dial(host: host, address: address)) }
            group.addTask { try await Task.sleep(for: .seconds(within)); return nil }
            defer { group.cancelAll() }
            let first = try await group.next() ?? nil
            group.cancelAll()
            // Whatever finishes after the first answer: a late connection is not kept.
            while let late = try? await group.next() { if let late, late.channel !== first?.channel { late.channel.cancel() } }
            guard let first else { throw Failure.timeout }
            return first.channel
        }
    }

    private static func exchange(_ request: Data, on channel: PreviewChannel, address: [UInt8], cap: Int,
                                 truncate: Bool) async throws -> LinkPreviewHTTP.Response {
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
        await vettedAddresses(host)?.first
    }

    /// All of the host's addresses, if EVERY one is public (and there is at least one).
    static func vettedAddresses(_ host: String) async -> [[UInt8]]? {
        guard LinkPreviewRules.hostAllowed(host) else { return nil }
        let all = await resolve(host)
        guard !all.isEmpty, all.allSatisfy(LinkPreviewRules.publicAddress) else { return nil }
        return all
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
    /// `maxBytes` (`LinkPreview.maxImageBytes`, less when a long text needs the room:
    /// `LinkPreviewWire.imageBudget`). Nil when it can't be made small enough or isn't a picture.
    static func thumbnail(_ data: Data, maxEdge: Int = 300, maxBytes: Int = LinkPreview.maxImageBytes) -> Data? {
        // What recipients would check, checked here BEFORE anything is decoded: one of the
        // allowed types (by its own header, not the server's Content-Type) and a plausible pixel
        // size (`SafeImage`). The page chooses this picture; only the formats phones make are read.
        guard data.count <= LinkPreviewRules.maxImageBytes, SafeImage.decodable(data) else { return nil }
        for (edge, quality) in [(maxEdge, 0.6), (maxEdge, 0.45), (220, 0.45), (160, 0.4), (160, 0.3), (120, 0.3)] {
            // In a generic colour space: no ICC profile of the page's own goes along (M5).
            guard let decoded = SafeImage.decode(data, maxEdge: edge), let image = SafeImage.neutralColor(decoded) else { return nil }
            let out = NSMutableData()
            guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
            CGImageDestinationAddImage(dest, image, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
            guard CGImageDestinationFinalize(dest) else { return nil }
            if out.length <= min(maxBytes, LinkPreview.maxImageBytes) { return out as Data }
        }
        return nil
    }
}
