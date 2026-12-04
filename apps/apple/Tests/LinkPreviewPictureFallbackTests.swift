import XCTest
import ImageIO
import UniformTypeIdentifiers

/// 0.55 hotfix: an X post's preview gets its picture even when the first one fails. The page's
/// `og:image` is the `name=large` rendition (measured: 861 KB for a NASA photo post, 4.9 MB as
/// PNG), past or near the 1 MB picture cap; one failed picture used to end the preview without
/// one. Canned answers only — no network (`LinkPreviewFetcher.run` with a fake `Network`).
final class LinkPreviewPictureFallbackTests: XCTestCase {
    private static let fixtures = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("link-preview-fixtures")

    private func fixture(_ name: String) throws -> Data {
        try Data(contentsOf: Self.fixtures.appendingPathComponent(name))
    }

    private func jpeg(width: Int = 400, height: Int = 300) -> Data {
        let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        ctx.setFillColor(CGColor(red: 0.2, green: 0.5, blue: 0.8, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    /// Records the pictures asked for, in order.
    private final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [String] = []
        func add(_ s: String) { lock.withLock { items.append(s) } }
        var all: [String] { lock.withLock { items } }
    }

    private struct Refused: Error {}

    /// X's page (the shared fixture: og:image `…?format=webp&amp;name=large`), fxtwitter's answer
    /// with the post's photo and the author's picture, and pictures answered by `picture`.
    private func xNetwork(log: Log, picture: @escaping @Sendable (URL) async throws -> Data) throws -> LinkPreviewFetcher.Network {
        let page = try fixture("x-status.html")
        let fx = Data(#"{"tweet":{"text":"Four more years.","author":{"name":"Barack Obama","screen_name":"BarackObama","avatar_url":"https://pbs.twimg.com/profile_images/1/a_200x200.jpg"},"media":{"photos":[{"url":"https://pbs.twimg.com/media/A7EiDWcCYAAZT1D.jpg?name=orig"}]}}}"#.utf8)
        return LinkPreviewFetcher.Network(
            fetch: { step, _ in
                switch step.kind {
                case .page: return (page, step.url)
                case .fxTwitter: return (fx, step.url)
                default: throw Refused()
                }
            },
            redirect: { _ in throw Refused() },
            picture: { url, provider in
                XCTAssertEqual(provider, .x)
                log.add(url.absoluteString)
                return try await picture(url)
            })
    }

    private let link = "https://x.com/BarackObama/status/266031293945503744"

    func testTheSmallRenditionIsAskedFirstAndTheEntityIsDecoded() async throws {
        let log = Log(), good = jpeg()
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 8, network: try xNetwork(log: log) { _ in good })
        XCTAssertNotNil(p?.image)
        XCTAssertEqual(log.all, ["https://pbs.twimg.com/media/A7EiDWcCYAAZT1D?format=webp&name=small"])
        XCTAssertFalse(log.all.contains { $0.contains("&amp;") })
    }

    func testAFailedPictureFallsBackToTheNextOne() async throws {
        let log = Log(), good = jpeg()
        // Every rendition of the post's photo is refused (too large, wrong type, gone): the author's picture is used.
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 8, network: try xNetwork(log: log) { url in
            guard url.path.hasPrefix("/profile_images/") else { throw Refused() }
            return good
        })
        XCTAssertEqual(p?.title, "Barack Obama (@BarackObama) on X")
        XCTAssertNotNil(p?.image, "the author's picture after the photo failed")
        XCTAssertEqual(log.all, [
            "https://pbs.twimg.com/media/A7EiDWcCYAAZT1D?format=webp&name=small",
            "https://pbs.twimg.com/media/A7EiDWcCYAAZT1D?format=webp&name=large",
            "https://pbs.twimg.com/media/A7EiDWcCYAAZT1D.jpg?name=small",
            "https://pbs.twimg.com/profile_images/1/a_200x200.jpg",
        ])
    }

    func testAPictureThatIsNotAnImageIsSkipped() async throws {
        let log = Log(), good = jpeg()
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 8, network: try xNetwork(log: log) { url in
            url.query?.contains("format=webp") == true ? Data("<html>not a picture</html>".utf8) : good
        })
        XCTAssertNotNil(p?.image)
        XCTAssertEqual(log.all.last, "https://pbs.twimg.com/media/A7EiDWcCYAAZT1D.jpg?name=small")
    }

    func testWhenNoPictureWorksTheTextStillGoes() async throws {
        let log = Log()
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 8, network: try xNetwork(log: log) { _ in throw Refused() })
        XCTAssertEqual(p?.summary, "Four more years.")
        XCTAssertNil(p?.image)
        XCTAssertEqual(log.all.count, 4, "every candidate tried once")
    }

    func testASlowPictureCostsOnlyThePicture() async throws {
        let log = Log()
        let start = Date()
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 1, network: try xNetwork(log: log) { _ in
            try await Task.sleep(for: .seconds(30)); return Data()
        })
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
        XCTAssertEqual(p?.title, "Barack Obama (@BarackObama) on X", "the text read before the deadline")
        XCTAssertNil(p?.image)
    }

    func testNoTextNoPreviewEvenOnTheDeadline() async throws {
        let net = LinkPreviewFetcher.Network(fetch: { _, _ in try await Task.sleep(for: .seconds(30)); throw Refused() },
                                             redirect: { _ in throw Refused() }, picture: { _, _ in Data() })
        let p = await LinkPreviewFetcher.run(URL(string: link)!, link: link, timeout: 0.5, network: net)
        XCTAssertNil(p)
    }

    // MARK: a host with two kinds of address

    /// Fails to reach the IPv6 address (no route on this network); the IPv4 one answers.
    private struct OneFamilyDialer: PreviewDialer, @unchecked Sendable {
        let channel: LinkPreviewHTTPTests.FakeChannel
        let dialed: Log
        func dial(host: String, address: [UInt8]) async throws -> PreviewChannel {
            dialed.add(address.map(String.init).joined(separator: "."))
            if address.count == 16 { throw NWPreviewDialer.Failure.failed }
            return channel
        }
    }

    func testAnUnreachableAddressFallsBackToTheHostsNextOne() async throws {
        let v6: [UInt8] = [0x2a, 0x04, 0x4e, 0x42, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x59]
        let v4: [UInt8] = [151, 101, 44, 159]
        let ch = LinkPreviewHTTPTests.FakeChannel(remote: v4, replies: [Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8)])
        let dialed = Log()
        let request = Data("GET / HTTP/1.1\r\n\r\n".utf8)
        let r = try await LinkPreviewFetcher.exchange(request, host: "pbs.twimg.com", addresses: [v6, v4], cap: 1024, truncate: false,
                                                      dialer: OneFamilyDialer(channel: ch, dialed: dialed))
        XCTAssertEqual(r.body, Data("ok".utf8))
        XCTAssertEqual(dialed.all.count, 2)
        XCTAssertEqual(ch.sent, [request])
    }

    /// The first address never answers (dropped packets): the next one is tried after `dialCap`,
    /// not after the whole preview's deadline.
    private struct SilentFirstDialer: PreviewDialer, @unchecked Sendable {
        let channel: LinkPreviewHTTPTests.FakeChannel
        func dial(host: String, address: [UInt8]) async throws -> PreviewChannel {
            if address.count == 16 { try await Task.sleep(for: .seconds(60)) }
            return channel
        }
    }

    func testASilentAddressGivesWayToTheNextOne() async throws {
        let v6: [UInt8] = [0x2a, 0x04, 0x4e, 0x42, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x59]
        let v4: [UInt8] = [151, 101, 44, 159]
        let ch = LinkPreviewHTTPTests.FakeChannel(remote: v4, replies: [Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8)])
        let start = Date()
        let r = try await LinkPreviewFetcher.exchange(Data("GET / HTTP/1.1\r\n\r\n".utf8), host: "pbs.twimg.com", addresses: [v6, v4], cap: 1024,
                                                      truncate: false, dialer: SilentFirstDialer(channel: ch))
        XCTAssertEqual(r.body, Data("ok".utf8))
        XCTAssertLessThan(Date().timeIntervalSince(start), LinkPreviewFetcher.dialCap + 2)
        XCTAssertLessThan(LinkPreviewFetcher.dialCap, LinkPreviewRules.timeout / 2)
    }

    // MARK: the sent half: a picture this size survives the message and is drawn

    func testANearCapThumbnailWithLongTextTravelsAndDraws() throws {
        // The largest picture `thumbnail` gives, and the longest non-ASCII title and summary.
        var big = Data()
        for edge in stride(from: 300, through: 40, by: -4) {
            let ctx = CGContext(data: nil, width: edge, height: edge, bitsPerComponent: 8, bytesPerRow: 0,
                                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
            for y in 0..<edge { for x in 0..<edge where (x * 7 + y * 13) % 5 == 0 {
                ctx.setFillColor(CGColor(red: CGFloat(x % 255) / 255, green: CGFloat(y % 255) / 255, blue: 0.5, alpha: 1))
                ctx.fill(CGRect(x: x, y: y, width: 1, height: 1))
            } }
            let out = NSMutableData()
            let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
            CGImageDestinationAddImage(dest, ctx.makeImage()!, [kCGImageDestinationLossyCompressionQuality: 0.6] as CFDictionary)
            XCTAssertTrue(CGImageDestinationFinalize(dest))
            if out.length <= LinkPreview.maxImageBytes { big = out as Data; break }
        }
        XCTAssertGreaterThan(big.count, LinkPreview.maxImageBytes / 2)
        let link = "https://x.com/NASA/status/2041707173428748594"
        let text = "look \(link)"
        let p = LinkPreview(url: link, title: String(repeating: "宇宙", count: 100), summary: String(repeating: "🌌 星空 ", count: 60),
                            site: "X", image: big)
        let sent = LinkPreviewWire.attach(text, p)
        XCTAssertNotEqual(sent, text, "the preview fits in the message")
        let got = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertEqual(got.image, big)
        // What `LinkPreviewCard.decode` does with it on the recipient's screen.
        XCTAssertNotNil(SafeImage.decode(try XCTUnwrap(got.image), maxEdge: 300))
    }

    func testEveryAddressMustBePublicBeforeAnyIsDialed() async {
        let ch = LinkPreviewHTTPTests.FakeChannel(remote: [151, 101, 44, 159], replies: [Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)])
        let dialed = Log()
        let r = try? await LinkPreviewFetcher.exchange(Data("GET / HTTP/1.1\r\n\r\n".utf8), host: "example.com", addresses: [[151, 101, 44, 159], [10, 0, 0, 1]],
                                                       cap: 1024, truncate: false, dialer: OneFamilyDialer(channel: ch, dialed: dialed))
        XCTAssertNil(r)
        XCTAssertTrue(dialed.all.isEmpty, "a list with a private address is refused whole")
        XCTAssertTrue(ch.sent.isEmpty)
    }

    func testAConnectedAddressThatIsNotTheDialedOneSendsNothing() async {
        // Dialed the IPv4 address after the IPv6 one failed, but the connection reports another: refused.
        let ch = LinkPreviewHTTPTests.FakeChannel(remote: [151, 101, 44, 160], replies: [Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)])
        let v6: [UInt8] = [0x2a, 0x04, 0x4e, 0x42, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x59]
        let r = try? await LinkPreviewFetcher.exchange(Data("GET / HTTP/1.1\r\n\r\n".utf8), host: "example.com", addresses: [v6, [151, 101, 44, 159]],
                                                       cap: 1024, truncate: false, dialer: OneFamilyDialer(channel: ch, dialed: Log()))
        XCTAssertNil(r)
        XCTAssertTrue(ch.sent.isEmpty)
    }

    // MARK: the pure rules

    func testVideoAndGIFCoversAreAskedSmallToo() {
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/A?format=webp&name=large"),
                       "https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/A?format=webp&name=small")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/amplify_video_thumb/1/img/A.jpg"),
                       "https://pbs.twimg.com/amplify_video_thumb/1/img/A.jpg?name=small")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/tweet_video_thumb/A.jpg"),
                       "https://pbs.twimg.com/tweet_video_thumb/A.jpg?name=small")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/profile_images/1/a_400x400.jpg"),
                       "https://pbs.twimg.com/profile_images/1/a_400x400.jpg")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://example.com/media/A.jpg"), "https://example.com/media/A.jpg")
    }

    func testFxTwitterGivesEveryPictureInOrder() {
        let body = Data(#"{"tweet":{"text":"t","author":{"name":"N","screen_name":"h","avatar_url":"https://pbs.twimg.com/profile_images/1/a.jpg"},"media":{"videos":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg"}],"all":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg"}]}}}"#.utf8)
        let p = LinkPreviewProviders.parse(.fxTwitter, body: body, url: URL(string: "https://api.fxtwitter.com/h/status/1")!, provider: .x)
        XCTAssertEqual(p.image, "https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg?name=small")
        XCTAssertEqual(p.fallbacks, ["https://pbs.twimg.com/profile_images/1/a.jpg"], "no repeats; the author last")
    }

    func testMergeKeepsEveryOtherPictureAsAFallback() {
        var a = LinkPreviewRules.Page(); a.title = "t"; a.image = "https://pbs.twimg.com/media/A?name=large"
        var b = LinkPreviewRules.Page(); b.image = "https://pbs.twimg.com/media/A.jpg?name=small"; b.fallbacks = ["https://pbs.twimg.com/profile_images/1/a.jpg", "https://pbs.twimg.com/media/A?name=large"]
        let m = LinkPreviewProviders.merge(a, b)
        XCTAssertEqual(m.image, "https://pbs.twimg.com/media/A?name=large", "the earlier answer's picture stays first")
        XCTAssertEqual(m.fallbacks, ["https://pbs.twimg.com/media/A.jpg?name=small", "https://pbs.twimg.com/profile_images/1/a.jpg"])
        XCTAssertEqual(LinkPreviewProviders.pictureCandidates(m, provider: .x), [
            "https://pbs.twimg.com/media/A?name=small", "https://pbs.twimg.com/media/A?name=large",
            "https://pbs.twimg.com/media/A.jpg?name=small", "https://pbs.twimg.com/profile_images/1/a.jpg",
        ])
        // Any other site: its pictures exactly as given.
        XCTAssertEqual(LinkPreviewProviders.pictureCandidates(m, provider: nil), [m.image!] + m.fallbacks)
    }

    func testFallbackPicturesStayOnTheProvidersImageHosts() {
        let body = Data(#"{"tweet":{"text":"t","author":{"name":"N","avatar_url":"https://tracker.example/a.jpg"},"media":{"photos":[{"url":"https://pbs.twimg.com/media/A.jpg"}]}}}"#.utf8)
        let p = LinkPreviewProviders.parse(.fxTwitter, body: body, url: URL(string: "https://api.fxtwitter.com/h/status/1")!, provider: .x)
        XCTAssertEqual(p.image, "https://pbs.twimg.com/media/A.jpg?name=small")
        XCTAssertEqual(p.fallbacks, [], "a picture off X's image host is never a fallback either")
    }
}
