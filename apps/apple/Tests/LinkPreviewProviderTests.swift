import XCTest

/// 0.55: previews of the big sites (X, YouTube, Reddit, TikTok, Instagram) and the sturdier page
/// parser. Saved answers only — no network. The fixtures and what is expected of them are shared
/// with Android (`apps/link-preview-fixtures`, `LinkPreviewProvidersTest.kt`).
final class LinkPreviewProviderTests: XCTestCase {
    private static let fixtures = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("link-preview-fixtures")

    private func fixture(_ name: String) throws -> Data {
        try Data(contentsOf: Self.fixtures.appendingPathComponent(name))
    }

    private func json(_ name: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: fixture(name)) as? [String: Any])
    }

    // MARK: shared fixtures

    func testEverySavedAnswerReadsAsExpected() throws {
        let cases = try XCTUnwrap(json("expected.json")["parse"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 13)
        for c in cases {
            let file = c["file"] as! String
            let kind = try XCTUnwrap(LinkPreviewProviders.Kind(rawValue: c["kind"] as! String), file)
            let provider = (c["provider"] as? String).flatMap(LinkPreviewProviders.Provider.init(rawValue:))
            let p = LinkPreviewProviders.parse(kind, body: try fixture(file), url: URL(string: c["base"] as! String)!, provider: provider)
            if let t = c["title"] as? String { XCTAssertEqual(p.title, t, file) }
            if let t = c["titlePrefix"] as? String { XCTAssertTrue(p.title.hasPrefix(t), "\(file): \(p.title)") }
            if let s = c["summary"] as? String { XCTAssertEqual(p.summary, s, file) }
            XCTAssertEqual(p.site, c["site"] as? String, file)
            // Rich previews: the rich preview's fields (null: none set).
            if let a = c["author"] as? String { XCTAssertEqual(p.author, a, file) }
            if c.keys.contains("heading") { XCTAssertEqual(p.heading, c["heading"] as? String, file) }
            if c.keys.contains("body") { XCTAssertEqual(p.body, c["body"] as? String, file) }
            if let b = c["bodyPrefix"] as? String { XCTAssertTrue(p.body?.hasPrefix(b) == true, "\(file): \(p.body ?? "nil")") }
            if let v = c["video"] as? Bool { XCTAssertEqual(p.video, v, file) }
            if let prefix = c["imagePrefix"] as? String {
                XCTAssertTrue(p.image?.hasPrefix(prefix) == true, "\(file): \(p.image ?? "nil")")
            } else {
                XCTAssertEqual(p.image, c["image"] as? String, file)
            }
        }
    }

    func testEveryLinkGoesToTheExpectedSteps() throws {
        let cases = try XCTUnwrap(json("matches.json")["match"] as? [[String: Any]])
        for c in cases {
            let link = c["link"] as! String
            let m = LinkPreviewProviders.match(URL(string: link)!)
            XCTAssertEqual(m?.provider.rawValue, c["provider"] as? String, link)
            let want = (c["steps"] as? [[String]])?.map { "\($0[0]) \($0[1])" }
            XCTAssertEqual(m?.steps.map { "\($0.kind.rawValue) \($0.url.absoluteString)" }, want, link)
        }
        let resolved = try XCTUnwrap(json("matches.json")["resolved"] as? [[String: Any]])
        for c in resolved {
            let provider = LinkPreviewProviders.Provider(rawValue: c["provider"] as! String)!
            let ok = LinkPreviewProviders.resolved(URL(string: c["location"] as! String)!, provider: provider) != nil
            XCTAssertEqual(ok, c["ok"] as? Bool, c["location"] as! String)
        }
    }

    // MARK: allowlist

    func testTheEndpointAllowlistIsExactlyThis() {
        XCTAssertEqual(LinkPreviewProviders.endpointHosts, [
            "x.com", "api.fxtwitter.com", "publish.x.com", "www.youtube.com", "www.reddit.com", "embed.reddit.com",
            "www.tiktok.com", "vm.tiktok.com", "vt.tiktok.com", "www.instagram.com",
        ])
    }

    func testEveryStepAnyLinkMakesIsOnTheAllowlist() throws {
        let cases = try XCTUnwrap(json("matches.json")["match"] as? [[String: Any]])
        for c in cases {
            for step in LinkPreviewProviders.match(URL(string: c["link"] as! String)!)?.steps ?? [] {
                XCTAssertTrue(LinkPreviewProviders.stepAllowed(step), step.url.absoluteString)
                XCTAssertEqual(step.url.scheme, "https")
                XCTAssertNil(step.url.port)
            }
        }
        // Anything else is refused, whatever kind of step it claims to be.
        for url in ["https://api.fxtwitter.com.evil.example/a/status/1", "https://evil.example/oembed", "http://www.youtube.com/oembed",
                    "https://www.youtube.com:444/oembed", "https://nitter.example/i/status/1", "https://10.0.0.1/oembed"] {
            XCTAssertFalse(LinkPreviewProviders.stepAllowed(.init(kind: .fxTwitter, url: URL(string: url)!)), url)
        }
    }

    func testAProvidersRedirectsStayOnTheAllowlist() {
        let hosts = LinkPreviewProviders.endpointHosts
        XCTAssertTrue(LinkPreviewProviders.hostListed(URL(string: "https://publish.x.com/oembed")!, in: hosts))
        XCTAssertTrue(LinkPreviewProviders.hostListed(URL(string: "https://WWW.YouTube.com/oembed")!, in: hosts))
        XCTAssertFalse(LinkPreviewProviders.hostListed(URL(string: "https://evil.example/x")!, in: hosts))
        XCTAssertFalse(LinkPreviewProviders.hostListed(URL(string: "https://old.reddit.com/login/")!, in: hosts))
        XCTAssertTrue(LinkPreviewProviders.hostListed(URL(string: "https://anything.example/")!, in: nil), "a plain link: the usual checks only")
    }

    func testAProvidersPagePictureOnlyFromItsImageHosts() {
        let html = Data(#"<head><meta property="og:title" content="t"><meta property="og:image" content="https://tracker.example/p.jpg"></head>"#.utf8)
        XCTAssertNil(LinkPreviewProviders.parse(.page, body: html, url: URL(string: "https://www.instagram.com/p/abcde/")!, provider: .instagram).image)
        XCTAssertEqual(LinkPreviewProviders.parse(.page, body: html, url: URL(string: "https://example.com/")!, provider: nil).image, "https://tracker.example/p.jpg")
    }

    func testProviderPicturesOnlyFromTheirOwnImageHosts() throws {
        XCTAssertTrue(LinkPreviewProviders.imageHostAllowed("pbs.twimg.com", for: .x))
        XCTAssertFalse(LinkPreviewProviders.imageHostAllowed("pbs.twimg.com.evil.example", for: .x))
        XCTAssertFalse(LinkPreviewProviders.imageHostAllowed("i.ytimg.com", for: .x))
        XCTAssertTrue(LinkPreviewProviders.imageHostAllowed("i.ytimg.com", for: .youtube))
        XCTAssertTrue(LinkPreviewProviders.imageHostAllowed("preview.redd.it", for: .reddit))
        XCTAssertFalse(LinkPreviewProviders.imageHostAllowed("styles.redditmedia.com", for: .reddit))
        XCTAssertTrue(LinkPreviewProviders.imageHostAllowed("p16-sign.tiktokcdn.com", for: .tiktok))
        XCTAssertFalse(LinkPreviewProviders.imageHostAllowed("tiktokcdn.com.evil.example", for: .tiktok))

        // An answer pointing elsewhere gives no picture (the text still counts).
        let yt = Data(#"{"title":"T","author_name":"A","thumbnail_url":"https://evil.example/t.jpg"}"#.utf8)
        let p = LinkPreviewProviders.parse(.youtubeOEmbed, body: yt, url: URL(string: "https://www.youtube.com/oembed")!, provider: .youtube)
        XCTAssertEqual(p.title, "T"); XCTAssertNil(p.image)
        let local = Data(#"{"title":"T","thumbnail_url":"https://i.ytimg.com:8443/t.jpg"}"#.utf8)
        XCTAssertNil(LinkPreviewProviders.parse(.youtubeOEmbed, body: local, url: URL(string: "https://www.youtube.com/oembed")!, provider: .youtube).image)
    }

    // MARK: answers

    func testXOriginalPicturesAreAskedSmall() {
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/media/A.jpg?name=orig"), "https://pbs.twimg.com/media/A.jpg?name=small")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/media/A?format=jpg&name=4096x4096"), "https://pbs.twimg.com/media/A?format=jpg&name=small")
        XCTAssertEqual(LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/profile_images/1/a_400x400.jpg"), "https://pbs.twimg.com/profile_images/1/a_400x400.jpg")
    }

    func testAPostWithoutMediaShowsItsAuthor() {
        let body = Data(#"{"tweet":{"text":"hi","author":{"name":"N","screen_name":"h","avatar_url":"https://pbs.twimg.com/profile_images/1/a.jpg"}}}"#.utf8)
        let p = LinkPreviewProviders.parse(.fxTwitter, body: body, url: URL(string: "https://api.fxtwitter.com/h/status/1")!, provider: .x)
        XCTAssertEqual(p.title, "N (@h)")
        XCTAssertEqual(p.image, "https://pbs.twimg.com/profile_images/1/a.jpg")
    }

    func testJunkAnswersGiveNothing() {
        for kind in [LinkPreviewProviders.Kind.fxTwitter, .xOEmbed, .youtubeOEmbed, .redditOEmbed, .redditEmbed, .tiktokPage] {
            for body in ["", "not json", "[]", "{\"tweet\":5}", "<html>", String(repeating: "\"shareMeta\":{", count: 2000)] {
                let p = LinkPreviewProviders.parse(kind, body: Data(body.utf8), url: URL(string: "https://www.youtube.com/oembed")!, provider: .youtube)
                XCTAssertEqual(p, LinkPreviewRules.Page(), "\(kind) \(body.prefix(20))")
            }
        }
    }

    func testJSONStringsAreReadBounded() {
        let b = Array(#"x "cover":"https://a.tiktokcdn.com/p.jpg" "desc":"unterminated"#.utf8)
        XCTAssertEqual(LinkPreviewProviders.jsonString(after: "\"cover\":", in: b, from: 0, within: b.count), "https://a.tiktokcdn.com/p.jpg")
        XCTAssertNil(LinkPreviewProviders.jsonString(after: "\"desc\":", in: b, from: 0, within: b.count))
        let long = Array(("\"desc\":\"" + String(repeating: "a", count: 9000) + "\"").utf8)
        XCTAssertNil(LinkPreviewProviders.jsonString(after: "\"desc\":", in: long, from: 0, within: long.count), "past 8 KB: not read")
    }

    func testMergeKeepsTheFirstAnswerAndStopsWhenComplete() {
        var a = LinkPreviewRules.Page(); a.title = "page title"
        var b = LinkPreviewRules.Page(); b.title = "api title"; b.summary = "text"; b.image = "https://pbs.twimg.com/media/a.jpg"
        XCTAssertFalse(LinkPreviewProviders.complete(a))
        let m = LinkPreviewProviders.merge(a, b)
        XCTAssertEqual(m.title, "page title"); XCTAssertEqual(m.summary, "text")
        XCTAssertTrue(LinkPreviewProviders.complete(m))
    }

    // MARK: the page parser

    func testABigSitesLoginWallTitleIsNotACard() throws {
        let wall = Data("<html><head><title>Reddit</title><meta name=\"description\" content=\"Log in\"></head><body>".utf8)
        let p = LinkPreviewProviders.parse(.page, body: wall, url: URL(string: "https://www.reddit.com/r/a/")!, provider: nil)
        XCTAssertEqual(p, LinkPreviewRules.Page())
        // Any other site keeps its <title> and description.
        let q = LinkPreviewProviders.parse(.page, body: wall, url: URL(string: "https://example.com/")!, provider: nil)
        XCTAssertEqual(q.title, "Reddit"); XCTAssertEqual(q.summary, "Log in")
    }

    func testTagEndSkipsQuotedValuesAndStopsOnAnUnclosedOne() {
        let b = Array(#" content="a > b" x='>' y=z>rest"#.utf8)
        XCTAssertEqual(HTMLScan.tagEnd(b, from: 0, to: b.count), b.firstIndex(of: 0x7A).map { $0 + 1 })   // the ">" after "z"
        let open = Array(#" content="never closed >"#.utf8)
        XCTAssertNil(HTMLScan.tagEnd(open, from: 0, to: open.count))
        // A quote that does not start a value is just a character.
        let stray = Array(#" content=it's>"#.utf8)
        XCTAssertEqual(HTMLScan.tagEnd(stray, from: 0, to: stray.count), stray.count - 1)
    }

    func testAMetaNamingBothPropertyAndNameIsReadUnderBoth() {
        let html = #"<head><meta name="description" property="og:description" content="both"><meta property="og:title" content="t"></head>"#
        let p = LinkPreviewRules.page(html: html, base: URL(string: "https://example.com/")!)
        XCTAssertEqual(p.summary, "both")
    }

    func testThousandsOfUnclosedQuotesStayLinear() {
        let html = "<head>" + String(repeating: "<meta content=\"", count: 20_000)
        let start = Date()
        _ = LinkPreviewRules.page(html: html, base: URL(string: "https://example.com/")!)
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.0)
    }

    /// Audit L36: a provider's picture, and every redirect it gives, stays on that provider's
    /// image hosts; a plain link's picture goes wherever the usual checks allow.
    func testAProvidersPictureNeverRedirectsOffItsImageHosts() {
        let u = { (s: String) in URL(string: s)! }
        XCTAssertTrue(LinkPreviewProviders.pictureHopAllowed(u("https://pbs.twimg.com/media/a.jpg"), provider: .x))
        XCTAssertFalse(LinkPreviewProviders.pictureHopAllowed(u("https://tracker.example/a.jpg"), provider: .x), "a redirect off the image host")
        XCTAssertFalse(LinkPreviewProviders.pictureHopAllowed(u("https://i.ytimg.com/vi/a.jpg"), provider: .x), "another provider's host")
        XCTAssertTrue(LinkPreviewProviders.pictureHopAllowed(u("https://p16.tiktokcdn.com/a.jpg"), provider: .tiktok))
        XCTAssertFalse(LinkPreviewProviders.pictureHopAllowed(u("https://tiktokcdn.com.evil.example/a.jpg"), provider: .tiktok))
        XCTAssertTrue(LinkPreviewProviders.pictureHopAllowed(u("https://cdn.example.org/a.jpg"), provider: nil))
    }
}
