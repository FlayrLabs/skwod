import XCTest
import ImageIO
import UniformTypeIdentifiers

/// Build 54: sender-made link previews inside the encrypted message.
final class LinkPreviewTests: XCTestCase {
    private let sample = LinkPreview(url: "https://example.com/a?b=1", title: "Ein Titel — “quoted”",
                                     summary: "Line one\nline two", site: "Example", image: Data([0xFF, 0xD8, 1, 2, 3]))

    // MARK: wire

    func testRoundTrip() {
        let text = "look https://example.com/a?b=1"
        let sent = LinkPreviewWire.attach(text, sample)
        XCTAssertNotEqual(sent, text)
        let shown = MentionCodec.visible(sent), p = LinkPreviewWire.separate(sent).preview
        XCTAssertEqual(shown, text)
        XCTAssertEqual(p?.url, sample.url)
        XCTAssertEqual(p?.title, sample.title)
        XCTAssertEqual(p?.summary, "Line one line two")   // newlines flattened
        XCTAssertEqual(p?.site, "Example")
        XCTAssertEqual(p?.image, sample.image)
        XCTAssertEqual(MentionCodec.visible(sent), text)
    }

    func testWithMentionsBothSurvive() {
        let text = "@sam see https://example.com/a?b=1"
        let payload = MentionPayload(mentions: [.init(userId: "u-sam", start: 0, length: 4)])
        let sent = MentionCodec.encode(LinkPreviewWire.attach(text, sample), payload)
        XCTAssertEqual(MentionCodec.visible(sent), text)
        XCTAssertEqual(MessageMentions.payload(sent).mentions.map(\.userId), ["u-sam"])
        XCTAssertEqual(LinkPreviewWire.separate(sent).preview?.title, sample.title)
    }

    /// What a 0.53 app does with it: its decoder (`MentionCodec.decode`, unchanged) takes only
    /// the LAST trailer. Alone, the preview's trailer is stripped and the text shows as written;
    /// before mentions, the mentions still work and what is left after the text is invisible
    /// (format + tag characters, after a space that ends link detection).
    func testOlderAppsShowTheTextNormally() throws {
        let text = "look https://example.com/a?b=1"
        let alone = LinkPreviewWire.attach(text, sample)
        XCTAssertEqual(MentionCodec.decode(alone).visible.trimmingCharacters(in: .whitespaces), text)
        XCTAssertTrue(MentionCodec.decode(alone).payload.isEmpty)

        let payload = MentionPayload(mentions: [.init(userId: "u", start: 0, length: 4)])
        let both = MentionCodec.encode(LinkPreviewWire.attach("@sam " + text, sample), payload)
        let old = MentionCodec.decode(both)
        XCTAssertEqual(old.payload.mentions.count, 1)
        XCTAssertTrue(old.visible.hasPrefix("@sam " + text + " \u{2063}"))
        let rest = old.visible.unicodeScalars.dropFirst(text.unicodeScalars.count + 7)
        XCTAssertTrue(rest.allSatisfy { (0xE0020...0xE007E).contains($0.value) }, "only invisible tag characters after the text")
        // The link an older app's markdown finds ends at the space: not running into the trailer.
        let md = try AttributedString(markdown: old.visible, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace))
        let links = md.runs.compactMap(\.link)
        XCTAssertTrue(links.allSatisfy { $0.absoluteString == "https://example.com/a?b=1" }, "\(links)")
    }

    func testRefusedPreviews() {
        // Not in the text, not https, nothing to show, a picture too large: not carried.
        XCTAssertEqual(LinkPreviewWire.attach("no link", sample), "no link")
        var http = sample; http.url = "http://example.com/a?b=1"
        XCTAssertEqual(LinkPreviewWire.attach("http://example.com/a?b=1", http), "http://example.com/a?b=1")
        var empty = sample; empty.title = " "; empty.summary = ""
        XCTAssertEqual(LinkPreviewWire.attach(sample.url, empty), sample.url)
        var big = sample; big.image = Data(count: LinkPreview.maxImageBytes + 1)
        XCTAssertNil(LinkPreviewWire.separate(LinkPreviewWire.attach(sample.url, big)).preview?.image)
    }

    func testForgedTrailerForAnotherAddressIsNotShown() {
        // A sender can't put a card for one site under a link to another.
        let forged = LinkPreviewWire.attach("https://bank.example", LinkPreview(url: "https://bank.example", title: "Bank"))
            .replacingOccurrences(of: "https://bank.example ", with: "https://other.example ")
        let text = MentionCodec.visible(forged), p = LinkPreviewWire.separate(forged).preview
        XCTAssertEqual(text, "https://other.example")
        XCTAssertNil(p)
    }

    func testFirstLink() {
        XCTAssertEqual(LinkPreviewWire.firstLink(in: "see https://a.example/x."), "https://a.example/x")
        XCTAssertEqual(LinkPreviewWire.firstLink(in: "(https://a.example/wiki/A_(b))"), "https://a.example/wiki/A_(b)")
        XCTAssertNil(LinkPreviewWire.firstLink(in: "http://a.example"))
        XCTAssertNil(LinkPreviewWire.firstLink(in: "nothing here"))
    }

    // MARK: what a card may claim

    func testOriginIsTheRealHostNeverTheSiteName() {
        let p = LinkPreview(url: "https://evil.example/login", title: "Sign in", site: "yourbank.com")
        let shown = LinkPreviewWire.separate(LinkPreviewWire.attach("https://evil.example/login", p)).preview
        XCTAssertEqual(shown.flatMap { LinkPreviewWire.originHost($0.url) }, "evil.example")
    }

    func testCardOnlyForAWholeLinkTokenInTheText() {
        let p = LinkPreview(url: "https://bank.example", title: "Bank")
        XCTAssertNil(LinkPreviewWire.sanitized(p, in: "no link here"))
        XCTAssertNil(LinkPreviewWire.sanitized(p, in: "https://bank.example.evil.test/x"))   // only a substring
        XCTAssertNil(LinkPreviewWire.sanitized(p, in: "[https://bank.example](https://evil.test)"))   // label elsewhere
        XCTAssertNil(LinkPreviewWire.sanitized(p, in: "`https://bank.example`"))   // code, not a link
        XCTAssertNotNil(LinkPreviewWire.sanitized(p, in: "see https://bank.example today"))
    }

    func testTitleLosesBidiAndControlCharacters() {
        let p = LinkPreview(url: "https://a.example/x", title: "invoice\u{202E}fdp.exe\u{2066}\u{200F}\u{0007}", summary: "a\u{200B}b")
        let s = LinkPreviewWire.sanitized(p, in: "https://a.example/x")
        XCTAssertEqual(s?.title, "invoicefdp.exe")
        XCTAssertEqual(s?.summary, "ab")
    }

    func testHomographHostsGetNoCard() {
        // Cyrillic "а" in the host: never shown as a card; its punycode form names itself plainly.
        XCTAssertNil(LinkPreviewWire.sanitized(LinkPreview(url: "https://\u{0430}pple.com/", title: "Apple"), in: "https://\u{0430}pple.com/"))
        XCTAssertNil(LinkPreviewWire.originHost("https://\u{0430}pple.com/"))
        XCTAssertEqual(LinkPreviewWire.originHost("https://xn--pple-43d.com/"), "xn--pple-43d.com")
    }

    func testAPreviewNeverPushesTheMessageOverTheLimit() {
        let text = String(repeating: "a", count: 140 * 1024) + " https://example.com/a?b=1"
        let big = LinkPreview(url: "https://example.com/a?b=1", title: "T", image: Data(repeating: 1, count: LinkPreview.maxImageBytes))
        XCTAssertEqual(LinkPreviewWire.attach(text, big), text)
        XCTAssertNotEqual(LinkPreviewWire.attach("https://example.com/a?b=1", big), "https://example.com/a?b=1")
    }

    // MARK: addresses

    func testOnlyPublicHttpsAddressesAreFetched() {
        for ok in ["https://example.com/x", "https://8.8.8.8/", "https://[2606:4700::1]/", "https://example.com./"] {
            XCTAssertTrue(LinkPreviewRules.fetchable(URL(string: ok)!), ok)
        }
        for bad in ["http://example.com", "https://localhost/", "https://printer.local/", "https://router/",
                    "https://10.0.0.1/", "https://127.0.0.1/", "https://169.254.169.254/latest", "https://192.168.1.1/",
                    "https://172.20.0.1/", "https://100.64.1.1/", "https://192.0.0.8/", "https://198.18.0.1/",
                    "https://224.0.0.1/", "https://240.0.0.1/", "https://255.255.255.255/",
                    "https://user:pw@example.com/", "https://example.com:8443/", "https://nas.home.arpa/", "https://x.internal/"] {
            XCTAssertFalse(LinkPreviewRules.fetchable(URL(string: bad)!), bad)
        }
    }

    /// Forms the OS might read as an address while a naive parser reads something else.
    func testOddIPv4FormsAreRefused() {
        for host in ["0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "127.1", "127.0.1", "2130706433", "017700000001",
                     "08.8.8.8", "8.8.8.08", "1.2.3.4.5", "256.1.1.1", "8.8.8", "1.1.1.0x1"] {
            XCTAssertFalse(LinkPreviewRules.hostAllowed(host), host)
        }
        XCTAssertTrue(LinkPreviewRules.hostAllowed("8.8.8.8"))
        XCTAssertNil(LinkPreviewRules.ipv4("0177.0.0.1"))
        XCTAssertEqual(LinkPreviewRules.ipv4("10.0.0.1"), [10, 0, 0, 1])
    }

    func testIPv6IsGlobalUnicastOnly() {
        for host in ["::1", "[::1]", "::", "fe80::1", "fe80::1%en0", "[fe80::1%25en0]", "fd00::1", "fc00::1", "ff02::1",
                     "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::127.0.0.1", "2001::1", "2001:0:4136:e378::1",
                     "2002:c0a8:0101::1", "2002:0808:0808::1", "64:ff9b::a00:1", "64:ff9b:1::808:808", "2001:db8::1",
                     "1:2", ":::", "2606:4700::zz", "abc:def", "[2606:4700::1", "example.com:443"] {
            XCTAssertFalse(LinkPreviewRules.hostAllowed(host), host)
        }
        XCTAssertTrue(LinkPreviewRules.hostAllowed("2606:4700::1"))
        XCTAssertTrue(LinkPreviewRules.hostAllowed("::ffff:8.8.8.8"))     // mapped: judged as its IPv4
        XCTAssertTrue(LinkPreviewRules.hostAllowed("64:ff9b::808:808"))   // NAT64: judged as its IPv4
        XCTAssertTrue(LinkPreviewRules.hostAllowed("[2a00:1450::1]"))
    }

    func testResolvedAddressesAreChecked() {
        XCTAssertFalse(LinkPreviewRules.publicAddress([10, 1, 2, 3]))
        XCTAssertTrue(LinkPreviewRules.publicAddress([93, 184, 216, 34]))
        XCTAssertFalse(LinkPreviewRules.publicAddress([1, 2, 3]))
        XCTAssertEqual(LinkPreviewRules.addressBytes("93.184.216.34"), [93, 184, 216, 34])
        XCTAssertNil(LinkPreviewRules.addressBytes("fe80::1%en0"))
        XCTAssertEqual(LinkPreviewRules.addressBytes("::1")?.count, 16)
    }

    func testDNSCheckRefusesLoopback() async {
        for url in ["https://localhost/", "https://127.0.0.1/", "https://[::1]/"] {
            let ok = await LinkPreviewFetcher.resolvesPublic(URL(string: url)!)
            XCTAssertFalse(ok, url)
        }
    }

    // MARK: page

    func testOpenGraphIsRead() {
        let html = """
        <html><head><title>Fallback</title>
        <meta property="og:title" content="The &amp; Title">
        <meta content='A description' property='og:description'>
        <meta property="og:site_name" content="Site">
        <meta property="og:image" content="/img/card.jpg">
        </head><body><meta property="og:title" content="ignored"></body></html>
        """
        let p = LinkPreviewRules.page(html: html, base: URL(string: "https://example.com/post/1")!)
        XCTAssertEqual(p.title, "The & Title")
        XCTAssertEqual(p.summary, "A description")
        XCTAssertEqual(p.site, "Site")
        XCTAssertEqual(p.image, "https://example.com/img/card.jpg")
    }

    func testTitleFallbackAndUnsafeImageIgnored() {
        let html = "<head><title>  Plain\n &#8211; page </title><meta name=description content=Words>" +
            "<meta property=og:image content=\"http://example.com/x.jpg\"></head>"
        let p = LinkPreviewRules.page(html: html, base: URL(string: "https://example.com/")!)
        XCTAssertEqual(p.title, "Plain – page")
        XCTAssertEqual(p.summary, "Words")
        XCTAssertNil(p.image, "an http picture is never fetched")
    }

    // MARK: picture

    func testThumbnailIsSmallAndCarriesNoMetadata() throws {
        // A 1200×800 JPEG with GPS and a camera model.
        let ctx = CGContext(data: nil, width: 1200, height: 800, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        for i in 0..<40 { ctx.setFillColor(CGColor(red: CGFloat(i % 5) / 5, green: 0.4, blue: CGFloat(i % 7) / 7, alpha: 1))
            ctx.fill(CGRect(x: i * 30, y: 0, width: 30, height: 800)) }
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, ctx.makeImage()!, [
            kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 40.7128, kCGImagePropertyGPSLatitudeRef: "N"],
            kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFModel: "Phone 99"],
        ] as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))

        let thumb = try XCTUnwrap(LinkPreviewFetcher.thumbnail(out as Data))
        XCTAssertLessThanOrEqual(thumb.count, LinkPreview.maxImageBytes)
        let src = CGImageSourceCreateWithData(thumb as CFData, nil)!
        let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any] ?? [:]
        XCTAssertLessThanOrEqual(max(props[kCGImagePropertyPixelWidth] as? Int ?? 0, props[kCGImagePropertyPixelHeight] as? Int ?? 0), 300)
        XCTAssertNil(props[kCGImagePropertyGPSDictionary])
        XCTAssertNil((props[kCGImagePropertyTIFFDictionary] as? [CFString: Any])?[kCGImagePropertyTIFFModel])
        XCTAssertNil(LinkPreviewFetcher.thumbnail(Data("not a picture".utf8)))
    }
}
