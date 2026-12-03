import XCTest
import ImageIO
import UniformTypeIdentifiers

/// Build 54 final review: link-preview parsing bounds, NAT64, the sender's preview picture.
final class Build54ReviewTests: XCTestCase {
    private let base = URL(string: "https://example.com/")!

    // MARK: M5 — no quadratic parsing

    private func timed(_ html: String) -> (LinkPreviewRules.Page, TimeInterval) {
        let start = Date()
        let p = LinkPreviewRules.page(html: html, base: base)
        return (p, Date().timeIntervalSince(start))
    }

    func testEightThousandUnclosedTitlesFinishFast() {
        let (p, t) = timed("<html><head>" + String(repeating: "<title>x", count: 8000))
        XCTAssertEqual(p.title, "")
        XCTAssertLessThan(t, 0.5, "took \(t)s")
    }

    func testEightThousandUnclosedMetasFinishFast() {
        let (p, t) = timed("<head>" + String(repeating: "<meta property=\"og:title\" content=\"x\"", count: 8000).replacingOccurrences(of: "\"x\"", with: "\"x\" <"))
        XCTAssertEqual(p.title, "")
        XCTAssertLessThan(t, 0.5, "took \(t)s")
        let (_, t2) = timed("<head><meta " + String(repeating: "a", count: 60_000))
        XCTAssertLessThan(t2, 0.5, "one long unterminated attribute name took \(t2)s")
    }

    func testOnlyTheFirst64KBAreParsed() {
        let pad = "<head><!-- " + String(repeating: "x", count: LinkPreviewRules.maxParsedBytes) + " -->"
        XCTAssertEqual(LinkPreviewRules.page(html: pad + "<title>Late</title>", base: base).title, "")
        XCTAssertEqual(LinkPreviewRules.page(html: "<head><title>Early</title>" + pad, base: base).title, "Early")
    }

    func testTagNamesAreWholeAndCaseDoesNotMatter() {
        let html = "<HEAD><TITLEX>no</TITLEX><Title lang=en>Yes &amp; yes</TITLE>" +
            "<metadata name=description content=wrong><META NAME=\"Description\" CONTENT='Right'></head>"
        let p = LinkPreviewRules.page(html: html, base: base)
        XCTAssertEqual(p.title, "Yes & yes")
        XCTAssertEqual(p.summary, "Right")
    }

    // MARK: L1 — NAT64

    func testNAT64IsJudgedByItsEmbeddedIPv4() {
        func v6(_ s: String) -> [UInt8] { LinkPreviewRules.ipv6(s)! }
        XCTAssertTrue(LinkPreviewRules.publicAddress(v6("64:ff9b::8.8.8.8")))
        XCTAssertTrue(LinkPreviewRules.publicAddress(v6("64:ff9b::5db8:d822")))
        for s in ["64:ff9b::10.0.0.1", "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::192.168.1.1",
                  "64:ff9b::100.64.0.1", "64:ff9b:1::8.8.8.8", "64:ff9b:0:0:1::808:808", "64:ff9a::8.8.8.8"] {
            XCTAssertFalse(LinkPreviewRules.publicAddress(v6(s)), s)
        }
    }

    // MARK: L2 — the request names nothing about this device or its person

    func testRequestHasExactlyTheGenericHeaders() throws {
        let r = String(data: try XCTUnwrap(LinkPreviewHTTP.request(URL(string: "https://example.com/")!, accept: "text/html")), encoding: .ascii)!
        let names = r.components(separatedBy: "\r\n").dropFirst().compactMap { $0.split(separator: ":").first.map { $0.lowercased() } }
        XCTAssertEqual(names, ["host", "user-agent", "accept", "accept-encoding", "connection"])
        XCTAssertEqual(LinkPreviewRules.userAgent, "Mozilla/5.0 (compatible; LinkPreview)")
    }

    // MARK: M4 — the page's picture passes the recipients' checks before it is decoded

    private func encoded(_ type: UTType, width: Int = 400, height: Int = 300) -> Data {
        let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        ctx.setFillColor(CGColor(red: 0.2, green: 0.5, blue: 0.8, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, type.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    func testPreviewPictureOnlyFromAllowedTypes() {
        XCTAssertNotNil(LinkPreviewFetcher.thumbnail(encoded(.png)))
        XCTAssertNotNil(LinkPreviewFetcher.thumbnail(encoded(.jpeg)))
        XCTAssertNil(LinkPreviewFetcher.thumbnail(encoded(.tiff)), "TIFF is not a type recipients accept")
        XCTAssertNil(LinkPreviewFetcher.thumbnail(encoded(.bmp)), "BMP is not a type recipients accept")
    }

    func testPreviewPictureWithAnImplausibleSizeIsNotDecoded() {
        // A PNG whose header claims 60 000 × 60 000.
        var png = encoded(.png, width: 4, height: 4)
        let ihdr = 16   // width/height follow the "IHDR" tag
        let big: [UInt8] = [0, 0, 0xEA, 0x60]
        png.replaceSubrange(ihdr..<(ihdr + 4), with: big)
        png.replaceSubrange((ihdr + 4)..<(ihdr + 8), with: big)
        // Fix the IHDR CRC so the header reads as valid.
        let crc = Self.crc32(Array(png[12..<29]))
        png.replaceSubrange(29..<33, with: [UInt8(crc >> 24), UInt8(crc >> 16 & 0xFF), UInt8(crc >> 8 & 0xFF), UInt8(crc & 0xFF)])
        XCTAssertFalse(SafeImage.decodable(png))
        XCTAssertNil(LinkPreviewFetcher.thumbnail(png))
    }

    private static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for b in bytes {
            c ^= UInt32(b)
            for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        }
        return c ^ 0xFFFF_FFFF
    }
}

/// M2: only recently sent messages have their pictures fetched at sync time.
final class AttachmentPrefetchRuleTests: XCTestCase {
    func testOnlyRecentMessages() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertTrue(AttachmentPrefetchRule.recent(createdAt: 1_800_000_000 - 60, now: now))
        XCTAssertTrue(AttachmentPrefetchRule.recent(createdAt: (1_800_000_000 - 60) * 1000, now: now), "milliseconds")
        XCTAssertFalse(AttachmentPrefetchRule.recent(createdAt: 1_800_000_000 - 2 * 86_400, now: now))
        XCTAssertFalse(AttachmentPrefetchRule.recent(createdAt: (1_800_000_000 - 2 * 86_400) * 1000, now: now))
        XCTAssertFalse(AttachmentPrefetchRule.recent(createdAt: 0, now: now))
    }
}

extension AttachmentPrefetchRuleTests {
    func testOnlySomeoneElsesRealChatFromSomeoneNotBlocked() {
        let blocked: (String?) -> Bool = { $0 == "mallory" }
        func ok(_ author: String?, system: Bool = false, undecryptable: Bool = false, deleted: Bool = false) -> Bool {
            AttachmentPrefetchRule.eligible(authorId: author, me: "me", isSystem: system, isUndecryptable: undecryptable,
                                            isDeleted: deleted, blocked: blocked)
        }
        XCTAssertTrue(ok("alice"))
        XCTAssertFalse(ok("mallory"), "blocked")
        XCTAssertFalse(ok("me")); XCTAssertFalse(ok("__me__")); XCTAssertFalse(ok(nil)); XCTAssertFalse(ok(""))
        XCTAssertFalse(ok("alice", system: true))
        XCTAssertFalse(ok("alice", undecryptable: true))
        XCTAssertFalse(ok("alice", deleted: true))
    }

    func testAWipeInvalidatesDownloadsStartedBeforeIt() {
        let g = CacheGeneration()
        let started = g.current
        XCTAssertTrue(g.isCurrent(started))
        g.bump()   // sign-out / erase / reset
        XCTAssertFalse(g.isCurrent(started))
        XCTAssertTrue(g.isCurrent(g.current))
    }
}
