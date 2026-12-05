import XCTest

/// Rich previews: rich link previews: the author, the post's full text (line breaks kept) and a video mark,
/// carried in new keys an older app ignores, within the trailer every app since 0.54 accepts.
final class LinkPreviewRichTests: XCTestCase {
    private let link = "https://x.com/someone/status/123"
    private var text: String { "look \(link)" }

    private func trailerJSON(_ sent: String) throws -> (json: [String: Any], tags: Int) {
        let scalars = Array(sent.unicodeScalars)
        let sep = try XCTUnwrap(scalars.lastIndex(of: "\u{2063}"))
        let tail = scalars[(sep + 1)...]
        let ascii = String(String.UnicodeScalarView(tail.map { Unicode.Scalar($0.value - 0xE0000)! }))
        XCTAssertTrue(ascii.hasPrefix("P1"))
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ascii.dropFirst(2).utf8)) as? [String: Any])
        return (obj, tail.count)
    }

    /// What a 0.55 app checks before it shows a card at all (`read` there): the whole trailer within
    /// 16 K tags, the picture's base64 within its bound, `u` and `t` strings.
    private func olderAppAccepts(_ sent: String) throws -> Bool {
        let (o, tags) = try trailerJSON(sent)
        guard tags <= 16 * 1024, o["u"] is String, o["t"] is String else { return false }
        if let i = o["i"] as? String { return i.count <= (9 * 1024 + 2) / 3 * 4 }
        return true
    }

    func testNewFieldsRoundTripAndKeepLineBreaks() throws {
        let p = LinkPreview(url: link, title: "Some One (@someone)", summary: "First line Second line", site: "X",
                            author: "Some One (@someone)", heading: "", body: "First line\n\nSecond line\n\n\n\nThird", video: true)
        let sent = LinkPreviewWire.attach(text, p)
        let got = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertEqual(got.author, "Some One (@someone)")
        XCTAssertEqual(got.heading, "")
        XCTAssertEqual(got.body, "First line\n\nSecond line\n\nThird")   // at most one empty line in a row
        XCTAssertEqual(got.video, true)
        // The keys older apps read are as before.
        XCTAssertEqual(got.title, "Some One (@someone)")
        XCTAssertEqual(got.summary, "First line Second line")
        XCTAssertTrue(try olderAppAccepts(sent))
    }

    func testWhatTheCardShowsNamesTheAuthorOnce() {
        // X: the legacy title is the author line; newer apps show it once, as the author.
        var x = LinkPreview(url: link, title: "Some One (@someone)", summary: "Hello", author: "Some One (@someone)", heading: "", body: "Hello\nworld")
        var s = LinkPreviewShown(x)
        XCTAssertEqual(s.host, "x.com")
        XCTAssertEqual(s.author, "Some One (@someone)")
        XCTAssertEqual(s.title, "")
        XCTAssertEqual(s.body, "Hello\nworld")
        // Without `h`, a title equal to the author line is still not shown twice.
        x.heading = nil
        XCTAssertEqual(LinkPreviewShown(x).title, "")
        // YouTube: the legacy text is the channel, which is the author line; no text of its own.
        let yt = LinkPreview(url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ", title: "A video", summary: "A Channel",
                             author: "A Channel", body: "", video: true)
        s = LinkPreviewShown(yt)
        XCTAssertEqual([s.author, s.title, s.body], ["A Channel", "A video", ""])
        XCTAssertTrue(s.video)
        // A card from an older app: exactly as before.
        let old = LinkPreview(url: "https://example.com/a", title: "T", summary: "D")
        s = LinkPreviewShown(old)
        XCTAssertEqual([s.author, s.title, s.body], ["", "T", "D"])
        XCTAssertFalse(s.video)
    }

    func testMoreOnlyForLongText() {
        var p = LinkPreview(url: link, title: "", summary: "short", body: "one\ntwo\nthree")
        XCTAssertFalse(LinkPreviewShown(p).needsMore)
        p.body = (1...12).map { "line \($0)" }.joined(separator: "\n")
        XCTAssertTrue(LinkPreviewShown(p).needsMore)
        p.body = String(repeating: "word ", count: 200)
        XCTAssertTrue(LinkPreviewShown(p).needsMore)
    }

    func testAnOlderPreviewStillReads() throws {
        // As a 0.55 app writes it: no new keys.
        let old = LinkPreview(url: "https://example.com/a", title: "T", summary: "D", site: "S")
        let sent = LinkPreviewWire.attach("see https://example.com/a", old)
        let (o, _) = try trailerJSON(sent)
        XCTAssertEqual(Set(o.keys), ["u", "t", "d", "s"], "nothing new is written when there is nothing new to say")
        let got = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertNil(got.author); XCTAssertNil(got.heading); XCTAssertNil(got.body); XCTAssertNil(got.video)
    }

    func testNewKeysOfTheWrongTypeAreIgnoredNotFatal() throws {
        let json = #"{"u":"https://example.com/a","t":"T","d":"D","a":5,"b":["x"],"h":{},"v":"yes","zz":1}"#
        var raw = "see https://example.com/a "
        raw.unicodeScalars.append("\u{2063}")
        for s in ("P1" + json).unicodeScalars { raw.unicodeScalars.append(Unicode.Scalar(0xE0000 + s.value)!) }
        let got = try XCTUnwrap(LinkPreviewWire.separate(raw).preview)
        XCTAssertEqual(got.title, "T")
        XCTAssertNil(got.author); XCTAssertNil(got.body); XCTAssertNil(got.heading); XCTAssertNil(got.video)
    }

    func testBodyIsCleanedButKeepsLines() throws {
        let p = LinkPreview(url: link, title: "T", body: "a\u{202E}b\r\nc\u{0007}d\u{2028}  e   f  ")
        let got = try XCTUnwrap(LinkPreviewWire.separate(LinkPreviewWire.attach(text, p)).preview)
        XCTAssertEqual(got.body, "ab\nc d\ne f")
    }

    /// A long post in a script that escapes to six characters a unit, with the largest picture:
    /// the text is shortened to fit, the card and its picture are kept, and an older app still
    /// accepts the trailer.
    func testLongNonLatinTextWithAFullPictureFits() throws {
        let body = String(repeating: "日本語のテキスト😀 ", count: 400)   // ~4000 characters
        let image = Data(repeating: 0xAB, count: LinkPreview.maxImageBytes)
        let p = LinkPreview(url: link, title: "Some One (@someone)", summary: String(body.prefix(300)), image: image,
                            author: "Some One (@someone)", heading: "", body: body)
        let sent = LinkPreviewWire.attach(text, p)
        XCTAssertNotEqual(sent, text, "the card is never dropped for its text")
        let got = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertEqual(got.image, image)
        let b = try XCTUnwrap(got.body)
        XCTAssertTrue(b.hasSuffix("\u{2026}"))
        XCTAssertGreaterThan(b.count, 20)
        XCTAssertTrue(body.hasPrefix(String(b.dropLast()).trimmingCharacters(in: .whitespaces)))
        XCTAssertTrue(try olderAppAccepts(sent))
    }

    func testLongLatinTextFitsWithThePictureBudget() throws {
        let body = (1...80).map { "Line \($0) of a long post, with some words in it." }.joined(separator: "\n")
        var p = LinkPreview(url: link, title: "T", summary: "s", author: "A", body: String(body.prefix(LinkPreview.maxBody)))
        let budget = LinkPreviewWire.imageBudget(p)
        XCTAssertGreaterThanOrEqual(budget, LinkPreview.minImageBytes)
        XCTAssertLessThanOrEqual(budget, LinkPreview.maxImageBytes)
        p.image = Data(repeating: 1, count: budget)
        let sent = LinkPreviewWire.attach(text, p)
        let got = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertEqual(got.image?.count, budget)
        XCTAssertTrue(try olderAppAccepts(sent))
        // A short text leaves the whole picture bound.
        XCTAssertEqual(LinkPreviewWire.imageBudget(LinkPreview(url: link, title: "T", summary: "s")), LinkPreview.maxImageBytes)
    }

    /// A long description in one paragraph (no line break, so no separate full text was read) still
    /// arrives whole on newer apps; older apps get their 300.
    func testALongSingleParagraphArrivesWhole() throws {
        let long = String(repeating: "word ", count: 200).trimmingCharacters(in: .whitespaces)   // 999 characters
        var got = LinkPreviewRules.Page(); got.title = "T"; got.summary = long
        let sent = LinkPreviewWire.attach("see https://example.com/a", LinkPreviewFetcher.preview("https://example.com/a", from: got))
        let p = try XCTUnwrap(LinkPreviewWire.separate(sent).preview)
        XCTAssertEqual(p.body, long)
        XCTAssertTrue((290...LinkPreview.maxSummary).contains(p.summary.count), "older apps get their one line of 300")
        XCTAssertTrue(try olderAppAccepts(sent))
        // A short one goes as before, with no `b`.
        got.summary = "short"
        let short = LinkPreviewWire.attach("see https://example.com/a", LinkPreviewFetcher.preview("https://example.com/a", from: got))
        XCTAssertNil(try trailerJSON(short).json["b"])
    }

    // MARK: providers

    func testXPageGivesAuthorAndText() {
        let html = """
        <html><head><meta property="og:title" content="Some One (@someone) on X"/>
        <meta property="og:description" content="Line one&#10;&#10;Line two"/>
        <meta property="og:image" content="https://pbs.twimg.com/amplify_video_thumb/1/img/a.jpg"/></head></html>
        """
        let p = LinkPreviewProviders.parse(.page, body: Data(html.utf8), url: URL(string: link)!, provider: .x)
        XCTAssertEqual(p.title, "Some One (@someone) on X")
        XCTAssertEqual(p.summary, "Line one Line two")
        XCTAssertEqual(p.author, "Some One (@someone)")
        XCTAssertEqual(p.heading, "")
        XCTAssertEqual(p.body, "Line one\n\nLine two")
        XCTAssertTrue(p.video)
    }

    func testFxTwitterVideoAndFullText() {
        let json = #"{"tweet":{"text":"Para one\nPara two","author":{"name":"N","screen_name":"h"},"media":{"videos":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/x.jpg"}]}}}"#
        let p = LinkPreviewProviders.parse(.fxTwitter, body: Data(json.utf8), url: URL(string: "https://api.fxtwitter.com/h/status/1")!, provider: .x)
        XCTAssertEqual(p.author, "N (@h)")
        XCTAssertEqual(p.body, "Para one\nPara two")
        XCTAssertEqual(p.summary, "Para one Para two")
        XCTAssertTrue(p.video)
    }

    func testXOEmbedKeepsLineBreaks() {
        let json = #"{"author_name":"N","html":"<blockquote><p lang=\"en\">One<br>Two<br/>Three</p>&mdash; N</blockquote>"}"#
        let p = LinkPreviewProviders.parse(.xOEmbed, body: Data(json.utf8), url: URL(string: "https://publish.x.com/oembed")!, provider: .x)
        XCTAssertEqual(p.body, "One\nTwo\nThree")
        XCTAssertEqual(p.author, "N")
    }

    func testGenericPageAuthorAndVideo() {
        let html = """
        <head><meta property="og:title" content="A clip"><meta property="og:type" content="video.other">
        <meta name="author" content="Jane Writer"><meta property="og:description" content="One.
        Two."></head>
        """
        let p = LinkPreviewRules.page(html: html, base: URL(string: "https://example.com/v")!)
        XCTAssertEqual(p.author, "Jane Writer")
        XCTAssertTrue(p.video)
        XCTAssertEqual(p.body, "One.\nTwo.")
        // An author that is an address is not a name; the page's handle is used instead.
        let html2 = #"<head><meta property="article:author" content="https://example.com/jane"><meta name="twitter:creator" content="@jane"><meta property="og:title" content="T"></head>"#
        let q = LinkPreviewRules.page(html: html2, base: URL(string: "https://example.com/a")!)
        XCTAssertEqual(q.author, "@jane")
        XCTAssertFalse(q.video)
        XCTAssertNil(q.body)
    }

    func testMergeCarriesTheNewFields() {
        var a = LinkPreviewRules.Page(); a.title = "T"
        var b = LinkPreviewRules.Page(); b.author = "A"; b.heading = ""; b.body = "B"; b.video = true
        let m = LinkPreviewProviders.merge(a, b)
        XCTAssertEqual(m.author, "A"); XCTAssertEqual(m.heading, ""); XCTAssertEqual(m.body, "B"); XCTAssertTrue(m.video)
    }

    func testFetcherCarriesTheNewFieldsIntoThePreview() {
        var got = LinkPreviewRules.Page(); got.title = "T"; got.summary = "S"; got.author = "A"; got.body = "B\nC"; got.video = true
        let p = LinkPreviewFetcher.preview(link, from: got)
        XCTAssertEqual(p.author, "A"); XCTAssertEqual(p.body, "B\nC"); XCTAssertEqual(p.video, true)
        got.author = ""; got.video = false
        let q = LinkPreviewFetcher.preview(link, from: got)
        XCTAssertNil(q.author); XCTAssertNil(q.video)
    }
}
