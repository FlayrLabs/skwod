import XCTest

/// Build 54: the HTTP a link preview speaks over a connection it dialed itself.
final class LinkPreviewHTTPTests: XCTestCase {
    private func parse(_ raw: String, cap: Int = 1024, truncate: Bool = false, splitEvery: Int = 0, close: Bool = true) throws -> LinkPreviewHTTP.Response {
        var p = LinkPreviewHTTP.Parser(cap: cap, truncateAtCap: truncate)
        let data = Data(raw.utf8)
        let step = splitEvery > 0 ? splitEvery : data.count
        var i = 0
        while i < data.count {
            if try p.feed(data.subdata(in: i..<min(data.count, i + step))) { return p.response }
            i += step
        }
        if close { try p.finish() }
        return p.response
    }

    func testRequestIsMinimal() throws {
        let r = String(data: try XCTUnwrap(LinkPreviewHTTP.request(URL(string: "https://example.com/a%20b?x=1")!, accept: "text/html")), encoding: .ascii)!
        XCTAssertEqual(r, "GET /a%20b?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: \(LinkPreviewRules.userAgent)\r\nAccept: text/html\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
        XCTAssertFalse(r.lowercased().contains("cookie"))
        XCTAssertTrue(String(data: LinkPreviewHTTP.request(URL(string: "https://example.com")!, accept: "*/*")!, encoding: .ascii)!.hasPrefix("GET / HTTP/1.1\r\n"))
    }

    func testContentLengthAndChunked() throws {
        let cl = try parse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhelloEXTRA", close: false)
        XCTAssertEqual(cl.status, 200); XCTAssertEqual(cl.body, Data("hello".utf8)); XCTAssertEqual(cl.contentType, "text/html")
        let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        for split in [0, 1, 3, 7] {
            XCTAssertEqual(try parse(raw, splitEvery: split, close: false).body, Data("hello world".utf8), "split \(split)")
        }
        XCTAssertEqual(try parse("HTTP/1.0 200 OK\r\n\r\nuntil close").body, Data("until close".utf8))
    }

    func testOversized() {
        // A picture past the cap is refused (by its length, or as it streams)...
        XCTAssertThrowsError(try parse("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n", cap: 1000)) { XCTAssertEqual($0 as? LinkPreviewHTTP.Failure, .tooLarge) }
        XCTAssertThrowsError(try parse("HTTP/1.1 200 OK\r\n\r\n" + String(repeating: "x", count: 1500), cap: 1000))
        XCTAssertThrowsError(try parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5dc\r\n" + String(repeating: "x", count: 1500) + "\r\n0\r\n\r\n", cap: 1000))
        // ...a page is cut there.
        let cut = try? parse("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n" + String(repeating: "x", count: 2000), cap: 1000, truncate: true, close: false)
        XCTAssertEqual(cut?.body.count, 1000); XCTAssertEqual(cut?.truncated, true)
        // A head that never ends is refused.
        XCTAssertThrowsError(try parse("HTTP/1.1 200 OK\r\nX: " + String(repeating: "a", count: 40 * 1024), close: false))
    }

    func testMalformed() {
        for raw in ["HTTP/2 200\r\n\r\n", "SSH-2.0-x\r\n\r\n", "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nbad header\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX",
                    "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"] {
            XCTAssertThrowsError(try parse(raw), raw)
        }
    }

    func testCompressedIsRefused() {
        for enc in ["gzip", "br", "deflate", "x-anything"] {
            XCTAssertThrowsError(try parse("HTTP/1.1 200 OK\r\nContent-Encoding: \(enc)\r\nContent-Length: 2\r\n\r\nab")) {
                XCTAssertEqual($0 as? LinkPreviewHTTP.Failure, .compressed)
            }
        }
        XCTAssertNoThrow(try parse("HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nab", close: false))
    }

    func testRedirectPolicy() throws {
        let from = URL(string: "https://example.com/a/b")!
        func redirect(_ location: String?, status: Int = 302) throws -> LinkPreviewHTTP.Response {
            try parse("HTTP/1.1 \(status) Found\r\n" + (location.map { "Location: \($0)\r\n" } ?? "") + "\r\n", close: false)
        }
        XCTAssertEqual(LinkPreviewHTTP.redirectTarget(try redirect("/c"), from: from, hop: 0)?.absoluteString, "https://example.com/c")
        XCTAssertEqual(LinkPreviewHTTP.redirectTarget(try redirect("https://other.example/x", status: 308), from: from, hop: 2)?.absoluteString, "https://other.example/x")
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try redirect("https://other.example/x"), from: from, hop: 3))       // a 4th hop
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try redirect("http://example.com/"), from: from, hop: 0))          // never to http
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try redirect("https://10.0.0.1/"), from: from, hop: 0))
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try redirect("https://printer.local/"), from: from, hop: 0))
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try redirect(nil), from: from, hop: 0))
        XCTAssertNil(LinkPreviewHTTP.redirectTarget(try parse("HTTP/1.1 200 OK\r\nLocation: /c\r\nContent-Length: 0\r\n\r\n", close: false), from: from, hop: 0))
    }

    func testAnyProxyMeansNoPreviews() {
        XCTAssertFalse(LinkPreviewHTTP.proxyConfigured(["ExceptionsList": ["*.local"], "FTPPassive": 1]))
        XCTAssertTrue(LinkPreviewHTTP.proxyConfigured(["HTTPSEnable": 1, "HTTPSProxy": "proxy.example"]))
        XCTAssertTrue(LinkPreviewHTTP.proxyConfigured(["ProxyAutoConfigEnable": 1]))
        XCTAssertTrue(LinkPreviewHTTP.proxyConfigured(["ProxyAutoConfigURLString": "http://wpad/wpad.dat"]))
        XCTAssertTrue(LinkPreviewHTTP.proxyConfigured(["__SCOPED__": ["en0": ["SOCKSEnable": 1]]]))
    }

    // MARK: nothing is sent to an address that fails the check

    final class FakeChannel: PreviewChannel {
        let remoteAddress: [UInt8]?
        var sent: [Data] = []
        var replies: [Data]
        var cancelled = false
        init(remote: [UInt8]?, replies: [Data] = []) { remoteAddress = remote; self.replies = replies }
        func send(_ data: Data) async throws { sent.append(data) }
        func receive() async throws -> Data? { replies.isEmpty ? nil : replies.removeFirst() }
        func cancel() { cancelled = true }
    }

    struct FakeDialer: PreviewDialer, @unchecked Sendable {
        let channel: FakeChannel
        func dial(host: String, address: [UInt8]) async throws -> PreviewChannel { channel }
    }

    private let vetted: [UInt8] = [93, 184, 216, 34]
    private let request = Data("GET / HTTP/1.1\r\n\r\n".utf8)

    func testNothingIsSentWhenTheEndpointIsNotTheVettedPublicAddress() async {
        for remote: [UInt8]? in [[10, 0, 0, 1], [127, 0, 0, 1], [93, 184, 216, 35], nil] {
            let ch = FakeChannel(remote: remote, replies: [Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)])
            do {
                _ = try await LinkPreviewFetcher.exchange(request, host: "example.com", address: vetted, cap: 1024, truncate: true, dialer: FakeDialer(channel: ch))
                XCTFail("must refuse \(String(describing: remote))")
            } catch {}
            XCTAssertTrue(ch.sent.isEmpty, "nothing may be written to \(String(describing: remote))")
            XCTAssertTrue(ch.cancelled)
        }
        // A private address is never dialed at all.
        let ch = FakeChannel(remote: [10, 0, 0, 1])
        _ = try? await LinkPreviewFetcher.exchange(request, host: "example.com", address: [10, 0, 0, 1], cap: 1024, truncate: true, dialer: FakeDialer(channel: ch))
        XCTAssertTrue(ch.sent.isEmpty)
    }

    func testTheVettedEndpointGetsTheRequest() async throws {
        let ch = FakeChannel(remote: vetted, replies: [Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n".utf8), Data("0\r\n\r\n".utf8)])
        let r = try await LinkPreviewFetcher.exchange(request, host: "example.com", address: vetted, cap: 1024, truncate: true, dialer: FakeDialer(channel: ch))
        XCTAssertEqual(ch.sent, [request])
        XCTAssertEqual(r.body, Data("ok".utf8))
    }
}
