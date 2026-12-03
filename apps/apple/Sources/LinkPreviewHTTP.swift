import Foundation

/// The HTTP a link preview speaks (build 54): one GET over a connection this app dialed itself
/// to an address it vetted (`LinkPreviewFetcher`). Pure (Foundation only) so the logic tests
/// cover every rule here: the request, the response parser, the redirect policy and the proxy
/// check.
enum LinkPreviewHTTP {
    enum Failure: Error, Equatable { case malformed, tooLarge, compressed, refused }

    /// `GET` for `url`: Host, a generic user agent, Accept, identity encoding only,
    /// `Connection: close`. Nothing else — no cookies, no credentials. Nil for anything that
    /// can't be written safely (no host, CR/LF or spaces where they don't belong).
    static func request(_ url: URL, accept: String) -> Data? {
        guard let host = url.host(percentEncoded: true), !host.isEmpty else { return nil }
        var target = url.path(percentEncoded: true)
        if target.isEmpty { target = "/" }
        if let q = url.query(percentEncoded: true) { target += "?" + q }
        for part in [host, target, accept, LinkPreviewRules.userAgent] {
            guard !part.contains(where: { $0 == "\r" || $0 == "\n" }) else { return nil }
        }
        guard !target.contains(" "), !host.contains(" "), target.hasPrefix("/") else { return nil }
        let head = "GET \(target) HTTP/1.1\r\n" +
            "Host: \(host)\r\n" +
            "User-Agent: \(LinkPreviewRules.userAgent)\r\n" +
            "Accept: \(accept)\r\n" +
            "Accept-Encoding: identity\r\n" +
            "Connection: close\r\n\r\n"
        return head.data(using: .ascii)
    }

    struct Response: Equatable {
        var status = 0
        /// Lowercased names; one value each (a repeated header that disagrees is malformed).
        var headers: [String: String] = [:]
        var body = Data()
        /// The body was cut at the cap (allowed only where `truncateAtCap` was asked for).
        var truncated = false

        var isRedirect: Bool { [301, 302, 303, 307, 308].contains(status) }
        var contentType: String { (headers["content-type"] ?? "").lowercased() }
    }

    /// Reads one response as its bytes arrive. Bounded everywhere: the head (32 KB), the body
    /// (`cap`; past it, a page is cut and a picture refused), every chunk size line.
    struct Parser {
        static let maxHead = 32 * 1024
        let cap: Int
        let truncateAtCap: Bool
        private(set) var response = Response()
        private var buffer = Data()
        private var inBody = false
        private var mode: Mode = .untilClose
        private(set) var done = false

        private enum Mode { case length(Int), chunked(ChunkState), untilClose }
        private enum ChunkState { case size, data(Int), dataEnd, finished }

        init(cap: Int, truncateAtCap: Bool) { self.cap = cap; self.truncateAtCap = truncateAtCap }

        /// Feed what arrived. Returns true once the response is complete (stop reading).
        mutating func feed(_ data: Data) throws -> Bool {
            guard !done else { return true }
            buffer.append(data)
            if !inBody {
                guard let end = buffer.firstRange(of: Data("\r\n\r\n".utf8)) else {
                    if buffer.count > Self.maxHead { throw Failure.malformed }
                    return false
                }
                guard end.lowerBound <= Self.maxHead else { throw Failure.malformed }
                try readHead(buffer[buffer.startIndex..<end.lowerBound])
                buffer = Data(buffer[end.upperBound...])
                inBody = true
                // A redirect's body is never needed.
                if response.isRedirect { done = true; return true }
            }
            try readBody()
            return done
        }

        /// The connection closed: fine only where the body runs until close (or is complete).
        mutating func finish() throws {
            if done { return }
            guard inBody else { throw Failure.malformed }
            if case .untilClose = mode { done = true; return }
            throw Failure.malformed
        }

        private mutating func readHead(_ head: Data) throws {
            guard let text = String(data: head, encoding: .isoLatin1) else { throw Failure.malformed }
            var lines = text.components(separatedBy: "\r\n")
            let statusLine = lines.removeFirst().split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
            guard statusLine.count >= 2, statusLine[0] == "HTTP/1.1" || statusLine[0] == "HTTP/1.0",
                  statusLine[1].count == 3, let status = Int(statusLine[1]), (200...599).contains(status) else { throw Failure.malformed }
            response.status = status
            for line in lines {
                guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { throw Failure.malformed }
                let name = line[..<colon].lowercased()
                guard !name.contains(where: { $0 == " " || $0 == "\t" }) else { throw Failure.malformed }
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if let old = response.headers[name] {
                    // Repeats are joined, except where a disagreement changes the framing.
                    if ["content-length", "transfer-encoding", "content-encoding"].contains(name) {
                        guard old == value else { throw Failure.malformed }
                    } else {
                        response.headers[name] = old + ", " + value
                    }
                } else {
                    response.headers[name] = value
                }
            }
            if let enc = response.headers["content-encoding"]?.lowercased(), !enc.isEmpty, enc != "identity" {
                throw Failure.compressed
            }
            let te = response.headers["transfer-encoding"]?.lowercased()
            let cl = response.headers["content-length"]
            if te != nil && cl != nil { throw Failure.malformed }
            if let te {
                guard te == "chunked" else { throw Failure.malformed }
                mode = .chunked(.size)
            } else if let cl {
                guard !cl.isEmpty, cl.allSatisfy({ $0.isASCII && $0.isNumber }), cl.count <= 12, let n = Int(cl) else { throw Failure.malformed }
                if n > cap && !truncateAtCap { throw Failure.tooLarge }
                mode = .length(n)
            } else {
                mode = .untilClose
            }
        }

        /// Append body bytes under the cap. True = stop (cut at the cap).
        private mutating func take(_ bytes: Data) throws -> Bool {
            let room = cap - response.body.count
            if bytes.count > room {
                guard truncateAtCap else { throw Failure.tooLarge }
                response.body.append(bytes.prefix(room))
                response.truncated = true
                done = true
                return true
            }
            response.body.append(bytes)
            return false
        }

        private mutating func readBody() throws {
            switch mode {
            case .untilClose:
                let bytes = buffer; buffer = Data()
                _ = try take(bytes)
            case .length(let total):
                let want = total - response.body.count
                let bytes = buffer.prefix(want); buffer = Data(buffer.dropFirst(want))
                if try take(Data(bytes)) { return }
                if response.body.count >= total { done = true }
            case .chunked(var state):
                loop: while true {
                    switch state {
                    case .size:
                        guard let eol = buffer.firstRange(of: Data("\r\n".utf8)) else {
                            if buffer.count > 1024 { throw Failure.malformed }
                            break loop
                        }
                        guard let line = String(data: buffer[buffer.startIndex..<eol.lowerBound], encoding: .ascii) else { throw Failure.malformed }
                        let hex = line.split(separator: ";", maxSplits: 1).first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
                        guard !hex.isEmpty, hex.count <= 8, let n = Int(hex, radix: 16), n >= 0 else { throw Failure.malformed }
                        buffer = Data(buffer[eol.upperBound...])
                        if n == 0 { state = .finished; done = true; break loop }
                        state = .data(n)
                    case .data(let n):
                        guard !buffer.isEmpty else { break loop }
                        let bytes = Data(buffer.prefix(n)); buffer = Data(buffer.dropFirst(n))
                        if try take(bytes) { break loop }
                        let left = n - bytes.count
                        state = left == 0 ? .dataEnd : .data(left)
                    case .dataEnd:
                        guard buffer.count >= 2 else { break loop }
                        guard buffer.prefix(2) == Data("\r\n".utf8) else { throw Failure.malformed }
                        buffer = Data(buffer.dropFirst(2))
                        state = .size
                    case .finished:
                        done = true; break loop
                    }
                }
                mode = .chunked(state)
            }
        }
    }

    /// Where a redirect may go: hop 1–3 only, an https address that passes every check again
    /// (`LinkPreviewRules.fetchable`), resolved against where it came from. Nil = stop.
    static func redirectTarget(_ response: Response, from: URL, hop: Int) -> URL? {
        guard response.isRedirect, hop < 3, let location = response.headers["location"],
              !location.contains(where: { $0 == "\r" || $0 == "\n" }),
              let next = URL(string: location, relativeTo: from)?.absoluteURL,
              LinkPreviewRules.fetchable(next) else { return nil }
        return next
    }

    /// Is any proxy configured (HTTP, HTTPS, SOCKS, automatic configuration or discovery), at
    /// any level of the system's settings? Then previews are skipped altogether — never sent
    /// around the proxy, nor through it.
    static func proxyConfigured(_ settings: [String: Any]) -> Bool {
        let flags: Set<String> = ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable", "FTPEnable"]
        for (key, value) in settings {
            if flags.contains(key), let n = value as? NSNumber, n.boolValue { return true }
            if key == "ProxyAutoConfigURLString", let s = value as? String, !s.isEmpty { return true }
            if let nested = value as? [String: Any], proxyConfigured(nested) { return true }
        }
        return false
    }
}
