import Network
import XCTest

/// Audit 2026-12-03 follow-up: the app's direct requests to a host follow no redirects, like the
/// core's API client. Measured against a real loopback listener that answers `/start` with a 307
/// to `/next` and records what reaches `/next`.
final class NoRedirectsTests: XCTestCase {
    /// A one-request-per-connection HTTP listener on 127.0.0.1.
    private final class Redirector: @unchecked Sendable {
        let listener: NWListener
        private let lock = NSLock()
        private var seen: [String] = []   // the request heads that reached /next
        private let queue = DispatchQueue(label: "redirector")

        init() throws {
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: params)
            listener.newConnectionHandler = { [weak self] c in self?.serve(c) }
        }

        var nextHits: [String] { lock.lock(); defer { lock.unlock() }; return seen }

        func start() async throws -> UInt16 {
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<UInt16, Error>) in
                // (The handler runs on `queue` only, one call at a time.)
                final class Once: @unchecked Sendable { var done = false }
                let once = Once()
                listener.stateUpdateHandler = { [listener] state in
                    guard !once.done else { return }
                    switch state {
                    case .ready: once.done = true; k.resume(returning: listener.port?.rawValue ?? 0)
                    case .failed(let e): once.done = true; k.resume(throwing: e)
                    default: break
                    }
                }
                listener.start(queue: queue)
            }
        }

        private func serve(_ c: NWConnection) {
            c.start(queue: queue)
            c.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, _, _ in
                guard let self else { return }
                let head = String(decoding: data ?? Data(), as: UTF8.self)
                let reply: String
                if head.hasPrefix("GET /start ") {
                    let port = self.listener.port?.rawValue ?? 0
                    reply = "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:\(port)/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    self.lock.lock(); self.seen.append(head); self.lock.unlock()
                    reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                }
                c.send(content: Data(reply.utf8), completion: .contentProcessed { _ in c.cancel() })
            }
        }
    }

    private func request(_ port: UInt16, scheme: String = "http") -> URLRequest {
        var req = URLRequest(url: URL(string: "\(scheme)://127.0.0.1:\(port)/start")!, timeoutInterval: 5)
        req.setValue("Bearer secret-session-token", forHTTPHeaderField: "Authorization")
        req.setValue("rotation-secret", forHTTPHeaderField: "x-skwod-rotation-key")
        return req
    }

    /// Opens a websocket to `/start` (answered with a 307) and waits until it has failed.
    private func upgrade(_ port: UInt16, delegate: (any URLSessionTaskDelegate)?) async {
        let t = URLSession.shared.webSocketTask(with: request(port, scheme: "ws"))
        t.delegate = delegate
        t.resume()
        _ = try? await t.receive()
        t.cancel(with: .goingAway, reason: nil)
    }

    func testTheRealtimeUpgradeFollowsNoRedirect() async throws {
        let server = try Redirector()
        let port = try await server.start()
        defer { server.listener.cancel() }
        await upgrade(port, delegate: nil)
        let followedByDefault = server.nextHits.count
        XCTAssertEqual(followedByDefault, 1, "control: without the delegate the upgrade follows the 307 (measured)")
        await upgrade(port, delegate: NoRedirects.shared)
        XCTAssertEqual(server.nextHits.count, followedByDefault, "the upgrade with the delegate reached the redirect's target")
    }

    func testTheRuleNeverFollows() {
        let resp = HTTPURLResponse(url: URL(string: "https://example.org/a")!, statusCode: 308, httpVersion: nil, headerFields: nil)!
        XCTAssertNil(NoRedirects.follow(resp, to: URLRequest(url: URL(string: "https://example.org/b")!)))
        XCTAssertNil(NoRedirects.follow(resp, to: URLRequest(url: URL(string: "http://example.org/a")!)))
    }

    /// Control first: without the delegate URLSession follows the 307, and the request's own
    /// headers arrive at the redirect's target (so the second half proves something).
    func testARedirectIsFollowedByDefaultAndNotWithTheDelegate() async throws {
        let server = try Redirector()
        let port = try await server.start()
        defer { server.listener.cancel() }

        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let (_, followed) = try await session.data(for: request(port))
        XCTAssertEqual((followed as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(server.nextHits.count, 1)
        // Measured on macOS 27: URLSession drops `Authorization` on the hop, but the request's
        // other headers go along (a download token, the rotation key).
        XCTAssertTrue(server.nextHits.first?.lowercased().contains("x-skwod-rotation-key: rotation-secret") == true,
                      "a followed redirect carries the request's own headers")

        let (_, refused) = try await session.data(for: request(port), delegate: NoRedirects.shared)
        XCTAssertEqual((refused as? HTTPURLResponse)?.statusCode, 307, "the redirect itself is the answer")
        XCTAssertEqual(server.nextHits.count, 1, "nothing reached the redirect's target")

        // The same through the shared session and the streaming call the attachment store uses.
        let (bytes, streamed) = try await URLSession.shared.bytes(for: request(port), delegate: NoRedirects.shared)
        bytes.task.cancel()
        XCTAssertEqual((streamed as? HTTPURLResponse)?.statusCode, 307)
        XCTAssertEqual(server.nextHits.count, 1)
    }
}
