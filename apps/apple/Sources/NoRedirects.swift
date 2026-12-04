import Foundation

/// The app's own requests to a skwod host follow no redirects (the core's API client has the same
/// rule, `skwod-sync/src/client.rs`). A skwod answers every route itself and sends none. A followed
/// redirect would carry the request on to wherever its `Location` points, an address the app never
/// checked: the method and body for a `307`/`308`, and the request's own headers. URLSession drops
/// `Authorization` on the hop, but measured (`NoRedirectsTests`) it keeps the others: a DM
/// attachment's download token (`x-skwod-blob-token`), the rotation key at logout. Refused, the
/// `3xx` itself is the answer, and callers that want a `2xx` treat it as a failure.
///
/// Passed as the per-task delegate of every direct `URLSession` request to a host (`RawSink.data`,
/// the attachment store, the local host's owner calls, the realtime socket).
final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    static let shared = NoRedirects()

    /// The whole rule: whatever the redirect, the answer is "do not follow".
    static func follow(_ response: HTTPURLResponse, to request: URLRequest) -> URLRequest? { nil }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        Self.follow(response, to: request)
    }
}
