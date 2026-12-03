import Foundation
import Network
import Security

/// A connection a link preview speaks over (build 54). Abstract so the logic tests can prove
/// that nothing is sent when the endpoint check fails (`LinkPreviewFetcher.exchange`).
protocol PreviewChannel: AnyObject {
    /// The address actually connected to, as the connection reports it when ready.
    var remoteAddress: [UInt8]? { get }
    func send(_ data: Data) async throws
    /// The next bytes, or nil once the other side has closed.
    func receive() async throws -> Data?
    func cancel()
}

protocol PreviewDialer: Sendable {
    /// A ready TLS connection to `address` (port 443) for the name `host`.
    func dial(host: String, address: [UInt8]) async throws -> PreviewChannel
}

/// Network.framework: TCP + TLS to the vetted IP itself — never to the name, so the system
/// does not resolve it again. TLS carries the original name (SNI) and the server's certificate
/// is evaluated against that name (`SecPolicyCreateSSL`); TLS 1.2 at least; no proxy; no TLS
/// session resumption or tickets (`tlsOptions`).
struct NWPreviewDialer: PreviewDialer {
    enum Failure: Error { case address, failed }

    func dial(host: String, address: [UInt8]) async throws -> PreviewChannel {
        let ip: NWEndpoint.Host
        switch address.count {
        case 4: guard let a = IPv4Address(Data(address)) else { throw Failure.address }; ip = .ipv4(a)
        case 16: guard let a = IPv6Address(Data(address)) else { throw Failure.address }; ip = .ipv6(a)
        default: throw Failure.address
        }
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        sec_protocol_options_set_tls_server_name(sec, host)
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv12)
        sec_protocol_options_add_tls_application_protocol(sec, "http/1.1")
        // Nothing ties one preview to another: no session resumption and no session tickets, so
        // a site can't link two fetches (or a fetch to an earlier one) by a TLS session.
        sec_protocol_options_set_tls_resumption_enabled(sec, false)
        sec_protocol_options_set_tls_tickets_enabled(sec, false)
        // The certificate must be valid for the NAME (not the address dialed).
        sec_protocol_options_set_verify_block(sec, { _, trust, complete in
            let t = sec_trust_copy_ref(trust).takeRetainedValue()
            SecTrustSetPolicies(t, SecPolicyCreateSSL(true, host as CFString))
            complete(SecTrustEvaluateWithError(t, nil))
        }, DispatchQueue.global(qos: .userInitiated))
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.preferNoProxies = true
        let connection = NWConnection(host: ip, port: 443, using: params)
        let channel = NWPreviewChannel(connection)
        try await channel.start()
        return channel
    }
}

final class NWPreviewChannel: PreviewChannel, @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "link-preview")
    private let lock = NSLock()
    private var startWaiter: CheckedContinuation<Void, Error>?
    private(set) var remoteAddress: [UInt8]?

    init(_ connection: NWConnection) { self.connection = connection }

    /// Waits for `.ready` (or failure); records the remote endpoint the moment it is ready.
    func start() async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                lock.withLock { startWaiter = c }
                connection.stateUpdateHandler = { [weak self] state in
                    guard let self else { return }
                    switch state {
                    case .ready:
                        let remote = Self.address(self.connection.currentPath?.remoteEndpoint)
                        self.lock.withLock { self.remoteAddress = remote }
                        self.resume(nil)
                    case .failed, .cancelled, .waiting:
                        // Waiting (no route, refused…) counts as failed: there is no time to wait.
                        self.resume(NWPreviewDialer.Failure.failed)
                    default: break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: { connection.cancel() }
    }

    private func resume(_ error: Error?) {
        let c: CheckedContinuation<Void, Error>? = lock.withLock { defer { startWaiter = nil }; return startWaiter }
        if let error { c?.resume(throwing: error) } else { c?.resume() }
    }

    static func address(_ endpoint: NWEndpoint?) -> [UInt8]? {
        guard case .hostPort(let host, _)? = endpoint else { return nil }
        switch host {
        case .ipv4(let a): return Array(a.rawValue)
        case .ipv6(let a): return Array(a.rawValue)
        default: return nil
        }
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { c.resume(throwing: error) } else { c.resume() }
            })
        }
    }

    func receive() async throws -> Data? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data?, Error>) in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
                    if let data, !data.isEmpty { c.resume(returning: data) }
                    else if isComplete { c.resume(returning: nil) }
                    else if let error { c.resume(throwing: error) }
                    else { c.resume(returning: nil) }
                }
            }
        } onCancel: { connection.cancel() }
    }

    func cancel() { connection.cancel() }
}
