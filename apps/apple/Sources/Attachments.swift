import SwiftUI
import CryptoKit
import AVKit
import Combine
import ImageIO
import UniformTypeIdentifiers
import Network

/// End-to-end encrypted attachments for chat (files, photos, videos, audio) and shared songs.
///
/// Files never touch the server in the clear. Encryption is Signal's attachment scheme, done in
/// the shared Rust core (`encryptAttachment` / `decryptAttachment`): a fresh random key per file,
/// AES-256-CBC + HMAC-SHA256, the plaintext padded to size buckets so the blob length hides the
/// real size, and a SHA-256 digest of the ciphertext. Only ciphertext goes to the blob store
/// (`/api/blobs`, a resumable chunked upload). The key, digest and blob id travel INSIDE the chat
/// message body — itself E2EE via libsignal — so the server cannot read or swap the file.
/// Shared songs are Apple Music references (no file), rendered with the existing MusicCard player.

// MARK: - Wire format

/// Body prefixes for special chat messages (same \u{2} scheme as the feed, but these SHOW in chat).
enum ChatTags {
    static let attach = "\u{2}skwod/attach|"
    static let music = "\u{2}skwod/music|"

    /// What a body yields, kept by the body itself: every catch-up maps the whole window of
    /// rows again (reply previews parse each row a second time), and the parts of a body never
    /// change. Bounded, evicted under memory pressure; NSCache is thread-safe and each entry is
    /// immutable.
    private final class Box<T>: @unchecked Sendable { let value: T; init(_ v: T) { value = v } }
    private static func cache<T>() -> NSCache<NSString, Box<T>> {
        let c = NSCache<NSString, Box<T>>()
        c.countLimit = 4000
        c.totalCostLimit = 16 * 1024 * 1024   // keyed by the whole body: bounded by size too
        return c
    }
    private static let parsedCache: NSCache<NSString, Box<(text: String, attachment: ChatAttachment?, music: MusicTrack?)>> = cache()
    private static let mentionsCache: NSCache<NSString, Box<MentionPayload>> = cache()
    private static let previewCache: NSCache<NSString, Box<LinkPreview?>> = cache()
    private static func cached<T>(_ c: NSCache<NSString, Box<T>>, _ raw: String, _ make: (String) -> T) -> T {
        let key = raw as NSString
        if let hit = c.object(forKey: key) { return hit.value }
        let value = make(raw)
        c.setObject(Box(value), forKey: key, cost: raw.utf8.count)
        return value
    }

    /// Split a raw decrypted body into its renderable parts.
    static func parse(_ raw: String) -> (text: String, attachment: ChatAttachment?, music: MusicTrack?) {
        cached(parsedCache, raw, parseUncached)
    }

    private static func parseUncached(_ raw: String) -> (text: String, attachment: ChatAttachment?, music: MusicTrack?) {
        // The mentions trailer never shows (`MentionCodec`).
        let body = MentionCodec.visible(raw)
        if body.hasPrefix(attach), let data = String(body.dropFirst(attach.count)).data(using: .utf8),
           let a = try? JSONDecoder().decode(ChatAttachment.self, from: data) {
            // A caption carries its own mentions trailer, if any (`mentions(_:)`).
            return (MentionCodec.visible(a.caption ?? ""), a, nil)
        }
        if body.hasPrefix(music), let data = String(body.dropFirst(music.count)).data(using: .utf8),
           let t = try? JSONDecoder().decode(MusicTrack.self, from: data) {
            return ("", nil, t)
        }
        return (body, nil, nil)
    }

    /// Who the message mentions, decoded from exactly the text `parse` returns: the body's
    /// trailer for a plain message, the caption's own for an attachment (offsets into the whole
    /// body would point at the wrong characters of a caption), none for a song.
    static func mentions(_ raw: String) -> MentionPayload { cached(mentionsCache, raw, MessageMentions.payload) }

    /// Build 54: the link preview inside a plain text message (`LinkPreviewWire`), if any.
    static func linkPreview(_ raw: String) -> LinkPreview? { cached(previewCache, raw, linkPreviewUncached) }

    private static func linkPreviewUncached(_ raw: String) -> LinkPreview? {
        let (rest, preview) = LinkPreviewWire.separate(raw)
        let body = MentionCodec.decode(rest).visible
        guard !body.hasPrefix(attach), !body.hasPrefix(music) else { return nil }
        return preview
    }
}

// MARK: - Crypto

enum AttachmentError: LocalizedError {
    case tooLarge, unreadable, upload, download, crypto, notSignedIn
    /// The server refused the upload and said why, in a sentence meant for the user
    /// (no space joined yet, storage quota reached, the host's disk is nearly full).
    case refused(String)
    /// The descriptor declares — or the server started sending — more than this app will fetch.
    case oversized
    /// The server would not hand the file over (403/404: not linked to a message this account
    /// can read, or already deleted).
    case unavailable
    var errorDescription: String? {
        switch self {
        case .refused(let sentence): return sentence
        case .oversized: return "That file is larger than this app will download (max \(UploadLimit.label(Int64(AttachmentLimits.hardCap))))."
        case .unavailable: return "This file isn't available to you any more — it was deleted, or it was sent by an older app version that didn't share it."
        case .tooLarge: return UploadLimit.tooLargeSentence(limit: UploadLimit.current)
        case .unreadable: return "Couldn't read the file."
        case .upload: return "Upload failed — check your connection."
        case .download: return "Download failed — check your connection."
        case .crypto: return "Couldn't decrypt the file."
        case .notSignedIn: return "Not signed in."
        }
    }
}

enum AttachmentCrypto {
    static func seal(_ data: Data) throws -> (ciphertext: Data, keyB64: String, digestB64: String) {
        guard let enc = try? encryptAttachment(plaintext: data) else { throw AttachmentError.crypto }
        return (enc.ciphertext, enc.key.base64EncodedString(), enc.digest.base64EncodedString())
    }

    static func open(_ ciphertext: Data, attachment a: ChatAttachment) throws -> Data {
        guard let key = Data(base64Encoded: a.keyB64) else { throw AttachmentError.crypto }
        if let digestB64 = a.digestB64 {
            guard let digest = Data(base64Encoded: digestB64), a.size >= 0,
                  let plain = try? decryptAttachment(ciphertext: ciphertext, key: key, digest: digest,
                                                     plaintextLen: UInt64(a.size))
            else { throw AttachmentError.crypto }
            return plain
        }
        // Attachment from a pre-libsignal build (≤ 40): single-shot AES-256-GCM. Read-only path.
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: SymmetricKey(data: key))
    }
}

// MARK: - Blob transport

/// Thin client for the server's resumable blob store. Content is opaque ciphertext to the server;
/// a blob id is a random capability, so possession of the id alone yields only ciphertext.
struct BlobStore {
    let base: URL
    let token: String

    @MainActor
    init?(app: AppState) {
        guard let token = app.session?.token, let url = URL(string: app.serverURL), !app.serverURL.isEmpty else { return nil }
        self.base = url
        self.token = token
    }

    /// Every request of this store passes the one sink (`RawSink`) — before each request and
    /// each chunk; refused, it fails at once (an unusable URL) instead of reaching the port.
    private func request(_ path: String, method: String) -> URLRequest {
        let target = RawSink.allows(base.absoluteString) ? base.appendingPathComponent(path) : URL(string: "about:blank")!
        var req = URLRequest(url: target)
        req.httpMethod = method
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        return req
    }

    /// Create a blob and upload it in chunks. `tokenHash` (DM attachments only) registers the
    /// hash of a download token with the blob; the token itself only ever travels inside the
    /// encrypted message.
    ///
    /// `progress` is told how much of the ciphertext has left this device, 0…1, as the bytes
    /// go out (the system's own count of what it has written to the connection).
    func upload(_ data: Data, tokenHash: String? = nil, progress: Progress? = nil) async throws -> String {
        var create = request("api/blobs", method: "POST")
        create.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var fields: [String: Any] = ["total_size": data.count]
        if let tokenHash { fields["download_token_hash"] = tokenHash }
        create.httpBody = try JSONSerialization.data(withJSONObject: fields)
        let body: Data, resp: URLResponse
        do { (body, resp) = try await RawSink.data(for: create) } catch { throw AttachmentError.upload }
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200,
              let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let blobId = obj["blob_id"] as? String else { throw Self.uploadError(status: status, body: body) }

        // 1.5 MB chunks: the server's MAX_CHUNK is 16 MiB, but axum's request-body limit on
        // already-deployed servers is 2 MB — stay under it so uploads work against every host.
        let chunk = 1_500_000
        var offset = 0
        while offset < data.count {
            let end = min(offset + chunk, data.count)
            var patch = request("api/blobs/\(blobId)", method: "PATCH")
            patch.setValue("\(offset)", forHTTPHeaderField: "Upload-Offset")
            patch.setValue("application/offset+octet-stream", forHTTPHeaderField: "Content-Type")
            let piece = data.subdata(in: offset..<end)
            let meter = progress.map { UploadMeter(base: offset, total: data.count, report: $0) }
            let pbody: Data, presp: URLResponse
            do { (pbody, presp) = try await URLSession.shared.upload(for: patch, from: piece, delegate: meter ?? NoRedirects.shared) } catch { throw AttachmentError.upload }
            let pstatus = (presp as? HTTPURLResponse)?.statusCode ?? 0
            guard pstatus == 204 else { throw Self.uploadError(status: pstatus, body: pbody) }
            offset = end
            progress?(Double(offset) / Double(max(data.count, 1)))
        }
        return blobId
    }

    /// The most that is reported for bytes still on their way (the rest is the host confirming).
    static let inFlightCeiling = 0.97

    /// How much of an upload has gone out, 0…1. Called off the main actor.
    typealias Progress = @Sendable (Double) -> Void

    /// Counts the bytes of ONE chunk request as the system sends them.
    private final class UploadMeter: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        let base: Int, total: Int, report: Progress
        init(base: Int, total: Int, report: @escaping Progress) { self.base = base; self.total = total; self.report = report }
        /// Like every request to the host: no redirect is followed (`NoRedirects`).
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? {
            NoRedirects.follow(response, to: request)
        }
        func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                        totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
            // Bytes the system has written — on a p2p skwod, to the local proxy, not yet to
            // the host. So never the full amount: that is only said once the host has
            // answered for the chunk (`upload`, after the 204).
            report(min(BlobStore.inFlightCeiling, Double(base + Int(totalBytesSent)) / Double(max(total, 1))))
        }
    }

    enum MusicPreviewError: Error { case hostTooOld, refused, failed }

    /// A story song's preview, fetched FOR this device by its host (`POST /api/music/preview`):
    /// the app never asks Apple itself. The URL goes in the body, so it is in no access log.
    func musicPreview(_ url: URL) async throws -> Data {
        var req = request("api/music/preview", method: "POST")
        req.timeoutInterval = 25
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["url": url.absoluteString])
        let stream: URLSession.AsyncBytes, resp: URLResponse
        do { (stream, resp) = try await URLSession.shared.bytes(for: req, delegate: NoRedirects.shared) } catch { throw MusicPreviewError.failed }
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: break
        case 404, 405: stream.task.cancel(); throw MusicPreviewError.hostTooOld   // a host older than build 45
        case 400, 403, 429: stream.task.cancel(); throw MusicPreviewError.refused
        default: stream.task.cancel(); throw MusicPreviewError.failed
        }
        guard (resp.mimeType ?? "").lowercased().hasPrefix("audio/") else { stream.task.cancel(); throw MusicPreviewError.failed }
        do { return try await AttachmentLimits.read(stream, limit: StoryMusicPolicy.maxPreviewBytes) }
        catch { stream.task.cancel(); throw MusicPreviewError.failed }
    }

    /// A song card's artwork, fetched for this device by its host (`POST /api/music/artwork`).
    func musicArtwork(_ url: URL) async throws -> Data {
        var req = request("api/music/artwork", method: "POST")
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["url": url.absoluteString])
        let stream: URLSession.AsyncBytes, resp: URLResponse
        do { (stream, resp) = try await URLSession.shared.bytes(for: req, delegate: NoRedirects.shared) } catch { throw MusicPreviewError.failed }
        guard (resp as? HTTPURLResponse)?.statusCode == 200, (resp.mimeType ?? "").lowercased().hasPrefix("image/") else {
            stream.task.cancel()
            throw MusicPreviewError.failed
        }
        do { return try await AttachmentLimits.read(stream, limit: StoryMusicPolicy.maxArtworkBytes) }
        catch { stream.task.cancel(); throw MusicPreviewError.failed }
    }

    /// `GET /api/instance/limits`: the largest file this skwod's host accepts.
    /// `.some(nil)`: the server does not know the question (older than build 45) — its limit is
    /// the old fixed 100 MB. `nil`: no answer at all (offline, signed out) — keep what is known.
    func uploadLimit() async -> Int64?? {
        var req = request("api/instance/limits", method: "GET")
        req.timeoutInterval = 8
        guard let (body, resp) = try? await RawSink.data(for: req) else { return nil }
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: return UploadLimit.parse(body).map { .some($0) }
        case 404, 405: return .some(nil)
        default: return nil
        }
    }

    /// What a refused upload means. 403 (no space joined), 413 (this account's storage quota)
    /// and 507 (the host's disk is nearly full) come with a sentence written for the user.
    static func uploadError(status: Int, body: Data) -> AttachmentError {
        let sentence = ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any])?["error"] as? String
        switch status {
        case 403, 413, 507:
            if let sentence, !sentence.isEmpty, sentence.count < 300 {
                return .refused(sentence.prefix(1).uppercased() + sentence.dropFirst() + (sentence.hasSuffix(".") ? "" : "."))
            }
            return .refused(status == 403 ? "You can't upload files here yet — join a server first."
                            : status == 413 ? "You've reached your storage limit on this Skwod. Delete some attachments, or ask the host for more room."
                            : "The host's disk is nearly full, so it isn't accepting files right now. Tell the host.")
        case 429:
            return .refused("Too many uploads at once — wait a moment and try again.")
        default:
            return .upload
        }
    }

    /// Fetch a blob's ciphertext. With a download `token` (a DM attachment) the token IS the
    /// credential: it goes in `x-skwod-blob-token` and no session token is sent, so the server
    /// cannot tell which account fetched the file.
    ///
    /// `limit` bounds what is read: what a message DESCRIBES is chosen by its sender, so a
    /// download is never open-ended. A `Content-Length` above the limit is refused before a
    /// byte is read, and reading stops at the limit even if the header is missing or lies.
    func download(_ blobId: String, token downloadToken: String? = nil,
                  limit: Int = AttachmentLimits.ciphertextLimit(forPlaintext: AttachmentLimits.inMemoryCap)) async throws -> Data {
        // Into memory: bounded by a fixed constant, never by what a server says it allows.
        let limit = min(limit, AttachmentLimits.ciphertextLimit(forPlaintext: AttachmentLimits.inMemoryCap))
        guard RawSink.allows(base.absoluteString) else { throw AttachmentError.download }
        var req = URLRequest(url: base.appendingPathComponent("api/blobs/\(blobId)"))
        req.httpMethod = "GET"
        if let downloadToken, !downloadToken.isEmpty {
            req.setValue(downloadToken, forHTTPHeaderField: "x-skwod-blob-token")
        } else {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let stream: URLSession.AsyncBytes, resp: URLResponse
        do { (stream, resp) = try await URLSession.shared.bytes(for: req, delegate: NoRedirects.shared) } catch { throw AttachmentError.download }
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: break
        case 403, 404: stream.task.cancel(); throw AttachmentError.unavailable
        default: stream.task.cancel(); throw AttachmentError.download
        }
        if resp.expectedContentLength > Int64(limit) {
            stream.task.cancel()
            throw AttachmentError.oversized
        }
        do {
            return try await AttachmentLimits.read(stream, limit: limit,
                                                   expected: resp.expectedContentLength > 0 ? Int(resp.expectedContentLength) : nil)
        } catch let error as AttachmentError {
            stream.task.cancel()   // nothing partial is kept: the bytes only ever lived in memory
            throw error
        } catch {
            stream.task.cancel()
            throw AttachmentError.download
        }
    }

    /// `download`, streamed into the file at `destination` instead of into memory: a large
    /// attachment never has to fit in RAM. The same bounds apply — a `Content-Length` above the
    /// limit is refused before a byte is read, and writing stops one byte past it. Nothing
    /// partial is left behind on failure.
    func download(_ blobId: String, token downloadToken: String? = nil, limit: Int, to destination: URL) async throws {
        guard RawSink.allows(base.absoluteString) else { throw AttachmentError.download }
        var req = URLRequest(url: base.appendingPathComponent("api/blobs/\(blobId)"))
        req.httpMethod = "GET"
        if let downloadToken, !downloadToken.isEmpty {
            req.setValue(downloadToken, forHTTPHeaderField: "x-skwod-blob-token")
        } else {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let stream: URLSession.AsyncBytes, resp: URLResponse
        do { (stream, resp) = try await URLSession.shared.bytes(for: req, delegate: NoRedirects.shared) } catch { throw AttachmentError.download }
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: break
        case 403, 404: stream.task.cancel(); throw AttachmentError.unavailable
        default: stream.task.cancel(); throw AttachmentError.download
        }
        if resp.expectedContentLength > Int64(limit) {
            stream.task.cancel()
            throw AttachmentError.oversized
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil, attributes: [.posixPermissions: 0o600])
        guard let handle = try? FileHandle(forWritingTo: destination) else { stream.task.cancel(); throw AttachmentError.download }
        do {
            try await AttachmentLimits.write(stream, limit: limit, to: handle)
            try handle.close()
        } catch {
            try? handle.close()
            try? FileManager.default.removeItem(at: destination)
            stream.task.cancel()
            throw (error as? AttachmentError) ?? AttachmentError.download
        }
    }

    /// Delete a blob this account uploaded (a DM attachment whose message was removed, or an
    /// upload whose message never went out). Best effort.
    func delete(_ blobId: String) async {
        _ = try? await RawSink.data(for: request("api/blobs/\(blobId)", method: "DELETE"))
    }
}

// MARK: - Download bounds

/// How much this app will fetch for an attachment someone else described. The descriptor (name,
/// size, blob id) is written by the sender, and before these bounds any member could make every
/// viewer of a channel or feed download and decrypt an arbitrarily large blob.
enum AttachmentLimits {
    /// Nothing larger is ever downloaded: what this skwod's host allows per file
    /// (`UploadLimit`), and never less than the 100 MB every host allowed before that was a
    /// setting — lowering the limit must not lock members out of files that are already there.
    /// It bounds the STREAMED (file-to-file) path only.
    static var hardCap: Int { Int(UploadLimit.downloadCap(limit: UploadLimit.current)) }
    /// Nothing larger is ever held in memory, whatever the server reports as its limit.
    static var inMemoryCap: Int { Int(UploadLimit.inMemoryDownloadCap(limit: UploadLimit.current)) }
    /// Fetched without being asked only up to this size; anything larger waits for a tap.
    /// 15 MB, the same as the Android app (0.54 owner decision).
    static let autoCap = 15 * 1024 * 1024

    /// Is the declared size something this app will fetch at all?
    static func acceptable(declaredSize: Int64) -> Bool {
        declaredSize >= 0 && declaredSize <= Int64(hardCap)
    }

    /// The most ciphertext a plaintext of `size` bytes can be: Signal's attachment padding
    /// rounds up to size buckets (at most ~5% more, at least 541 bytes), plus IV, block padding
    /// and MAC. A generous bound — it only has to rule out "much more than was declared".
    static func ciphertextLimit(forPlaintext size: Int) -> Int {
        Int(Double(max(size, 0)) * 1.1) + 4096
    }

    enum Surface { case feed, chat }

    /// May this attachment be fetched without the user asking?
    ///
    /// - Feed: never. A fetch is made with the session credential, so fetching what scrolls
    ///   into view would tell the host who looked at which post and when.
    /// - Chat: only pictures, only up to the small cap, and not on a metered or Low Data
    ///   connection — and only when the message SYNCS (`AttachmentPrefetch`), never because a
    ///   row came into view: a download timed by scrolling would be a viewing receipt.
    /// Everything else is tap-to-download and shows its size.
    static func mayAutoDownload(kind: ChatAttachment.Kind, declaredSize: Int64, surface: Surface, expensiveNetwork: Bool) -> Bool {
        guard kind == .image, declaredSize >= 0, declaredSize <= Int64(autoCap) else { return false }
        switch surface {
        case .feed: return false
        case .chat: return !expensiveNetwork
        }
    }

    /// Write a byte stream to `handle` in 256 KB pieces, but never more than `limit` bytes:
    /// one byte past it throws `.oversized`.
    static func write<S: AsyncSequence>(_ stream: S, limit: Int, to handle: FileHandle) async throws where S.Element == UInt8 {
        var buffer = [UInt8]()
        buffer.reserveCapacity(256 * 1024)
        var total = 0
        for try await byte in stream {
            total += 1
            if total > limit { throw AttachmentError.oversized }
            buffer.append(byte)
            if buffer.count == 256 * 1024 {
                try handle.write(contentsOf: buffer)
                buffer.removeAll(keepingCapacity: true)
            }
        }
        if !buffer.isEmpty { try handle.write(contentsOf: buffer) }
    }

    /// Read a byte stream into memory, but never more than `limit` bytes: one byte past it
    /// throws `.oversized`, whatever the sender or the server claimed about the length.
    static func read<S: AsyncSequence>(_ stream: S, limit: Int, expected: Int? = nil) async throws -> Data where S.Element == UInt8 {
        var data = Data()
        data.reserveCapacity(min(expected ?? 64 * 1024, limit))
        var buffer = [UInt8]()
        buffer.reserveCapacity(64 * 1024)
        var total = 0
        for try await byte in stream {
            total += 1
            if total > limit { throw AttachmentError.oversized }
            buffer.append(byte)
            if buffer.count == 64 * 1024 {
                data.append(contentsOf: buffer)
                buffer.removeAll(keepingCapacity: true)
            }
        }
        data.append(contentsOf: buffer)
        return data
    }
}

// MARK: - Service

enum AttachmentService {
    /// The largest file this skwod's host accepts (`UploadLimit`, read from the server). Checked
    /// here before anything is encrypted; the server enforces it regardless.
    static var maxBytes: Int { Int(UploadLimit.current) }
    /// The same, for a file that is encrypted in one piece in memory (the feed's photos).
    static var inMemoryMaxBytes: Int { Int(min(UploadLimit.current, UploadLimit.inMemoryBytes)) }

    static func kind(for type: UTType?) -> ChatAttachment.Kind {
        guard let type else { return .file }
        if type.conforms(to: .image) { return .image }
        if type.conforms(to: .movie) || type.conforms(to: .video) { return .video }
        if type.conforms(to: .audio) { return .audio }
        return .file
    }

    /// Something ready to send: the tagged message body, and the blobs it refers to. A CHANNEL
    /// message must be sent with those ids (`sendChannelMessageWith(…blobIds:)`) so the server
    /// links them to the message — that link is what lets the other members download them.
    struct Outgoing {
        var body: String
        var blobIds: [String] = []
        var attachment: ChatAttachment? = nil
    }

    /// Where an attachment is going. It decides how the recipients get access to the blob.
    enum Destination {
        /// A channel message: access comes from the blob being linked to the message.
        case channel
        /// A direct message: access comes from a download token inside the descriptor.
        case directMessage
    }

    /// Seal `data`, upload it and build the descriptor.
    private static func seal(_ data: Data, name: String, mime: String, kind: ChatAttachment.Kind, thumb: Data?,
                             to destination: Destination, store: BlobStore, progress: BlobStore.Progress? = nil) async throws -> Outgoing {
        let (ciphertext, keyB64, digestB64) = try AttachmentCrypto.seal(data)
        var downloadToken: BlobDownloadToken?
        if case .directMessage = destination { downloadToken = newBlobDownloadToken() }
        let blobId = try await store.upload(ciphertext, tokenHash: downloadToken?.hashHex, progress: progress)
        let payload = ChatAttachment(name: name, mime: mime, size: Int64(data.count), kind: kind, blobId: blobId,
                                     keyB64: keyB64, digestB64: digestB64, thumbB64: thumb?.base64EncodedString(),
                                     caption: nil, token: downloadToken?.token)
        guard let json = String(data: try JSONEncoder().encode(payload), encoding: .utf8) else {
            throw AttachmentError.upload
        }
        return Outgoing(body: ChatTags.attach + json, blobIds: [blobId], attachment: payload)
    }

    /// Encrypt + upload raw image data (from the camera or photo library, which give bytes not a
    /// file URL) and return the tagged E2EE message body. Same envelope as a streamed file, with a
    /// downscaled thumbnail for the inline preview.
    static func uploadImage(_ picked: Data, to destination: Destination, store: BlobStore,
                            thumbEdge: Int = 480, progress: BlobStore.Progress? = nil) async throws -> Outgoing {
        guard picked.count <= inMemoryMaxBytes else { throw AttachmentError.tooLarge }
        // The photo library hands over the original file, EXIF and GPS included: send pixels only.
        guard let clean = SafeImage.stripped(picked) else { throw AttachmentError.unreadable }
        let data = clean.data
        let ext = clean.type.preferredFilenameExtension ?? "jpg"
        let thumb = FeedMedia.downscaledJPEG(data, maxDimension: thumbEdge, quality: 0.4)
        return try await seal(data, name: "photo-\(Int(Date().timeIntervalSince1970)).\(ext)",
                              mime: clean.type.preferredMIMEType ?? "image/jpeg", kind: .image, thumb: thumb,
                              to: destination, store: store, progress: progress)
    }

    /// The tagged body for sharing an Apple Music song in chat.
    static func musicBody(_ track: MusicTrack) throws -> Outgoing {
        guard let json = String(data: try JSONEncoder().encode(track), encoding: .utf8) else {
            throw AttachmentError.upload
        }
        return Outgoing(body: ChatTags.music + json)
    }

    /// Download + decrypt an attachment into a cached temp file (named so players/openers can
    /// sniff the type). Idempotent per blob.
    static func localFile(for a: ChatAttachment, store: BlobStore) async throws -> URL {
        // One fetch per attachment at a time: a picture fetched on its own as it scrolls into
        // view may be tapped (or shown twice) while that fetch is still running.
        let key = AttachmentCacheName.fileName(blobId: a.blobId, digestB64: a.digestB64, keyB64: a.keyB64,
                                               safeName: safeFileName(a.name))
        return try await LocalFileFetches.shared.run(key) { try await fetchLocalFile(for: a, store: store) }
    }

    /// The decrypted copy already in the cache, if there is one. No network, ever: what a row
    /// shows on screen comes only from here (or a tap), so scrolling tells the host nothing.
    static func cachedFile(for a: ChatAttachment) -> URL? {
        guard isSafeBlobId(a.blobId) else { return nil }
        let dest = AttachmentCache.directory.appendingPathComponent(
            AttachmentCacheName.fileName(blobId: a.blobId, digestB64: a.digestB64, keyB64: a.keyB64, safeName: safeFileName(a.name)))
        guard FileManager.default.fileExists(atPath: dest.path),
              let modified = (try? dest.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
              Date().timeIntervalSince(modified) < AttachmentCache.maxAge else { return nil }
        return dest
    }

    private static func fetchLocalFile(for a: ChatAttachment, store: BlobStore) async throws -> URL {
        // A wipe while this runs (sign-out, erase, reset) means its file is not put in place.
        let generation = AttachmentCache.generation.current
        // Short-lived, backup-excluded, file-protected — see `AttachmentCache`.
        let dir = AttachmentCache.prepared()
        AttachmentCache.purgeExpired()
        // `blobId` and `name` come from the sender. Never let them shape the path: a name like
        // "../../x" would otherwise write the decrypted bytes outside this directory.
        guard isSafeBlobId(a.blobId) else { throw AttachmentError.download }
        // The size is the sender's claim. One this app would never fetch is refused before
        // anything is requested…
        guard AttachmentLimits.acceptable(declaredSize: a.size) else { throw AttachmentError.oversized }
        // The cached copy is found again only by a message that names the SAME content (digest
        // and key), not merely the same blob id and name (`AttachmentCacheName`).
        let dest = dir.appendingPathComponent(AttachmentCacheName.fileName(blobId: a.blobId, digestB64: a.digestB64, keyB64: a.keyB64,
                                                                           safeName: safeFileName(a.name)))
        if FileManager.default.fileExists(atPath: dest.path) { return dest }
        // …the download itself stops at what that claim allows (plus sealing overhead)…
        let limit = AttachmentLimits.ciphertextLimit(forPlaintext: Int(a.size))
        if let digestB64 = a.digestB64 {
            // Streamed: ciphertext to a file, then verified and decrypted file-to-file by the
            // core — nothing is written to `dest` unless the whole blob checks out against the
            // digest and key the message carries. Neither copy is ever held in memory whole.
            guard let key = Data(base64Encoded: a.keyB64), let digest = Data(base64Encoded: digestB64) else { throw AttachmentError.crypto }
            // Per fetch: two messages may name one blob (with different keys), and their
            // fetches must not write into each other's files.
            let attempt = UUID().uuidString
            let sealed = dir.appendingPathComponent("\(a.blobId)-\(attempt).part")
            let opened = dir.appendingPathComponent("\(a.blobId)-\(attempt).open")
            defer {
                try? FileManager.default.removeItem(at: sealed)
                try? FileManager.default.removeItem(at: opened)
            }
            try await store.download(a.blobId, token: a.token, limit: limit, to: sealed)
            do {
                try decryptAttachmentFile(blobPath: sealed.path, outPath: opened.path, key: key, digest: digest, plaintextLen: UInt64(a.size))
            } catch {
                throw AttachmentError.crypto
            }
            guard try AttachmentCache.generation.place(generation, at: dest, { try AttachmentCache.adopt(opened, as: dest) }) else {
                throw AttachmentError.download
            }
            return dest
        }
        // An attachment from a pre-libsignal build (≤ 40): small, single-shot, in memory — so
        // bounded by the fixed in-memory cap, not by the host's (possibly much larger) limit.
        guard a.size <= Int64(AttachmentLimits.inMemoryCap) else { throw AttachmentError.oversized }
        let ciphertext = try await store.download(a.blobId, token: a.token, limit: limit)
        // …and what arrived is checked once more before any of it is decrypted.
        guard ciphertext.count <= limit else { throw AttachmentError.oversized }
        let plain = try AttachmentCrypto.open(ciphertext, attachment: a)
        guard plain.count <= AttachmentLimits.inMemoryCap else { throw AttachmentError.oversized }
        // Players/openers need a real file; it is written with the strongest protection the
        // platform offers and does not outlive a day, a relaunch or a sign-out.
        guard try AttachmentCache.generation.place(generation, at: dest, { try AttachmentCache.write(plain, to: dest) }) else {
            throw AttachmentError.download
        }
        return dest
    }

    /// Blob ids are server-issued UUIDs; anything else is refused before it reaches a path or URL.
    static func isSafeBlobId(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 64 && id.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) && $0.isASCII || $0 == "-"
        }
    }

    /// Reduce a sender-supplied file name to one harmless path component.
    static func safeFileName(_ name: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_. ()"))
        var cleaned = String(name.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
        while cleaned.hasPrefix(".") { cleaned.removeFirst() }
        if cleaned.isEmpty { cleaned = "file" }
        return String(cleaned.suffix(120))
    }

    /// A video's poster frame for the in-chat preview, as sharp as fits (`ChatPreview`).
    static func videoThumb(_ url: URL) async -> Data? {
        let gen = AVAssetImageGenerator(asset: AVURLAsset(url: url))
        gen.appliesPreferredTrackTransform = true
        let edge = ChatPreview.steps[0].edge
        gen.maximumSize = CGSize(width: edge, height: edge)
        guard let cg = try? await gen.image(at: CMTime(seconds: 0.5, preferredTimescale: 600)).image else { return nil }
        return ChatPreview.jpeg(cg)
    }

    /// Embedded cover art from an audio file (ID3/MP4 metadata), downscaled to a JPEG thumbnail.
    /// Nil when the file has no artwork — the audio row then falls back to its music-note icon.
    static func audioArtwork(_ url: URL) async -> Data? {
        let asset = AVURLAsset(url: url)
        guard let items = try? await asset.load(.metadata) else { return nil }
        // Common + format-specific artwork keys across ID3, iTunes/MP4.
        for item in items {
            guard let key = item.commonKey?.rawValue, key == AVMetadataKey.commonKeyArtwork.rawValue else { continue }
            if let data = try? await item.load(.dataValue), let cg = SafeImage.decode(data, maxEdge: 480) {
                return jpeg(cg)
            }
        }
        return nil
    }

    /// Encode a CGImage to a downscaled JPEG (max 480px, quality 0.45).
    private static func jpeg(_ source: CGImage) -> Data? {
        // Into a generic colour space: the source's own ICC profile stays here (M5).
        guard let cg = SafeImage.neutralColor(source) else { return nil }
        let maxDim: CGFloat = 480
        let w = CGFloat(cg.width), h = CGFloat(cg.height)
        let scale = min(1, maxDim / max(w, h))
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
        let opts: [CFString: Any] = [
            kCGImageDestinationLossyCompressionQuality: 0.45,
            kCGImageDestinationImageMaxPixelSize: Int(max(w, h) * scale),
        ]
        CGImageDestinationAddImage(dest, cg, opts as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }

    static func formattedSize(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}

/// In-flight attachment fetches, by cache name: a second caller waits for the first.
private actor LocalFileFetches {
    static let shared = LocalFileFetches()
    private var running: [String: Task<URL, Error>] = [:]

    func run(_ key: String, _ fetch: @escaping @Sendable () async throws -> URL) async throws -> URL {
        if let task = running[key] { return try await task.value }
        let task = Task { try await fetch() }
        running[key] = task
        defer { running[key] = nil }
        return try await task.value
    }
}

/// Whether the connection costs the user (cellular, a hotspot) or they asked to save data (Low
/// Data Mode), from `NWPathMonitor`. Asking before its first answer waits for that answer
/// (it comes at once after the monitor starts), so a chat opened at launch is not mistaken for
/// a costly one.
final class NetworkCost: @unchecked Sendable {
    static let shared = NetworkCost()
    private let monitor = NWPathMonitor()
    private let lock = NSLock()
    private var costly = true
    private var known = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    private init() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.lock.lock()
            self.costly = path.isExpensive || path.isConstrained || path.status != .satisfied
            self.known = true
            let resume = self.waiting
            self.waiting = []
            self.lock.unlock()
            resume.forEach { $0.resume() }
        }
        monitor.start(queue: DispatchQueue(label: "io.skwod.netcost"))
    }

    /// Costly or not; until the monitor has answered, waits for it.
    func isExpensive() async -> Bool {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            lock.lock()
            if known { lock.unlock(); c.resume() } else { waiting.append(c); lock.unlock() }
        }
        return lock.withLock { costly }
    }
}

// MARK: - Fetched at sync time (build 54 review, M2)

extension Notification.Name {
    /// A picture's full file was fetched at sync time. `object`: its blob id.
    static let skwodAttachmentReady = Notification.Name("skwod.attachment.ready")
}

/// The full pictures of chat messages that just SYNCED (a DM filed from the mailbox, a channel
/// fetched on an event or a catch-up), downloaded then — whether or not anyone looks at them —
/// under `AttachmentLimits.mayAutoDownload` (pictures ≤ 15 MB, not on a metered or Low Data
/// connection; never the feed). So the time of a download says when this device synced, which
/// the host knows anyway, and not when a message was looked at. One at a time, for the skwod
/// that was current when it synced, with that skwod's own session.
@MainActor
final class AttachmentPrefetch {
    static let shared = AttachmentPrefetch()

    private struct Job {
        let attachment: ChatAttachment; let store: BlobStore; let ticket: BindTicket; let generation: Int
        /// A blocked sender's picture: fetched like any other, then dropped unread (M7).
        let discard: Bool
    }
    private var queue: [Job] = []
    private var seen: Set<String> = []
    private var task: Task<Void, Never>?
    private var taskId: UUID?

    /// `bodies`: decrypted bodies just synced in the skwod `ticket` names, already filtered
    /// (`AttachmentPrefetchRule.action`; `discard` for a blocked sender). Nothing is queued unless that skwod is still the
    /// bound one right now; the job keeps its own session and ticket.
    func synced(_ bodies: [(content: String?, createdAt: Int64, discard: Bool)], ticket: BindTicket, app: AppState) {
        guard app.holds(ticket), let store = BlobStore(app: app) else { return }
        if seen.count > 5000 { seen.removeAll() }
        let generation = AttachmentCache.generation.current
        for body in bodies where AttachmentPrefetchRule.recent(createdAt: body.createdAt) {
            guard let content = body.content, let a = ChatTags.parse(content).attachment, a.kind == .image, a.thumbB64 != nil,
                  a.size >= 0, a.size <= Int64(AttachmentLimits.autoCap),
                  seen.insert(a.blobId + "|" + a.keyB64).inserted else { continue }
            queue.append(Job(attachment: a, store: store, ticket: ticket, generation: generation, discard: body.discard))
        }
        guard task == nil, !queue.isEmpty else { return }
        let id = UUID()
        taskId = id
        task = Task { [weak self] in
            await self?.drain(app)
            // Only its own handle: a `cancelAll` + new drain since then keeps the new one.
            if self?.taskId == id { self?.task = nil }
        }
    }

    /// Sign-out, erase, reset: called BEFORE the cache is wiped. Nothing queued runs, and what
    /// is running puts nothing in place (`CacheGeneration`).
    func cancelAll() {
        task?.cancel(); task = nil; taskId = nil
        queue.removeAll(); seen.removeAll()
    }

    private func still(_ job: Job, _ app: AppState) -> Bool {
        app.holds(job.ticket) && app.session?.token == job.store.token && AttachmentCache.generation.isCurrent(job.generation)
    }

    private func drain(_ app: AppState) async {
        while !queue.isEmpty, !Task.isCancelled {
            let job = queue.removeFirst()
            let a = job.attachment
            // Never against another skwod, session or cache than the one it was queued for.
            guard still(job, app) else { continue }
            let expensive = await NetworkCost.shared.isExpensive()
            guard !Task.isCancelled, still(job, app) else { continue }
            guard AttachmentLimits.mayAutoDownload(kind: .image, declaredSize: a.size, surface: .chat, expensiveNetwork: expensive) else {
                seen.remove(a.blobId + "|" + a.keyB64)   // the rule said no: tap-to-load
                continue
            }
            if job.discard {
                // Someone this account blocked (`AttachmentPrefetchRule.Action.fetchAndDiscard`):
                // the same request as for anyone else, into memory (bounded by the same
                // limit) and dropped — never decrypted, never written, never shown.
                _ = try? await job.store.download(a.blobId, token: a.token, limit: AttachmentLimits.ciphertextLimit(forPlaintext: Int(a.size)))
                continue
            }
            guard AttachmentService.cachedFile(for: a) == nil else { continue }
            guard let file = try? await AttachmentService.localFile(for: a, store: job.store) else { continue }
            // Signed out, erased or switched while it ran: what it wrote does not stay.
            guard !Task.isCancelled, still(job, app) else { try? FileManager.default.removeItem(at: file); continue }
            NotificationCenter.default.post(name: .skwodAttachmentReady, object: a.blobId)
        }
    }
}

// MARK: - Rendering

/// Renders an attachment bubble in the message list by kind.
struct AttachmentView: View {
    let attachment: ChatAttachment

    var body: some View {
        switch attachment.kind {
        case .image: ImageAttachmentView(a: attachment)
        case .video: VideoAttachmentView(a: attachment)
        case .audio: AudioAttachmentView(a: attachment)
        case .file: FileAttachmentView(a: attachment)
        }
    }
}

/// Shared download state machine for the attachment views.
@MainActor
final class AttachmentLoader: ObservableObject {
    @Published var localURL: URL?
    @Published var busy = false
    @Published var error: String?

    func fetch(_ a: ChatAttachment, app: AppState) async {
        guard localURL == nil, !busy else { return }
        guard let store = BlobStore(app: app) else { error = AttachmentError.notSignedIn.errorDescription; return }
        busy = true
        defer { busy = false }
        do { localURL = try await AttachmentService.localFile(for: a, store: store) }
        catch { self.error = (error as? AttachmentError)?.errorDescription ?? "Couldn't fetch the file." }
    }
}

/// An encrypted image: instant thumbnail, then — once the full picture is here — the picture
/// itself at a decent resolution, so it does not stay the blurry preview it arrived with. The
/// full picture comes without a tap only when it was fetched at SYNC time
/// (`AttachmentPrefetch`, under `AttachmentLimits.mayAutoDownload`: chat, small, not on a
/// metered or Low Data connection); otherwise a tap fetches it, and the row shows it from then
/// on. Tap opens the full-resolution original.
private struct ImageAttachmentView: View {
    let a: ChatAttachment
    @EnvironmentObject private var app: AppState
    @StateObject private var loader = AttachmentLoader()
    @State private var showFull = false
    /// The full picture, decoded to `inlineEdge` (off the main thread).
    @State private var inline: Image?

    /// Longest edge of the in-row picture: the bubble is at most 340 pt wide, at 3×.
    static let inlineEdge = 1024

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.media)
        #endif
        Group {
            if let img = inline ?? AttachmentThumb.image(for: a) {
                Button {
                    showFull = true
                    Task { await loader.fetch(a, app: app) }
                } label: {
                    img.resizable().scaledToFill()
                        .frame(maxWidth: 340, maxHeight: 280)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(alignment: .bottomTrailing) {
                            if loader.busy { ProgressView().controlSize(.small).padding(8) }
                        }
                }
                .buttonStyle(.plain)
            } else {
                FileAttachmentView(a: a)   // no preview — behave like a file
            }
        }
        .task(id: a.blobId) {
            inline = AttachmentThumb.inline(for: a)
            // Only what sync already fetched (`AttachmentPrefetch`); otherwise a tap. Never a
            // request because this row appeared.
            guard inline == nil, loader.localURL == nil, let cached = AttachmentService.cachedFile(for: a) else { return }
            loader.localURL = cached
        }
        .onReceive(NotificationCenter.default.publisher(for: .skwodAttachmentReady)) { note in
            guard inline == nil, loader.localURL == nil, note.object as? String == a.blobId,
                  let cached = AttachmentService.cachedFile(for: a) else { return }
            loader.localURL = cached
        }
        .task(id: loader.localURL) {
            guard inline == nil, let url = loader.localURL else { return }
            inline = await AttachmentThumb.decodeInline(a, from: url, maxEdge: Self.inlineEdge)
        }
        .sheet(isPresented: $showFull) {
            DismissableSheet {
                FullImageView(a: a, loader: loader)
            }
        }
        #if DEBUG
        .onReceive(NotificationCenter.default.publisher(for: .skwodE2EShowAttachment)) { note in
            // `object`: the blob to open (nil = any), or "close".
            if note.object as? String == "close" { showFull = false; return }
            if let blob = note.object as? String, blob != a.blobId { return }
            showFull = true
            Task { await loader.fetch(a, app: app) }
        }
        #endif
    }
}

/// The full-size decrypted image with an export affordance.
private struct FullImageView: View {
    let a: ChatAttachment
    @ObservedObject var loader: AttachmentLoader
    @EnvironmentObject private var app: AppState

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            // Drawn from memory: only within the fixed in-memory bound, whatever the host's limit.
            if let url = loader.localURL, a.size <= Int64(AttachmentLimits.inMemoryCap),
               let data = try? Data(contentsOf: url), let img = Image(data: data) {
                ZoomableImage(image: img)
            } else if let error = loader.error {
                Text(error).foregroundStyle(.orange)
            } else {
                ProgressView().tint(.white)
            }
        }
        .frame(minWidth: 480, minHeight: 380)
        .toolbar {
            if let url = loader.localURL {
                ToolbarItem(placement: .primaryAction) {
                    #if os(macOS)
                    Button { NSWorkspace.shared.activateFileViewerSelecting([url]) } label: {
                        Label("Show in Finder", systemImage: "folder")
                    }
                    #else
                    ShareLink(item: url) { Label("Share", systemImage: "square.and.arrow.up") }
                    #endif
                }
            }
        }
        .task { await loader.fetch(a, app: app) }
    }
}

/// The one player for chat videos played in their bubble (`InlineVideoRule`: one at a time, only
/// while seen, only after a tap). Made when a video is first tapped and let go when it stops: rows
/// never hold an `AVPlayer` of their own. Read only by `VideoAttachmentView`, so a video starting
/// or stopping redraws video bubbles, never the message list or the composer.
@MainActor @Observable
final class InlineVideoCenter {
    static let shared = InlineVideoCenter()

    private var rule = InlineVideoRule<UUID>()
    /// The row whose video holds the player.
    var activeId: UUID? { rule.active }
    private(set) var player: AVPlayer?
    private(set) var playing = false
    /// In the bubble a video starts muted; the speaker chip (or full screen) turns the sound on.
    private(set) var muted = true
    @ObservationIgnored private var status: AnyCancellable?

    /// Play `id`'s decrypted file in its bubble, stopping whichever other video held the player.
    func play(_ id: UUID, url: URL, muted startMuted: Bool = true) {
        if rule.play(id) != nil || player == nil {
            release()
            let p = AVPlayer(url: url)
            p.isMuted = startMuted
            muted = startMuted
            p.actionAtItemEnd = .pause
            status = p.publisher(for: \.timeControlStatus)
                .receive(on: DispatchQueue.main)
                .sink { [weak self] s in self?.playing = s != .paused }
            player = p
        }
        guard let player else { return }
        // At the end, again from the start.
        if let d = player.currentItem?.duration.seconds, d.isFinite, d > 0,
           player.currentTime().seconds >= d - 0.1 {
            player.seek(to: .zero)
        }
        player.play()
    }

    func setMuted(_ on: Bool) {
        muted = on
        player?.isMuted = on
    }

    /// `id` stops and the player goes (a stale stop from a replaced row changes nothing).
    func stop(_ id: UUID) {
        guard rule.stop(id) else { return }
        release()
    }

    private func release() {
        status = nil
        player?.pause()
        player?.replaceCurrentItem(with: nil)
        player = nil
        playing = false
    }
}

/// An encrypted video: poster frame + play. A tap downloads and decrypts it (never before: videos
/// are never fetched on their own, `AttachmentLimits.mayAutoDownload`) and plays it right in the
/// bubble, muted, with a speaker chip to turn the sound on. One video plays at a time, and it stops
/// when its row scrolls off or the conversation is left (`InlineVideoRule`). A tap on a playing
/// video, or the expand chip, opens it full screen with sound (`ZoomableVideo`: zoom, controls),
/// the same player carrying on; closing it goes back to the poster. Inside the app's own window, so app lock and screen security still
/// cover it. Share (iPhone) / Show in Finder (Mac), the same as a full-size picture.
private struct VideoAttachmentView: View {
    let a: ChatAttachment
    @EnvironmentObject private var app: AppState
    @StateObject private var loader = AttachmentLoader()
    @Environment(\.chatOnScreen) private var chatOnScreen
    @Environment(\.scenePhase) private var scenePhase
    /// This bubble, for the one-at-a-time rule (the same video can be in two messages).
    @State private var token = UUID()
    /// Some of the bubble is in the visible part of the list.
    @State private var visible = true
    /// The player the full-screen view shows: kept while it is up, whatever the bubble does.
    @State private var fullPlayer: AVPlayer?
    @State private var showFull = false

    private var center: InlineVideoCenter { .shared }
    private var inlinePlayer: AVPlayer? { center.activeId == token ? center.player : nil }
    private var playingHere: Bool { inlinePlayer != nil && center.playing }

    var body: some View {
        Button { Task { await tapped() } } label: {
            ZStack {
                // Not while full screen is up: of two layers on one player only the newest shows
                // the picture, so the bubble gives its layer up and shows the poster.
                if let player = inlinePlayer, !showFull {
                    PlayerSurface(player: player, scale: 1, offset: .zero, gravity: .resizeAspectFill)
                        .frame(width: 340, height: 220)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                } else {
                    poster
                }
                if loader.busy {
                    ProgressView().tint(.white)
                } else if !playingHere {
                    Image(systemName: "play.circle.fill")
                        .font(.system(size: 44)).foregroundStyle(.white.opacity(0.9))
                        .shadow(radius: 6)
                }
            }
            .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(playingHere ? "Open video \(a.name) full screen" : "Play video \(a.name)")
        .overlay(alignment: .topTrailing) {
            Button { Task { await openFullScreen() } } label: {
                chip("arrow.up.left.and.arrow.down.right")
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Open video \(a.name) full screen")
        }
        .overlay(alignment: .bottomTrailing) {
            if inlinePlayer != nil {
                Button { center.setMuted(!center.muted) } label: {
                    chip(center.muted ? "speaker.slash.fill" : "speaker.wave.2.fill")
                }
                .buttonStyle(.plain)
                .accessibilityLabel(center.muted ? "Unmute" : "Mute")
            }
        }
        .overlay(alignment: .bottomLeading) {
            if let error = loader.error {
                Text(error).font(.skMicro).foregroundStyle(.orange).padding(6)
            }
        }
        // Stops when it can't be seen: scrolled off, the conversation switched or hidden, the
        // app in the background — never under its own full-screen view.
        .onScrollVisibilityChange(threshold: 0.2) { now in visible = now; check() }
        .onAppear { visible = true }
        .onDisappear { visible = false; check() }
        .onChange(of: chatOnScreen) { _, _ in check() }
        .onChange(of: scenePhase) { _, _ in check() }
        #if os(iOS)
        .fullScreenCover(isPresented: $showFull, onDismiss: closedFullScreen) {
            // Clear: the chat shows through as the video is swiped down.
            fullScreen.presentationBackground(.clear)
        }
        #else
        .sheet(isPresented: $showFull, onDismiss: closedFullScreen) { fullScreen }
        #endif
    }

    @ViewBuilder private var fullScreen: some View {
        if let fullPlayer, let url = loader.localURL {
            FullVideoView(player: fullPlayer, url: url, name: a.name)
        }
    }

    /// The small dark round chip the bubble's controls use (the expand chip's look, as before).
    private func chip(_ systemImage: String) -> some View {
        Image(systemName: systemImage)
            .font(.system(size: 11, weight: .semibold)).foregroundStyle(.white)
            .padding(6).background(.black.opacity(0.45), in: Circle()).padding(8)
    }

    @ViewBuilder private var poster: some View {
        if let img = AttachmentThumb.image(for: a) {
            img.resizable().scaledToFill()
                .frame(width: 340, height: 220)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        } else {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(.white.opacity(0.06))
                .frame(width: 340, height: 220)
                .overlay(Text(a.name).font(.skCaption).foregroundStyle(.white.opacity(0.5)).padding())
        }
    }

    private func tapped() async {
        switch InlineVideoRule<UUID>.tap(isActive: inlinePlayer != nil, playing: center.playing) {
        case .openFullScreen:
            await openFullScreen()
        case .playInline:
            // The download happens here, on the tap, and nowhere else.
            await loader.fetch(a, app: app)
            // Scrolled away or left while it downloaded: it waits for the next tap.
            guard let url = loader.localURL, visible, chatOnScreen else { return }
            center.play(token, url: url)
        }
    }

    private func openFullScreen() async {
        await loader.fetch(a, app: app)
        guard let url = loader.localURL else { return }
        // Full screen plays with sound, as it always has (its own chip mutes it).
        center.play(token, url: url, muted: false)
        center.setMuted(false)
        guard let player = inlinePlayer else { return }
        fullPlayer = player
        showFull = true
    }

    private func closedFullScreen() {
        // Back to the poster: the player is let go (a layer on it made now might not show the
        // picture while the full-screen one is still going away). A tap plays it again.
        fullPlayer?.pause()
        fullPlayer = nil
        center.stop(token)
    }

    /// Stop this bubble's video if it may not keep playing now (`InlineVideoRule.keeps`).
    private func check() {
        guard inlinePlayer != nil else { return }
        if !InlineVideoRule<UUID>.keeps(visible: visible, chatOnScreen: chatOnScreen,
                                        inBackground: scenePhase == .background, fullScreen: showFull) {
            center.stop(token)
        }
    }
}

/// A chat video, full screen: zoomable like a picture (`ZoomableVideo`: pinch 1×–4×, double tap,
/// drag or scroll around while zoomed), play / pause / scrub / mute, and a way out. On iPhone a
/// swipe down closes it too, at 1× only.
private struct FullVideoView: View {
    let player: AVPlayer
    let url: URL
    let name: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ZoomableVideo(player: player, onDismiss: close) {
            HStack(spacing: 12) {
                Button(action: close) {
                    Image(systemName: "xmark").font(.system(size: 15, weight: .semibold)).foregroundStyle(.white)
                        .frame(width: 36, height: 36).background(.black.opacity(0.5), in: Circle())
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .accessibilityLabel("Close")
                Spacer()
                #if os(macOS)
                Button { NSWorkspace.shared.activateFileViewerSelecting([url]) } label: {
                    Label("Show in Finder", systemImage: "folder").font(.skFootnote.weight(.semibold))
                        .foregroundStyle(.white).padding(.horizontal, 12).padding(.vertical, 8)
                        .background(.black.opacity(0.5), in: Capsule())
                }
                .buttonStyle(.plain)
                #else
                // The share sheet's "Save Video" is how a picture is saved too.
                ShareLink(item: url) {
                    Image(systemName: "square.and.arrow.up").font(.system(size: 15, weight: .semibold)).foregroundStyle(.white)
                        .frame(width: 36, height: 36).background(.black.opacity(0.5), in: Circle())
                }
                .accessibilityLabel("Share or save")
                #endif
            }
            .padding(.horizontal, 16).padding(.top, 12)
        }
        #if os(macOS)
        .frame(minWidth: 720, minHeight: 480)
        #endif
    }

    private func close() { player.pause(); dismiss() }
}

/// An encrypted audio file: name + play/pause with elapsed progress, decrypted then played locally.
private struct AudioAttachmentView: View {
    let a: ChatAttachment
    @EnvironmentObject private var app: AppState
    @StateObject private var loader = AttachmentLoader()
    @StateObject private var audio = AudioClipPlayer()

    var body: some View {
        HStack(spacing: 12) {
            Button { Task { await toggle() } } label: {
                if loader.busy {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: audio.playing ? "pause.circle.fill" : "play.circle.fill")
                        .font(.system(size: 34)).foregroundStyle(.skAccent)
                }
            }
            .buttonStyle(.plain)
            // Embedded cover art, if the file carried any (else the play button stands alone).
            if let img = AttachmentThumb.image(for: a) {
                img.resizable().scaledToFill()
                    .frame(width: 44, height: 44)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(a.name).font(.skSubhead.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                if audio.duration > 0 {
                    ProgressView(value: min(audio.progress, 1))
                        .tint(.skAccent)
                } else {
                    Text(AttachmentService.formattedSize(a.size))
                        .font(.skCaption).foregroundStyle(.white.opacity(0.5))
                }
                if let error = loader.error {
                    Text(error).font(.skMicro).foregroundStyle(.orange)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: 340)
        .background(.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.white.opacity(0.08), lineWidth: 1))
    }

    private func toggle() async {
        if audio.playing { audio.pause(); return }
        await loader.fetch(a, app: app)
        if let url = loader.localURL { audio.play(url) }
    }
}

/// Minimal local-file audio player with progress, for encrypted voice notes / songs sent as files.
@MainActor
private final class AudioClipPlayer: ObservableObject {
    @Published var playing = false
    @Published var progress: Double = 0
    @Published var duration: Double = 0
    private var player: AVPlayer?
    private var timeObserver: Any?
    private var endObserver: NSObjectProtocol?

    func play(_ url: URL) {
        if player == nil {
            let p = AVPlayer(url: url)
            player = p
            duration = p.currentItem?.asset.duration.seconds ?? 0
            timeObserver = p.addPeriodicTimeObserver(forInterval: CMTime(seconds: 0.25, preferredTimescale: 600), queue: .main) { [weak self] t in
                MainActor.assumeIsolated {
                    guard let self, self.duration > 0 else { return }
                    self.progress = t.seconds / self.duration
                }
            }
            endObserver = NotificationCenter.default.addObserver(
                forName: .AVPlayerItemDidPlayToEndTime, object: p.currentItem, queue: .main
            ) { [weak self] _ in MainActor.assumeIsolated { self?.reset() } }
        }
        player?.play()
        playing = true
    }

    func pause() {
        player?.pause()
        playing = false
    }

    private func reset() {
        playing = false
        progress = 0
        player?.seek(to: .zero)
    }
}

/// A generic encrypted file: icon + name + size, download once, then open/share.
private struct FileAttachmentView: View {
    let a: ChatAttachment
    @EnvironmentObject private var app: AppState
    @StateObject private var loader = AttachmentLoader()

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "doc.fill")
                .font(.system(size: 26)).foregroundStyle(.skAccent.opacity(0.8))
            VStack(alignment: .leading, spacing: 2) {
                Text(a.name).font(.skSubhead.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                Text(AttachmentService.formattedSize(a.size))
                    .font(.skCaption).foregroundStyle(.white.opacity(0.5))
                if let error = loader.error {
                    Text(error).font(.skMicro).foregroundStyle(.orange)
                }
            }
            Spacer(minLength: 8)
            if loader.busy {
                ProgressView().controlSize(.small)
            } else if let url = loader.localURL {
                #if os(macOS)
                Button { NSWorkspace.shared.activateFileViewerSelecting([url]) } label: {
                    Image(systemName: "folder").font(.system(size: 17)).foregroundStyle(.white.opacity(0.75))
                }
                .buttonStyle(.plain).help("Show in Finder")
                #else
                ShareLink(item: url) {
                    Image(systemName: "square.and.arrow.up").font(.system(size: 17)).foregroundStyle(.white.opacity(0.75))
                }
                #endif
            } else {
                Button { Task { await loader.fetch(a, app: app) } } label: {
                    Image(systemName: "arrow.down.circle.fill").font(.system(size: 22)).foregroundStyle(.skAccent)
                }
                .buttonStyle(.plain).help("Download and decrypt")
            }
        }
        .padding(12)
        .frame(maxWidth: 340)
        .background(.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.white.opacity(0.08), lineWidth: 1))
    }
}

/// Keeps `UploadLimit` in step with the skwod in front: asked when a skwod comes to the front,
/// on reconnect, and before a file is checked if the last answer is more than a minute old.
@MainActor
enum UploadLimitSync {
    private static var asked: (workspace: String, at: Date)?

    static func refresh(_ app: AppState, force: Bool = false) async {
        guard let workspace = app.current?.id else { return }
        UploadLimit.activate(workspace: workspace)
        if !force, let asked, asked.workspace == workspace, Date().timeIntervalSince(asked.at) < 60 { return }
        guard let store = BlobStore(app: app), let answer = await store.uploadLimit() else { return }
        asked = (workspace, Date())
        UploadLimit.learned(answer, workspace: workspace)
    }
}

/// Decoded attachment thumbnails, kept: the base64 decode + image decode used to run in `body`
/// on the main thread every time a row re-rendered. Keyed by blob (bounded; evicted under
/// memory pressure).
enum AttachmentThumb {
    private final class Box { let image: Image; init(_ i: Image) { image = i } }
    private static let cache: NSCache<NSString, Box> = {
        let c = NSCache<NSString, Box>()
        c.countLimit = 300
        return c
    }()

    /// Full pictures decoded for the row, by the content they show (blob, digest and key).
    private static let inlineCache: NSCache<NSString, Box> = {
        let c = NSCache<NSString, Box>()
        c.countLimit = 60
        return c
    }()

    private static func inlineKey(_ a: ChatAttachment) -> NSString {
        AttachmentCacheName.fileName(blobId: a.blobId, digestB64: a.digestB64, keyB64: a.keyB64, safeName: "") as NSString
    }

    @MainActor static func inline(for a: ChatAttachment) -> Image? { inlineCache.object(forKey: inlineKey(a))?.image }

    /// Decode the fetched picture at `maxEdge`, bounded like every inbound image (`SafeImage`),
    /// off the main thread; only within the fixed in-memory bound.
    @MainActor static func decodeInline(_ a: ChatAttachment, from url: URL, maxEdge: Int) async -> Image? {
        guard a.size <= Int64(AttachmentLimits.inMemoryCap) else { return nil }
        let cg = await Task.detached(priority: .userInitiated) { () -> CGImage? in
            guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
            return SafeImage.decode(data, maxEdge: maxEdge)
        }.value
        guard let cg else { return nil }
        let img = Image(decorative: cg, scale: 1)
        inlineCache.setObject(Box(img), forKey: inlineKey(a))
        return img
    }

    @MainActor static func image(for a: ChatAttachment) -> Image? {
        guard let b64 = a.thumbB64 else { return nil }
        // The whole thumbnail decides the key (its SHA-256), with the blob it belongs to: two
        // attachments can never share an entry.
        let digest = SHA256.hash(data: Data(b64.utf8)).map { String(format: "%02x", $0) }.joined()
        let key = (a.blobId + ":" + digest) as NSString
        if let hit = cache.object(forKey: key) { return hit.image }
        guard let data = Data(base64Encoded: b64), let img = Image(data: data) else { return nil }
        cache.setObject(Box(img), forKey: key)
        return img
    }
}
