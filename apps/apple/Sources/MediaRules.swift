import Foundation
import UniformTypeIdentifiers

/// What the photo-library picker hands back, and where it goes. Foundation only, so the logic
/// tests compile it.
enum PickedMediaRoute: Equatable {
    /// Pixels: re-encoded (metadata stripped) and sent as a photo.
    case image
    /// A movie: copied to a file this app owns (metadata filtered) and sent like a file.
    case movie
    /// Nothing this composer can send.
    case unsupported

    /// `contentTypes` are the item's types as the picker lists them (best first). A Live Photo
    /// lists an image type too and goes as its still. A movie goes only where files can be sent.
    static func route(contentTypes: [UTType], moviesAllowed: Bool) -> PickedMediaRoute {
        if contentTypes.contains(where: { $0.conforms(to: .image) }) { return .image }
        if contentTypes.contains(where: { $0.conforms(to: .movie) || $0.conforms(to: .video) }) {
            return moviesAllowed ? .movie : .unsupported
        }
        return .unsupported
    }
}

/// Whether the camera may be shown now. The system asks the first time on its own, but a camera
/// presented after the user said no is a black screen with no explanation: say so instead.
enum CameraGate: Equatable {
    case present
    case ask
    case refused

    enum Status { case notDetermined, authorized, denied, restricted }

    static func decide(_ status: Status) -> CameraGate {
        switch status {
        case .authorized: return .present
        case .notDetermined: return .ask
        case .denied, .restricted: return .refused
        }
    }
}

/// An animated picture is sent without being re-encoded (that would freeze it), so what it may
/// carry besides its frames is an ALLOWLIST (Android's `AnimatedImageRules` is the same):
/// - GIF: image descriptors (with colour tables and data), graphic control (0xF9) and plain text
///   (0x01) extensions, the NETSCAPE2.0 / ANIMEXTS1.0 looping blocks, and the trailer — nothing
///   after it. Anything else (a comment, any other application block such as XMP) refuses it.
/// - WebP: VP8X, ANIM, ANMF, VP8, VP8L and ALPH chunks are kept (inside an ANMF frame, only
///   ALPH, VP8 and VP8L sub-chunks); every other chunk (EXIF, XMP,
///   an ICC profile — whose description is free text — or anything unknown) is dropped and the
///   file rewritten, with VP8X's flags for them cleared.
enum AnimatedImageRules {
    private static func starts(_ d: [UInt8], _ at: Int, _ s: String) -> Bool {
        let b = Array(s.utf8)
        return at >= 0 && at + b.count <= d.count && Array(d[at..<at + b.count]) == b
    }

    static func isGIF(_ d: Data) -> Bool { let b = [UInt8](d.prefix(6)); return starts(b, 0, "GIF87a") || starts(b, 0, "GIF89a") }
    static func isWebP(_ d: Data) -> Bool { let b = [UInt8](d.prefix(12)); return starts(b, 0, "RIFF") && starts(b, 8, "WEBP") }

    /// The picture as it may be sent, or nil to refuse it. Not a GIF or WebP: unchanged.
    static func clean(_ data: Data) -> Data? {
        let d = [UInt8](data)
        if isWebP(data) { return cleanWebP(d).map { Data($0) } }
        if isGIF(data) { return gifAllowed(d) ? data : nil }
        return data
    }

    private static let webpKeep: Set<String> = ["VP8X", "ANIM", "VP8 ", "VP8L", "ALPH"]   // ANMF: `cleanFrame`

    /// An ANMF payload with only its 16-byte header and ALPH/VP8/VP8L sub-chunks; nil if broken.
    private static func cleanFrame(_ d: [UInt8], from: Int, to: Int) -> [UInt8]? {
        guard to - from >= 16 else { return nil }
        var out = Array(d[from..<from + 16])
        var at = from + 16
        var image = false
        while at < to {
            guard at + 8 <= to else { return nil }
            let id = String(decoding: d[at..<at + 4], as: UTF8.self)
            let n = le32(d, at + 4)
            let padded = n + (n & 1)
            guard at + 8 + padded <= to else { return nil }
            if ["ALPH", "VP8 ", "VP8L"].contains(id) { out += d[at..<at + 8 + padded]; if id != "ALPH" { image = true } }
            at += 8 + padded
        }
        return image ? out : nil
    }

    private static func le32(_ d: [UInt8], _ i: Int) -> Int {
        Int(d[i]) | Int(d[i + 1]) << 8 | Int(d[i + 2]) << 16 | Int(d[i + 3]) << 24
    }

    private static func cleanWebP(_ d: [UInt8]) -> [UInt8]? {
        guard d.count >= 12 else { return nil }
        let end = 8 + le32(d, 4)
        guard end <= d.count, end >= 12 else { return nil }
        var body: [UInt8] = []
        var at = 12
        var sawImage = false
        while at < end {
            guard at + 8 <= end else { return nil }
            let id = String(decoding: d[at..<at + 4], as: UTF8.self)
            let n = le32(d, at + 4)
            let padded = n + (n & 1)
            guard n >= 0, at + 8 + padded <= end else { return nil }
            if id == "ANMF" {
                // A frame: its 16-byte header, then sub-chunks — themselves an allowlist.
                guard let frame = cleanFrame(d, from: at + 8, to: at + 8 + n) else { return nil }
                body += Array("ANMF".utf8) + withUnsafeBytes(of: UInt32(frame.count).littleEndian, Array.init) + frame
                if frame.count % 2 == 1 { body.append(0) }
                sawImage = true
            } else if webpKeep.contains(id) {
                var c = Array(d[at..<at + 8 + padded])
                if id == "VP8X", c.count > 8 { c[8] &= ~UInt8(0x20 | 0x08 | 0x04) }
                body += c
                if id != "VP8X" && id != "ANIM" { sawImage = true }
            }
            at += 8 + padded
        }
        guard sawImage else { return nil }
        let size = UInt32(4 + body.count)
        return Array("RIFF".utf8) + withUnsafeBytes(of: size.littleEndian, Array.init) + Array("WEBP".utf8) + body
    }

    private static func gifAllowed(_ d: [UInt8]) -> Bool {
        guard d.count >= 13 else { return false }
        var at = 13
        if d[10] & 0x80 != 0 { at += 3 * (1 << (Int(d[10] & 0x07) + 1)) }
        func skipSubBlocks(_ from: Int) -> Int? {
            var i = from
            while true { guard i < d.count else { return nil }; let n = Int(d[i]); i += 1 + n; if n == 0 { return i } }
        }
        while at < d.count {
            switch d[at] {
            case 0x3B: return at == d.count - 1
            case 0x21:
                guard at + 2 <= d.count else { return false }
                switch d[at + 1] {
                case 0xF9, 0x01: break
                case 0xFF:
                    guard at + 14 <= d.count, d[at + 2] == 11,
                          starts(d, at + 3, "NETSCAPE2.0") || starts(d, at + 3, "ANIMEXTS1.0") else { return false }
                default: return false
                }
                guard let next = skipSubBlocks(at + 2) else { return false }
                at = next
            case 0x2C:
                guard at + 10 <= d.count else { return false }
                var i = at + 10
                if d[at + 9] & 0x80 != 0 { i += 3 * (1 << (Int(d[at + 9] & 0x07) + 1)) }
                guard let next = skipSubBlocks(i + 1) else { return false }
                at = next
            default: return false
            }
        }
        return false
    }
}
