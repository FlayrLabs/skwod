import Foundation
import AVFoundation
import UniformTypeIdentifiers

/// Which sent files are audio/video, decided by what is IN them (build 54 review, H2), and what
/// leaves this device for each. Every file path ("Upload a file", drag and drop, paste, a Finder
/// path) goes through `prepare` before it is encrypted (`StreamedUpload.stage`).
///
/// Fail closed:
/// - A file is treated as media when its name says so (any audiovisual type) OR its first bytes
///   are a media container (ISO-BMFF / QuickTime, Matroska / WebM, RIFF / WAVE, FLV, MPEG-PS/TS,
///   ASF, Ogg, AIFF / AIFF-C, CAF, MXF) or a raw audio stream (an ID3 tag, MPEG audio frames,
///   FLAC, AC-3 / E-AC-3), whatever its
///   extension or the brand it claims. A tagged MP3 or FLAC renamed `.pdf` is audio: it goes
///   through the audio scrub (AAC, neutral name), never as a file with its tags.
/// - Media is a VIDEO unless it is PROVEN audio-only: every track AVFoundation lists is audio
///   and (ISO-BMFF) every track's handler in the `moov` is `soun`. A track that is anything else,
///   a container that can't be parsed, or no track at all: a video.
/// - A video is re-encoded with no metadata (`VideoScrub.scrub`) and refused if that fails.
///   Audio-only media is re-encoded the same way, audio only (`VideoScrub.scrubAudio`): its
///   container metadata (`udta`, `meta`/`ilst`, `©xyz` location, device) does not go along.
/// There is no "send the original" choice: media always goes scrubbed, or not at all.
enum MediaGate {
    enum Verdict: Equatable { case notMedia, video, audioOnly }
    enum Failure: Error, Equatable { case unreadable, tooLarge }

    struct Prepared: Equatable {
        /// The scrubbed copy (in `staging`; the caller removes it once it is encrypted).
        var url: URL
        /// The name it is sent under: `video-<now>.mov` / `audio-<now>.m4a`.
        var name: String
        var type: UTType
        var isVideo: Bool
    }

    /// Nil: not media, send the file as it is. Otherwise the scrubbed copy to send instead.
    /// Throws when it is media that can't be scrubbed (refused, never sent as it is).
    static func prepare(_ url: URL, declared: UTType?, staging: URL, maxBytes: Int, now: Date = Date()) async throws -> Prepared? {
        let verdict = await classify(url, declared: declared)
        let mime = parserMIME(url, declared: declared)
        let stamp = Int(now.timeIntervalSince1970)
        switch verdict {
        case .notMedia:
            return nil
        case .video:
            let out = staging.appendingPathComponent("src-\(UUID().uuidString).mov")
            do { try await VideoScrub.scrub(url, to: out, sourceMIME: mime) } catch { throw Failure.unreadable }
            try check(out, maxBytes: maxBytes)
            return Prepared(url: out, name: "video-\(stamp).mov", type: .quickTimeMovie, isVideo: true)
        case .audioOnly:
            let out = staging.appendingPathComponent("src-\(UUID().uuidString).m4a")
            do { try await VideoScrub.scrubAudio(url, to: out, sourceMIME: mime) } catch { throw Failure.unreadable }
            try check(out, maxBytes: maxBytes)
            return Prepared(url: out, name: "audio-\(stamp).m4a", type: .mpeg4Audio, isVideo: false)
        }
    }

    private static func check(_ out: URL, maxBytes: Int) throws {
        guard let size = (try? out.resourceValues(forKeys: [.fileSizeKey]))?.fileSize else {
            try? FileManager.default.removeItem(at: out); throw Failure.unreadable
        }
        if size > maxBytes { try? FileManager.default.removeItem(at: out); throw Failure.tooLarge }
    }

    static func classify(_ url: URL, declared: UTType?) async -> Verdict {
        let head = (try? readHead(url, count: MediaSniff.headBytes)) ?? Data()
        let size = UInt64((try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0)
        let container = MediaSniff.container(head, fileSize: size)
        let named = declared?.conforms(to: .audiovisualContent) == true
        guard container != nil || named else { return .notMedia }
        // What AVFoundation sees in it.
        let asset = VideoScrub.asset(url, mime: parserMIME(url, declared: declared, container: container))
        guard let tracks = try? await asset.load(.tracks), !tracks.isEmpty,
              tracks.allSatisfy({ $0.mediaType == .audio }) else { return .video }
        // ISO-BMFF / QuickTime: the handler of every track, read from the file itself.
        if container == .isoBMFF {
            guard let handlers = try? MediaSniff.trackHandlers(url), !handlers.isEmpty,
                  handlers.allSatisfy({ $0 == "soun" }) else { return .video }
        } else if let container, !container.mayBeAudioOnly {
            // Matroska, FLV, MPEG-PS/TS, ASF: no audio-only proof here beyond AVFoundation's, and
            // AVFoundation reads none of them anyway. Treated as video (refused if unreadable).
            return .video
        }
        return .audioOnly
    }

    /// The parser AVFoundation should use when the name doesn't name an audiovisual type (a
    /// movie named `.bin`, an MP3 named `.pdf`): AVFoundation picks it by the extension
    /// otherwise, and reads nothing. Nil: by the name.
    static func parserMIME(_ url: URL, declared: UTType?, container: MediaSniff.Container? = nil) -> String? {
        guard declared?.conforms(to: .audiovisualContent) != true else { return nil }
        let found = container ?? {
            let head = (try? readHead(url, count: MediaSniff.headBytes)) ?? Data()
            let size = UInt64((try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0)
            return MediaSniff.container(head, fileSize: size)
        }()
        return found?.parserMIME
    }

    private static func readHead(_ url: URL, count: Int) throws -> Data {
        let h = try FileHandle(forReadingFrom: url)
        defer { try? h.close() }
        return try h.read(upToCount: count) ?? Data()
    }
}

/// Media containers by their first bytes, and the track handlers of an ISO-BMFF file. Pure.
enum MediaSniff {
    enum Container: Equatable {
        case isoBMFF, matroska, riff, flv, mpegPS, mpegTS, asf, ogg
        /// RIFF / RF64 of form `WAVE`.
        case wave
        /// MPEG audio (an MP3): an ID3v2 tag, or two consecutive valid MPEG audio frames.
        case mpegAudio
        /// `fLaC` (possibly behind an ID3v2 tag).
        case flac
        /// Build 54 review (L7): AIFF / AIFF-C (`FORM` … `AIFF`/`AIFC`) — its `NAME`, `AUTH`,
        /// `ANNO` and `(c) ` chunks are text the recorder wrote.
        case aiff
        /// Core Audio Format (`caff`): an `info` chunk of free key/value text, a `uuid` chunk.
        case caf
        /// MXF (SMPTE 377 partition pack): broadcast video with descriptive metadata.
        case mxf
        /// A raw AC-3 or E-AC-3 stream (sync word `0B 77`, two frames one frame apart).
        case ac3, eac3

        /// A container that may hold only sound, so `MediaGate.classify` may prove it audio-only
        /// (the others are treated as video).
        var mayBeAudioOnly: Bool { [.riff, .ogg, .wave, .mpegAudio, .flac, .aiff, .caf, .ac3, .eac3].contains(self) }

        /// The MIME type that makes AVFoundation parse it whatever the file is called.
        var parserMIME: String? {
            switch self {
            case .isoBMFF: "video/quicktime"
            case .wave: "audio/wav"
            case .mpegAudio: "audio/mpeg"
            case .flac: "audio/flac"
            case .aiff: "audio/aiff"
            case .caf: "audio/x-caf"
            case .ac3: "audio/ac3"
            case .eac3: "audio/eac3"
            default: nil
            }
        }
    }

    /// How many first bytes `container` looks at (enough for an ID3 header and two MPEG audio
    /// frames of the largest size, 1441 bytes at 320 kb/s and 32 kHz).
    static let headBytes = 4096

    /// The container these first bytes start, whatever brand or extension it claims.
    /// `fileSize`: the whole file's size (a box size larger than the file is not a box).
    static func container(_ head: Data, fileSize: UInt64) -> Container? {
        let b = [UInt8](head.prefix(headBytes))
        func ascii(_ r: Range<Int>) -> String? {
            guard r.upperBound <= b.count else { return nil }
            return String(bytes: b[r], encoding: .isoLatin1)
        }
        // ISO-BMFF / QuickTime: a first box whose size fits the file and whose type only a
        // movie file starts with (any brand: the brand is not trusted).
        if b.count >= 8, let t = ascii(4..<8),
           ["ftyp", "moov", "mdat", "wide", "free", "skip", "pnot", "uuid", "styp", "sidx", "moof"].contains(t) {
            let size = UInt64(b[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
            if size == 0 || size == 1 || (size >= 8 && size <= fileSize) { return .isoBMFF }
        }
        if b.starts(with: [0x1A, 0x45, 0xDF, 0xA3]) { return .matroska }
        if ascii(0..<4) == "RIFF" || ascii(0..<4) == "RF64" { return ascii(8..<12) == "WAVE" ? .wave : .riff }
        if ascii(0..<4) == "fLaC" { return .flac }
        if ascii(0..<4) == "FORM", ["AIFF", "AIFC"].contains(ascii(8..<12)) { return .aiff }
        if ascii(0..<4) == "caff", b.count >= 6, b[4] == 0, b[5] == 1 { return .caf }
        // The MXF partition pack key (the 14th byte says header / body / footer).
        if b.starts(with: [0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01]) { return .mxf }
        if let dolby = dolbyAudio(b) { return dolby }
        if let audio = rawAudio(b) { return audio }
        if ascii(0..<3) == "FLV", b.count > 3, b[3] == 1 { return .flv }
        if b.starts(with: [0x00, 0x00, 0x01, 0xBA]) || b.starts(with: [0x00, 0x00, 0x01, 0xB3]) { return .mpegPS }
        // A transport stream: a sync byte every 188 bytes (192 with a timecode prefix: .m2ts).
        // (Text that happens to have a "G" there is not one: a stream is binary.)
        let binary = b.contains { $0 < 0x09 || ($0 > 0x0D && $0 < 0x20) || $0 >= 0x80 }
        if binary, b.count > 376, b[0] == 0x47, b[188] == 0x47, b[376] == 0x47 { return .mpegTS }
        if binary, b.count > 388, b[4] == 0x47, b[196] == 0x47, b[388] == 0x47 { return .mpegTS }
        if b.starts(with: [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11]) { return .asf }
        if ascii(0..<4) == "OggS" { return .ogg }
        return nil
    }

    /// An ID3v2 tag (and what follows it: FLAC or MPEG audio), or a bare MPEG audio stream —
    /// two valid frame headers one frame apart. A lone `FF Ex` (a UTF-16 byte-order mark, a
    /// binary file) is not one.
    static func rawAudio(_ b: [UInt8]) -> Container? {
        // ID3v2: "ID3", version 2–4, a revision, flags, and a 4-byte syncsafe size.
        if b.count >= 10, b[0] == 0x49, b[1] == 0x44, b[2] == 0x33, (2...4).contains(b[3]), b[4] != 0xFF,
           b[6..<10].allSatisfy({ $0 < 0x80 }) {
            let size = b[6..<10].reduce(0) { $0 << 7 | Int($1) } + 10 + (b[5] & 0x10 != 0 ? 10 : 0)
            if size + 4 <= b.count, b[size..<size + 4].elementsEqual(Array("fLaC".utf8)) { return .flac }
            // Whatever follows (often past the first bytes: cover art) is sent as audio — fail
            // closed: the scrub decodes it or the file is refused.
            return .mpegAudio
        }
        if let first = mpegFrameLength(b, at: 0), let _ = mpegFrameLength(b, at: first, like: b[1]) { return .mpegAudio }
        return nil
    }

    /// A raw AC-3 or E-AC-3 stream: a valid sync frame at the start and, where the next one
    /// falls inside the first bytes, a second sync word exactly one frame on.
    static func dolbyAudio(_ b: [UInt8]) -> Container? {
        guard let (length, kind) = dolbyFrame(b, at: 0) else { return nil }
        if length + 2 > b.count { return kind }   // the next frame lies beyond what was read
        guard let (_, next) = dolbyFrame(b, at: length), next == kind else { return nil }
        return kind
    }

    /// The byte length and kind of the AC-3 / E-AC-3 sync frame at `i`, if valid (ATSC A/52).
    static func dolbyFrame(_ b: [UInt8], at i: Int) -> (Int, Container)? {
        guard i >= 0, i + 6 <= b.count, b[i] == 0x0B, b[i + 1] == 0x77 else { return nil }
        let bsid = b[i + 5] >> 3
        if bsid <= 10 {
            // AC-3: fscod (2 bits) and frmsizecod (6 bits) in byte 4; words per frame by table.
            let fscod = Int(b[i + 4] >> 6), code = Int(b[i + 4] & 0x3F)
            guard fscod < 3, code < 38 else { return nil }
            let words48 = [64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896, 1024, 1152, 1280]
            let words44 = [69, 87, 104, 121, 139, 174, 208, 243, 278, 348, 417, 487, 557, 696, 835, 975, 1114, 1253, 1393]
            let words32 = [96, 120, 144, 168, 192, 240, 288, 336, 384, 480, 576, 672, 768, 960, 1152, 1344, 1536, 1728, 1920]
            let words = [words48, words44, words32][fscod][code / 2] + (fscod == 1 ? code % 2 : 0)
            return (words * 2, .ac3)
        }
        if (11...16).contains(bsid) {
            // E-AC-3: strmtyp (2) substreamid (3) frmsiz (11): the frame is (frmsiz + 1) words.
            let frmsiz = (Int(b[i + 2] & 0x07) << 8) | Int(b[i + 3])
            guard b[i + 4] >> 6 != 3 || (b[i + 4] >> 4) & 0x3 != 3 else { return nil }   // fscod 3 needs fscod2 < 3
            return ((frmsiz + 1) * 2, .eac3)
        }
        return nil
    }

    /// The length of the MPEG audio frame whose header is at `i`, if it is a valid one (and, with
    /// `like`, of the same version and layer as the frame whose second header byte that is).
    static func mpegFrameLength(_ b: [UInt8], at i: Int, like: UInt8? = nil) -> Int? {
        guard i >= 0, i + 4 <= b.count, b[i] == 0xFF, b[i + 1] & 0xE0 == 0xE0 else { return nil }
        let version = (b[i + 1] >> 3) & 0x3   // 0: MPEG 2.5, 1: reserved, 2: MPEG 2, 3: MPEG 1
        let layer = (b[i + 1] >> 1) & 0x3     // 1: III, 2: II, 3: I, 0: reserved
        let rateIndex = Int(b[i + 2] >> 4), sampleIndex = Int((b[i + 2] >> 2) & 0x3), pad = Int((b[i + 2] >> 1) & 0x1)
        guard version != 1, layer != 0, rateIndex != 0, rateIndex != 15, sampleIndex != 3, b[i + 3] & 0x3 != 2 else { return nil }
        if let like, like & 0x1E != b[i + 1] & 0x1E { return nil }
        let v1 = version == 3
        let kbps: [Int]
        switch (v1, layer) {
        case (true, 3): kbps = [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448]
        case (true, 2): kbps = [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384]
        case (true, _): kbps = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
        case (false, 3): kbps = [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256]
        default: kbps = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]
        }
        let rates = [[11025, 12000, 8000], [], [22050, 24000, 16000], [44100, 48000, 32000]][Int(version)]
        let bitrate = kbps[rateIndex] * 1000, sampleRate = rates[sampleIndex]
        let length = layer == 3 ? (12 * bitrate / sampleRate + pad) * 4
            : (layer == 1 && !v1 ? 72 : 144) * bitrate / sampleRate + pad
        return length >= 4 ? length : nil
    }

    enum ParseError: Error { case malformed, noMovie, tooLarge }

    /// Handler type (`vide`, `soun`, `meta`, …) of every `trak` in the file's `moov`. Throws on
    /// anything that does not parse cleanly, on no `moov`, on two, or on a track without one.
    static func trackHandlers(_ url: URL, maxMoov: Int = 64 * 1024 * 1024) throws -> [String] {
        let h = try FileHandle(forReadingFrom: url)
        defer { try? h.close() }
        let end = try h.seekToEnd()
        var offset: UInt64 = 0
        var moov: Data?
        while offset < end {
            try h.seek(toOffset: offset)
            guard let header = try h.read(upToCount: 16), header.count >= 8 else { throw ParseError.malformed }
            var size = UInt64(be32(header, 0))
            let type = String(bytes: header[header.startIndex + 4..<header.startIndex + 8], encoding: .isoLatin1) ?? ""
            var headerLen: UInt64 = 8
            if size == 1 {
                guard header.count >= 16 else { throw ParseError.malformed }
                size = be64(header, 8); headerLen = 16
            } else if size == 0 {
                size = end - offset
            }
            guard size >= headerLen, offset + size <= end else { throw ParseError.malformed }
            if type == "moov" {
                guard moov == nil else { throw ParseError.malformed }
                guard size - headerLen <= UInt64(maxMoov) else { throw ParseError.tooLarge }
                try h.seek(toOffset: offset + headerLen)
                guard let body = try h.read(upToCount: Int(size - headerLen)), body.count == Int(size - headerLen) else { throw ParseError.malformed }
                moov = body
            }
            offset += size
        }
        guard let moov else { throw ParseError.noMovie }
        var handlers: [String] = []
        for trak in try boxes(moov) where trak.type == "trak" {
            guard let mdia = try boxes(trak.body).first(where: { $0.type == "mdia" }),
                  let hdlr = try boxes(mdia.body).first(where: { $0.type == "hdlr" }), hdlr.body.count >= 12,
                  let handler = String(bytes: hdlr.body[hdlr.body.startIndex + 8..<hdlr.body.startIndex + 12], encoding: .isoLatin1)
            else { throw ParseError.malformed }
            handlers.append(handler)
        }
        return handlers
    }

    /// The child boxes of `data`, which must be exactly a run of boxes.
    static func boxes(_ data: Data) throws -> [(type: String, body: Data)] {
        var out: [(String, Data)] = []
        var i = 0
        let n = data.count
        while i < n {
            guard n - i >= 8 else { throw ParseError.malformed }
            var size = Int(be32(data, i))
            var headerLen = 8
            if size == 1 {
                guard n - i >= 16 else { throw ParseError.malformed }
                let big = be64(data, i + 8)
                guard big <= UInt64(n) else { throw ParseError.malformed }
                size = Int(big); headerLen = 16
            } else if size == 0 {
                size = n - i
            }
            guard size >= headerLen, size <= n - i else { throw ParseError.malformed }
            let s = data.startIndex + i
            let type = String(bytes: data[s + 4..<s + 8], encoding: .isoLatin1) ?? ""
            out.append((type, data.subdata(in: (s + headerLen)..<(s + size))))
            i += size
        }
        return out
    }

    private static func be32(_ d: Data, _ i: Int) -> UInt32 {
        let s = d.startIndex + i
        return d[s..<s + 4].reduce(0) { $0 << 8 | UInt32($1) }
    }

    private static func be64(_ d: Data, _ i: Int) -> UInt64 {
        let s = d.startIndex + i
        return d[s..<s + 8].reduce(0) { $0 << 8 | UInt64($1) }
    }
}
