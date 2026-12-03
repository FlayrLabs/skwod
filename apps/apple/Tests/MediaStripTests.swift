import XCTest
import AVFoundation
import ImageIO
import UniformTypeIdentifiers

/// Build 54: a photo and a video leave this device carrying nothing that says where, when or on
/// what they were taken — checked on real files written here with that metadata in them.
final class MediaStripTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("media-strip-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    private static let secrets = ["iPhone 99", "40.7128", "back-wide", "SecretCam", "2026:11:30", "2026-11-30"]

    private func contains(_ data: Data, _ s: String) -> Bool { data.range(of: Data(s.utf8)) != nil }

    // MARK: video

    private func item(_ id: AVMetadataIdentifier, _ v: String) -> AVMetadataItem {
        let m = AVMutableMetadataItem()
        m.identifier = id; m.value = v as NSString; m.dataType = kCMMetadataBaseDataType_UTF8 as String
        return m
    }

    /// A one-second QuickTime movie (video + audio) as a phone writes it: place, make, model,
    /// software and date at file level (both keyspaces), a camera id on the video track.
    private func sampleMovie(video withVideo: Bool = true) async throws -> URL {
        let url = dir.appendingPathComponent(withVideo ? "sample.mov" : "sample-audio.mov")
        let w = try AVAssetWriter(outputURL: url, fileType: .mov)
        w.metadata = [item(.quickTimeMetadataLocationISO6709, "+40.7128-074.0060+010.000/"),
                      item(.quickTimeMetadataModel, "iPhone 99"), item(.quickTimeMetadataMake, "SecretCam"),
                      item(.quickTimeMetadataSoftware, "26.1"), item(.quickTimeMetadataCreationDate, "2026-11-30T10:00:00-0500"),
                      item(.quickTimeUserDataLocationISO6709, "+40.7128-074.0060/"), item(.quickTimeUserDataMake, "SecretCam")]
        let v = AVAssetWriterInput(mediaType: .video, outputSettings: [AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: 64, AVVideoHeightKey: 48])
        v.metadata = [item(.quickTimeMetadataCameraIdentifier, "back-wide")]
        v.transform = CGAffineTransform(rotationAngle: .pi / 2)
        let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: v, sourcePixelBufferAttributes: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: 64, kCVPixelBufferHeightKey as String: 48])
        let a = AVAssetWriterInput(mediaType: .audio, outputSettings: [AVFormatIDKey: kAudioFormatMPEG4AAC, AVNumberOfChannelsKey: 1, AVSampleRateKey: 44100])
        // A timed-metadata track, as a phone records a moving location.
        let specs = [[kCMMetadataFormatDescriptionMetadataSpecificationKey_Identifier as String:
                        AVMetadataIdentifier.quickTimeMetadataLocationISO6709.rawValue,
                      kCMMetadataFormatDescriptionMetadataSpecificationKey_DataType as String: kCMMetadataBaseDataType_UTF8 as String]]
        var mdFormat: CMFormatDescription?
        CMMetadataFormatDescriptionCreateWithMetadataSpecifications(allocator: nil, metadataType: kCMMetadataFormatType_Boxed,
                                                                   metadataSpecifications: specs as CFArray, formatDescriptionOut: &mdFormat)
        let m = AVAssetWriterInput(mediaType: .metadata, outputSettings: nil, sourceFormatHint: mdFormat)
        let mAdaptor = AVAssetWriterInputMetadataAdaptor(assetWriterInput: m)
        if withVideo { w.add(v) }
        w.add(a)
        if withVideo { w.add(m) }
        XCTAssertTrue(w.startWriting())
        w.startSession(atSourceTime: .zero)
        for i in 0..<(withVideo ? 10 : 0) {
            while !v.isReadyForMoreMediaData { try await Task.sleep(for: .milliseconds(1)) }
            var pb: CVPixelBuffer?
            CVPixelBufferPoolCreatePixelBuffer(nil, adaptor.pixelBufferPool!, &pb)
            adaptor.append(pb!, withPresentationTime: CMTime(value: CMTimeValue(i), timescale: 10))
        }
        var asbd = AudioStreamBasicDescription(mSampleRate: 44100, mFormatID: kAudioFormatLinearPCM,
                                               mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
                                               mBytesPerPacket: 2, mFramesPerPacket: 1, mBytesPerFrame: 2, mChannelsPerFrame: 1,
                                               mBitsPerChannel: 16, mReserved: 0)
        var fmt: CMAudioFormatDescription?
        CMAudioFormatDescriptionCreate(allocator: nil, asbd: &asbd, layoutSize: 0, layout: nil, magicCookieSize: 0,
                                       magicCookie: nil, extensions: nil, formatDescriptionOut: &fmt)
        for c in 0..<10 {
            let n = 4410
            var bb: CMBlockBuffer?
            CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: n * 2, blockAllocator: nil,
                                               customBlockSource: nil, offsetToData: 0, dataLength: n * 2,
                                               flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &bb)
            CMBlockBufferFillDataBytes(with: 0, blockBuffer: bb!, offsetIntoDestination: 0, dataLength: n * 2)
            var sb: CMSampleBuffer?
            CMAudioSampleBufferCreateReadyWithPacketDescriptions(allocator: nil, dataBuffer: bb!, formatDescription: fmt!, sampleCount: n,
                                                                 presentationTimeStamp: CMTime(value: CMTimeValue(c * n), timescale: 44100),
                                                                 packetDescriptions: nil, sampleBufferOut: &sb)
            while !a.isReadyForMoreMediaData { try await Task.sleep(for: .milliseconds(1)) }
            a.append(sb!)
        }
        if withVideo {
            while !m.isReadyForMoreMediaData { try await Task.sleep(for: .milliseconds(1)) }
            XCTAssertTrue(mAdaptor.append(AVTimedMetadataGroup(items: [item(.quickTimeMetadataLocationISO6709, "+40.7128-074.0060+010.000/")],
                                                               timeRange: CMTimeRange(start: .zero, duration: CMTime(value: 1, timescale: 1)))))
            v.markAsFinished(); m.markAsFinished()
        }
        a.markAsFinished()
        await w.finishWriting()
        XCTAssertEqual(w.status, .completed)
        return url
    }

    func testVideoLeavesWithNoMetadataAtAll() async throws {
        let src = try await sampleMovie()
        let before = try await VideoScrub.leftover(src)
        XCTAssertTrue(before.contains { $0.contains("location") }, "the sample must carry a location: \(before)")
        XCTAssertTrue(before.contains { $0.contains("model") })
        XCTAssertTrue(before.contains("track:meta"), "the sample must carry a timed-metadata track: \(before)")

        let out = dir.appendingPathComponent("clean.mov")
        try await VideoScrub.scrub(src, to: out)
        let after = try await VideoScrub.leftover(out)
        XCTAssertEqual(after, [])
        // Not merely unlisted: the bytes are gone from the file.
        let bytes = try Data(contentsOf: out)
        for s in Self.secrets { XCTAssertFalse(contains(bytes, s), "\(s) survived") }
        // The pictures and the sound are still there, the right way up.
        let asset = AVURLAsset(url: out)
        let tracks = try await asset.load(.tracks)
        XCTAssertEqual(Set(tracks.map(\.mediaType)), [.video, .audio])
        let video = try XCTUnwrap(tracks.first { $0.mediaType == .video })
        let t = try await video.load(.preferredTransform)
        XCTAssertEqual(t.b, 1, accuracy: 0.001)
        let duration = try await asset.load(.duration).seconds
        XCTAssertEqual(duration, 1.0, accuracy: 0.15)
    }

    func testEncodedSizeKeepsTheShapeUnder1080p() {
        XCTAssertEqual(VideoScrub.outputSize(natural: CGSize(width: 3840, height: 2160), transform: .identity), CGSize(width: 1920, height: 1080))
        // A portrait phone video: stored landscape with a 90° transform; the cap is on the long edge.
        XCTAssertEqual(VideoScrub.outputSize(natural: CGSize(width: 3840, height: 2160), transform: CGAffineTransform(rotationAngle: .pi / 2)),
                       CGSize(width: 1920, height: 1080))
        XCTAssertEqual(VideoScrub.outputSize(natural: CGSize(width: 640, height: 480), transform: .identity), CGSize(width: 640, height: 480))
        XCTAssertEqual(VideoScrub.outputSize(natural: CGSize(width: 1281, height: 721), transform: .identity), CGSize(width: 1282, height: 722))
    }

    func testSomethingThatIsNotAVideoIsRefused() async {
        let junk = dir.appendingPathComponent("junk.mov")
        try? Data("not a movie".utf8).write(to: junk)
        do {
            try await VideoScrub.scrub(junk, to: dir.appendingPathComponent("out.mov"))
            XCTFail("refused expected")
        } catch {
            XCTAssertEqual(error as? VideoScrub.Failure, .unreadable)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("out.mov").path))
    }

    // MARK: photo

    /// A JPEG as a camera writes it: GPS, make/model/software, lens, capture time.
    private func samplePhoto() throws -> Data {
        let ctx = CGContext(data: nil, width: 64, height: 48, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        ctx.setFillColor(CGColor(red: 0.2, green: 0.5, blue: 0.8, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: 64, height: 48))
        let image = ctx.makeImage()!
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        let props: [CFString: Any] = [
            kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 40.7128, kCGImagePropertyGPSLatitudeRef: "N",
                                            kCGImagePropertyGPSLongitude: 74.006, kCGImagePropertyGPSLongitudeRef: "W"],
            kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFMake: "SecretCam", kCGImagePropertyTIFFModel: "iPhone 99",
                                             kCGImagePropertyTIFFSoftware: "26.1"],
            kCGImagePropertyExifDictionary: [kCGImagePropertyExifDateTimeOriginal: "2026:11:30 10:00:00",
                                             kCGImagePropertyExifLensModel: "back-wide"],
        ]
        CGImageDestinationAddImage(dest, image, props as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    func testPhotoLeavesAsPixelsOnly() throws {
        let src = try samplePhoto()
        XCTAssertTrue(SafeImage.hasPrivateMetadata(src))
        XCTAssertTrue(contains(src, "iPhone 99"))
        let clean = try XCTUnwrap(SafeImage.stripped(src))
        XCTAssertEqual(clean.type, .jpeg)
        XCTAssertFalse(SafeImage.hasPrivateMetadata(clean.data))
        for s in Self.secrets { XCTAssertFalse(contains(clean.data, s), "\(s) survived") }
        let props = CGImageSourceCopyPropertiesAtIndex(CGImageSourceCreateWithData(clean.data as CFData, nil)!, 0, nil) as? [CFString: Any] ?? [:]
        XCTAssertNil(props[kCGImagePropertyGPSDictionary])
        XCTAssertNil((props[kCGImagePropertyTIFFDictionary] as? [CFString: Any])?[kCGImagePropertyTIFFModel])
    }

    // MARK: animated pictures (allowlist)

    private func b(_ v: Int...) -> [UInt8] { v.map { UInt8($0) } }
    private var plainGIF: [UInt8] {
        Array("GIF89a".utf8) + b(1, 0, 1, 0, 0x80, 0, 0) + b(0, 0, 0, 0xFF, 0xFF, 0xFF)
            + b(0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0) + b(2, 2, 0x44, 0x01, 0) + b(0x3B)
    }
    private func gif(with block: [UInt8]) -> Data { Data(Array(plainGIF[0..<19]) + block + Array(plainGIF[19...])) }

    func testGIFKeepsOnlyFramesAndLooping() {
        XCTAssertEqual(AnimatedImageRules.clean(Data(plainGIF)), Data(plainGIF))
        let ok = gif(with: b(0x21, 0xFF, 11) + Array("NETSCAPE2.0".utf8) + b(3, 1, 0, 0, 0) + b(0x21, 0xF9, 4, 0, 10, 0, 0, 0))
        XCTAssertEqual(AnimatedImageRules.clean(ok), ok)
        let bad: [Data] = [
            gif(with: b(0x21, 0xFE, 4) + Array("home".utf8) + b(0)),                                   // comment
            gif(with: b(0x21, 0xFF, 11) + Array("XMP DataXMP".utf8) + b(3) + Array("xmp".utf8) + b(0)), // XMP
            gif(with: b(0x21, 0xFF, 11) + Array("ACMEDATA1.0".utf8) + b(2, 7, 7, 0)),                   // unknown app
            gif(with: b(0x21, 0x99, 1, 5, 0)),                                                          // unknown label
            Data(plainGIF + Array("GPS 40.7128".utf8)),                                                 // after the end
        ]
        for d in bad { XCTAssertNil(AnimatedImageRules.clean(d)) }
        // 0x21 0xFE inside image data is image data.
        let tricky = Data(Array(plainGIF[0..<29]) + b(2, 2, 0x21, 0xFE, 0) + b(0x3B))
        XCTAssertEqual(AnimatedImageRules.clean(tricky), tricky)
    }

    private func chunk(_ id: String, _ body: [UInt8]) -> [UInt8] {
        Array(id.utf8) + b(body.count, 0, 0, 0) + body + (body.count % 2 == 1 ? b(0) : [])
    }
    private func webp(_ chunks: [UInt8]...) -> Data {
        let payload = Array("WEBP".utf8) + chunks.flatMap { $0 }
        return Data(Array("RIFF".utf8) + b(payload.count & 0xFF, (payload.count >> 8) & 0xFF, 0, 0) + payload)
    }

    func testWebPIsRewrittenWithItsFramesOnly() {
        let vp8x = { (f: Int) in self.chunk("VP8X", self.b(f, 0, 0, 0, 9, 0, 0, 9, 0, 0)) }
        let anim = chunk("ANIM", [UInt8](repeating: 0, count: 6))
        let vp8 = chunk("VP8 ", [UInt8](repeating: 7, count: 10))
        let frame = chunk("ANMF", [UInt8](repeating: 0, count: 16) + vp8)
        let plain = webp(vp8x(0x02), anim, frame)
        XCTAssertEqual(AnimatedImageRules.clean(plain), plain)
        let loaded = webp(vp8x(0x02 | 0x08 | 0x04 | 0x20), chunk("ICCP", Array("desc: someone's phone".utf8)), anim, frame,
                          chunk("EXIF", Array("GPS 40.7128".utf8)), chunk("XMP ", Array("<x:xmpmeta/>".utf8)), chunk("ZZZZ", b(1, 2, 3)))
        XCTAssertEqual(AnimatedImageRules.clean(loaded), plain)
        // Metadata hidden inside a frame is dropped too (only ALPH/VP8/VP8L stay in an ANMF).
        let hidden = webp(vp8x(0x02), anim, chunk("ANMF", [UInt8](repeating: 0, count: 16) + chunk("EXIF", Array("GPS 40.7128".utf8)) + vp8 + chunk("ZZZZ", b(1))))
        XCTAssertEqual(AnimatedImageRules.clean(hidden), plain)
        XCTAssertNil(AnimatedImageRules.clean(webp(vp8x(0x02), anim, chunk("ANMF", [UInt8](repeating: 0, count: 16) + chunk("XMP ", b(1, 2))))))
        XCTAssertNil(AnimatedImageRules.clean(plain.prefix(20)))
        XCTAssertNil(AnimatedImageRules.clean(webp(vp8x(0), chunk("EXIF", [0, 0, 0, 0]))))
    }

    // MARK: H2 — every video, by content, fail closed (build 54 review)

    /// `src` with its ftyp major and compatible brands replaced by `brand`, written as `name`.
    private func rebranded(_ src: URL, brand: String, name: String) throws -> URL {
        var bytes = try Data(contentsOf: src)
        let ftyp = try XCTUnwrap(bytes.prefix(16).range(of: Data("ftyp".utf8)))
        let size = Int(bytes[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
        var i = ftyp.upperBound
        while i + 4 <= size {
            if i != ftyp.upperBound + 4 { bytes.replaceSubrange(i..<(i + 4), with: Data(brand.utf8)) }   // skip minor_version
            i += 4
        }
        let out = dir.appendingPathComponent(name)
        try bytes.write(to: out)
        return out
    }

    private func assertScrubbedVideo(_ url: URL, declared: UTType?, file: StaticString = #filePath, line: UInt = #line) async throws {
        let verdict = await MediaGate.classify(url, declared: declared)
        XCTAssertEqual(verdict, .video, file: file, line: line)
        let out = try await MediaGate.prepare(url, declared: declared, staging: dir, maxBytes: 100_000_000, now: Date(timeIntervalSince1970: 1_700_000_000))
        let p = try XCTUnwrap(out, file: file, line: line)
        XCTAssertEqual(p.name, "video-1700000000.mov", file: file, line: line)
        XCTAssertTrue(p.isVideo, file: file, line: line)
        let left = try await VideoScrub.leftover(p.url)
        XCTAssertEqual(left, [], file: file, line: line)
        let bytes = try Data(contentsOf: p.url)
        for s in Self.secrets { XCTAssertFalse(contains(bytes, s), "\(s) survived", file: file, line: line) }
    }

    func testVideoNamedAsAnythingIsScrubbed() async throws {
        let src = try await sampleMovie()
        for name in ["clip.bin", "clip.pdf", "clip.jpg", "clip"] {
            let copy = dir.appendingPathComponent(name)
            try FileManager.default.copyItem(at: src, to: copy)
            try await assertScrubbedVideo(copy, declared: UTType(filenameExtension: (name as NSString).pathExtension))
        }
    }

    func testVideoClaimingAnAudioBrandIsScrubbed() async throws {
        let movie = try await sampleMovie()
        let m4a = try rebranded(movie, brand: "M4A ", name: "song.m4a")
        try await assertScrubbedVideo(m4a, declared: .mpeg4Audio)
    }

    func testVideoWithAnUnknownBrandIsScrubbed() async throws {
        let movie = try await sampleMovie()
        let odd = try rebranded(movie, brand: "zzzz", name: "odd.bin")
        try await assertScrubbedVideo(odd, declared: nil)
    }

    func testTruncatedContainerIsRefused() async throws {
        let movie = try await sampleMovie()
        let full = try Data(contentsOf: movie)
        let cut = dir.appendingPathComponent("cut.m4a")
        try full.prefix(full.count / 2).write(to: cut)
        let verdict = await MediaGate.classify(cut, declared: .mpeg4Audio)
        XCTAssertEqual(verdict, .video, "not proven audio-only")
        do {
            _ = try await MediaGate.prepare(cut, declared: .mpeg4Audio, staging: dir, maxBytes: 100_000_000)
            XCTFail("a container that can't be scrubbed is refused, never sent as it is")
        } catch {}
        XCTAssertThrowsError(try MediaSniff.trackHandlers(cut))
    }

    func testAudioOnlyLosesItsLocationAndDevice() async throws {
        let src = try await sampleMovie(video: false)
        let audio = dir.appendingPathComponent("memo.m4a")
        try FileManager.default.moveItem(at: src, to: audio)
        let before = try Data(contentsOf: audio)
        XCTAssertTrue(contains(before, "40.7128"), "the sample must carry a ©xyz location")
        XCTAssertEqual(try MediaSniff.trackHandlers(audio), ["soun"])
        let verdict = await MediaGate.classify(audio, declared: .mpeg4Audio)
        XCTAssertEqual(verdict, .audioOnly)
        let prepared = try await MediaGate.prepare(audio, declared: .mpeg4Audio, staging: dir, maxBytes: 100_000_000,
                                                   now: Date(timeIntervalSince1970: 1_700_000_000))
        let p = try XCTUnwrap(prepared)
        XCTAssertEqual(p.name, "audio-1700000000.m4a")
        XCTAssertFalse(p.isVideo)
        let left = try await VideoScrub.leftover(p.url, expectVideo: false)
        XCTAssertEqual(left, [])
        let after = try Data(contentsOf: p.url)
        for s in Self.secrets { XCTAssertFalse(contains(after, s), "\(s) survived") }
    }

    func testOrdinaryFilesAreNotMedia() async throws {
        for (name, text) in [("note.txt", "Get free stuff here, it is a long enough line of text"), ("a.json", "{\"wide\": 1}"),
                             ("g.txt", String(repeating: "G", count: 600))] {
            let url = dir.appendingPathComponent(name)
            try Data(text.utf8).write(to: url)
            let verdict = await MediaGate.classify(url, declared: UTType(filenameExtension: (name as NSString).pathExtension))
            XCTAssertEqual(verdict, .notMedia, name)
        }
    }

    func testContainerSniffing() {
        func head(_ bytes: [UInt8], pad: Int = 512) -> Data { Data(bytes + Array(repeating: 0, count: max(0, pad - bytes.count))) }
        XCTAssertEqual(MediaSniff.container(head([0, 0, 0, 0x20] + Array("ftypM4A ".utf8)), fileSize: 1000), .isoBMFF)
        XCTAssertEqual(MediaSniff.container(head([0x1A, 0x45, 0xDF, 0xA3]), fileSize: 1000), .matroska)
        XCTAssertEqual(MediaSniff.container(head(Array("RIFF\0\0\0\0AVI ".utf8)), fileSize: 1000), .riff)
        XCTAssertEqual(MediaSniff.container(head([0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11]), fileSize: 1000), .asf)
        var ts = [UInt8](repeating: 0, count: 512); ts[0] = 0x47; ts[188] = 0x47; ts[376] = 0x47
        XCTAssertEqual(MediaSniff.container(Data(ts), fileSize: 10_000), .mpegTS)
        XCTAssertNil(MediaSniff.container(head(Array("Get free stuff".utf8)), fileSize: 14))
    }
}
