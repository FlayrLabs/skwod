import Foundation
import AVFoundation
import CoreMedia

/// A video leaves this device carrying its pictures and sound only — no place, device model,
/// make, lens, software or capture date — as a photo leaves as pixels only (`SafeImage`).
///
/// **Re-encoded, not copied.** Copying samples as they are would keep what rides INSIDE them:
/// H.264/HEVC SEI user data, per-sample attachments. So the main video track is decoded to
/// pixels and encoded afresh (HEVC, the source size capped at 1920 px on the long edge), and the
/// main audio track is decoded to PCM and encoded afresh (AAC). Every other track — timed
/// metadata (a moving location), mebx, text, chapters, depth — is dropped. The new file is
/// written with no metadata at all, then read back in every metadata format at file and track
/// level and refused if anything is left, or if anything about it cannot be read (fail closed).
/// AVFoundation only, so the logic tests run it on real files.
enum VideoScrub {
    enum Failure: Error, Equatable { case unreadable, leftover([String]) }

    /// The longest edge of the video that is sent (1080p).
    static let maxEdge: CGFloat = 1920

    /// Write `source`'s main picture and sound to `destination` (a `.mov`), re-encoded, with no
    /// metadata, and check the result.
    /// `sourceMIME`: what the source is when its name doesn't say (a movie named `.bin`):
    /// AVFoundation picks its parser by the extension otherwise.
    static func scrub(_ source: URL, to destination: URL, sourceMIME: String? = nil) async throws {
        try await scrub(source, to: destination, audioOnly: false, sourceMIME: sourceMIME)
    }

    /// Audio-only media: its first audio track re-encoded (AAC, in an `.m4a`) with no metadata
    /// at all — no `udta`/`meta`/`ilst`, no `©xyz` location, no device — and checked the same way.
    static func scrubAudio(_ source: URL, to destination: URL, sourceMIME: String? = nil) async throws {
        try await scrub(source, to: destination, audioOnly: true, sourceMIME: sourceMIME)
    }

    static func asset(_ url: URL, mime: String?) -> AVURLAsset {
        guard let mime else { return AVURLAsset(url: url) }
        return AVURLAsset(url: url, options: [AVURLAssetOverrideMIMETypeKey: mime])
    }

    private static func scrub(_ source: URL, to destination: URL, audioOnly: Bool, sourceMIME: String?) async throws {
        try? FileManager.default.removeItem(at: destination)
        do {
            try await reencode(source, to: destination, audioOnly: audioOnly, sourceMIME: sourceMIME)
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw Failure.unreadable
        }
        let left: [String]
        do { left = try await leftover(destination, expectVideo: !audioOnly) } catch {
            try? FileManager.default.removeItem(at: destination)
            throw Failure.unreadable
        }
        if !left.isEmpty {
            try? FileManager.default.removeItem(at: destination)
            throw Failure.leftover(left)
        }
    }

    /// What in the file is not plain picture and sound: every metadata item (file and track
    /// level, every format) and every track that is not one video or one audio track. Empty
    /// for a clean file. Throws when any of it cannot be read — the caller refuses then.
    static func leftover(_ url: URL, expectVideo: Bool = true) async throws -> [String] {
        let asset = AVURLAsset(url: url)
        var found: [String] = []
        func describe(_ items: [AVMetadataItem]) {
            for item in items { found.append(item.identifier?.rawValue ?? item.commonKey?.rawValue ?? "unknown") }
        }
        for format in try await asset.load(.availableMetadataFormats) {
            describe(try await asset.loadMetadata(for: format))
        }
        describe(try await asset.load(.metadata))
        var video = 0, audio = 0
        for track in try await asset.load(.tracks) {
            for format in try await track.load(.availableMetadataFormats) {
                describe(try await track.loadMetadata(for: format))
            }
            describe(try await track.load(.metadata))
            switch track.mediaType {
            case .video: video += 1
            case .audio: audio += 1
            default: found.append("track:\(track.mediaType.rawValue)")
            }
        }
        if video != (expectVideo ? 1 : 0) { found.append("video-tracks:\(video)") }
        if audio > 1 || (!expectVideo && audio != 1) { found.append("audio-tracks:\(audio)") }
        // The AAC encoder's own gapless-playback note (encoder delay and padding, as hex sample
        // counts) that an `.m4a` writer always adds: timing of THIS encode, nothing about the
        // source, its place or its device.
        if !expectVideo { found.removeAll { $0 == "itlk/com.apple.iTunes.iTunSMPB" } }
        return Array(Set(found)).sorted()
    }

    /// The video size to encode at: the source's upright size, scaled to fit `maxEdge`, even.
    static func outputSize(natural: CGSize, transform: CGAffineTransform) -> CGSize {
        let r = CGRect(origin: .zero, size: natural).applying(transform)
        let w = abs(r.width), h = abs(r.height)
        // The track keeps its transform, so the encoded frame is the NATURAL (un-rotated) size.
        let scale = min(1, maxEdge / max(w, h, 1))
        func even(_ v: CGFloat) -> Int { max(2, Int((v * scale / 2).rounded()) * 2) }
        return CGSize(width: even(natural.width), height: even(natural.height))
    }

    private final class Pump: @unchecked Sendable {
        let output: AVAssetReaderOutput
        let input: AVAssetWriterInput
        init(output: AVAssetReaderOutput, input: AVAssetWriterInput) { self.output = output; self.input = input }
    }

    private static func reencode(_ source: URL, to destination: URL, audioOnly: Bool, sourceMIME: String?) async throws {
        let asset = asset(source, mime: sourceMIME)
        let reader = try AVAssetReader(asset: asset)
        let writer = try AVAssetWriter(outputURL: destination, fileType: audioOnly ? .m4a : .mov)
        writer.metadata = []
        writer.shouldOptimizeForNetworkUse = true
        var pumps: [Pump] = []
        if !audioOnly {
        // The main picture: the first enabled video track, decoded and encoded afresh.
        let videoTracks = try await asset.loadTracks(withMediaType: .video)
        var mainVideo: AVAssetTrack?
        for t in videoTracks where try await t.load(.isEnabled) { mainVideo = t; break }
        guard let video = mainVideo ?? videoTracks.first else { throw Failure.unreadable }
        let natural = try await video.load(.naturalSize)
        let transform = try await video.load(.preferredTransform)
        let size = outputSize(natural: natural, transform: transform)
        let videoOut = AVAssetReaderTrackOutput(track: video, outputSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        ])
        videoOut.alwaysCopiesSampleData = false
        guard reader.canAdd(videoOut) else { throw Failure.unreadable }
        reader.add(videoOut)
        let fps = try await video.load(.nominalFrameRate)
        let pixels = Double(size.width * size.height)
        func settings(_ codec: AVVideoCodecType) -> [String: Any] { [
            AVVideoCodecKey: codec,
            AVVideoWidthKey: size.width,
            AVVideoHeightKey: size.height,
            AVVideoScalingModeKey: AVVideoScalingModeResizeAspect,
            AVVideoCompressionPropertiesKey: [
                // ~0.1 bit per pixel per frame for HEVC (≈ 6 Mb/s at 1080p30): phone-video quality.
                AVVideoAverageBitRateKey: max(200_000, Int(pixels * Double(fps > 0 ? min(fps, 60) : 30) * (codec == .hevc ? 0.1 : 0.15))),
            ],
        ] }
        // HEVC where this device can write it; H.264 otherwise.
        let chosen = writer.canApply(outputSettings: settings(.hevc), forMediaType: .video) ? settings(.hevc) : settings(.h264)
        let videoIn = AVAssetWriterInput(mediaType: .video, outputSettings: chosen)
        videoIn.expectsMediaDataInRealTime = false
        videoIn.transform = transform
        videoIn.metadata = []
        guard writer.canAdd(videoIn) else { throw Failure.unreadable }
        writer.add(videoIn)
        pumps.append(Pump(output: videoOut, input: videoIn))
        }

        // The sound: the first audio track, decoded to PCM and encoded afresh as AAC.
        if let audio = try await asset.loadTracks(withMediaType: .audio).first {
            let audioOut = AVAssetReaderTrackOutput(track: audio, outputSettings: [AVFormatIDKey: kAudioFormatLinearPCM])
            audioOut.alwaysCopiesSampleData = false
            let desc = try await audio.load(.formatDescriptions).first
            let asbd = desc.flatMap { CMAudioFormatDescriptionGetStreamBasicDescription($0)?.pointee }
            let channels = min(max(Int(asbd?.mChannelsPerFrame ?? 2), 1), 2)
            // Below 32 kHz (an 8–24 kHz voice MP3) the AAC encoder takes only a few bit rates per
            // sample rate, so the sound is resampled to 44.1 kHz; and never more than 3 bits a
            // sample (32 kHz). Checked at 8, 11.025, 12, 16, 22.05, 24, 32, 44.1 and 48 kHz.
            let source = asbd.map { $0.mSampleRate > 0 ? $0.mSampleRate : 44100 } ?? 44100
            let rate = source < 32000 ? 44100 : min(source, 48000)
            let audioIn = AVAssetWriterInput(mediaType: .audio, outputSettings: [
                AVFormatIDKey: kAudioFormatMPEG4AAC, AVNumberOfChannelsKey: channels,
                AVSampleRateKey: rate, AVEncoderBitRateKey: min(audioOnly ? 128_000 : 64_000, Int(rate) * 3) * channels,
            ])
            audioIn.expectsMediaDataInRealTime = false
            audioIn.metadata = []
            if reader.canAdd(audioOut), writer.canAdd(audioIn) {
                reader.add(audioOut)
                writer.add(audioIn)
                pumps.append(Pump(output: audioOut, input: audioIn))
            }
        }
        guard !pumps.isEmpty, !audioOnly || pumps.count == 1 else { throw Failure.unreadable }

        guard reader.startReading(), writer.startWriting() else { throw Failure.unreadable }
        writer.startSession(atSourceTime: .zero)
        await withTaskGroup(of: Void.self) { group in
            for (i, pump) in pumps.enumerated() {
                group.addTask {
                    await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
                        let queue = DispatchQueue(label: "io.skwod.video-scrub.\(i)")
                        pump.input.requestMediaDataWhenReady(on: queue) {
                            while pump.input.isReadyForMoreMediaData {
                                guard let sample = pump.output.copyNextSampleBuffer(), pump.input.append(sample) else {
                                    pump.input.markAsFinished()
                                    done.resume()
                                    return
                                }
                            }
                        }
                    }
                }
            }
        }
        if reader.status != .completed { writer.cancelWriting(); throw Failure.unreadable }
        await writer.finishWriting()
        guard writer.status == .completed else { throw Failure.unreadable }
    }
}
