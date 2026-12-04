import XCTest
import AVFoundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

/// Build 54 final review, Apple findings: M4 (a failed edit never sends the original), M5 (no
/// source ICC profile leaves), M6 (an image file is cleaned or refused, never sent as is), M7
/// (a blocked sender's pictures are prefetched and discarded), L2 (a per-device notice has no
/// Accept), L5 (notification text is the visible text), L7 (more audio/video containers are
/// sniffed), L8 (a wipe during a move leaves no file).
final class Build54FinalReviewTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("b54-final-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    // MARK: helpers

    private func contains(_ data: Data, _ s: String) -> Bool { data.range(of: Data(s.utf8)) != nil }

    private func encode(_ cg: CGImage, _ type: UTType, frames: Int = 1) -> Data {
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, type.identifier as CFString, frames, nil)!
        for _ in 0..<frames {
            let props: [CFString: Any] = frames > 1
                ? [kCGImagePropertyPNGDictionary: [kCGImagePropertyAPNGDelayTime: 0.1]] : [:]
            CGImageDestinationAddImage(dest, cg, props as CFDictionary)
        }
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    private func picture(_ space: CGColorSpace, size: Int = 64) -> CGImage {
        let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        ctx.setFillColor(CGColor(srgbRed: 0.9, green: 0.3, blue: 0.2, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: size, height: size))
        ctx.setFillColor(CGColor(srgbRed: 0.1, green: 0.4, blue: 0.9, alpha: 1))
        ctx.fill(CGRect(x: 8, y: 8, width: size / 2, height: size / 3))
        return ctx.makeImage()!
    }

    // MARK: M4 — a failed edit sends nothing, never the original

    func testFailedPhotoEditNeverFallsBackToTheOriginal() {
        let original = Data("the unedited original".utf8)
        let edited = PhotoEditState(filter: .vivid)
        XCTAssertNil(EditExport.finished(original: original, state: edited, render: { _, _ in nil }),
                     "a render that failed must not hand back the original")
        // The real renderer, on something it cannot render: nil (it was `?? data` before).
        XCTAssertNil(EditExport.finished(original: original, state: edited))
        // Nothing changed: the original is the edit.
        XCTAssertEqual(EditExport.finished(original: original, state: PhotoEditState(), render: { _, _ in nil }), original)
        let rendered = Data("rendered".utf8)
        XCTAssertEqual(EditExport.finished(original: original, state: edited, render: { _, _ in rendered }), rendered)
        XCTAssertFalse(EditExport.failedSentence.isEmpty)
    }

    func testFailedStoryFlattenSharesNothing() {
        XCTAssertEqual(EditExport.flattened(hasContent: true, encoded: nil), .failed)
        XCTAssertEqual(EditExport.flattened(hasContent: false, encoded: nil), .nothing, "a music-only story")
        XCTAssertEqual(EditExport.flattened(hasContent: true, encoded: Data([1])), .image(Data([1])))
    }

    // MARK: M5 — the source's ICC profile (a display's name) does not leave

    /// The sRGB profile with its description rewritten to name a display, as a screenshot's
    /// embedded display profile does.
    private func namedDisplaySpace(_ name: String) throws -> CGColorSpace {
        var icc = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB)?.copyICCData() as Data?)
        func be32(_ at: Int) -> Int { icc[at..<at + 4].reduce(0) { $0 << 8 | Int($1) } }
        var desc: Int?
        for i in 0..<be32(128) where String(bytes: icc[132 + i * 12..<136 + i * 12], encoding: .ascii) == "desc" {
            desc = be32(136 + i * 12)
        }
        let at = try XCTUnwrap(desc)
        XCTAssertEqual(String(bytes: icc[at..<at + 4], encoding: .ascii), "desc", "a v2 textDescription tag")
        let count = be32(at + 8)   // ASCII length, NUL included
        let ascii = Array(name.utf8.prefix(count - 1)) + Array(repeating: 0, count: max(0, count - name.utf8.count))
        icc.replaceSubrange(at + 12..<at + 12 + count, with: ascii.prefix(count))
        return try XCTUnwrap(CGColorSpace(iccData: icc as CFData))
    }

    func testNoSourceColourProfileLeavesWithAPhoto() throws {
        let display = "SKWOD-LCD-77X"   // fits in the 17 characters of "sRGB IEC61966-2.1"
        let space = try namedDisplaySpace(display)
        /// The embedded ICC profile, as the decoder reads it back.
        func profile(_ data: Data) -> Data {
            guard let src = CGImageSourceCreateWithData(data as CFData, nil),
                  let cg = CGImageSourceCreateImageAtIndex(src, 0, nil) else { return Data() }
            return (cg.colorSpace?.copyICCData() as Data?) ?? Data()
        }
        // JPEG (what a photo becomes). A PNG writer turns a profile it finds sRGB-equivalent
        // into an `sRGB` chunk, so this fixture can't show a PNG leak; the PNG path goes
        // through the same `neutralColor` redraw.
        for type in [UTType.jpeg] {
            let src = encode(picture(space), type)
            XCTAssertTrue(contains(profile(src), display), "the fixture carries the display profile (\(type.identifier))")
            XCTAssertTrue(contains(src, display), "JPEG stores the profile as is")
            let clean = try XCTUnwrap(SafeImage.stripped(src))
            XCTAssertFalse(contains(clean.data, display), "the display's name left with a \(type.identifier)")
            XCTAssertFalse(contains(profile(clean.data), display), "the display's profile left with a \(type.identifier)")
        }
    }

    /// Audit L31: the Mac's avatar leaves with a generic profile, never the source's.
    func testAnAvatarLeavesWithoutTheSourcesColourProfile() throws {
        let display = "SKWOD-LCD-77X"
        let src = encode(picture(try namedDisplaySpace(display)), .jpeg)
        XCTAssertTrue(contains(src, display))
        let avatar = try XCTUnwrap(SafeImage.squareJPEG(src, side: 32, quality: 0.8))
        XCTAssertFalse(contains(avatar, display), "the display's name left with an avatar")
        let cg = try XCTUnwrap(CGImageSourceCreateImageAtIndex(try XCTUnwrap(CGImageSourceCreateWithData(avatar as CFData, nil)), 0, nil))
        XCTAssertEqual(cg.width, 32)
        XCTAssertEqual(cg.height, 32)
    }

    func testNeutralColourKeepsWideGamutAsDisplayP3() throws {
        let p3 = try XCTUnwrap(CGColorSpace(name: CGColorSpace.displayP3))
        let out = try XCTUnwrap(SafeImage.neutralColor(picture(p3)))
        XCTAssertEqual(out.colorSpace?.name, CGColorSpace.displayP3)
        let s = try XCTUnwrap(SafeImage.neutralColor(picture(try namedDisplaySpace("X"))))
        XCTAssertEqual(s.colorSpace?.name, CGColorSpace.sRGB)
        XCTAssertEqual(s.width, 64)
    }

    // MARK: M6 — an image file is cleaned or refused, never sent as it is

    func testAnimatedPNGIsRefusedNotSentAsIs() throws {
        let srgb = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let apng = encode(picture(srgb, size: 16), .png, frames: 2)
        let src = try XCTUnwrap(CGImageSourceCreateWithData(apng as CFData, nil))
        XCTAssertEqual(CGImageSourceGetCount(src), 2, "the fixture is an APNG")
        XCTAssertNil(SafeImage.stripped(apng))
        // The old five-key check found nothing in it, so it went out untouched.
        XCTAssertFalse(SafeImage.hasPrivateMetadata(apng))
        XCTAssertEqual(OutboundImage.decide(apng), .refused)
        XCTAssertTrue(OutboundImage.refusedSentence.contains("JPEG or PNG"))
        // Not a picture ImageIO can read at all: refused too.
        XCTAssertEqual(OutboundImage.decide(Data("8BPS not really a psd".utf8)), .refused)
    }

    func testStillPicturesAndGIFsLeaveCleanUnderANeutralName() throws {
        let srgb = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        guard case .stripped(_, let type) = OutboundImage.decide(encode(picture(srgb), .jpeg)) else { return XCTFail("a JPEG is re-encoded") }
        XCTAssertEqual(type, .jpeg)
        let gif = encode(picture(srgb, size: 8), .gif)
        if case .refused = OutboundImage.decide(gif) { XCTFail("a GIF is cleaned, not refused") }
        XCTAssertEqual(OutboundImage.neutralName(ext: "png", now: Date(timeIntervalSince1970: 1_800_000_000)), "photo-1800000000.png")
    }

    // MARK: M7 — a blocked sender's pictures are fetched like anyone's, then discarded

    private func action(_ author: String?, system: Bool = false, undecryptable: Bool = false, deleted: Bool = false,
                        blocked: Set<String> = []) -> AttachmentPrefetchRule.Action {
        AttachmentPrefetchRule.action(authorId: author, me: "me", isSystem: system, isUndecryptable: undecryptable,
                                      isDeleted: deleted, blocked: { blocked.contains($0 ?? "") })
    }

    func testBlockedAuthorsPicturesAreFetchedAndDiscarded() {
        XCTAssertEqual(action("bob"), .fetch)
        XCTAssertEqual(action("bob", blocked: ["bob"]), .fetchAndDiscard, "never skipped: the host would see who is blocked")
        XCTAssertFalse(AttachmentPrefetchRule.eligible(authorId: "bob", me: "me", isSystem: false, isUndecryptable: false,
                                                       isDeleted: false, blocked: { $0 == "bob" }), "never kept")
        // The same rule otherwise, blocked or not.
        for blocked in [Set<String>(), ["bob"]] {
            XCTAssertEqual(action("bob", system: true, blocked: blocked), .skip)
            XCTAssertEqual(action("bob", undecryptable: true, blocked: blocked), .skip)
            XCTAssertEqual(action("bob", deleted: true, blocked: blocked), .skip)
        }
        XCTAssertEqual(action("me"), .skip)
        XCTAssertEqual(action("__me__"), .skip)
        XCTAssertEqual(action(nil), .skip)
    }

    func testWhatIsDownloadedDoesNotDependOnTheBlockList() {
        let rows: [(String?, Bool, Bool, Bool)] = [("a", false, false, false), ("b", false, false, false), ("b", true, false, false),
                                                  ("c", false, true, false), ("me", false, false, false), ("a", false, false, true)]
        func fetched(_ blocked: Set<String>) -> [Bool] {
            rows.map { action($0.0, system: $0.1, undecryptable: $0.2, deleted: $0.3, blocked: blocked) != .skip }
        }
        XCTAssertEqual(fetched([]), fetched(["a", "b", "c"]))
        XCTAssertEqual(fetched([]), [true, true, false, false, false, false])
    }

    // MARK: L8 — a wipe during the move leaves no decrypted file

    func testWipeDuringAdoptRemovesTheFile() throws {
        let g = CacheGeneration()
        let dest = dir.appendingPathComponent("photo")
        let gen = g.current
        // The wipe lands while the file is being moved into place.
        let placed = try g.place(gen, at: dest) {
            try Data("decrypted".utf8).write(to: dest)
            g.bump()
        }
        XCTAssertFalse(placed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dest.path), "a file outlived the wipe")
        // Already stale: nothing is put.
        var ran = false
        XCTAssertFalse(try g.place(gen, at: dest) { ran = true })
        XCTAssertFalse(ran)
        // Current throughout: it stays.
        XCTAssertTrue(try g.place(g.current, at: dest) { try Data("ok".utf8).write(to: dest) })
        XCTAssertTrue(FileManager.default.fileExists(atPath: dest.path))
    }

    // MARK: L5 — notification text is what the message shows

    func testNotificationTextHasNoMentionOrPreviewTrailer() {
        let visible = "hi @Sam, see you"
        var p = MentionPayload()
        p.mentions = [.init(userId: "user-sam-1234", start: 3, length: 4)]
        let wire = MentionCodec.encode(visible, p)
        XCTAssertNotEqual(wire, visible, "the fixture carries a trailer")
        XCTAssertEqual(NotificationPreview.text(wire), visible)
        XCTAssertFalse(NotificationPreview.text(wire).contains("user-sam-1234"))
        // Already visible: unchanged.
        XCTAssertEqual(NotificationPreview.text(visible), visible)
        XCTAssertEqual(NotificationPreview.text("\u{2}skwod/attach|{}"), "Sent an attachment")
        XCTAssertEqual(NotificationPreview.text("a\nb"), "a b")
    }

    // MARK: L2 — a notice about one device offers no Accept for all of them

    func testPerDeviceNoticeOpensTheConversationInsteadOfAccepting() throws {
        let alert = try XCTUnwrap(SecurityAlert.from(kind: "unverified_contact_device", userId: "u1", deviceId: "d2", wasVerified: true,
                                                     serverId: nil, name: { _ in "Sam" }, workspaceId: "w1"))
        XCTAssertEqual(alert.action, .openConversation(userId: "u1", workspaceId: "w1"))
        XCTAssertEqual(alert.action?.label, "Open conversation")
        let kinds = ["account_restored", "device_removed", "recovery_key_changed", "recovery_key_needed", "owner_changed",
                     "protocol_upgraded", "reset_blocked", "unverified_device", "device_linked", "new_device",
                     "unverified_contact_device", "identity_changed", "channel_remap_refused", "owner_change_refused",
                     "restored_devices_unconfirmed", "recovery_multiple", "backup_fetched"]
        for kind in kinds {
            let a = SecurityAlert.from(kind: kind, userId: "u1", deviceId: "d2", wasVerified: false, serverId: nil, name: { _ in "Sam" })
            XCTAssertNotEqual(a?.action?.label, "Accept", "\(kind) offers an Accept no fingerprint binds")
        }
    }

    // MARK: L7 — AIFF, CAF, MXF and AC-3 / E-AC-3 are media

    private func head(_ bytes: [UInt8], pad: Int = 512) -> Data { Data(bytes + Array(repeating: 0, count: max(0, pad - bytes.count))) }

    func testMoreContainersAreSniffed() {
        XCTAssertEqual(MediaSniff.container(head(Array("FORM\0\0\u{1}\0AIFFCOMM".utf8)), fileSize: 1000), .aiff)
        XCTAssertEqual(MediaSniff.container(head(Array("FORM\0\0\u{1}\0AIFCFVER".utf8)), fileSize: 1000), .aiff)
        XCTAssertNil(MediaSniff.container(head(Array("FORM\0\0\u{1}\0ILBMBMHD".utf8)), fileSize: 1000), "an IFF picture is not audio")
        XCTAssertEqual(MediaSniff.container(head(Array("caff".utf8) + [0, 1, 0, 0]), fileSize: 1000), .caf)
        XCTAssertEqual(MediaSniff.container(head([0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01, 0x02, 0x04, 0x00]),
                                            fileSize: 10_000), .mxf)
        // AC-3, 48 kHz, frmsizecod 8 (128 words = 256 bytes), bsid 8: two frames one frame apart.
        var ac3 = [UInt8](repeating: 0, count: 1024)
        for at in [0, 256] { ac3[at] = 0x0B; ac3[at + 1] = 0x77; ac3[at + 4] = 0x08; ac3[at + 5] = 8 << 3 }
        XCTAssertEqual(MediaSniff.container(Data(ac3), fileSize: 1024), .ac3)
        var lone = ac3; lone[256] = 0
        XCTAssertNil(MediaSniff.container(Data(lone), fileSize: 1024), "one sync word alone is not a stream")
        // E-AC-3: frmsiz 99 (100 words = 200 bytes), bsid 16.
        var eac3 = [UInt8](repeating: 0, count: 1024)
        for at in [0, 200] { eac3[at] = 0x0B; eac3[at + 1] = 0x77; eac3[at + 2] = 0x00; eac3[at + 3] = 99; eac3[at + 4] = 0x3F; eac3[at + 5] = 16 << 3 }
        XCTAssertEqual(MediaSniff.container(Data(eac3), fileSize: 1024), .eac3)
        for c in [MediaSniff.Container.aiff, .caf, .ac3, .eac3] {
            XCTAssertTrue(c.mayBeAudioOnly); XCTAssertNotNil(c.parserMIME)
        }
        XCTAssertFalse(MediaSniff.Container.mxf.mayBeAudioOnly, "MXF is video until proven otherwise")
    }

    /// Real AIFF and CAF files with a misleading name go through the audio scrub (by content).
    func testAIFFAndCAFNamedAsAnythingAreScrubbed() async throws {
        for ext in ["aiff", "caf"] {
            let real = dir.appendingPathComponent("sound.\(ext)")
            let format = AVAudioFormat(standardFormatWithSampleRate: 44_100, channels: 1)!
            var settings = format.settings
            settings[AVFormatIDKey] = kAudioFormatLinearPCM
            settings[AVLinearPCMBitDepthKey] = 16
            settings[AVLinearPCMIsFloatKey] = false
            settings[AVLinearPCMIsBigEndianKey] = ext == "aiff"
            do {
                let file = try AVAudioFile(forWriting: real, settings: settings)
                let buf = AVAudioPCMBuffer(pcmFormat: file.processingFormat, frameCapacity: 44_100)!
                buf.frameLength = 44_100
                try file.write(from: buf)
            }
            let disguised = dir.appendingPathComponent("notes-\(ext).dat")
            try FileManager.default.moveItem(at: real, to: disguised)
            let head = try Data(contentsOf: disguised).prefix(MediaSniff.headBytes)
            XCTAssertEqual(MediaSniff.container(head, fileSize: 1_000_000), ext == "aiff" ? .aiff : .caf)
            let prepared = try await MediaGate.prepare(disguised, declared: UTType(filenameExtension: "dat"), staging: dir,
                                                       maxBytes: 50_000_000, now: Date(timeIntervalSince1970: 1_800_000_000))
            let p = try XCTUnwrap(prepared, "\(ext) named .dat was sent as a plain file")
            XCTAssertFalse(p.isVideo)
            XCTAssertEqual(p.name, "audio-1800000000.m4a")
        }
    }
}
