import XCTest
import CoreGraphics
import CoreImage
import ImageIO
import UniformTypeIdentifiers

/// Build 55: photo editing (filters, crop, turns, straighten, nothing added on the way out), the
/// song that went quiet on a second open, the post's song part, and where "verified" shows.
final class Build55Tests: XCTestCase {

    // MARK: Fixtures

    /// A `w`×`h` JPEG: left half red, right half blue; optionally an EXIF orientation and the
    /// metadata a phone writes (place, camera).
    private func photo(_ w: Int, _ h: Int, orientation: Int = 1, metadata: Bool = false) -> Data {
        let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        ctx.setFillColor(red: 1, green: 0, blue: 0, alpha: 1); ctx.fill(CGRect(x: 0, y: 0, width: w / 2, height: h))
        ctx.setFillColor(red: 0, green: 0, blue: 1, alpha: 1); ctx.fill(CGRect(x: w / 2, y: 0, width: w - w / 2, height: h))
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        var props: [CFString: Any] = [kCGImagePropertyOrientation: orientation]
        if metadata {
            props[kCGImagePropertyGPSDictionary] = [kCGImagePropertyGPSLatitude: 40.7128, kCGImagePropertyGPSLatitudeRef: "N"]
            props[kCGImagePropertyTIFFDictionary] = [kCGImagePropertyTIFFMake: "SecretCam", kCGImagePropertyTIFFModel: "iPhone 99"]
        }
        CGImageDestinationAddImage(dest, ctx.makeImage()!, props as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    private func size(_ data: Data) -> CGSize? {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil),
              let p = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
              let w = p[kCGImagePropertyPixelWidth] as? Int, let h = p[kCGImagePropertyPixelHeight] as? Int else { return nil }
        return CGSize(width: w, height: h)
    }

    // MARK: Filters

    func testThereAreTenPresetsAndNormalIsIdentity() {
        XCTAssertEqual(PhotoFilter.allCases.count, 10)
        XCTAssertEqual(PhotoFilter.normal.matrix, PhotoFilter.identity)
        for f in PhotoFilter.allCases where f != .normal {
            XCTAssertNotEqual(f.matrix, PhotoFilter.identity, f.rawValue)
        }
    }

    func testPresetsDoWhatTheirNamesSay() {
        let grey = PhotoFilter.apply(PhotoFilter.mono.matrix, r: 1, g: 0, b: 0)
        XCTAssertEqual(grey.0, grey.1, accuracy: 1e-9); XCTAssertEqual(grey.1, grey.2, accuracy: 1e-9)
        XCTAssertEqual(grey.0, 0.2126, accuracy: 1e-6)
        let warm = PhotoFilter.apply(PhotoFilter.warm.matrix, r: 0.5, g: 0.5, b: 0.5)
        XCTAssertGreaterThan(warm.0, warm.2)
        let cool = PhotoFilter.apply(PhotoFilter.cool.matrix, r: 0.5, g: 0.5, b: 0.5)
        XCTAssertLessThan(cool.0, cool.2)
        // Fade lifts black; Bright brightens mid-grey; Noir has more contrast than Mono.
        XCTAssertGreaterThan(PhotoFilter.apply(PhotoFilter.fade.matrix, r: 0, g: 0, b: 0).0, 0)
        XCTAssertGreaterThan(PhotoFilter.apply(PhotoFilter.bright.matrix, r: 0.5, g: 0.5, b: 0.5).0, 0.5)
        let noirDark = PhotoFilter.apply(PhotoFilter.noir.matrix, r: 0.2, g: 0.2, b: 0.2).0
        XCTAssertLessThan(noirDark, 0.2)
    }

    func testMatrixComposesInOrder() {
        // Contrast 2 around 0.5, then +0.1: 0.75 → 1.0 + 0.1 → clamped 1; 0.5 → 0.6.
        let m = PhotoFilter.matrix(.init(contrast: 2, brightness: 0.1))
        XCTAssertEqual(PhotoFilter.apply(m, r: 0.5, g: 0.5, b: 0.5).0, 0.6, accuracy: 1e-9)
        XCTAssertEqual(PhotoFilter.apply(m, r: 0.75, g: 0, b: 0).0, 1, accuracy: 1e-9)
    }

    func testEveryFilterRendersAPicture() throws {
        let src = photo(64, 48)
        for f in PhotoFilter.allCases {
            let out = try XCTUnwrap(PhotoEdit.render(src, PhotoEditState(filter: f)), f.rawValue)
            XCTAssertEqual(size(out), CGSize(width: 64, height: 48), f.rawValue)
        }
        // Mono really is grey: a red pixel comes out with equal channels.
        let cg = try XCTUnwrap(PhotoEdit.renderCG(src, PhotoEditState(filter: .mono)))
        let px = pixel(cg, x: 4, y: 24)
        XCTAssertLessThan(abs(Int(px.0) - Int(px.2)), 6)
    }

    private func pixel(_ cg: CGImage, x: Int, y: Int) -> (UInt8, UInt8, UInt8) {
        let ctx = CGContext(data: nil, width: cg.width, height: cg.height, bitsPerComponent: 8, bytesPerRow: cg.width * 4,
                            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        let p = ctx.data!.assumingMemoryBound(to: UInt8.self)
        let i = (y * cg.width + x) * 4   // the context's rows run top-down in memory
        return (p[i], p[i + 1], p[i + 2])
    }

    // MARK: Crop, turns, straighten

    func testFittedCropKeepsTheShape() {
        let wide = CGSize(width: 4000, height: 3000)
        for a in CropAspect.allCases {
            let r = PhotoEdit.fitted(a, in: wide)
            XCTAssertLessThanOrEqual(r.maxX, 1 + 1e-9); XCTAssertLessThanOrEqual(r.maxY, 1 + 1e-9)
            if let ratio = a.ratio {
                XCTAssertEqual(Double(r.width * wide.width / (r.height * wide.height)), ratio, accuracy: 1e-6, a.rawValue)
                XCTAssertTrue(abs(r.width - 1) < 1e-9 || abs(r.height - 1) < 1e-9, "largest: touches two sides")
                XCTAssertEqual(r.midX, 0.5, accuracy: 1e-9); XCTAssertEqual(r.midY, 0.5, accuracy: 1e-9)
            } else {
                XCTAssertEqual(r, CGRect(x: 0, y: 0, width: 1, height: 1))
            }
        }
        XCTAssertEqual(PhotoEdit.fitted(.square, in: wide), CGRect(x: 0.125, y: 0, width: 0.75, height: 1))
    }

    func testClampKeepsTheCropInsideAndInShape() {
        let size = CGSize(width: 1000, height: 1000)
        let moved = PhotoEdit.clamped(CGRect(x: 0.8, y: -0.3, width: 0.5, height: 0.5), aspect: .free, in: size)
        XCTAssertEqual(moved, CGRect(x: 0.5, y: 0, width: 0.5, height: 0.5))
        let tiny = PhotoEdit.clamped(CGRect(x: 0.2, y: 0.2, width: 0.01, height: 0.01), aspect: .free, in: size)
        XCTAssertEqual(tiny.width, PhotoEdit.minCropSide, accuracy: 1e-9)
        let portrait = PhotoEdit.clamped(CGRect(x: 0, y: 0, width: 0.8, height: 0.2), aspect: .portrait, in: size)
        XCTAssertEqual(Double(portrait.width / portrait.height), 0.8, accuracy: 1e-9)
        XCTAssertLessThanOrEqual(portrait.maxY, 1)
        let big = PhotoEdit.clamped(CGRect(x: 0, y: 0, width: 1, height: 1), aspect: .wide, in: CGSize(width: 900, height: 1600))
        XCTAssertEqual(Double(big.width * 900 / (big.height * 1600)), 16.0 / 9.0, accuracy: 1e-6)
        XCTAssertLessThanOrEqual(big.width, 1)
    }

    func testTurnsSwapTheSidesAndStraightenZooms() {
        let s = CGSize(width: 400, height: 300)
        XCTAssertEqual(PhotoEdit.turnedSize(s, quarterTurns: 1), CGSize(width: 300, height: 400))
        XCTAssertEqual(PhotoEdit.turnedSize(s, quarterTurns: 2), s)
        XCTAssertEqual(PhotoEdit.turnedSize(s, quarterTurns: -1), CGSize(width: 300, height: 400))
        XCTAssertEqual(PhotoEdit.straightenZoom(s, degrees: 0), 1)
        let z = PhotoEdit.straightenZoom(s, degrees: 10)
        let t = 10 * Double.pi / 180
        XCTAssertEqual(z, max((400 * cos(t) + 300 * sin(t)) / 400, (400 * sin(t) + 300 * cos(t)) / 300), accuracy: 1e-12)
        XCTAssertEqual(PhotoEdit.straightenZoom(s, degrees: -10), z, accuracy: 1e-12)
        XCTAssertGreaterThan(z, 1)
    }

    func testRenderTurnsCropsAndHonoursTheCameraOrientation() throws {
        let src = photo(200, 100)
        let turned = try XCTUnwrap(PhotoEdit.render(src, PhotoEditState(quarterTurns: 1)))
        XCTAssertEqual(size(turned), CGSize(width: 100, height: 200))
        var square = PhotoEditState(aspect: .square)
        square.crop = PhotoEdit.fitted(.square, in: CGSize(width: 200, height: 100))
        XCTAssertEqual(size(try XCTUnwrap(PhotoEdit.render(src, square))), CGSize(width: 100, height: 100))
        // The left half, cropped: all red (top-left origin, like the screen).
        var left = PhotoEditState(); left.crop = CGRect(x: 0, y: 0, width: 0.5, height: 1)
        let red = pixel(try XCTUnwrap(PhotoEdit.renderCG(src, left)), x: 50, y: 50)
        XCTAssertGreaterThan(red.0, 200); XCTAssertLessThan(red.2, 60)
        // A phone photo stored sideways (orientation 6): edited upright, the crop applies to
        // what the user sees.
        let sideways = photo(200, 100, orientation: 6)
        XCTAssertEqual(PhotoEdit.uprightSize(sideways), CGSize(width: 100, height: 200))
        var top = PhotoEditState(); top.crop = CGRect(x: 0, y: 0, width: 1, height: 0.5)
        let out = try XCTUnwrap(PhotoEdit.render(sideways, top))
        XCTAssertEqual(size(out), CGSize(width: 100, height: 100))
        // Straightened: same size, no empty corners (the corner pixel is picture, not black).
        let straight = try XCTUnwrap(PhotoEdit.renderCG(src, PhotoEditState(straighten: 12)))
        XCTAssertEqual(straight.width, 200); XCTAssertEqual(straight.height, 100)
        let corner = pixel(straight, x: 1, y: 1)
        XCTAssertGreaterThan(Int(corner.0) + Int(corner.2), 150)
    }

    func testEditingNeverAddsMetadataAndTheStripStillApplies() throws {
        let src = photo(120, 80, orientation: 6, metadata: true)
        XCTAssertTrue(SafeImage.hasPrivateMetadata(src))
        let edited = try XCTUnwrap(PhotoEdit.render(src, PhotoEditState(filter: .vivid, quarterTurns: 1)))
        XCTAssertFalse(SafeImage.hasPrivateMetadata(edited))
        let props = CGImageSourceCopyPropertiesAtIndex(CGImageSourceCreateWithData(edited as CFData, nil)!, 0, nil) as! [CFString: Any]
        XCTAssertNil(props[kCGImagePropertyGPSDictionary])
        XCTAssertEqual(props[kCGImagePropertyOrientation] as? Int ?? 1, 1, "orientation is baked into the pixels")
        for s in ["SecretCam", "iPhone 99"] { XCTAssertNil(edited.range(of: Data(s.utf8)), s) }
        let sent = try XCTUnwrap(SafeImage.stripped(edited))
        XCTAssertFalse(SafeImage.hasPrivateMetadata(sent.data))
    }

    // MARK: Music that went quiet on a second open

    func testOnlyTheOwnerStopsTheSharedPlayer() {
        var o = PlaybackOwnership()
        let first = UUID(), second = UUID()
        o.claim(first)
        o.claim(second)                       // the next story opened before the first closed
        XCTAssertFalse(o.release(first), "the first story's late onDisappear must not stop the second")
        XCTAssertEqual(o.owner, second)
        XCTAssertTrue(o.release(second))
        XCTAssertNil(o.owner)
        o.claim(first)
        XCTAssertTrue(o.release(nil), "sign-out and calls stop whatever plays")
    }

    func testPreviewCacheServesAReopenWithoutTheHost() {
        var c = PreviewAudioCache(capacity: 2, maxBytes: 10)
        let a = URL(string: "https://audio-ssl.itunes.apple.com/itunes-assets/a.m4a")!
        let b = URL(string: "https://audio-ssl.itunes.apple.com/itunes-assets/b.m4a")!
        let d = URL(string: "https://audio-ssl.itunes.apple.com/itunes-assets/d.m4a")!
        c.put(a, Data([1, 2, 3]))
        XCTAssertEqual(c.get(a), Data([1, 2, 3]))
        c.put(b, Data([4])); _ = c.get(a)      // a is now the most recent
        c.put(d, Data([5]))                     // over capacity: b (least recent) goes
        XCTAssertNil(c.get(b)); XCTAssertNotNil(c.get(a)); XCTAssertNotNil(c.get(d))
        c.put(b, Data(repeating: 9, count: 11)) // larger than the whole cache: not kept
        XCTAssertNil(c.get(b))
        c.put(b, Data(repeating: 9, count: 8))  // fits only by dropping the others
        XCTAssertLessThanOrEqual(c.bytes, 10)
        c.put(a, Data()); XCTAssertNotEqual(c.get(a), Data())
        c.removeAll(); XCTAssertEqual(c.count, 0)
    }

    func testACardThatFailedSaysSo() {
        XCTAssertEqual(CardPlayback.after(itemFailed: true, current: .playing), .failed("Couldn't play the song"))
        XCTAssertEqual(CardPlayback.after(itemFailed: false, current: .playing), .playing)
    }

    // MARK: The part of a post's song

    func testAPostPlaysItsChosenPartOnce() {
        XCTAssertEqual(CardPlayback.span(clip: nil, previewMs: 30_000).startMs, 0)
        XCTAssertNil(CardPlayback.span(clip: nil, previewMs: 30_000).endMs)
        let clip = MusicClip.chosen(startMs: 12_000, durationSeconds: 10)
        let span = CardPlayback.span(clip: clip, previewMs: 30_000)
        XCTAssertEqual(span.startMs, 12_000); XCTAssertEqual(span.endMs, 22_000)
        // A preview shorter than assumed: the part slides back inside it.
        let short = CardPlayback.span(clip: clip, previewMs: 18_000)
        XCTAssertEqual(short.startMs, 8_000); XCTAssertEqual(short.endMs, 18_000)
    }

    func testAPostCarriesItsClipAndOlderPayloadsStillRead() throws {
        let track = MusicTrack(id: "1", title: "Song", artist: "Band", artworkURL: nil,
                               previewURL: URL(string: "https://audio-ssl.itunes.apple.com/itunes-assets/x.m4a"), appleMusicURL: nil)
        let clip = MusicClip.chosen(startMs: 5_000, durationSeconds: 15)
        let payload = FeedPayload(text: "hi", music: track, photoB64: nil, att: nil, clip: clip, ts: 1)
        let back = try JSONDecoder().decode(FeedPayload.self, from: JSONEncoder().encode(payload))
        XCTAssertEqual(back.clip, clip)
        let old = #"{"text":"hi","ts":1}"#
        XCTAssertNil(try JSONDecoder().decode(FeedPayload.self, from: Data(old.utf8)).clip)
    }

    // MARK: Verified

    func testVerifiedShowsOnlyWhereItHelps() {
        let shown: Set<ContactTrust.VerifiedSurface> = [.profile, .safetyNumber, .dmHeader, .dmRow]
        for s in ContactTrust.VerifiedSurface.allCases {
            XCTAssertEqual(ContactTrust.verifiedShown(on: s), shown.contains(s), "\(s)")
        }
        // The other marks are untouched: a warning is a warning everywhere.
        XCTAssertEqual(ContactTrust.mark(.impersonation, compact: true), .loud)
        XCTAssertEqual(ContactTrust.mark(.verified, compact: true), .shield)
    }
}


/// Build 55: any contact's key change is on hold until THIS user decides — the banner, the
/// rows, the channel note and the notification say exactly this.
final class Build55KeyHoldTests: XCTestCase {
    typealias H = IdentityHold

    func testTheBannerShowsWhileHeldAndAQuietLineWhenTheKeyIsBlocked() {
        XCTAssertEqual(H.decide(sendsHeld: true, keyBlocked: true, heldSends: false), .onHold, "a further new key is asked about even with one blocked")
        XCTAssertEqual(H.decide(sendsHeld: false, keyBlocked: true, heldSends: false), .keyBlocked)
        XCTAssertEqual(H.decide(sendsHeld: false, keyBlocked: false, heldSends: false), .none)
    }

    func testTheBannerCopy() {
        XCTAssertEqual(H.title(name: "Sam"), "Sam's security key changed")
        XCTAssertEqual(H.body(name: "Sam"),
                       "Messages to and from Sam are on hold. This happens when they get a new phone, reinstall Skwod or reset their account — or if someone is trying to pose as them. Only accept if you've confirmed it with Sam another way (in person or a call).")
        XCTAssertEqual([H.verifyLabel, H.acceptLabel, H.blockLabel], ["Verify", "Accept new key", "Block this key"])
        XCTAssertEqual(H.acceptConfirmTitle(name: "Sam"), "Accept Sam's new key?")
    }

    func testHeldRows() {
        XCTAssertEqual(H.heldOutgoing(name: "Sam"), "On hold — waiting for you to accept Sam's new key")
        XCTAssertNil(H.heldIncoming(count: 0, name: "Sam"), "no row when nothing is held")
        XCTAssertEqual(H.heldIncoming(count: 1, name: "Sam"), "1 message from Sam's new key — held until you accept")
        XCTAssertEqual(H.heldIncoming(count: 3, name: "Sam"), "3 messages from Sam's new key — held until you accept")
        XCTAssertEqual(H.channelNote(name: "Sam"), "Sam's new key is on hold for you")
    }

    func testANotificationNamesNoContentAndNeedsATrustedName() {
        let line = H.notification(name: "Sam")
        XCTAssertEqual(line?.title, "Message held")
        XCTAssertEqual(line?.body, "Sam's security key changed")
        XCTAssertNil(H.notification(name: nil), "no trusted name: no notification")
        XCTAssertNil(H.notification(name: ""))
    }

    func testTheIdentityChangedAlertMatchesTheBanner() {
        let started = H.alert(name: "Sam", deviceNamed: false, wasVerified: false)
        XCTAssertEqual(started.title, "Sam's security key changed")
        XCTAssertEqual(started.message, H.body(name: "Sam"))
        XCTAssertTrue(H.alert(name: "Sam", deviceNamed: false, wasVerified: true).message.hasSuffix(" You had verified Sam."))
        let refused = H.alert(name: "Sam", deviceNamed: true, wasVerified: false)
        XCTAssertEqual(refused.title, "Sam's security key changed")
        XCTAssertTrue(refused.message.contains("refused it and nothing changed"))
    }

    /// The owner could accept a changed key only on his iPhone (0.53). The banner's state and
    /// its actions are platform-free; this runs as part of the Mac's logic tests too.
    func testTheBannerOffersAcceptOnEveryPlatformIncludingTheMac() {
        #if os(macOS)
        let platform = "macOS"
        #else
        let platform = "iOS"
        #endif
        let held = H.decide(sendsHeld: true, keyBlocked: false, heldSends: false)
        XCTAssertEqual(held.actions, [.verify, .accept, .block], platform)
        XCTAssertEqual(H.decide(sendsHeld: false, keyBlocked: true, heldSends: false).actions, [.unblock], platform)
        XCTAssertEqual(H.decide(sendsHeld: false, keyBlocked: false, heldSends: false).actions, [], platform)
    }

    /// The note's decision is for the key set it was DRAWN for: a later read does not replace it
    /// (the core then refuses the stale one — `accept_never_unblocks_and_takes_only_what_the_
    /// banner_showed`, `an_extra_device_beside_a_held_one_…` — and nothing becomes trusted).
    func testAChannelNoteDecidesForTheSetItWasDrawnFor() {
        var drawn = H.Shown()
        drawn.note("u-sam", fingerprint: "fp-at-render")
        XCTAssertTrue(drawn.contains("u-sam"))
        XCTAssertEqual(drawn.fingerprint("u-sam"), "fp-at-render")
        XCTAssertNil(drawn.fingerprint("u-kim"), "no note drawn: nothing to decide")
    }

    /// The conversation banner keeps the key set it was first drawn for while it stays up.
    func testTheBannerKeepsTheSetItWasDrawnForUntilTheCoreRefusesIt() {
        let drawn = H.frozenShown(current: "", read: "fp-1", held: true)
        XCTAssertEqual(drawn, "fp-1")
        XCTAssertEqual(H.frozenShown(current: drawn, read: "fp-2", held: true), "fp-1", "a background refresh does not swap it")
        XCTAssertEqual(H.frozenShown(current: "", read: "fp-2", held: true), "fp-2", "after the core refused, drawn again")
        XCTAssertEqual(H.frozenShown(current: drawn, read: "fp-2", held: false), "", "nothing held: nothing to decide")
    }
}
