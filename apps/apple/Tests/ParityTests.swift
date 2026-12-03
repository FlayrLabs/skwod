import XCTest
import SwiftUI
import ImageIO
import UniformTypeIdentifiers

/// Build 54 parity with the Android app: sharp chat previews that still fit in one message,
/// the pinched conversation text size, and the zoomable full-screen picture.
final class ParityTests: XCTestCase {

    // MARK: helpers

    /// A `width × height` picture: smooth (a gradient, compresses well) or busy (noise, compresses badly).
    private func picture(width: Int, height: Int, busy: Bool) -> CGImage {
        let space = CGColorSpace(name: CGColorSpace.sRGB)!
        let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4,
                            space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        let px = ctx.data!.bindMemory(to: UInt8.self, capacity: width * height * 4)
        var seed: UInt32 = 0x9E3779B9
        for y in 0..<height {
            for x in 0..<width {
                let i = (y * width + x) * 4
                if busy {
                    for c in 0..<3 { seed = seed &* 1664525 &+ 1013904223; px[i + c] = UInt8(truncatingIfNeeded: seed >> 24) }
                } else {
                    px[i] = UInt8(x * 255 / max(1, width - 1)); px[i + 1] = UInt8(y * 255 / max(1, height - 1)); px[i + 2] = 128
                }
                px[i + 3] = 255
            }
        }
        return ctx.makeImage()!
    }

    private func encoded(_ cg: CGImage) -> Data {
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, cg, [kCGImageDestinationLossyCompressionQuality: 0.95] as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    private func longEdge(_ jpeg: Data) -> Int {
        let src = CGImageSourceCreateWithData(jpeg as CFData, nil)!
        let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as! [CFString: Any]
        let w = (props[kCGImagePropertyPixelWidth] as! NSNumber).intValue
        let h = (props[kCGImagePropertyPixelHeight] as! NSNumber).intValue
        return max(w, h)
    }

    // MARK: chat preview

    func testPreviewStepsMatchAndroid() {
        XCTAssertEqual(ChatPreview.maxBytes, 90 * 1024)
        XCTAssertEqual(ChatPreview.steps.map(\.edge), [960, 720, 480])
        XCTAssertEqual(ChatPreview.steps.map(\.quality), [0.72, 0.62, 0.50])
    }

    func testAnOrdinaryPhotoGetsTheSharpestPreview() throws {
        let photo = encoded(picture(width: 3000, height: 2000, busy: false))
        let preview = try XCTUnwrap(ChatPreview.jpeg(photo))
        XCTAssertEqual(longEdge(preview), 960, "was 480 px: soft in the bubble until opened")
        XCTAssertLessThanOrEqual(preview.count, ChatPreview.maxBytes)
    }

    func testABusyPhotoStepsDownUntilItFits() throws {
        let photo = encoded(picture(width: 2400, height: 1600, busy: true))
        let preview = try XCTUnwrap(ChatPreview.jpeg(photo))
        XCTAssertLessThan(longEdge(preview), 960, "noise at 960 px does not fit in 90 KiB")
        XCTAssertLessThanOrEqual(preview.count, ChatPreview.maxBytes)
    }

    func testASmallPictureIsNeverScaledUp() throws {
        let preview = try XCTUnwrap(ChatPreview.jpeg(picture(width: 300, height: 200, busy: false)))
        XCTAssertEqual(longEdge(preview), 300)
        XCTAssertEqual(ChatPreview.fitted(width: 300, height: 200, maxEdge: 960).width, 300)
        let tall = ChatPreview.fitted(width: 1000, height: 4000, maxEdge: 960)
        XCTAssertEqual(tall.height, 960)
        XCTAssertEqual(tall.width, 240)
    }

    func testAVideoCoverIsAsSharpAsAPhotoPreview() throws {
        let cover = try XCTUnwrap(ChatPreview.jpeg(picture(width: 1920, height: 1080, busy: false)))
        XCTAssertEqual(longEdge(cover), 960, "was 480 px")
    }

    /// The preview travels base64 inside the message text, which the core caps at `MAX_TEXT`
    /// (150 KiB). The largest preview, with a generous descriptor beside it, still fits.
    func testTheLargestPreviewFitsInOneMessage() {
        let maxText = 150 * 1024
        let base64 = (ChatPreview.maxBytes + 2) / 3 * 4
        let descriptor = 2 * 1024   // name, type, size, blob id, key, digest, token, tag
        XCTAssertLessThan(base64 + descriptor, maxText)
    }

    // MARK: pinched text size

    func testNothingStoredFollowsTheSystem() {
        XCTAssertNil(ChatTextZoom.sanitize(ChatTextZoom.followSystem))
        XCTAssertNil(ChatTextZoom.sanitize(99))
        XCTAssertNil(ChatTextZoom.sanitize(-7))
        XCTAssertEqual(ChatTextZoom.sanitize(3), 3)
    }

    func testAPinchMovesTheSizeAndStaysInRange() {
        let large = ChatTextZoom.index(of: .large)
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: 1), large)
        XCTAssertGreaterThan(ChatTextZoom.step(from: large, magnification: 1.5), large)
        XCTAssertLessThan(ChatTextZoom.step(from: large, magnification: 0.7), large)
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: 100), ChatTextZoom.sizes.count - 1)
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: 0.01), 0)
        // A broken reading changes nothing.
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: .nan), large)
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: 0), large)
        // A small wobble of the fingers is not a step.
        XCTAssertEqual(ChatTextZoom.step(from: large, magnification: 1.04), large)
    }

    // MARK: zoomable picture

    func testZoomStaysInRangeAndDoubleTapToggles() {
        XCTAssertEqual(ZoomRule.clamp(0.3), 1)
        XCTAssertEqual(ZoomRule.clamp(9), ZoomRule.maxScale)
        XCTAssertEqual(ZoomRule.clamp(.infinity), 1)
        XCTAssertEqual(ZoomRule.toggled(1), ZoomRule.doubleTapScale)
        XCTAssertEqual(ZoomRule.toggled(3), 1)
    }

    func testThePictureCannotBeDraggedOffScreen() {
        let box = CGSize(width: 400, height: 300)
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: 80, height: -50), scale: 1, container: box), .zero, "no drag at 1×")
        // At 2× the picture is 800 × 600: 200 / 150 of slack each way.
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: 500, height: -500), scale: 2, container: box), CGSize(width: 200, height: -150))
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: 50, height: 20), scale: 2, container: box), CGSize(width: 50, height: 20))
    }
}
