import XCTest
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

/// 0.55 hotfix: Mirror flips the photo left to right in the pixels that are sent, after its EXIF
/// orientation is applied, and what comes out carries no metadata.
final class PhotoMirrorTests: XCTestCase {
    typealias RGB = (UInt8, UInt8, UInt8)
    let red: RGB = (255, 0, 0), blue: RGB = (0, 0, 255), green: RGB = (0, 255, 0), white: RGB = (255, 255, 255)

    /// A lossless TIFF of `rows` (top row first), with an EXIF orientation and a GPS block.
    private func picture(_ rows: [[RGB]], orientation: UInt32 = 1) -> Data {
        let h = rows.count, w = rows[0].count
        var bytes = [UInt8](); for row in rows { for p in row { bytes += [p.0, p.1, p.2, 255] } }
        let ctx = CGContext(data: &bytes, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        let image = ctx.makeImage()!
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.tiff.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, image, [kCGImagePropertyOrientation: orientation,
                                                 kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 51.5]] as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    /// The rendered picture's pixels, top row first.
    private func pixels(_ cg: CGImage) -> [[RGB]] {
        let w = cg.width, h = cg.height
        var bytes = [UInt8](repeating: 0, count: w * h * 4)
        let ctx = CGContext(data: &bytes, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
        return (0..<h).map { y in (0..<w).map { x in let i = (y * w + x) * 4; return (bytes[i], bytes[i + 1], bytes[i + 2]) } }
    }

    private func near(_ a: RGB, _ b: RGB) -> Bool {
        abs(Int(a.0) - Int(b.0)) < 40 && abs(Int(a.1) - Int(b.1)) < 40 && abs(Int(a.2) - Int(b.2)) < 40
    }

    private func mirrored() -> PhotoEditState { var s = PhotoEditState(); s.mirrored = true; return s }

    func testLeftEdgeEndsUpAtTheRightEdge() throws {
        let data = picture([[red, white, white, blue],
                            [red, white, white, blue]])
        let px = pixels(try XCTUnwrap(PhotoEdit.renderCG(data, mirrored())))
        XCTAssertEqual(px[0].count, 4)
        XCTAssertTrue(near(px[0][0], blue) && near(px[0][3], red), "\(px[0])")
        XCTAssertTrue(near(px[1][0], blue) && near(px[1][3], red))
        // Not mirrored: as it was.
        let plain = pixels(try XCTUnwrap(PhotoEdit.renderCG(data, PhotoEditState())))
        XCTAssertTrue(near(plain[0][0], red) && near(plain[0][3], blue))
    }

    func testTheExifOrientationIsAppliedFirst() throws {
        // Stored sideways (orientation 6: shown turned 90° clockwise). Upright, the stored left
        // column (red over green) becomes the top row, read right to left: green… red.
        let data = picture([[red, white],
                            [green, white]], orientation: 6)
        let upright = pixels(try XCTUnwrap(PhotoEdit.renderCG(data, PhotoEditState())))
        XCTAssertEqual(upright.count, 2)
        XCTAssertTrue(near(upright[0][0], green) && near(upright[0][1], red), "\(upright)")
        // Mirror flips what the person sees: the upright picture, left to right.
        let flipped = pixels(try XCTUnwrap(PhotoEdit.renderCG(data, mirrored())))
        XCTAssertTrue(near(flipped[0][0], red) && near(flipped[0][1], green), "\(flipped)")
        XCTAssertTrue(near(flipped[1][0], white) && near(flipped[1][1], white))
    }

    func testTheFlipIsInTheSentBytesWithoutMetadata() throws {
        // JPEG out: big halves, so compression can't blur the edges being checked.
        let row = Array(repeating: red, count: 16) + Array(repeating: blue, count: 16)
        let data = picture(Array(repeating: row, count: 16), orientation: 1)
        let out = try XCTUnwrap(EditExport.finished(original: data, state: mirrored()))
        XCTAssertNotEqual(out, data, "a mirrored photo is never the original")
        let src = try XCTUnwrap(CGImageSourceCreateWithData(out as CFData, nil))
        let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any] ?? [:]
        XCTAssertNil(props[kCGImagePropertyGPSDictionary], "no GPS")
        XCTAssertNil(props[kCGImagePropertyExifDictionary].flatMap { ($0 as? [CFString: Any])?[kCGImagePropertyExifDateTimeOriginal] })
        XCTAssertTrue((props[kCGImagePropertyOrientation] as? UInt32 ?? 1) == 1, "the flip is in the pixels, not a flag")
        let px = pixels(try XCTUnwrap(CGImageSourceCreateImageAtIndex(src, 0, nil)))
        XCTAssertTrue(near(px[8][2], blue) && near(px[8][29], red), "\(px[8])")
    }

    func testMirrorIsAnEditAndKeepsTheCropOverTheSamePart() {
        var s = PhotoEditState()
        XCTAssertTrue(s.isIdentity)
        s.crop = CGRect(x: 0.1, y: 0.2, width: 0.3, height: 0.5)
        s.toggleMirror()
        XCTAssertFalse(s.isIdentity)
        XCTAssertEqual(s.crop.minX, 0.6, accuracy: 1e-9)
        XCTAssertEqual(s.crop.width, 0.3, accuracy: 1e-9)
        s.toggleMirror()
        XCTAssertEqual(s.crop.minX, 0.1, accuracy: 1e-9)
        XCTAssertFalse(s.mirrored)
    }
}
