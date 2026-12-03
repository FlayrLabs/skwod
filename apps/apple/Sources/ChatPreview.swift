import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

/// The preview embedded in a picture or video message: the picture a recipient sees in the chat
/// before (or instead of) fetching the full file.
///
/// It travels base64 inside the encrypted message, so it is bounded by the message text cap
/// (`MAX_TEXT` in the core, 150 KiB, with the descriptor beside it). It used to be 480 px at
/// quality 0.4, which looked soft in a 340 pt bubble on a 3× screen until the picture was opened.
/// Now: as sharp as fits in `maxBytes`, stepping down until it does. The same steps and cap as the
/// Android app's `ThumbRule` (960 px / 90 KiB), so both send the same size of preview.
enum ChatPreview {
    /// Largest preview sent (90 KiB, about 120 KiB as base64: well inside the 150 KiB text cap).
    static let maxBytes = 90 * 1024
    /// Long edge and JPEG quality, sharpest first.
    static let steps: [(edge: Int, quality: CGFloat)] = [(960, 0.72), (720, 0.62), (480, 0.50)]
    /// When none of the steps fits (a very busy picture): small and soft, as before.
    static let fallback: (edge: Int, quality: CGFloat) = (320, 0.40)

    /// The preview for an encoded picture this app is sending (already stripped: `SafeImage`).
    static func jpeg(_ data: Data) -> Data? {
        guard let src = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary) else { return nil }
        let opts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: steps[0].edge,
            kCGImageSourceCreateThumbnailWithTransform: true,
        ]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary) else { return nil }
        return jpeg(cg)
    }

    /// The preview for a decoded frame (a video's cover).
    static func jpeg(_ image: CGImage) -> Data? {
        for step in steps {
            guard let out = encode(image, maxEdge: step.edge, quality: step.quality) else { return nil }
            if fits(out.count) { return out }
        }
        return encode(image, maxEdge: fallback.edge, quality: fallback.quality)
    }

    static func fits(_ bytes: Int) -> Bool { bytes <= maxBytes }

    /// `image` scaled to at most `maxEdge` on its long edge (never up), as JPEG.
    static func encode(_ image: CGImage, maxEdge: Int, quality: CGFloat) -> Data? {
        // Always through a generic colour space, even when no resize is needed: the source's own
        // ICC profile (a display's name and date) must not ride along in the preview (M5).
        guard let resized = scaled(image, maxEdge: maxEdge), let scaled = SafeImage.neutralColor(resized) else { return nil }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, scaled, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }

    /// Pixel size of a picture `width × height` once its long edge is at most `maxEdge`.
    static func fitted(width: Int, height: Int, maxEdge: Int) -> (width: Int, height: Int) {
        let long = max(width, height)
        guard long > maxEdge, long > 0 else { return (width, height) }
        let s = Double(maxEdge) / Double(long)
        return (max(1, Int((Double(width) * s).rounded())), max(1, Int((Double(height) * s).rounded())))
    }

    private static func scaled(_ image: CGImage, maxEdge: Int) -> CGImage? {
        let size = fitted(width: image.width, height: image.height, maxEdge: maxEdge)
        if size.width == image.width && size.height == image.height { return image }
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let ctx = CGContext(data: nil, width: size.width, height: size.height, bitsPerComponent: 8, bytesPerRow: 0,
                                  space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
        ctx.interpolationQuality = .high
        ctx.draw(image, in: CGRect(x: 0, y: 0, width: size.width, height: size.height))
        return ctx.makeImage()
    }
}
