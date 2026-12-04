import Foundation
import CoreGraphics
import CoreImage
import ImageIO
import UniformTypeIdentifiers

// Build 55: editing a photo before it is sent — in chat, on a post, on a story. Filters, crop
// with free or fixed shapes, quarter turns and a small straighten. Foundation / Core Graphics /
// Core Image only, so the logic tests compile it; the editor view is `PhotoEditorView`.
//
// The Android app has the same presets and the same crop math (`PhotoEdit.kt`): a preset is a
// colour matrix built from a few plain numbers, so both platforms render it alike.

/// A filter preset: a 4×5 colour matrix made from a handful of adjustments.
enum PhotoFilter: String, CaseIterable, Identifiable, Codable {
    case normal = "Normal"
    case vivid = "Vivid"
    case warm = "Warm"
    case cool = "Cool"
    case bright = "Bright"
    case fade = "Fade"
    case retro = "Retro"
    case matte = "Matte"
    case mono = "Mono"
    case noir = "Noir"

    var id: String { rawValue }

    /// The adjustments behind the preset (values for colours in 0…1).
    struct Adjust: Equatable {
        var saturation: Double = 1
        var contrast: Double = 1
        var brightness: Double = 0
        /// +1 warm, −1 cool.
        var warmth: Double = 0
        /// Lifts the blacks and pulls the whites in (0 = none).
        var fade: Double = 0
    }

    var adjust: Adjust {
        switch self {
        case .normal: return Adjust()
        case .vivid: return Adjust(saturation: 1.35, contrast: 1.10)
        case .warm: return Adjust(saturation: 1.05, warmth: 1)
        case .cool: return Adjust(warmth: -1)
        case .bright: return Adjust(saturation: 1.05, contrast: 1.05, brightness: 0.06)
        case .fade: return Adjust(saturation: 0.85, contrast: 0.90, fade: 0.12)
        case .retro: return Adjust(saturation: 0.80, warmth: 0.8, fade: 0.10)
        case .matte: return Adjust(saturation: 0.95, contrast: 0.95, fade: 0.15)
        case .mono: return Adjust(saturation: 0)
        case .noir: return Adjust(saturation: 0, contrast: 1.35, brightness: -0.03)
        }
    }

    /// Row-major 4×5: rows R, G, B, A; columns r, g, b, a, offset (offset in 0…1 units).
    var matrix: [Double] { PhotoFilter.matrix(adjust) }

    static let identity: [Double] = [1, 0, 0, 0, 0,
                                     0, 1, 0, 0, 0,
                                     0, 0, 1, 0, 0,
                                     0, 0, 0, 1, 0]

    /// Warmth, then saturation, contrast, brightness and fade — the same order on Android.
    static func matrix(_ a: Adjust) -> [Double] {
        var m = identity
        if a.warmth != 0 {
            let w = a.warmth
            let warm: [Double] = w > 0 ? [1 + 0.08 * w, 1 + 0.02 * w, 1 - 0.10 * w] : [1 + 0.08 * w, 1, 1 - 0.10 * w]
            m = concat([warm[0], 0, 0, 0, 0, 0, warm[1], 0, 0, 0, 0, 0, warm[2], 0, 0, 0, 0, 0, 1, 0], m)
        }
        if a.saturation != 1 {
            let s = a.saturation
            let lr = 0.2126 * (1 - s), lg = 0.7152 * (1 - s), lb = 0.0722 * (1 - s)
            m = concat([lr + s, lg, lb, 0, 0,
                        lr, lg + s, lb, 0, 0,
                        lr, lg, lb + s, 0, 0,
                        0, 0, 0, 1, 0], m)
        }
        if a.contrast != 1 {
            let c = a.contrast, o = (1 - c) * 0.5
            m = concat([c, 0, 0, 0, o, 0, c, 0, 0, o, 0, 0, c, 0, o, 0, 0, 0, 1, 0], m)
        }
        if a.brightness != 0 {
            let b = a.brightness
            m = concat([1, 0, 0, 0, b, 0, 1, 0, 0, b, 0, 0, 1, 0, b, 0, 0, 0, 1, 0], m)
        }
        if a.fade != 0 {
            let k = 1 - a.fade, o = a.fade * 0.1
            m = concat([k, 0, 0, 0, o, 0, k, 0, 0, o, 0, 0, k, 0, o, 0, 0, 0, 1, 0], m)
        }
        return m
    }

    /// `outer ∘ inner`: apply `inner` first, then `outer`.
    static func concat(_ outer: [Double], _ inner: [Double]) -> [Double] {
        var out = [Double](repeating: 0, count: 20)
        for row in 0..<4 {
            for col in 0..<5 {
                var v = 0.0
                for k in 0..<4 { v += outer[row * 5 + k] * inner[k * 5 + col] }
                if col == 4 { v += outer[row * 5 + 4] }
                out[row * 5 + col] = v
            }
        }
        return out
    }

    /// One colour (r, g, b in 0…1) through the matrix, clamped — what a pixel becomes.
    static func apply(_ m: [Double], r: Double, g: Double, b: Double) -> (Double, Double, Double) {
        func ch(_ row: Int) -> Double {
            min(max(m[row * 5] * r + m[row * 5 + 1] * g + m[row * 5 + 2] * b + m[row * 5 + 4], 0), 1)
        }
        return (ch(0), ch(1), ch(2))
    }
}

/// The shapes a crop can keep.
enum CropAspect: String, CaseIterable, Identifiable {
    case free = "Free"
    case square = "1:1"
    case portrait = "4:5"
    case wide = "16:9"

    var id: String { rawValue }

    /// Width over height; nil = any.
    var ratio: Double? {
        switch self {
        case .free: return nil
        case .square: return 1
        case .portrait: return 4.0 / 5.0
        case .wide: return 16.0 / 9.0
        }
    }
}

/// Everything about one edit: what the editor holds and what `PhotoEdit.render` applies.
struct PhotoEditState: Equatable {
    var filter: PhotoFilter = .normal
    /// Clockwise quarter turns, 0…3.
    var quarterTurns = 0
    /// Flipped left to right (after the quarter turns, so it flips what the screen shows).
    var mirrored = false
    /// Degrees, −15…15 (positive = clockwise).
    var straighten: Double = 0
    var aspect: CropAspect = .free
    /// The kept part, as fractions (0…1) of the turned and straightened picture.
    var crop = CGRect(x: 0, y: 0, width: 1, height: 1)

    var isIdentity: Bool {
        filter == .normal && quarterTurns % 4 == 0 && !mirrored && straighten == 0 && crop == CGRect(x: 0, y: 0, width: 1, height: 1)
    }

    /// Mirror (or un-mirror) the picture, keeping the crop over the same part of it.
    mutating func toggleMirror() {
        mirrored.toggle()
        crop.origin.x = 1 - crop.maxX
    }
}

enum PhotoEdit {
    static let maxStraighten: Double = 15
    /// The smallest a crop may get, as a fraction of a side.
    static let minCropSide: Double = 0.1

    /// The picture's size after `turns` clockwise quarter turns.
    static func turnedSize(_ size: CGSize, quarterTurns turns: Int) -> CGSize {
        ((turns % 4) + 4) % 2 == 1 ? CGSize(width: size.height, height: size.width) : size
    }

    /// How far a picture must be enlarged after turning by `degrees` so that it still fills its
    /// own frame (no empty corners) — the straighten tool zooms by this.
    static func straightenZoom(_ size: CGSize, degrees: Double) -> Double {
        let t = abs(degrees) * .pi / 180
        guard t > 0, size.width > 0, size.height > 0 else { return 1 }
        let w = Double(size.width), h = Double(size.height)
        return max((w * cos(t) + h * sin(t)) / w, (w * sin(t) + h * cos(t)) / h)
    }

    /// The largest crop of `aspect` (width/height in pixels), centred, inside a picture of `size`;
    /// as fractions of the picture. Free: the whole picture.
    static func fitted(_ aspect: CropAspect, in size: CGSize) -> CGRect {
        guard let ratio = aspect.ratio, size.width > 0, size.height > 0 else { return CGRect(x: 0, y: 0, width: 1, height: 1) }
        let picture = Double(size.width / size.height)
        if picture > ratio {
            let w = ratio / picture
            return CGRect(x: (1 - w) / 2, y: 0, width: w, height: 1)
        } else {
            let h = picture / ratio
            return CGRect(x: 0, y: (1 - h) / 2, width: 1, height: h)
        }
    }

    /// Keep a crop inside the picture and not smaller than `minCropSide`; a fixed shape keeps its
    /// shape (`aspect` in pixels of a picture of `size`).
    static func clamped(_ r: CGRect, aspect: CropAspect, in size: CGSize) -> CGRect {
        var w = min(max(Double(r.width), minCropSide), 1)
        var h = min(max(Double(r.height), minCropSide), 1)
        if let ratio = aspect.ratio, size.width > 0, size.height > 0 {
            // Fractions → pixels share one scale per axis: w·W / (h·H) = ratio.
            let picture = Double(size.width / size.height)
            h = w * picture / ratio
            if h > 1 { h = 1; w = ratio / picture }
            if h < minCropSide { h = minCropSide; w = min(h * ratio / picture, 1) }
            if w < minCropSide { w = minCropSide; h = min(w * picture / ratio, 1) }
        }
        let x = min(max(Double(r.minX), 0), 1 - w)
        let y = min(max(Double(r.minY), 0), 1 - h)
        return CGRect(x: x, y: y, width: w, height: h)
    }

    /// A crop rectangle in pixels of a picture of `size` (top-left origin), whole pixels, never empty.
    static func pixelRect(_ crop: CGRect, in size: CGSize) -> CGRect {
        let x = (crop.minX * size.width).rounded(.down)
        let y = (crop.minY * size.height).rounded(.down)
        let w = max((crop.width * size.width).rounded(), 1)
        let h = max((crop.height * size.height).rounded(), 1)
        return CGRect(x: x, y: y, width: min(w, size.width - x), height: min(h, size.height - y))
    }

    // MARK: Rendering

    /// Core Image in the sRGB curve (not linear light), so a matrix acts on the same numbers as
    /// Android's `ColorMatrix` and both apps' presets look alike.
    static let context = CIContext(options: [.workingColorSpace: CGColorSpace(name: CGColorSpace.sRGB) as Any,
                                             .outputColorSpace: CGColorSpace(name: CGColorSpace.sRGB) as Any])

    /// The picture upright (its EXIF orientation baked in), at most `maxEdge` px on its long side.
    static func uprightImage(_ data: Data, maxEdge: Int? = nil) -> CIImage? {
        guard var image = CIImage(data: data, options: [.applyOrientationProperty: true]) else { return nil }
        image = image.transformed(by: CGAffineTransform(translationX: -image.extent.minX, y: -image.extent.minY))
        if let maxEdge {
            let long = max(image.extent.width, image.extent.height)
            if long > CGFloat(maxEdge) {
                let s = CGFloat(maxEdge) / long
                image = image.transformed(by: CGAffineTransform(scaleX: s, y: s))
            }
        }
        return image
    }

    /// Turn, mirror, straighten, crop and filter. Core Image's origin is bottom-left; the crop is
    /// given top-left like the screen.
    static func apply(_ state: PhotoEditState, to input: CIImage) -> CIImage {
        var image = input
        let turns = ((state.quarterTurns % 4) + 4) % 4
        if turns != 0 {
            // Clockwise on screen = negative angle in Core Image's y-up space.
            image = image.transformed(by: CGAffineTransform(rotationAngle: -CGFloat(turns) * .pi / 2))
            image = image.transformed(by: CGAffineTransform(translationX: -image.extent.minX, y: -image.extent.minY))
        }
        if state.mirrored {
            // Left to right, in the pixels themselves: what is encrypted and sent is the flip.
            image = image.transformed(by: CGAffineTransform(scaleX: -1, y: 1))
            image = image.transformed(by: CGAffineTransform(translationX: -image.extent.minX, y: -image.extent.minY))
        }
        let frame = image.extent
        if state.straighten != 0 {
            let zoom = straightenZoom(frame.size, degrees: state.straighten)
            let centre = CGPoint(x: frame.midX, y: frame.midY)
            let t = CGAffineTransform(translationX: centre.x, y: centre.y)
                .rotated(by: -CGFloat(state.straighten) * .pi / 180)
                .scaledBy(x: zoom, y: zoom)
                .translatedBy(x: -centre.x, y: -centre.y)
            image = image.transformed(by: t).cropped(to: frame)
        }
        let px = pixelRect(state.crop, in: frame.size)
        let flipped = CGRect(x: frame.minX + px.minX, y: frame.minY + frame.height - px.maxY, width: px.width, height: px.height)
        image = image.cropped(to: flipped)
        image = image.transformed(by: CGAffineTransform(translationX: -image.extent.minX, y: -image.extent.minY))
        if state.filter != .normal {
            let m = state.filter.matrix.map { CGFloat($0) }
            let f = CIFilter(name: "CIColorMatrix")!
            f.setValue(image, forKey: kCIInputImageKey)
            f.setValue(CIVector(x: m[0], y: m[1], z: m[2], w: m[3]), forKey: "inputRVector")
            f.setValue(CIVector(x: m[5], y: m[6], z: m[7], w: m[8]), forKey: "inputGVector")
            f.setValue(CIVector(x: m[10], y: m[11], z: m[12], w: m[13]), forKey: "inputBVector")
            f.setValue(CIVector(x: m[15], y: m[16], z: m[17], w: m[18]), forKey: "inputAVector")
            f.setValue(CIVector(x: m[4], y: m[9], z: m[14], w: m[19]), forKey: "inputBiasVector")
            image = (f.outputImage ?? image).cropped(to: image.extent)
        }
        return image
    }

    /// The edited picture as pixels, or nil when `data` is not a picture.
    static func renderCG(_ data: Data, _ state: PhotoEditState, maxEdge: Int? = nil) -> CGImage? {
        guard let upright = uprightImage(data, maxEdge: maxEdge) else { return nil }
        let out = apply(state, to: upright)
        return context.createCGImage(out, from: out.extent)
    }

    /// The edited picture, encoded from its pixels alone: JPEG, no source properties at all (no
    /// EXIF, GPS, maker notes). The send path still strips it again (`SafeImage.stripped`).
    static func render(_ data: Data, _ state: PhotoEditState, maxEdge: Int = 4096, quality: CGFloat = 0.9) -> Data? {
        guard let cg = renderCG(data, state, maxEdge: maxEdge) else { return nil }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, cg, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }

    /// The picture's upright size in pixels (EXIF orientation applied), without decoding it.
    static func uprightSize(_ data: Data) -> CGSize? {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int, let h = props[kCGImagePropertyPixelHeight] as? Int else { return nil }
        let orientation = props[kCGImagePropertyOrientation] as? UInt32 ?? 1
        return (5...8).contains(orientation) ? CGSize(width: h, height: w) : CGSize(width: w, height: h)
    }
}

/// What leaves an editor (build 54 review, M4). An edit that could not be rendered never falls
/// back to the unedited picture: the user chose to change it (a crop that cuts someone out, a
/// story with text over it), so sending the original instead would send what they meant to
/// remove. On failure nothing is sent and the editor says so.
enum EditExport {
    static let failedSentence = "Skwod couldn't make the edited picture, so nothing was sent. Try again, or cancel."

    /// The photo editor's result: the original only when nothing was changed; otherwise the
    /// render, or nil when it failed.
    static func finished(original: Data, state: PhotoEditState,
                         render: (Data, PhotoEditState) -> Data? = { PhotoEdit.render($0, $1) }) -> Data? {
        state.isIdentity ? original : render(original, state)
    }

    /// What the story / post editor shares.
    enum Flattened: Equatable {
        /// Nothing to flatten (a music-only story).
        case nothing
        case image(Data)
        /// There was a picture or text to flatten and it could not be made: share nothing.
        case failed
    }

    static func flattened(hasContent: Bool, encoded: Data?) -> Flattened {
        guard hasContent else { return .nothing }
        return encoded.map(Flattened.image) ?? .failed
    }
}
