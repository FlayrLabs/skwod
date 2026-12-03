import SwiftUI

/// How a full-screen picture zooms: pinch (or a trackpad pinch on the Mac), a double tap to go
/// in and back out, and a drag that moves around only while zoomed in and never past the
/// picture's edge. Pure, for the tests.
enum ZoomRule {
    static let minScale: CGFloat = 1
    static let maxScale: CGFloat = 5
    /// Where a double tap on the whole picture zooms to.
    static let doubleTapScale: CGFloat = 2.5

    static func clamp(_ scale: CGFloat) -> CGFloat {
        guard scale.isFinite else { return minScale }
        return min(max(scale, minScale), maxScale)
    }

    /// Double tap: in when at the whole picture, otherwise back to it.
    static func toggled(_ scale: CGFloat) -> CGFloat { scale > minScale + 0.01 ? minScale : doubleTapScale }

    /// The offset kept within what the zoomed picture covers: at `scale` it is `scale` times the
    /// container, so it may move by half the extra size each way. At 1× it does not move.
    static func clampOffset(_ offset: CGSize, scale: CGFloat, container: CGSize) -> CGSize {
        let s = clamp(scale)
        let maxX = max(0, container.width * (s - 1) / 2)
        let maxY = max(0, container.height * (s - 1) / 2)
        return CGSize(width: min(max(offset.width, -maxX), maxX), height: min(max(offset.height, -maxY), maxY))
    }
}

/// A picture that fills its space and can be zoomed into (`ZoomRule`). While at 1× it takes no
/// drag, so a sheet's swipe-to-dismiss still works.
struct ZoomableImage: View {
    let image: Image
    @State private var scale: CGFloat = 1
    @State private var settledScale: CGFloat = 1
    @State private var offset: CGSize = .zero
    @State private var settledOffset: CGSize = .zero

    var body: some View {
        GeometryReader { geo in
            image.resizable().scaledToFit()
                .frame(width: geo.size.width, height: geo.size.height)
                .scaleEffect(scale)
                .offset(offset)
                .contentShape(Rectangle())
                .gesture(
                    MagnifyGesture()
                        .onChanged { value in
                            scale = ZoomRule.clamp(settledScale * value.magnification)
                            offset = ZoomRule.clampOffset(settledOffset, scale: scale, container: geo.size)
                        }
                        .onEnded { _ in settle(geo.size) }
                )
                .simultaneousGesture(
                    DragGesture()
                        .onChanged { value in
                            offset = ZoomRule.clampOffset(CGSize(width: settledOffset.width + value.translation.width,
                                                                 height: settledOffset.height + value.translation.height),
                                                          scale: scale, container: geo.size)
                        }
                        .onEnded { _ in settle(geo.size) },
                    including: scale > ZoomRule.minScale ? .all : .subviews
                )
                .onTapGesture(count: 2) {
                    withAnimation(.snappy(duration: 0.25)) {
                        scale = ZoomRule.toggled(scale)
                        offset = .zero
                    }
                    settle(geo.size)
                }
        }
        .clipped()
        .accessibilityAddTraits(.isImage)
        .accessibilityHint("Pinch or double tap to zoom")
    }

    private func settle(_ container: CGSize) {
        settledScale = ZoomRule.clamp(scale)
        settledOffset = ZoomRule.clampOffset(offset, scale: settledScale, container: container)
        offset = settledOffset
    }
}
