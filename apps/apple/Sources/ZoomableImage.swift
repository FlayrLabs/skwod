import SwiftUI
#if os(macOS)
import AppKit
#endif

/// How full-screen media zooms: pinch (or a trackpad pinch on the Mac), a double tap to go in and
/// back out, and a drag (or, on the Mac, a scroll) that moves around only while zoomed in and
/// never past the picture's edge. Swiping the viewer away is only for the whole picture, at 1×:
/// zoomed in, the same drag moves around instead. Pure, for the tests.
enum ZoomRule {
    static let minScale: CGFloat = 1
    /// Pictures.
    static let maxScale: CGFloat = 5
    /// Videos: past 4× a 1080p frame is only blur.
    static let videoMaxScale: CGFloat = 4
    /// Where a double tap on the whole picture zooms to.
    static let doubleTapScale: CGFloat = 2.5
    /// A swipe down this far (or flicked to land twice as far) closes the viewer.
    static let dismissDistance: CGFloat = 120

    static func clamp(_ scale: CGFloat, max upper: CGFloat = maxScale) -> CGFloat {
        guard scale.isFinite else { return minScale }
        return min(max(scale, minScale), Swift.max(upper, minScale))
    }

    /// Double tap: in when at the whole picture, otherwise back to it.
    static func toggled(_ scale: CGFloat, max upper: CGFloat = maxScale) -> CGFloat {
        isZoomed(scale) ? minScale : min(doubleTapScale, Swift.max(upper, minScale))
    }

    /// Zoomed in past the whole picture (a hair of slack for a pinch that settled near 1×).
    static func isZoomed(_ scale: CGFloat) -> Bool { scale.isFinite && scale > minScale + 0.01 }

    /// The viewer may be swiped (or a sheet dragged) away only at the whole picture.
    static func allowsDismiss(_ scale: CGFloat) -> Bool { !isZoomed(scale) }

    /// A drag that ended: does it close the viewer? Only at 1×, only mostly downward, and only far
    /// enough (or flicked).
    static func shouldDismiss(scale: CGFloat, translation: CGSize, predictedEnd: CGSize) -> Bool {
        guard allowsDismiss(scale), translation.height > 0, translation.height > abs(translation.width) else { return false }
        return translation.height >= dismissDistance || predictedEnd.height >= dismissDistance * 2
    }

    /// The offset kept within what the zoomed picture covers: at `scale` it is `scale` times the
    /// container, so it may move by half the extra size each way. At 1× it does not move.
    static func clampOffset(_ offset: CGSize, scale: CGFloat, container: CGSize, max upper: CGFloat = maxScale) -> CGSize {
        let s = clamp(scale, max: upper)
        let maxX = Swift.max(0, container.width * (s - 1) / 2)
        let maxY = Swift.max(0, container.height * (s - 1) / 2)
        let x = offset.width.isFinite ? offset.width : 0
        let y = offset.height.isFinite ? offset.height : 0
        return CGSize(width: min(Swift.max(x, -maxX), maxX), height: min(Swift.max(y, -maxY), maxY))
    }
}

/// The zoom and pan of full-screen media (`ZoomRule`), for anything drawn to fill its space:
/// `content` gets the current scale, offset and size and draws itself transformed (a picture with
/// `scaleEffect`; a video by moving its player layer, `ZoomableVideo`). The gestures ride on a
/// clear layer above it, so whatever sits on top (controls, buttons) keeps its own taps.
/// While at 1× it takes no drag, so a sheet's (or the video viewer's) swipe-to-dismiss works; zoomed
/// in, a sheet can't be dragged away.
struct ZoomPan<Content: View>: View {
    @Binding var scale: CGFloat
    var maxScale: CGFloat = ZoomRule.maxScale
    /// A single tap (the video's show/hide controls). Nil: no single tap.
    var onTap: (() -> Void)? = nil
    @ViewBuilder var content: (_ scale: CGFloat, _ offset: CGSize, _ size: CGSize) -> Content

    @State private var settledScale: CGFloat = 1
    @State private var offset: CGSize = .zero
    @State private var settledOffset: CGSize = .zero

    var body: some View {
        GeometryReader { geo in
            content(scale, offset, geo.size)
                .frame(width: geo.size.width, height: geo.size.height)
                .overlay { gestureLayer(geo.size) }
                #if os(macOS)
                // Two-finger scroll moves around while zoomed in (a trackpad pinch is the
                // magnify gesture below).
                .background(ScrollPanCatcher { delta in
                    guard ZoomRule.isZoomed(scale) else { return false }
                    offset = ZoomRule.clampOffset(CGSize(width: offset.width + delta.width, height: offset.height + delta.height),
                                                  scale: scale, container: geo.size, max: maxScale)
                    settledOffset = offset
                    return true
                })
                #endif
        }
        .clipped()
        .interactiveDismissDisabled(!ZoomRule.allowsDismiss(scale))
    }

    private func gestureLayer(_ size: CGSize) -> some View {
        Color.clear
            .contentShape(Rectangle())
            .gesture(
                MagnifyGesture()
                    .onChanged { value in
                        scale = ZoomRule.clamp(settledScale * value.magnification, max: maxScale)
                        offset = ZoomRule.clampOffset(settledOffset, scale: scale, container: size, max: maxScale)
                    }
                    .onEnded { _ in settle(size) }
            )
            .simultaneousGesture(
                DragGesture()
                    .onChanged { value in
                        offset = ZoomRule.clampOffset(CGSize(width: settledOffset.width + value.translation.width,
                                                             height: settledOffset.height + value.translation.height),
                                                      scale: scale, container: size, max: maxScale)
                    }
                    .onEnded { _ in settle(size) },
                including: ZoomRule.isZoomed(scale) ? .all : .subviews
            )
            .gesture(taps(size))
    }

    /// Double tap toggles the zoom; a single tap (when wanted) waits for the double to fail.
    private func taps(_ size: CGSize) -> some Gesture {
        TapGesture(count: 2)
            .onEnded {
                withAnimation(.snappy(duration: 0.25)) {
                    scale = ZoomRule.toggled(scale, max: maxScale)
                    offset = .zero
                }
                settle(size)
            }
            .exclusively(before: TapGesture(count: 1).onEnded { onTap?() })
    }

    private func settle(_ container: CGSize) {
        scale = ZoomRule.clamp(scale, max: maxScale)
        settledScale = scale
        settledOffset = ZoomRule.clampOffset(offset, scale: settledScale, container: container, max: maxScale)
        offset = settledOffset
    }
}

/// A picture that fills its space and can be zoomed into (`ZoomRule`, `ZoomPan`).
struct ZoomableImage: View {
    let image: Image
    @State private var scale: CGFloat = 1

    var body: some View {
        ZoomPan(scale: $scale) { scale, offset, _ in
            image.resizable().scaledToFit()
                .scaleEffect(scale)
                .offset(offset)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isImage)
        .accessibilityHint("Pinch or double tap to zoom")
    }
}

/// A picture full screen, zoomable: the black backdrop and the picture. Shown in a sheet
/// (`DismissableSheet`), the same as a chat picture: dragged down to close at 1×, not zoomed in.
struct FullPhotoView: View {
    let image: Image

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            ZoomableImage(image: image)
        }
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 380)
        #endif
    }
}

#if os(macOS)
/// Hands two-finger scrolls over this view's area to `onScroll` (true = used, so nothing else
/// scrolls). It takes no clicks itself: it only watches the window's scroll events while it is in
/// one, and only those over its own bounds.
struct ScrollPanCatcher: NSViewRepresentable {
    let onScroll: (CGSize) -> Bool

    func makeNSView(context: Context) -> CatcherView {
        let v = CatcherView()
        v.onScroll = onScroll
        return v
    }

    func updateNSView(_ nsView: CatcherView, context: Context) { nsView.onScroll = onScroll }

    static func dismantleNSView(_ nsView: CatcherView, coordinator: ()) { nsView.stopWatching() }

    final class CatcherView: NSView {
        var onScroll: ((CGSize) -> Bool)?
        private var monitor: Any?

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stopWatching()
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .scrollWheel) { [weak self] event in
                guard let self, let window = self.window, event.window === window else { return event }
                let p = self.convert(event.locationInWindow, from: nil)
                guard self.bounds.contains(p) else { return event }
                // Precise (trackpad, Magic Mouse) deltas are points; a wheel's are lines.
                let k: CGFloat = event.hasPreciseScrollingDeltas ? 1 : 12
                let d = CGSize(width: event.scrollingDeltaX * k, height: event.scrollingDeltaY * k)
                return self.onScroll?(d) == true ? nil : event
            }
        }

        func stopWatching() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
        }

        deinit { if let monitor { NSEvent.removeMonitor(monitor) } }
    }
}
#endif
