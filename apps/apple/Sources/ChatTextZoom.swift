import SwiftUI

/// Pinch the conversation to make its text bigger or smaller (iPhone and iPad), kept across
/// launches and shared by every chat. It moves the conversation's own Dynamic Type size, so the
/// app's type scale (`DesignType`) stays as it is and only steps up or down together; pictures and
/// spacing keep their size. Until the first pinch the conversation follows the system setting.
/// The Android app has the same gesture (`ChatTextScale`).
enum ChatTextZoom {
    static let defaultsKey = "chat-text-size"
    /// Stored when nothing was pinched yet: follow the system's text size.
    static let followSystem = -1
    /// Each step of `DynamicTypeSize` takes this much pinch (12%: a comfortable spread of the
    /// fingers moves a few sizes, not the whole range).
    static let stepRatio: Double = 1.12

    static let sizes = DynamicTypeSize.allCases

    /// The size index a stored value stands for; nil (follow the system) for nothing stored or a
    /// value out of range.
    static func sanitize(_ stored: Int) -> Int? { sizes.indices.contains(stored) ? stored : nil }

    static func index(of size: DynamicTypeSize) -> Int { sizes.firstIndex(of: size) ?? sizes.firstIndex(of: .large) ?? 0 }

    /// The size after a pinch of `magnification` (1 = none) that started at `base`, within range.
    static func step(from base: Int, magnification: CGFloat) -> Int {
        guard magnification.isFinite, magnification > 0 else { return clampIndex(base) }
        let steps = Int((log(Double(magnification)) / log(stepRatio)).rounded())
        return clampIndex(base + steps)
    }

    static func clampIndex(_ i: Int) -> Int { min(max(i, 0), sizes.count - 1) }
}

#if os(iOS)
/// Applies the pinched text size to the conversation and listens for the pinch. Two fingers
/// only: scrolling, taps and the long-press menu are left alone.
struct ChatTextPinch: ViewModifier {
    @AppStorage(ChatTextZoom.defaultsKey) private var stored = ChatTextZoom.followSystem
    @Environment(\.dynamicTypeSize) private var system
    /// While the fingers are down: the size shown, and where the pinch began.
    @State private var live: Int?
    @State private var base: Int?

    func body(content: Content) -> some View {
        let chosen = live ?? ChatTextZoom.sanitize(stored)
        content
            .environment(\.dynamicTypeSize, chosen.map { ChatTextZoom.sizes[$0] } ?? system)
            .simultaneousGesture(
                MagnifyGesture()
                    .onChanged { value in
                        let start = base ?? (ChatTextZoom.sanitize(stored) ?? ChatTextZoom.index(of: system))
                        base = start
                        live = ChatTextZoom.step(from: start, magnification: value.magnification)
                    }
                    .onEnded { _ in
                        // Stored once the fingers lift, not on every frame of the pinch.
                        if let live { stored = live }
                        live = nil
                        base = nil
                    }
            )
    }
}
#endif
