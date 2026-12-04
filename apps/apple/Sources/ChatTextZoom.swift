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

    /// After a size step: put the list back at its newest row? While pinching, if the reader was
    /// there when the pinch began; otherwise (a reset from Settings), if they are there now.
    static func keepsBottom(pinching: Bool, pinnedToBottom: Bool, atBottom: Bool) -> Bool {
        pinching ? pinnedToBottom : atBottom
    }

    /// How long after the last size step (or the fingers lifting) the list keeps its end in view
    /// while the rows settle at their new size.
    static let settleSeconds: Double = 0.6

    /// While the list is held at its end after a size step (`anchoring`), what one change of the
    /// scroll geometry asks for. A lazy list measures the rows it re-laid out over several passes,
    /// so the end keeps moving after the one scroll a step makes: each time it moves away from the
    /// offset, the list goes back to it, or the newest row ends up under the composer. If the end
    /// stands still and the list moves away from it, that is the reader scrolling: let go (not
    /// while the fingers are down, which drift a little as they pinch).
    enum Settle: Equatable { case none, reanchor, release }

    static func settle(anchoring: Bool, pinching: Bool,
                       oldOffset: CGFloat, newOffset: CGFloat, oldEnd: CGFloat, newEnd: CGFloat) -> Settle {
        guard anchoring, oldOffset.isFinite, newOffset.isFinite, oldEnd.isFinite, newEnd.isFinite else { return .none }
        let atEnd = newOffset >= newEnd - 0.5
        if abs(newEnd - oldEnd) > 0.5 { return atEnd ? .none : .reanchor }
        // Only a move AWAY from the end (up the list): our own scroll landing short is not one.
        if !pinching, newOffset < oldOffset - 1, !atEnd { return .release }
        return .none
    }
}

#if os(iOS)
/// Applies the pinched text size to the conversation and listens for the pinch. Two fingers
/// only: scrolling, taps and the long-press menu are left alone.
///
/// A reader at the newest message stays there: the rows grow (or shrink) above a fixed offset, so
/// after each size step the list is put back at its end (`keepsBottom`). Whether they were there
/// is taken when the pinch begins — two fingers can scroll a little on the way. The end is held
/// until the rows have settled at their new size (`settle`), and once more when the fingers lift:
/// one scroll per step left the newest row under the composer when the lazy rows measured late.
struct ChatTextPinch: ViewModifier {
    /// The reader is at the newest message.
    var atBottom: Bool = false
    /// Puts the list back at its end (no animation: it follows the text as it changes).
    var scrollToBottom: () -> Void = {}
    @AppStorage(ChatTextZoom.defaultsKey) private var stored = ChatTextZoom.followSystem
    @Environment(\.dynamicTypeSize) private var system
    /// While the fingers are down: the size shown, and where the pinch began.
    @State private var live: Int?
    @State private var base: Int?
    /// The reader was at the newest message when the pinch began.
    @State private var pinnedToBottom = false
    /// The list is held at its end while the rows settle at a new size (`ChatTextZoom.settle`).
    @State private var anchoring = false
    /// Bumped by each size step and by the fingers lifting: the hold ends `settleSeconds` after the last.
    @State private var settleTurn = 0
    @GestureState private var fingersDown = false

    func body(content: Content) -> some View {
        let chosen = live ?? ChatTextZoom.sanitize(stored)
        content
            .environment(\.dynamicTypeSize, chosen.map { ChatTextZoom.sizes[$0] } ?? system)
            .simultaneousGesture(
                MagnifyGesture()
                    .onChanged { value in
                        if base == nil { pinnedToBottom = atBottom }
                        let start = base ?? (ChatTextZoom.sanitize(stored) ?? ChatTextZoom.index(of: system))
                        base = start
                        live = ChatTextZoom.step(from: start, magnification: value.magnification)
                    }
                    // Down while the gesture runs; back up by itself when it ends OR is cancelled
                    // (a cancelled gesture never calls `onEnded`, which left the pinch "on").
                    .updating($fingersDown) { _, down, _ in down = true }
            )
            .onChange(of: fingersDown) { _, down in
                guard !down, base != nil else { return }
                // Stored once the fingers lift, not on every frame of the pinch.
                if let live { stored = live }
                live = nil
                base = nil
                // The scrolls made while two fingers were on the list may not have
                // landed: put it at its end again now they are off, and hold it there.
                if anchoring { hold() }
            }
            .onChange(of: chosen) { _, _ in
                guard ChatTextZoom.keepsBottom(pinching: base != nil, pinnedToBottom: pinnedToBottom, atBottom: atBottom) else { return }
                hold()
            }
            .onScrollGeometryChange(for: ChatTextExtent.self) { geo in
                ChatTextExtent(offset: geo.contentOffset.y,
                               end: geo.contentSize.height + geo.contentInsets.bottom - geo.containerSize.height)
            } action: { old, new in
                switch ChatTextZoom.settle(anchoring: anchoring, pinching: base != nil,
                                           oldOffset: old.offset, newOffset: new.offset, oldEnd: old.end, newEnd: new.end) {
                case .reanchor: scrollToBottom()
                case .release: anchoring = false
                case .none: break
                }
            }
            .task(id: settleTurn) {
                guard settleTurn > 0 else { return }
                try? await Task.sleep(for: .seconds(ChatTextZoom.settleSeconds))
                // Still pinching: the fingers lifting starts the last hold.
                if !Task.isCancelled, base == nil { anchoring = false }
            }
    }

    /// Put the list at its end (after the rows are laid out at their new size) and keep it there
    /// while they settle.
    private func hold() {
        anchoring = true
        settleTurn &+= 1
        Task { @MainActor in scrollToBottom() }
    }
}

/// Where the list is and where its end is, for holding the end after a size step.
private struct ChatTextExtent: Equatable {
    let offset: CGFloat
    let end: CGFloat
}

/// Settings: back to the system's text size after a pinch (iPhone and iPad, where the pinch is).
/// Shown only once a size was pinched.
struct ChatTextSizeSettings: View {
    @AppStorage(ChatTextZoom.defaultsKey) private var stored = ChatTextZoom.followSystem

    var body: some View {
        if ChatTextZoom.sanitize(stored) != nil {
            VStack(alignment: .leading, spacing: 12) {
                SectionHeader(title: "Appearance", systemImage: "textformat.size")
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Chat text size").foregroundStyle(.white)
                        Text("Set by pinching a conversation. Reset to follow the system's text size again.")
                            .font(.skMicro).foregroundStyle(.white.opacity(0.45))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Button("Reset text size") { stored = ChatTextZoom.followSystem }
                        .font(.skSubhead)
                        .buttonStyle(.glass).controlSize(.small).tint(.skAccent)
                        .accessibilityIdentifier("appearance.resetTextSize")
                }
                .font(.skSubhead)
            }
            .padding(16)
            .glassEffect(.regular, in: .rect(cornerRadius: 20, style: .continuous))
        }
    }
}
#endif
