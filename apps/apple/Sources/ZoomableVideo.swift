import SwiftUI
import AVFoundation
import Combine
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// A video drawn by a bare `AVPlayerLayer`, zoomed and panned by moving that layer (`ZoomPan`).
///
/// Why not the system player (`VideoPlayer` / `AVPlayerViewController`): it can't be zoomed. Put
/// inside a zooming container, its controls zoom along with the picture and slide off screen, and
/// its own pinch (fill / fit) and double tap fight the zoom; the Mac's `AVPlayerView` would need a
/// second, different wrapper. A bare layer zooms the same way on both, and the few controls a
/// chat video needs (`VideoControls`) stay put above it.
struct PlayerSurface {
    let player: AVPlayer
    let scale: CGFloat
    let offset: CGSize
    /// Full screen: the whole picture (`.resizeAspect`). In a chat bubble: filled, like its poster.
    var gravity: AVLayerVideoGravity = .resizeAspect
}

#if os(iOS)
extension PlayerSurface: UIViewRepresentable {
    func makeUIView(context: Context) -> PlayerLayerView {
        let v = PlayerLayerView()
        v.playerLayer.player = player
        v.playerLayer.videoGravity = gravity
        return v
    }

    func updateUIView(_ v: PlayerLayerView, context: Context) {
        if v.playerLayer.player !== player { v.playerLayer.player = player }
        if v.playerLayer.videoGravity != gravity { v.playerLayer.videoGravity = gravity }
        v.zoom = (scale, offset)
    }

    final class PlayerLayerView: UIView {
        let playerLayer = AVPlayerLayer()
        var zoom: (CGFloat, CGSize) = (1, .zero) { didSet { setNeedsLayout() } }

        override init(frame: CGRect) {
            super.init(frame: frame)
            backgroundColor = .black
            clipsToBounds = true
            isUserInteractionEnabled = false
            playerLayer.videoGravity = .resizeAspect
            layer.addSublayer(playerLayer)
        }

        required init?(coder: NSCoder) { fatalError("not used") }

        override func layoutSubviews() {
            super.layoutSubviews()
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            playerLayer.bounds = bounds
            playerLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
            playerLayer.transform = PlayerSurface.transform(scale: zoom.0, offset: zoom.1)
            CATransaction.commit()
        }
    }
}
#else
extension PlayerSurface: NSViewRepresentable {
    func makeNSView(context: Context) -> PlayerLayerView {
        let v = PlayerLayerView()
        v.playerLayer.player = player
        v.playerLayer.videoGravity = gravity
        return v
    }

    func updateNSView(_ v: PlayerLayerView, context: Context) {
        if v.playerLayer.player !== player { v.playerLayer.player = player }
        if v.playerLayer.videoGravity != gravity { v.playerLayer.videoGravity = gravity }
        v.zoom = (scale, offset)
    }

    final class PlayerLayerView: NSView {
        let playerLayer = AVPlayerLayer()
        var zoom: (CGFloat, CGSize) = (1, .zero) { didSet { needsLayout = true } }

        override init(frame: NSRect) {
            super.init(frame: frame)
            wantsLayer = true
            layer?.backgroundColor = NSColor.black.cgColor
            layer?.masksToBounds = true
            playerLayer.videoGravity = .resizeAspect
            layer?.addSublayer(playerLayer)
        }

        required init?(coder: NSCoder) { fatalError("not used") }

        // Clicks and scrolls go to the SwiftUI gestures over it (`ZoomPan`).
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func layout() {
            super.layout()
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            playerLayer.bounds = bounds
            playerLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
            // An AppKit layer's y runs up; SwiftUI's offset runs down.
            playerLayer.transform = PlayerSurface.transform(scale: zoom.0, offset: CGSize(width: zoom.1.width, height: -zoom.1.height))
            CATransaction.commit()
        }
    }
}
#endif

extension PlayerSurface {
    /// Scaled about the centre, then moved: the same as `scaleEffect` then `offset`.
    static func transform(scale: CGFloat, offset: CGSize) -> CATransform3D {
        CATransform3DScale(CATransform3DMakeTranslation(offset.width, offset.height, 0), scale, scale, 1)
    }
}

/// Where the video is and whether it plays, for the controls.
@MainActor
final class VideoTransport: ObservableObject {
    let player: AVPlayer
    @Published private(set) var time: Double = 0
    @Published private(set) var duration: Double = 0
    @Published private(set) var playing = false
    @Published var muted = false { didSet { player.isMuted = muted } }
    /// The scrubber is held: the clock doesn't move it.
    var scrubbing = false
    private var observer: Any?
    private var bag = Set<AnyCancellable>()

    init(player: AVPlayer) {
        self.player = player
        muted = player.isMuted
    }

    func start() {
        guard observer == nil else { return }
        observer = player.addPeriodicTimeObserver(forInterval: CMTime(seconds: 0.25, preferredTimescale: 600), queue: .main) { [weak self] t in
            MainActor.assumeIsolated {
                guard let self else { return }
                if !self.scrubbing { self.time = t.seconds.isFinite ? t.seconds : 0 }
                if let d = self.player.currentItem?.duration.seconds, d.isFinite, d > 0 { self.duration = d }
            }
        }
        player.publisher(for: \.timeControlStatus)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] s in self?.playing = s != .paused }
            .store(in: &bag)
    }

    func stop() {
        if let observer { player.removeTimeObserver(observer) }
        observer = nil
        bag.removeAll()
    }

    func togglePlay() {
        if playing {
            player.pause()
        } else {
            // At the end, play again from the start.
            if duration > 0, time >= duration - 0.1 { player.seek(to: .zero) }
            player.play()
        }
    }

    func seek(to seconds: Double) {
        time = seconds
        player.seek(to: CMTime(seconds: seconds, preferredTimescale: 600), toleranceBefore: .zero, toleranceAfter: .zero)
    }

    static func clock(_ s: Double) -> String {
        guard s.isFinite, s >= 0 else { return "0:00" }
        let t = Int(s.rounded(.down))
        return t >= 3600 ? String(format: "%d:%02d:%02d", t / 3600, t / 60 % 60, t % 60) : String(format: "%d:%02d", t / 60, t % 60)
    }
}

/// Play / pause, the scrubber with its times, and mute: the same dark round chips as the close
/// and share buttons.
struct VideoControls: View {
    @ObservedObject var transport: VideoTransport
    /// Any touch on the controls (keeps them up).
    var onInteract: () -> Void = {}

    var body: some View {
        HStack(spacing: 12) {
            Button { transport.togglePlay(); onInteract() } label: {
                Image(systemName: transport.playing ? "pause.fill" : "play.fill")
                    .font(.system(size: 15, weight: .semibold)).foregroundStyle(.white)
                    .frame(width: 36, height: 36).background(.black.opacity(0.5), in: Circle())
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.space, modifiers: [])
            .accessibilityLabel(transport.playing ? "Pause" : "Play")
            HStack(spacing: 8) {
                Text(VideoTransport.clock(transport.time)).monospacedDigit()
                Slider(value: Binding(get: { min(transport.time, max(transport.duration, 0.01)) },
                                      set: { transport.seek(to: $0); onInteract() }),
                       in: 0...max(transport.duration, 0.01),
                       onEditingChanged: { transport.scrubbing = $0; onInteract() })
                    .tint(.white)
                    .disabled(transport.duration <= 0)
                    .accessibilityLabel("Position")
                Text(VideoTransport.clock(transport.duration)).monospacedDigit()
            }
            .font(.skFootnote.weight(.semibold)).foregroundStyle(.white)
            .padding(.horizontal, 12).frame(height: 36)
            .background(.black.opacity(0.5), in: Capsule())
            Button { transport.muted.toggle(); onInteract() } label: {
                Image(systemName: transport.muted ? "speaker.slash.fill" : "speaker.wave.2.fill")
                    .font(.system(size: 14, weight: .semibold)).foregroundStyle(.white)
                    .frame(width: 36, height: 36).background(.black.opacity(0.5), in: Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(transport.muted ? "Unmute" : "Mute")
        }
    }
}

/// A video full screen that zooms like a picture: pinch (a trackpad pinch on the Mac) from 1× to
/// 4×, double tap in and out, drag (or scroll on the Mac) around while zoomed. A tap shows or hides
/// the controls; they hide on their own while it plays. On iPhone a swipe down closes it, at 1×
/// only (`ZoomRule.shouldDismiss`); zoomed in, the same drag moves around.
struct ZoomableVideo<Top: View>: View {
    let player: AVPlayer
    var onDismiss: () -> Void
    @ViewBuilder var top: Top

    @StateObject private var transport: VideoTransport
    @State private var scale: CGFloat = 1
    @State private var controlsShown = true
    @State private var lastTouch = Date()
    /// How far the video is being swiped down (iPhone, at 1× only). A gesture state, so a drag that
    /// is cancelled (a second finger starting a pinch) puts it back by itself.
    @GestureState(resetTransaction: Transaction(animation: .snappy(duration: 0.25))) private var pull: CGFloat = 0

    init(player: AVPlayer, onDismiss: @escaping () -> Void, @ViewBuilder top: () -> Top) {
        self.player = player
        self.onDismiss = onDismiss
        self.top = top()
        _transport = StateObject(wrappedValue: VideoTransport(player: player))
    }

    var body: some View {
        ZStack {
            Color.black.opacity(1 - min(Double(pull) / 600, 0.6)).ignoresSafeArea()
            ZoomPan(scale: $scale, maxScale: ZoomRule.videoMaxScale, onTap: toggleControls) { scale, offset, _ in
                PlayerSurface(player: player, scale: scale, offset: offset)
            }
            .ignoresSafeArea()
            #if os(iOS)
            .offset(y: pull)
            .simultaneousGesture(
                DragGesture(minimumDistance: 12)
                    .updating($pull) { v, state, _ in
                        state = ZoomRule.allowsDismiss(scale) && v.translation.height > abs(v.translation.width)
                            ? max(0, v.translation.height) : 0
                    }
                    .onEnded { v in
                        if ZoomRule.shouldDismiss(scale: scale, translation: v.translation, predictedEnd: v.predictedEndTranslation) {
                            onDismiss()
                        }
                    },
                including: ZoomRule.allowsDismiss(scale) ? .all : .subviews
            )
            #endif
            // Faded, never removed: hidden, the close button's Esc and the play button's Space
            // still work.
            VStack {
                top
                Spacer()
                VideoControls(transport: transport, onInteract: touched)
                    .padding(.horizontal, 16).padding(.bottom, 12)
            }
            .opacity(controlsShown && pull == 0 ? 1 : 0)
            .allowsHitTesting(controlsShown && pull == 0)
        }
        #if os(macOS)
        // Moving the pointer brings the controls back (and keeps them up).
        .onContinuousHover { phase in
            guard case .active = phase else { return }
            if !controlsShown { controlsShown = true }
            if Date().timeIntervalSince(lastTouch) > 0.5 { touched() }
        }
        #endif
        .animation(.easeInOut(duration: 0.2), value: controlsShown)
        .onAppear { transport.start(); player.play() }
        .onDisappear { player.pause(); transport.stop() }
        // Up for three seconds after the last touch while it plays; always up while paused.
        .task(id: lastTouch) {
            try? await Task.sleep(for: .seconds(3))
            if !Task.isCancelled, transport.playing, !transport.scrubbing { controlsShown = false }
        }
        .onChange(of: transport.playing) { _, playing in if !playing { controlsShown = true } else { touched() } }
    }

    private func toggleControls() {
        controlsShown.toggle()
        if controlsShown { touched() }
    }

    private func touched() { lastTouch = Date() }
}
