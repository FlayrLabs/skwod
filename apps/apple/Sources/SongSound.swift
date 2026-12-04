import Foundation
import AVFoundation

/// The audio session for story and post songs (iPhone; everything here is a no-op on the Mac,
/// which has no silent switch).
///
/// A song follows the ring/silent switch by default. While a story viewer is open (or a post's
/// song card plays) this watches the output volume (KVO on `AVAudioSession.outputVolume`, the
/// standard way: the session must be active, and the first reading is ignored). A press of a
/// volume button turns the sound on: the category becomes `.playback`, so the song is heard in
/// silent mode too, the story is unmuted, and it stays that way until the viewer closes. Then
/// the category that was there before is put back, unless a call took the session meanwhile.
/// The rules are `SongSoundState` (`MusicPlaybackRules.swift`, logic-tested).
@MainActor
final class SongSound: ObservableObject {
    static let shared = SongSound()

    /// The viewer turned the sound on this viewing (a volume press, or an unmute tap).
    @Published private(set) var soundOn = false

    private var state = SongSoundState()
    /// Who is watching (story viewers, a playing card). The first one starts the watch.
    private var watchers: [UUID: () -> Bool] = [:]
    /// Called on a press: the story viewer unmutes the story.
    private var onPress: [UUID: () -> Void] = [:]
    /// Which players have a song playing that should be heard.
    private var audible: Set<String> = []

    #if os(iOS)
    private var volumeObserver: NSKeyValueObservation?
    private var saved: (category: AVAudioSession.Category, mode: AVAudioSession.Mode, options: AVAudioSession.CategoryOptions)?
    /// The category this code last set, and whether it activated the session.
    private var applied: SongAudioCategory = .none
    private var lastSet: AVAudioSession.Category?
    #endif

    private var watching: Bool { !watchers.isEmpty }
    /// A call is on (asked of whoever started a watch): the call owns the audio session.
    private var inCall: Bool { watchers.values.contains { $0() } }

    /// A story viewer opened, or a card started playing. `inCall`: whether a call is on right
    /// now. `onPress`: what to do when a volume press turns the sound on (unmute).
    func beginWatching(_ owner: UUID, inCall: @escaping () -> Bool, onPress: (() -> Void)? = nil) {
        #if os(iOS)
        let first = watchers.isEmpty
        watchers[owner] = inCall
        self.onPress[owner] = onPress
        guard first else { return }
        if applied == .none { lastSet = nil }
        let session = AVAudioSession.sharedInstance()
        saved = (session.category, session.mode, session.categoryOptions)
        guard !inCall() else { return }
        apply()
        state.startWatching()
        volumeObserver = session.observe(\.outputVolume, options: [.initial, .new]) { [weak self] session, _ in
            let volume = session.outputVolume
            Task { @MainActor in self?.volumeRead(volume) }
        }
        #endif
    }

    /// The viewer closed, or the card stopped. The last one ends the viewing.
    func endWatching(_ owner: UUID) {
        #if os(iOS)
        guard watchers[owner] != nil else { return }
        let callNow = inCall
        watchers[owner] = nil
        onPress[owner] = nil
        guard watchers.isEmpty else { return }
        volumeObserver?.invalidate(); volumeObserver = nil
        state.end()
        soundOn = false
        let session = AVAudioSession.sharedInstance()
        let ours = lastSet == nil || session.category == lastSet
        if SongSoundState.mayRestore(currentIsOurs: ours, inCall: callNow) {
            if audible.isEmpty {
                if applied != .none { try? session.setActive(false, options: .notifyOthersOnDeactivation) }
                applied = .none
            }
            if let saved, lastSet != nil {
                try? session.setCategory(saved.category, mode: saved.mode, options: saved.options)
            }
            lastSet = nil
            // A song still heard (a composer's) keeps playing, in its usual category.
            if !audible.isEmpty { apply() }
        } else {
            // Someone else's session now: let go of it without touching it.
            applied = .none
            lastSet = nil
        }
        saved = nil
        #endif
    }

    /// The viewer tapped "unmute" on a story: they want to hear it, silent switch or not.
    func unmutedByTap() {
        guard watching, !inCall else { return }
        state.unmutedByTap()
        soundOn = state.soundOn
        apply()
    }

    /// A player has (or no longer has) a song to be heard.
    func setAudible(_ on: Bool, player: String) {
        if on { audible.insert(player) } else { audible.remove(player) }
        apply()
    }

    private func volumeRead(_ volume: Float) {
        guard state.volumeReading(volume, inCall: inCall) else { return }
        soundOn = true
        for press in onPress.values { press() }
        apply()
    }

    /// Bring the session in line with `SongSoundState.category`.
    private func apply() {
        #if os(iOS)
        let want = state.category(audible: !audible.isEmpty, watching: watching && !inCall)
        guard want != applied else { return }
        let session = AVAudioSession.sharedInstance()
        let was = applied
        applied = want
        switch want {
        case .none:
            if was != .none { try? session.setActive(false, options: .notifyOthersOnDeactivation) }
        case .ambient:
            // A song stopped while the viewer is still open: give the audio back (so the music
            // that was playing before resumes) and keep watching, mixed with it.
            if was == .soloAmbient || was == .playback { try? session.setActive(false, options: .notifyOthersOnDeactivation) }
            set(.ambient, on: session)
        case .soloAmbient:
            set(.soloAmbient, on: session)
        case .playback:
            set(.playback, on: session)
        }
        #endif
    }

    #if os(iOS)
    private func set(_ category: AVAudioSession.Category, on session: AVAudioSession) {
        try? session.setCategory(category, mode: .default)
        try? session.setActive(true)
        lastSet = category
    }
    #endif
}
