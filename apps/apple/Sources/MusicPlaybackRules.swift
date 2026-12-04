import Foundation

// Build 55: why a song sometimes stayed silent on the second open of a story or post, and the
// rules that stop it. Foundation only (the logic tests compile it).
//
// 1. Ownership. One shared story player serves the story viewer and both composers. Each of
//    them stopped it from `onDisappear`, and SwiftUI may run the closing view's `onDisappear`
//    AFTER the next view's `onAppear` (a sheet closing while the next opens, a story swapped
//    for another). That late stop killed the new playback and dropped its fetch. Now whoever
//    starts the player owns it, and only the owner's stop counts (`PlaybackOwnership`).
// 2. Refetching. Every open asked the host again (120 an hour per account, cache hits counted;
//    a slow or briefly unreachable host meant "couldn't load the song"). The last few previews
//    are kept in memory for the session (`PreviewAudioCache`) — never on disk, so nothing is
//    left behind; the decrypted-attachment wipe never touched these files, and still doesn't.
// 3. A player item that failed (an unreadable file) left the card showing "pause" with no
//    sound: the card player now watches the item and says it failed (`CardPlayback`).

/// Who may stop a shared player: the view that last started it.
struct PlaybackOwnership: Equatable {
    private(set) var owner: UUID?

    /// `who` starts playback: from now on it is theirs.
    mutating func claim(_ who: UUID) { owner = who }

    /// May `who` stop it? Only the current owner; nil = an unconditional stop (sign-out, a call).
    func mayStop(_ who: UUID?) -> Bool { who == nil || who == owner }

    mutating func release(_ who: UUID?) -> Bool {
        guard mayStop(who) else { return false }
        owner = nil
        return true
    }
}

/// The last few previews the host handed over, by URL, in memory only.
struct PreviewAudioCache {
    var capacity = 6
    var maxBytes = 24 * 1024 * 1024
    private var entries: [(key: String, data: Data)] = []

    init(capacity: Int = 6, maxBytes: Int = 24 * 1024 * 1024) {
        self.capacity = capacity; self.maxBytes = maxBytes
    }

    var count: Int { entries.count }
    var bytes: Int { entries.reduce(0) { $0 + $1.data.count } }

    mutating func get(_ url: URL) -> Data? {
        guard let i = entries.firstIndex(where: { $0.key == url.absoluteString }) else { return nil }
        let hit = entries.remove(at: i)
        entries.append(hit)            // most recently used last
        return hit.data
    }

    mutating func put(_ url: URL, _ data: Data) {
        guard !data.isEmpty, data.count <= maxBytes else { return }
        entries.removeAll { $0.key == url.absoluteString }
        entries.append((url.absoluteString, data))
        while entries.count > capacity || bytes > maxBytes { entries.removeFirst() }
    }

    mutating func removeAll() { entries.removeAll() }
}

/// What a song card (posts, chat) plays: the post's chosen part once, or the preview from its
/// start when there is no choice; and what it shows meanwhile.
enum CardPlayback {
    enum State: Equatable { case idle, loading, playing, failed(String) }

    /// Start and end (ms) of what plays; `end` nil = to the end of the audio.
    static func span(clip: MusicClip?, previewMs: Int?) -> (startMs: Int, endMs: Int?) {
        guard let clip else { return (0, nil) }
        let w = clip.window(previewMs: previewMs)
        return (w.startMs, w.endMs)
    }

    /// The card's state after the player item reported its status.
    static func after(itemFailed: Bool, current: State) -> State {
        itemFailed ? .failed("Couldn't play the song") : current
    }
}

// Next version: story music was silent unless the ringer was on. Story and post songs played in
// the audio category that follows the ring/silent switch, and nothing could change that. Now a
// story still follows the switch when it opens, and a press of a volume button while it is open
// turns the sound on: the song plays even in silent mode, unmuted, for the rest of that viewing
// (until the viewer closes). The same goes for a post's song card while it plays.

/// The audio category a story or post song asks for (iPhone; the Mac has no silent switch).
enum SongAudioCategory: Equatable {
    /// Nothing of ours is active: the session is left alone (or given back).
    case none
    /// Watching for a volume press while nothing is heard: mixes with other apps' audio and
    /// interrupts nothing, so a muted story never stops the music the user is listening to.
    case ambient
    /// A song is heard, following the silent switch (other apps' audio pauses for it).
    case soloAmbient
    /// A song is heard and the viewer turned the sound on: it plays in silent mode too.
    case playback
}

/// Whether the viewer turned the sound on during this viewing, and what that means for the
/// audio session. Foundation only (the logic tests compile it).
struct SongSoundState: Equatable {
    /// A volume press (or an unmute tap) this viewing: the song is heard over the silent switch.
    private(set) var soundOn = false
    /// The last volume reading of this watch. The first reading is never a press: it is where
    /// the volume already was when the session was activated.
    private var baseline: Float?

    /// A new watch started (the session was just activated): its first reading is the baseline.
    mutating func startWatching() { baseline = nil }

    /// A reading of the output volume. True when it is a press that turns the sound on: not the
    /// first reading, an actual change, and never during a call (the call owns the audio).
    mutating func volumeReading(_ volume: Float, inCall: Bool) -> Bool {
        guard let before = baseline else { baseline = volume; return false }
        baseline = volume
        guard !inCall, before != volume else { return false }
        soundOn = true
        return true
    }

    /// The viewer tapped "unmute": they want to hear it, silent switch or not.
    mutating func unmutedByTap() { soundOn = true }

    /// The viewing ended: the next one follows the silent switch again.
    mutating func end() { soundOn = false; baseline = nil }

    /// What the session should be. `audible`: a song is playing and not muted. `watching`: a
    /// story viewer (or a playing song card) is waiting for a volume press.
    func category(audible: Bool, watching: Bool) -> SongAudioCategory {
        if audible { return soundOn ? .playback : .soloAmbient }
        return watching ? .ambient : .none
    }

    /// When the viewing ends: put back the category that was there before, but only if the
    /// session still has the one this code set. Anything else means someone else (a call) took
    /// the session meanwhile, and it is theirs to keep.
    static func mayRestore(currentIsOurs: Bool, inCall: Bool) -> Bool { currentIsOurs && !inCall }
}
