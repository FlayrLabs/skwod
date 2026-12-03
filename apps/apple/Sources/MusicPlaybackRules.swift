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
