import Foundation

/// Next version: chat videos play in their bubble (`VideoAttachmentView`, `InlineVideoCenter`).
/// The rules, kept apart from the player so they can be tested:
///
/// - **One at a time.** Starting a video stops the one that was playing; the app holds a single
///   player, never one per row.
/// - **Only while it can be seen.** A video stops when its row scrolls off, the conversation is
///   left or hidden (the iPhone keeps the chat mounted behind the channel list), or the app goes
///   to the background — but not while it is open full screen, which covers the row on purpose.
/// - **Only after a tap.** Nothing here downloads: the row fetches the file in its tap handler,
///   under the same rule as before (`AttachmentLimits.mayAutoDownload` never allows a video).
struct InlineVideoRule<ID: Hashable> {
    /// The row whose video holds the player (playing or paused in its bubble), if any.
    private(set) var active: ID?

    /// `id` starts playing. Returns the row that must stop (another one that held the player).
    mutating func play(_ id: ID) -> ID? {
        defer { active = id }
        return active == id ? nil : active
    }

    /// `id` stops and lets the player go. True if it held it (a stale stop from a row that was
    /// already replaced changes nothing).
    @discardableResult
    mutating func stop(_ id: ID) -> Bool {
        guard active == id else { return false }
        active = nil
        return true
    }

    /// May a row's video keep playing (or keep the player) now?
    static func keeps(visible: Bool, chatOnScreen: Bool, inBackground: Bool, fullScreen: Bool) -> Bool {
        if fullScreen { return true }
        return visible && chatOnScreen && !inBackground
    }

    /// A tap on the bubble: play it there, or — already playing there — open it full screen.
    enum Tap: Equatable { case playInline, openFullScreen }

    static func tap(isActive: Bool, playing: Bool) -> Tap {
        isActive && playing ? .openFullScreen : .playInline
    }
}
