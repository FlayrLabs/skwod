import Foundation

// Next version: the "new" indicators on every surface — the server rail, channel rows, DM rows
// and the DM total, the feed and the story rings, the dock badge — and the read markers this
// account's own devices hand each other (`reads.v1`). Foundation only: the logic tests compile
// this file as shipped; `UnreadCenter` (the app) only feeds it.

/// One cached row, as the indicators see it.
struct UnreadRow: Equatable {
    var id: String
    var createdAt: Int64
    /// Sent by this account (here or on another of its devices).
    var mine: Bool
    /// A security / membership line the app wrote.
    var system: Bool = false
    /// The chat would show it as a message someone wrote: not deleted, readable, not from a
    /// blocked person, not feed / game / like traffic (`FeedTags.isHiddenFromChat`,
    /// `messageNotifies`). Decided by the caller, which has the core.
    var chat: Bool = true

    var item: UnreadItem { UnreadItem(id: id, createdAt: createdAt, mine: mine, system: system || !chat) }
}

/// How many messages of a conversation are new to this account.
enum UnreadCount {
    /// Where the indicators start for a skwod: the first moment this device counted for it. A
    /// conversation never opened here has no marker, and then everything written after this
    /// moment is new (a direct message from someone new shows as unread) — and nothing from
    /// before it (an update does not light up every old conversation).
    static func baselineKey(workspaceId: String) -> String { WorkspaceItems.unreadSincePrefix + workspaceId }

    /// The marker the count stands on: the conversation's own, or the skwod's baseline.
    static func effectiveMarker(_ marker: ReadMarker?, baseline: Int64) -> ReadMarker {
        marker ?? ReadMarker(messageId: "", createdAt: baseline)
    }

    /// Unread rows of `rows` (chronological): after the marker, after my own last message, and
    /// only what the chat shows as someone's message (`UnreadRule.counts`).
    static func count(_ rows: [UnreadRow], marker: ReadMarker?, baseline: Int64) -> Int {
        UnreadRule.unreadCount(rows.map(\.item), marker: effectiveMarker(marker, baseline: baseline))
    }

    /// The text of a count: nil for none, "99+" past 99.
    static func label(_ n: Int) -> String? {
        guard n > 0 else { return nil }
        return n > 99 ? "99+" : String(n)
    }
}

/// What one conversation's row shows.
struct ConversationBadge: Equatable {
    var unread = 0
    /// Unseen mentions of me (`MentionBadges`).
    var mentions = 0
    /// The conversation or the whole skwod is muted.
    var muted = false

    static let none = ConversationBadge()

    /// Bold name and the unread mark: something new that is not muted — or a mention, which
    /// comes through a muted conversation (`MentionAlertRule`).
    var highlighted: Bool { (unread > 0 && !muted) || mentions > 0 }
    /// The number a DM row shows (muted conversations keep their quiet look: no number;
    /// mentions show as their own red "@ n").
    var shownCount: Int { muted ? 0 : unread }
}

/// The sums the rail, the DM tab and the dock show.
enum UnreadTotals {
    /// A server's tile: a dot when any of its channels has something new that is not muted, and
    /// its mentions together.
    static func server(_ channels: [ConversationBadge]) -> (dot: Bool, mentions: Int) {
        (channels.contains { $0.unread > 0 && !$0.muted }, channels.reduce(0) { $0 + $1.mentions })
    }

    /// The DM tab / Home tile: every direct and group conversation's shown count and mentions.
    static func direct(_ conversations: [ConversationBadge]) -> Int {
        conversations.reduce(0) { $0 + $1.shownCount + $1.mentions }
    }

    /// The dock badge: unread direct messages and mentions — what a person would want to be told
    /// about from across the room. Channel chatter makes the rail's dots, not a number on the
    /// dock. A muted skwod adds nothing.
    static func dock(direct: [ConversationBadge], channels: [ConversationBadge], skwodMuted: Bool) -> Int {
        guard !skwodMuted else { return 0 }
        return Self.direct(direct) + channels.reduce(0) { $0 + $1.mentions }
    }
}

/// The feed: "N new posts" and which story rings are unseen. Seen-state is this device's own
/// (per skwod and account, in the encrypted cache), never synced and never sent.
enum FeedUnread {
    static let storyLifetimeMs: Int64 = 24 * 60 * 60 * 1000

    /// The kv key (in the skwod's encrypted cache) where the feed's seen-state lives.
    static func storageKey(workspaceId: String) -> String { "\(workspaceId)|feed.seen" }

    struct Seen: Codable, Equatable {
        /// The newest post (unix ms) the feed had at its top when the user last looked at it.
        var postsAt: Int64 = 0
        /// Story id → when it was posted (unix ms), for the stories the user opened.
        var stories: [String: Int64] = [:]
    }

    /// A post or story in the feed's channel, from the cache.
    struct Item: Equatable {
        var id: String
        var createdAt: Int64
        var mine: Bool
        var story: Bool
    }

    /// Posts by others newer than what the user last saw (or than the baseline, if never).
    static func newPosts(_ items: [Item], seen: Seen, baseline: Int64) -> Int {
        let since = max(seen.postsAt, baseline)
        return items.filter { !$0.story && !$0.mine && $0.createdAt > since }.count
    }

    /// Stories by others, still live, that the user has not opened.
    static func unseenStories(_ items: [Item], seen: Seen, now: Int64) -> Set<String> {
        Set(items.filter { $0.story && !$0.mine && now - $0.createdAt < storyLifetimeMs && $0.createdAt <= now + 60_000 && seen.stories[$0.id] == nil }.map(\.id))
    }

    /// The user looked at the feed with `items` loaded: every post up to the newest is seen.
    static func lookedAtPosts(_ seen: Seen, items: [Item]) -> Seen {
        var next = seen
        if let newest = items.filter({ !$0.story }).map(\.createdAt).max() { next.postsAt = max(next.postsAt, newest) }
        return next
    }

    /// A story was opened. Seen entries of expired stories are dropped on the way.
    static func opened(_ seen: Seen, story id: String, createdAt: Int64, now: Int64) -> Seen {
        var next = pruned(seen, now: now)
        next.stories[id] = createdAt
        return next
    }

    /// Without the entries of stories that have expired (they can never show again).
    static func pruned(_ seen: Seen, now: Int64) -> Seen {
        var next = seen
        next.stories = seen.stories.filter { now - $0.value < storyLifetimeMs }
        return next
    }
}

/// `reads.v1`: the read markers this account's own devices hand each other through the core's
/// sibling channel — a sealed slot per device on the host (`b49.rs` documents it; Android must write the same). Only
/// conversation ids and message ids — never text, never people.
enum ReadsWire {
    static let kind = "reads.v1"
    /// Conversations per payload, at most: the most recently read.
    static let limit = 500
    /// A marker dated further ahead than this is ignored (a device with a wrong clock, or a
    /// forged one, must not mark tomorrow's messages read).
    static let skewMs: Int64 = 10 * 60 * 1000

    private struct Entry: Codable { var id: String; var at: Int64 }
    private struct Payload: Codable { var v: Int; var m: [String: Entry] }

    /// The payload for `markers` (conversation id → marker); nil when there is nothing to say.
    static func encode(_ markers: [String: ReadMarker]) -> Data? {
        let newest = markers.filter { !$0.key.isEmpty && $0.key.count <= 200 && $0.value.messageId.count <= 200 }
            .sorted { $0.value.createdAt > $1.value.createdAt }.prefix(limit)
        guard !newest.isEmpty else { return nil }
        let payload = Payload(v: 1, m: Dictionary(uniqueKeysWithValues: newest.map { ($0.key, Entry(id: $0.value.messageId, at: $0.value.createdAt)) }))
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try? encoder.encode(payload)
    }

    /// What a sibling's payload says, after the checks: version 1, at most `limit` entries,
    /// sane ids, nothing dated in the future (beyond `skewMs`) or before 2020.
    static func decode(_ data: Data, now: Int64) -> [String: ReadMarker] {
        guard data.count <= 120 * 1024, let payload = try? JSONDecoder().decode(Payload.self, from: data), payload.v == 1 else { return [:] }
        var out: [String: ReadMarker] = [:]
        for (conversation, e) in payload.m.prefix(limit) {
            guard !conversation.isEmpty, conversation.count <= 200, e.id.count <= 200,
                  e.at > 1_577_836_800_000, e.at <= now + skewMs else { continue }
            out[conversation] = ReadMarker(messageId: e.id, createdAt: e.at)
        }
        return out
    }

    /// The marker after merging a sibling's: only ever forward (nil: nothing changes).
    static func merged(_ local: ReadMarker?, _ incoming: ReadMarker) -> ReadMarker? {
        guard let local else { return incoming }
        return incoming.createdAt > local.createdAt ? incoming : nil
    }
}

/// When this device writes its read markers to its slot for its other devices (sealed, never
/// waking anything: `b49.rs` `store_reads`). Still rare — when it is written is all the host
/// sees of it: when the user leaves the app (they finished reading), at most every `gap`, and
/// while the app stays in front at most every `idleGap`.
enum ReadsSyncRule {
    static let gap: TimeInterval = 5 * 60
    static let idleGap: TimeInterval = 20 * 60
    static let settingKey = "skwod.reads.sync"

    enum Trigger { case leftApp, whileOpen }

    static func shouldSend(enabled: Bool, changed: Bool, siblings: Bool, lastSentAt: TimeInterval?, now: TimeInterval, trigger: Trigger) -> Bool {
        guard enabled, changed, siblings else { return false }
        guard let last = lastSentAt, now >= last else { return true }
        return now - last >= (trigger == .leftApp ? gap : idleGap)
    }
}
