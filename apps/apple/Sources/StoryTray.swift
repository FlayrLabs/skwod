import Foundation

// Next version: "looks like my stories post separately, two separate circles". The stories row
// drew one circle per story MESSAGE (`ForEach(feed.stories)`), so two stories of one person were
// two circles. Now there is one circle per author, keyed by the author's account (the user id the
// server stamps on the message, never the display name, which two people can share), and opening
// it plays that author's stories oldest to newest, then the next author's.
// Foundation only (the logic tests compile it).

enum StoryTray {
    /// What the grouping needs to know of a story.
    struct Story: Equatable {
        var id: String
        /// `authorKey(…)` of its author.
        var author: String
        var createdAt: Int64
        var mine: Bool
        /// Opened on this device (`FeedUnread`). My own stories always count as seen.
        var seen: Bool
    }

    /// One circle: an author and their live stories, oldest first.
    struct Group: Equatable, Identifiable {
        var author: String
        var storyIds: [String]
        var mine: Bool
        /// Any of the author's stories is unseen: the circle gets the accent ring.
        var unseen: Bool
        /// The newest story's time (what orders the circles).
        var newestAt: Int64
        /// Where opening the circle starts: the first unseen story, else the oldest.
        var startIndex: Int
        var id: String { author }
    }

    /// The account a story is grouped under. Mine are under my user id, whether the cache has
    /// them as `__me__` (queued on this device) or as my id (synced, or posted from my other
    /// device). A story with no author id is a group of its own: never merged with anyone's.
    static func authorKey(authorId: String?, me: String, messageId: String) -> String {
        let id = authorId ?? ""
        if id == "__me__" || (!me.isEmpty && id == me) { return "user:" + me }
        if id.isEmpty { return "story:" + messageId }
        return "user:" + id
    }

    /// The circles: mine first (beside "Your story"), then authors with something unseen, then
    /// the rest; newest first within each.
    static func groups(_ stories: [Story]) -> [Group] {
        var byAuthor: [String: [Story]] = [:]
        var order: [String] = []
        for s in stories {
            if byAuthor[s.author] == nil { order.append(s.author) }
            byAuthor[s.author, default: []].append(s)
        }
        let groups = order.map { key -> Group in
            let list = (byAuthor[key] ?? []).sorted { ($0.createdAt, $0.id) < ($1.createdAt, $1.id) }
            let firstUnseen = list.firstIndex { !$0.seen && !$0.mine }
            return Group(author: key, storyIds: list.map(\.id), mine: list.contains { $0.mine },
                         unseen: firstUnseen != nil, newestAt: list.last?.createdAt ?? 0,
                         startIndex: firstUnseen ?? 0)
        }
        return groups.sorted { a, b in
            if a.mine != b.mine { return a.mine }
            if a.unseen != b.unseen { return a.unseen }
            if a.newestAt != b.newestAt { return a.newestAt > b.newestAt }
            return a.author < b.author
        }
    }

    /// Where the viewer is: which circle, and which of its stories.
    struct Position: Equatable {
        var group: Int
        var index: Int
    }

    /// The next story: the author's next one, else the next author's first unseen (or first);
    /// nil after the last story of the last author (the viewer closes).
    static func next(_ p: Position, in groups: [Group]) -> Position? {
        guard groups.indices.contains(p.group) else { return nil }
        if p.index + 1 < groups[p.group].storyIds.count { return Position(group: p.group, index: p.index + 1) }
        let g = p.group + 1
        guard groups.indices.contains(g) else { return nil }
        return Position(group: g, index: groups[g].startIndex)
    }

    /// The story before: the author's previous one, else the previous author's first; the very
    /// first story stays where it is.
    static func previous(_ p: Position, in groups: [Group]) -> Position {
        if p.index > 0 { return Position(group: p.group, index: p.index - 1) }
        let g = p.group - 1
        guard groups.indices.contains(g) else { return p }
        return Position(group: g, index: 0)
    }
}
