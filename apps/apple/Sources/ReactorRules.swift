import Foundation

/// One reaction group on a message: an emoji, how many reacted, whether I did (for toggle), and
/// who did (user ids, one each). Reactions are end-to-end encrypted, so who reacted is known
/// only on this device, from its own cache.
struct ReactionPill: Identifiable, Hashable {
    var emoji: String
    var count: Int
    var mine: Bool
    /// Who reacted with `emoji`: each user id once, in the order the cache listed them.
    var reactors: [String] = []
    var id: String { emoji }
}

/// "See who reacted": the rules behind a message's reaction pills and the list of people under
/// them. Foundation only, so the hostless logic tests can run it.
enum ReactorRules {
    /// One stored reaction as the grouping reads it (a core `MessageReaction`). `emoji` is nil
    /// when this device could not open the sealed emoji (no space key yet).
    struct Row: Hashable {
        var messageId: String
        var userId: String
        var emoji: String?
    }

    /// One line of the "who reacted" list.
    struct Person: Hashable, Identifiable {
        var userId: String
        var emoji: String
        var isMe: Bool
        var id: String { emoji + "|" + userId }
    }

    /// A tab of the list: All (`emoji == nil`), or one emoji.
    struct Tab: Hashable, Identifiable {
        var emoji: String?
        var people: [Person]
        var count: Int { people.count }
        var id: String { emoji ?? "" }
    }

    /// The core's local echo of this account (`__me__`) and its user id are one person.
    static func isMe(_ userId: String, me: String?) -> Bool {
        userId == "__me__" || (me.map { !$0.isEmpty && $0 == userId } ?? false)
    }

    /// Group a conversation's reactions into pills per message id: one entry per user per emoji
    /// (a repeated row counts once), blocked people left out, rows without an emoji skipped
    /// rather than shown as a hash. Pills are in emoji order, as before.
    static func pills(_ rows: [Row], me: String, blocked: Set<String> = []) -> [String: [ReactionPill]] {
        var byMessage: [String: [String: [String]]] = [:]
        for r in rows {
            guard let emoji = r.emoji, !blocked.contains(r.userId) else { continue }
            // My local echo and my synced row are the same reaction.
            let who = isMe(r.userId, me: me) && !me.isEmpty ? me : r.userId
            var users = byMessage[r.messageId]?[emoji] ?? []
            guard !users.contains(who) else { continue }
            users.append(who)
            byMessage[r.messageId, default: [:]][emoji] = users
        }
        return byMessage.mapValues { byEmoji in
            byEmoji.map { emoji, users in
                ReactionPill(emoji: emoji, count: users.count, mine: users.contains { isMe($0, me: me) }, reactors: users)
            }
            .sorted { $0.emoji < $1.emoji }
        }
    }

    /// The pills right after I added (or, with `remove`, took away) `emoji` — shown at once; the
    /// next sync confirms it.
    static func toggled(_ pills: [ReactionPill], emoji: String, me: String, remove: Bool) -> [ReactionPill] {
        var pills = pills
        guard let i = pills.firstIndex(where: { $0.emoji == emoji }) else {
            if remove { return pills }
            pills.append(ReactionPill(emoji: emoji, count: 1, mine: true, reactors: [me]))
            return pills.sorted { $0.emoji < $1.emoji }
        }
        let had = pills[i].reactors.contains { isMe($0, me: me) } || pills[i].mine
        pills[i].reactors.removeAll { isMe($0, me: me) }
        if !remove { pills[i].reactors.append(me) }
        pills[i].mine = !remove
        if had != !remove { pills[i].count = max(0, pills[i].count + (remove ? -1 : 1)) }
        if pills[i].count == 0 { pills.remove(at: i) }
        return pills
    }

    /// The tabs of "who reacted": All first, then one per emoji in pill order, each with its
    /// people. Order within a tab: you first, then by name (case-insensitive, then user id —
    /// the cache keeps no reaction times, so "most recent" is not something it can say). On All a
    /// person who used two emoji is listed twice, next to each other, in pill order.
    /// `blocked` is applied here too: a block made while the list is open takes them out at once.
    static func tabs(_ pills: [ReactionPill], me: String?, blocked: Set<String> = [],
                     name: (String) -> String) -> [Tab] {
        var names: [String: String] = [:]
        func key(_ id: String) -> String {
            if let n = names[id] { return n }
            let n = name(id).lowercased()
            names[id] = n
            return n
        }
        func ordered(_ a: Person, _ b: Person) -> Bool {
            if a.isMe != b.isMe { return a.isMe }
            let (ka, kb) = (key(a.userId), key(b.userId))
            if ka != kb { return ka < kb }
            return a.userId < b.userId
        }
        var perEmoji: [Tab] = []
        var all: [(person: Person, rank: Int)] = []
        for (rank, pill) in pills.enumerated() {
            var seen = Set<String>()
            let people = pill.reactors
                .filter { !blocked.contains($0) }
                .map { Person(userId: $0, emoji: pill.emoji, isMe: isMe($0, me: me)) }
                .filter { seen.insert($0.isMe ? "__me__" : $0.userId).inserted }
                .sorted(by: ordered)
            guard !people.isEmpty else { continue }
            perEmoji.append(Tab(emoji: pill.emoji, people: people))
            all += people.map { ($0, rank) }
        }
        let allPeople = all.sorted { a, b in
            if a.person.userId == b.person.userId || (a.person.isMe && b.person.isMe) { return a.rank < b.rank }
            return ordered(a.person, b.person)
        }.map(\.person)
        guard !allPeople.isEmpty else { return [] }
        return [Tab(emoji: nil, people: allPeople)] + perEmoji
    }

    /// How a person is named in the list: "You" for this account, otherwise the contact book's
    /// label (`name`), which keeps its own rule for verified, known and unknown people.
    static func label(_ person: Person, name: (String) -> String) -> String {
        person.isMe ? "You" : name(person.userId)
    }

    /// The tab to show: the one asked for while it still exists, else All (an emoji whose last
    /// reaction was taken away while the list was open).
    static func selected(_ wanted: String?, in tabs: [Tab]) -> String? {
        guard let wanted, tabs.contains(where: { $0.emoji == wanted }) else { return nil }
        return wanted
    }

    /// A one-line summary for a pill's tooltip: "You, alice and 2 others".
    static func summary(_ tab: Tab, name: (String) -> String, shown: Int = 3) -> String {
        let names = tab.people.prefix(shown).map { label($0, name: name) }
        let rest = tab.count - names.count
        if rest > 0 { return names.joined(separator: ", ") + " and \(rest) \(rest == 1 ? "other" : "others")" }
        guard names.count > 1 else { return names.first ?? "" }
        return names.dropLast().joined(separator: ", ") + " and " + names.last!
    }
}
