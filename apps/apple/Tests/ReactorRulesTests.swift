import XCTest

/// "See who reacted": reaction rows become pills with their people, and the list's tabs, order,
/// "You" and blocked people follow `ReactorRules`.
final class ReactorRulesTests: XCTestCase {
    private let me = "u-me"
    private let names = ["u-alice": "alice", "u-bob": "Bob", "u-carol": "carol"]
    private func name(_ id: String) -> String { names[id] ?? "Unknown contact" }
    private func row(_ user: String, _ emoji: String?, on message: String = "m1") -> ReactorRules.Row {
        ReactorRules.Row(messageId: message, userId: user, emoji: emoji)
    }

    func testReactionRowsBecomePerEmojiListsPerMessage() {
        let pills = ReactorRules.pills([
            row("u-bob", "👍"), row("u-alice", "❤️"), row("u-alice", "👍"), row(me, "👍"),
            row("u-carol", "🎉", on: "m2"),
        ], me: me)
        XCTAssertEqual(pills["m1"]?.map(\.emoji), ["❤️", "👍"].sorted())
        let thumbs = pills["m1"]?.first { $0.emoji == "👍" }
        XCTAssertEqual(thumbs?.reactors, ["u-bob", "u-alice", me])
        XCTAssertEqual(thumbs?.count, 3)
        XCTAssertEqual(thumbs?.mine, true)
        XCTAssertEqual(pills["m1"]?.first { $0.emoji == "❤️" }?.mine, false)
        XCTAssertEqual(pills["m2"]?.first?.reactors, ["u-carol"])
    }

    func testOneEntryPerUserPerEmojiAndMyEchoIsMe() {
        let pills = ReactorRules.pills([row("u-bob", "👍"), row("u-bob", "👍"), row("__me__", "👍"), row(me, "👍")], me: me)
        let thumbs = pills["m1"]?.first
        XCTAssertEqual(thumbs?.reactors, ["u-bob", me])
        XCTAssertEqual(thumbs?.count, 2, "the pill counts people, as the list does")
        let tabs = ReactorRules.tabs(pills["m1"] ?? [], me: me, name: name)
        XCTAssertEqual(tabs.first?.people.filter(\.isMe).count, 1, "You once, not twice")
    }

    func testRowsWithoutAnOpenedEmojiAreSkipped() {
        XCTAssertNil(ReactorRules.pills([row("u-bob", nil)], me: me)["m1"])
    }

    func testAllTabListsEveryPersonPerEmojiYouFirstThenByName() {
        let pills = ReactorRules.pills([
            row("u-carol", "👍"), row("u-bob", "❤️"), row("u-alice", "👍"), row(me, "❤️"), row("u-bob", "👍"),
        ], me: me)["m1"] ?? []
        let tabs = ReactorRules.tabs(pills, me: me, name: name)
        XCTAssertEqual(tabs.map(\.emoji), [nil] + pills.map(\.emoji))
        let all = tabs[0]
        XCTAssertEqual(all.count, 5, "All counts one per user per emoji")
        XCTAssertEqual(all.count, tabs.dropFirst().map(\.count).reduce(0, +))
        // You, then alice, Bob (case-insensitive), carol; Bob's two emoji side by side in pill order.
        let bobOrder = pills.map(\.emoji).filter { ["❤️", "👍"].contains($0) }
        XCTAssertEqual(all.people.map(\.userId), [me, "u-alice", "u-bob", "u-bob", "u-carol"])
        XCTAssertEqual(all.people.filter { $0.userId == "u-bob" }.map(\.emoji), bobOrder)
        let thumbs = tabs.first { $0.emoji == "👍" }
        XCTAssertEqual(thumbs?.people.map(\.userId), ["u-alice", "u-bob", "u-carol"])
        XCTAssertEqual(thumbs?.count, 3)
    }

    func testSameNameFallsBackToUserIdForAStableOrder() {
        let pills = [ReactionPill(emoji: "👍", count: 2, mine: false, reactors: ["u-z", "u-a"])]
        let tabs = ReactorRules.tabs(pills, me: me, name: { _ in "sam" })
        XCTAssertEqual(tabs.last?.people.map(\.userId), ["u-a", "u-z"])
    }

    func testUnReactTakesThePersonOutAndAnEmptyEmojiGoes() {
        var pills = ReactorRules.pills([row(me, "👍"), row("u-bob", "👍"), row(me, "🎉")], me: me)["m1"] ?? []
        pills = ReactorRules.toggled(pills, emoji: "👍", me: me, remove: true)
        XCTAssertEqual(pills.first { $0.emoji == "👍" }?.reactors, ["u-bob"])
        XCTAssertEqual(pills.first { $0.emoji == "👍" }?.count, 1)
        XCTAssertEqual(pills.first { $0.emoji == "👍" }?.mine, false)
        pills = ReactorRules.toggled(pills, emoji: "🎉", me: me, remove: true)
        XCTAssertNil(pills.first { $0.emoji == "🎉" })
        let tabs = ReactorRules.tabs(pills, me: me, name: name)
        XCTAssertEqual(tabs.map(\.emoji), [nil, "👍"])
        XCTAssertFalse(tabs[0].people.contains { $0.isMe })
        // Adding back puts me in once.
        pills = ReactorRules.toggled(pills, emoji: "👍", me: me, remove: false)
        pills = ReactorRules.toggled(pills, emoji: "🔥", me: me, remove: false)
        XCTAssertEqual(pills.first { $0.emoji == "👍" }?.reactors, ["u-bob", me])
        XCTAssertEqual(pills.first { $0.emoji == "🔥" }?.reactors, [me])
        // Removing what is not there changes nothing.
        XCTAssertEqual(ReactorRules.toggled(pills, emoji: "😮", me: me, remove: true), pills)
    }

    func testAnEmojiTabThatEmptiedWhileOpenFallsBackToAll() {
        let tabs = ReactorRules.tabs([ReactionPill(emoji: "👍", count: 1, mine: false, reactors: ["u-bob"])], me: me, name: name)
        XCTAssertEqual(ReactorRules.selected("👍", in: tabs), "👍")
        XCTAssertNil(ReactorRules.selected("🎉", in: tabs))
        XCTAssertNil(ReactorRules.selected(nil, in: tabs))
        XCTAssertTrue(ReactorRules.tabs([], me: me, name: name).isEmpty)
    }

    func testIAmYouWhateverTheNameLookupSays() {
        let pills = [ReactionPill(emoji: "👍", count: 2, mine: true, reactors: [me, "u-alice"])]
        let tabs = ReactorRules.tabs(pills, me: me, name: { $0 == self.me ? "you" : self.name($0) })
        let labels = tabs[0].people.map { ReactorRules.label($0, name: name) }
        XCTAssertEqual(labels, ["You", "alice"])
        XCTAssertEqual(ReactorRules.summary(tabs[1], name: name), "You and alice")
        let many = ReactorRules.Tab(emoji: "👍", people: ["u-me", "u-alice", "u-bob", "u-carol", "u-x"].map {
            ReactorRules.Person(userId: $0, emoji: "👍", isMe: $0 == me)
        })
        XCTAssertEqual(ReactorRules.summary(many, name: name), "You, alice, Bob and 2 others")
    }

    func testBlockedPeopleAreLeftOutOfPillsAndTheList() {
        let pills = ReactorRules.pills([row("u-bob", "👍"), row("u-alice", "👍"), row("u-bob", "🎉")], me: me, blocked: ["u-bob"])["m1"] ?? []
        XCTAssertEqual(pills.map(\.emoji), ["👍"])
        XCTAssertEqual(pills.first?.reactors, ["u-alice"])
        XCTAssertEqual(pills.first?.count, 1)
        // A block made while the list is open takes them out at once.
        let open = [ReactionPill(emoji: "👍", count: 2, mine: false, reactors: ["u-alice", "u-carol"])]
        let tabs = ReactorRules.tabs(open, me: me, blocked: ["u-carol"], name: name)
        XCTAssertEqual(tabs[0].people.map(\.userId), ["u-alice"])
        XCTAssertTrue(ReactorRules.tabs(open, me: me, blocked: ["u-alice", "u-carol"], name: name).isEmpty)
    }

    func testNamesComeFromTheContactBookRule() {
        // A verified contact keeps the name this device has for them, not the one the server claims.
        let book = ["u-alice": Contact(name: "alice", level: .verified)]
        let claimed = ["u-alice": "mallory", "u-bob": "bob"]
        let label: (String) -> String = { ContactTrust.display(userId: $0, claimedName: claimed[$0], book: book).text }
        let pills = [ReactionPill(emoji: "👍", count: 2, mine: false, reactors: ["u-bob", "u-alice"])]
        let people = ReactorRules.tabs(pills, me: me, name: label)[0].people
        XCTAssertEqual(people.map { ReactorRules.label($0, name: label) }.first, "alice")
    }
}
