import XCTest

/// Next version: the "new" indicators (rail, channels, DMs, feed, stories, dock), the read
/// markers our own devices hand each other (`reads.v1`), and the Mac's notification decisions.
final class UnreadIndicatorTests: XCTestCase {
    private func row(_ id: String, _ at: Int64, mine: Bool = false, system: Bool = false, chat: Bool = true) -> UnreadRow {
        UnreadRow(id: id, createdAt: at, mine: mine, system: system, chat: chat)
    }

    // MARK: counting

    func testANeverOpenedConversationCountsWhatCameAfterTheBaselineOnly() {
        let rows = [row("old", 50), row("a", 150), row("b", 160)]
        XCTAssertEqual(UnreadCount.count(rows, marker: nil, baseline: 100), 2, "a new DM shows as unread")
        XCTAssertEqual(UnreadCount.count(rows, marker: nil, baseline: 200), 0, "an update does not light up old conversations")
    }

    func testTheMarkerWinsOverTheBaseline() {
        let rows = [row("a", 150), row("b", 160), row("c", 170)]
        XCTAssertEqual(UnreadCount.count(rows, marker: ReadMarker(messageId: "b", createdAt: 160), baseline: 100), 1)
        XCTAssertEqual(UnreadCount.count(rows, marker: ReadMarker(messageId: "c", createdAt: 170), baseline: 100), 0)
        // The marker's message is no longer loaded: newer by time.
        XCTAssertEqual(UnreadCount.count(rows, marker: ReadMarker(messageId: "gone", createdAt: 155), baseline: 100), 2)
    }

    func testOnlyWhatTheChatShowsAsSomeonesMessageCounts() {
        let rows = [row("mine", 110, mine: true), row("sys", 120, system: true), row("like", 130, chat: false),
                    row("real", 140), row("hidden", 150, chat: false)]
        XCTAssertEqual(UnreadCount.count(rows, marker: nil, baseline: 100), 1)
    }

    func testMyOwnMessageMeansIWasThere() {
        let rows = [row("a", 110), row("b", 120), row("me", 130, mine: true), row("c", 140)]
        XCTAssertEqual(UnreadCount.count(rows, marker: ReadMarker(messageId: "a", createdAt: 110), baseline: 0), 1)
    }

    func testCountLabels() {
        XCTAssertNil(UnreadCount.label(0))
        XCTAssertEqual(UnreadCount.label(7), "7")
        XCTAssertEqual(UnreadCount.label(100), "99+")
    }

    // MARK: rows, rail, DM total, dock

    func testARowIsHighlightedForSomethingNewThatIsNotMutedOrForAMention() {
        XCTAssertTrue(ConversationBadge(unread: 2).highlighted)
        XCTAssertFalse(ConversationBadge(unread: 2, muted: true).highlighted, "a muted conversation stays quiet")
        XCTAssertTrue(ConversationBadge(unread: 0, mentions: 1, muted: true).highlighted, "a mention comes through a mute")
        XCTAssertFalse(ConversationBadge.none.highlighted)
        XCTAssertEqual(ConversationBadge(unread: 3, muted: true).shownCount, 0)
        XCTAssertEqual(ConversationBadge(unread: 3).shownCount, 3)
    }

    func testServerDotAndMentions() {
        let s = UnreadTotals.server([ConversationBadge(unread: 0), ConversationBadge(unread: 4, muted: true), ConversationBadge(mentions: 2)])
        XCTAssertFalse(s.dot, "only muted channels have something new")
        XCTAssertEqual(s.mentions, 2)
        XCTAssertTrue(UnreadTotals.server([ConversationBadge(unread: 1)]).dot)
    }

    func testDirectTotalAndDock() {
        let dms = [ConversationBadge(unread: 2), ConversationBadge(unread: 5, muted: true), ConversationBadge(unread: 1)]
        let channels = [ConversationBadge(unread: 30), ConversationBadge(unread: 1, mentions: 2)]
        XCTAssertEqual(UnreadTotals.direct(dms), 3)
        XCTAssertEqual(UnreadTotals.dock(direct: dms, channels: channels, skwodMuted: false), 5, "DMs and mentions, not channel chatter")
        XCTAssertEqual(UnreadTotals.dock(direct: dms, channels: channels, skwodMuted: true), 0)
    }

    // MARK: feed and stories

    func testNewPostsAndUnseenStories() {
        let now: Int64 = 10 * FeedUnread.storyLifetimeMs
        let items = [
            FeedUnread.Item(id: "p1", createdAt: now - 5000, mine: false, story: false),
            FeedUnread.Item(id: "p2", createdAt: now - 1000, mine: false, story: false),
            FeedUnread.Item(id: "p3", createdAt: now - 500, mine: true, story: false),
            FeedUnread.Item(id: "s1", createdAt: now - 1000, mine: false, story: true),
            FeedUnread.Item(id: "s2", createdAt: now - FeedUnread.storyLifetimeMs - 1, mine: false, story: true),
            FeedUnread.Item(id: "s3", createdAt: now - 100, mine: true, story: true),
        ]
        var seen = FeedUnread.Seen()
        XCTAssertEqual(FeedUnread.newPosts(items, seen: seen, baseline: 0), 2, "mine never counts")
        XCTAssertEqual(FeedUnread.newPosts(items, seen: seen, baseline: now - 2000), 1)
        XCTAssertEqual(FeedUnread.unseenStories(items, seen: seen, now: now), ["s1"], "expired and own stories have no ring")
        seen = FeedUnread.lookedAtPosts(seen, items: items)
        XCTAssertEqual(FeedUnread.newPosts(items, seen: seen, baseline: 0), 0)
        seen = FeedUnread.opened(seen, story: "s1", createdAt: now - 1000, now: now)
        XCTAssertTrue(FeedUnread.unseenStories(items, seen: seen, now: now).isEmpty)
        // Seen entries of expired stories are dropped.
        let later = FeedUnread.pruned(seen, now: now + FeedUnread.storyLifetimeMs)
        XCTAssertTrue(later.stories.isEmpty)
    }

    // MARK: reads.v1

    func testReadsWireRoundTripsAndDropsWhatItMustNotTrust() throws {
        let now: Int64 = 1_800_000_000_000
        let body = try XCTUnwrap(ReadsWire.encode(["c1": ReadMarker(messageId: "m1", createdAt: now - 10), "": ReadMarker(messageId: "x", createdAt: now)]))
        XCTAssertEqual(ReadsWire.decode(body, now: now), ["c1": ReadMarker(messageId: "m1", createdAt: now - 10)])
        XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("text"), "ids only")
        let future = Data(#"{"v":1,"m":{"c1":{"id":"m","at":\#(now + ReadsWire.skewMs + 1)},"c2":{"id":"m","at":5}}}"#.utf8)
        XCTAssertTrue(ReadsWire.decode(future, now: now).isEmpty, "future-dated or absurd markers are ignored")
        XCTAssertTrue(ReadsWire.decode(Data(#"{"v":2,"m":{}}"#.utf8), now: now).isEmpty)
        XCTAssertTrue(ReadsWire.decode(Data("junk".utf8), now: now).isEmpty)
        XCTAssertNil(ReadsWire.encode([:]))
    }

    func testReadsWireKeepsTheMostRecentlyRead() throws {
        var many: [String: ReadMarker] = [:]
        for i in 0..<(ReadsWire.limit + 50) { many["c\(i)"] = ReadMarker(messageId: "m", createdAt: 1_700_000_000_000 + Int64(i)) }
        let decoded = ReadsWire.decode(try XCTUnwrap(ReadsWire.encode(many)), now: 1_800_000_000_000)
        XCTAssertEqual(decoded.count, ReadsWire.limit)
        XCTAssertNotNil(decoded["c\(ReadsWire.limit + 49)"])
        XCTAssertNil(decoded["c0"])
    }

    func testASiblingsMarkerOnlyMovesForward() {
        let here = ReadMarker(messageId: "b", createdAt: 200)
        XCTAssertNil(ReadsWire.merged(here, ReadMarker(messageId: "a", createdAt: 100)))
        XCTAssertNil(ReadsWire.merged(here, here))
        XCTAssertEqual(ReadsWire.merged(here, ReadMarker(messageId: "c", createdAt: 300)), ReadMarker(messageId: "c", createdAt: 300))
        XCTAssertEqual(ReadsWire.merged(nil, here), here)
    }

    func testReadMarkersAreHandedOverRarely() {
        let t: TimeInterval = 1_000_000
        XCTAssertTrue(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: true, lastSentAt: nil, now: t, trigger: .leftApp))
        XCTAssertFalse(ReadsSyncRule.shouldSend(enabled: true, changed: false, siblings: true, lastSentAt: nil, now: t, trigger: .leftApp))
        XCTAssertFalse(ReadsSyncRule.shouldSend(enabled: false, changed: true, siblings: true, lastSentAt: nil, now: t, trigger: .leftApp))
        XCTAssertFalse(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: false, lastSentAt: nil, now: t, trigger: .leftApp))
        XCTAssertFalse(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: true, lastSentAt: t - 60, now: t, trigger: .leftApp))
        XCTAssertTrue(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: true, lastSentAt: t - ReadsSyncRule.gap, now: t, trigger: .leftApp))
        XCTAssertFalse(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: true, lastSentAt: t - ReadsSyncRule.gap, now: t, trigger: .whileOpen))
        XCTAssertTrue(ReadsSyncRule.shouldSend(enabled: true, changed: true, siblings: true, lastSentAt: t - ReadsSyncRule.idleGap, now: t, trigger: .whileOpen))
    }

    // MARK: the Mac's notifications

    func testTheOpenConversationIsOnScreenOnlyWithTheAppActiveAndAWindowUp() {
        XCTAssertTrue(AppFocus.onScreen(topic: "dm:a", focused: "dm:a", appActive: true, windowVisible: true))
        XCTAssertFalse(AppFocus.onScreen(topic: "dm:a", focused: "dm:a", appActive: false, windowVisible: true), "in another app")
        XCTAssertFalse(AppFocus.onScreen(topic: "dm:a", focused: "dm:a", appActive: true, windowVisible: false), "window closed or minimized")
        XCTAssertFalse(AppFocus.onScreen(topic: "dm:b", focused: "dm:a", appActive: true, windowVisible: true))
        XCTAssertFalse(AppFocus.onScreen(topic: "", focused: "", appActive: true, windowVisible: true))
    }

    func testPostOrNot() {
        // The focused conversation: nothing. Another one, app in front: a silent banner and the
        // app's sound. App behind (or its window closed): a banner with sound.
        let focused = AppFocus.onScreen(topic: "dm:a", focused: "dm:a", appActive: true, windowVisible: true)
        XCTAssertEqual(MessageAlert.received(.init(appActive: true, onScreen: focused, now: 10)), .nothing)
        let other = MessageAlert.received(.init(appActive: true, onScreen: false, now: 10))
        XCTAssertEqual(other, MessageAlert.Outcome(banner: true, bannerSound: false, inAppSound: true))
        let closed = AppFocus.inFront(appActive: true, windowVisible: false)
        let behind = MessageAlert.received(.init(appActive: closed, onScreen: false, now: 10))
        XCTAssertEqual(behind, MessageAlert.Outcome(banner: true, bannerSound: true, inAppSound: false))
        // Muted, blocked, my own, Do Not Disturb: nothing.
        XCTAssertEqual(MessageAlert.received(.init(muted: true, now: 10)), .nothing)
        XCTAssertEqual(MessageAlert.received(.init(blocked: true, now: 10)), .nothing)
        XCTAssertEqual(MessageAlert.received(.init(fromSelf: true, now: 10)), .nothing)
        XCTAssertEqual(MessageAlert.received(.init(doNotDisturb: true, now: 10)), .nothing)
    }

    func testPreviewText() {
        XCTAssertEqual(AlertText.body("hi there", previews: true), "hi there")
        XCTAssertEqual(AlertText.body("hi there", previews: false), "New message")
        XCTAssertEqual(AlertText.body("one\ntwo", previews: true), "one two")
        XCTAssertEqual(AlertText.body("\u{2}skwod/attach|{}", previews: true), "Sent an attachment")
        // A mention shows as the visible text, never its trailer.
        let encoded = MentionCodec.encode("hey @Ana", MentionPayload(mentions: [.init(userId: "u1", start: 4, length: 4)]))
        XCTAssertNotEqual(encoded, "hey @Ana", "the mention rides in a trailer")
        XCTAssertEqual(AlertText.body(encoded, previews: true), "hey @Ana")
    }

    func testHeldKeyMessagesAreNameOnlyAndNeverForBlockedOrMuted() {
        let line = AlertText.held(name: "Ana", blocked: false, skwodMuted: false)
        XCTAssertEqual(line?.title, "Message held")
        XCTAssertEqual(line?.body, "Ana's security key changed")
        XCTAssertNil(AlertText.held(name: nil, blocked: false, skwodMuted: false), "no trusted name: no banner")
        XCTAssertNil(AlertText.held(name: "Ana", blocked: true, skwodMuted: false))
        XCTAssertNil(AlertText.held(name: "Ana", blocked: false, skwodMuted: true))
    }

    func testCalls() {
        XCTAssertTrue(CallAlert.notifies(inFront: false, callsRing: true, callerBlocked: false))
        XCTAssertFalse(CallAlert.notifies(inFront: true, callsRing: true, callerBlocked: false), "the in-app banner rings")
        XCTAssertFalse(CallAlert.notifies(inFront: false, callsRing: false, callerBlocked: false), "a muted skwod does not ring")
        XCTAssertFalse(CallAlert.notifies(inFront: false, callsRing: true, callerBlocked: true))
        XCTAssertEqual(CallAlert.text(label: CallLabel.generic).body, "Open Skwod to answer.")
        XCTAssertEqual(CallAlert.text(label: "Ana · Crew").body, "Ana · Crew")
        XCTAssertEqual(CallAlert.identifier(channelId: "", serverId: "s1"), "call-s1")
    }

    func testPermissionIsAskedOnceSignedInAndInFront() {
        XCTAssertTrue(NotificationAsk.shouldAsk(status: .notDetermined, signedIn: true, inFront: true))
        XCTAssertFalse(NotificationAsk.shouldAsk(status: .notDetermined, signedIn: true, inFront: false))
        XCTAssertFalse(NotificationAsk.shouldAsk(status: .notDetermined, signedIn: false, inFront: true))
        XCTAssertFalse(NotificationAsk.shouldAsk(status: .denied, signedIn: true, inFront: true))
        XCTAssertFalse(NotificationAsk.shouldAsk(status: .allowed, signedIn: true, inFront: true))
    }

    func testTheUnreadBaselineGoesWithTheSkwodsData() {
        XCTAssertTrue(WorkspaceItems.defaultsKeys("w").contains(UnreadCount.baselineKey(workspaceId: "w")))
    }
}
