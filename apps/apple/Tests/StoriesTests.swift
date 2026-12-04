import XCTest

/// Next version: a user's report — "to hear your story music i have to turn my ringer on" and
/// "my stories post separately, two separate circles".
final class StoriesTests: XCTestCase {

    // MARK: One circle per author

    private func story(_ id: String, _ author: String, at: Int64, mine: Bool = false, seen: Bool = false) -> StoryTray.Story {
        StoryTray.Story(id: id, author: author, createdAt: at, mine: mine, seen: seen)
    }

    func testTwoStoriesOfOnePersonAreOneCircleOldestFirst() {
        let groups = StoryTray.groups([
            story("b2", "user:bob", at: 300),
            story("b1", "user:bob", at: 100),
        ])
        XCTAssertEqual(groups.count, 1)
        XCTAssertEqual(groups[0].storyIds, ["b1", "b2"])
        XCTAssertEqual(groups[0].newestAt, 300)
    }

    func testAuthorKeyIsTheAccountNeverTheName() {
        // Two people both called "alice" have different user ids: two circles.
        let a = StoryTray.authorKey(authorId: "u-1", me: "me", messageId: "m1")
        let b = StoryTray.authorKey(authorId: "u-2", me: "me", messageId: "m2")
        XCTAssertNotEqual(a, b)
        let groups = StoryTray.groups([story("m1", a, at: 1), story("m2", b, at: 2)])
        XCTAssertEqual(groups.count, 2)
        // One person's two devices post under the same user id: one circle.
        XCTAssertEqual(StoryTray.authorKey(authorId: "u-1", me: "me", messageId: "m3"), a)
    }

    func testMyQueuedAndSyncedStoriesAreOneCircle() {
        // Queued on this device the cache says `__me__`; synced (or from my other device) it
        // says my user id.
        let queued = StoryTray.authorKey(authorId: "__me__", me: "u-me", messageId: "s1")
        let synced = StoryTray.authorKey(authorId: "u-me", me: "u-me", messageId: "s2")
        XCTAssertEqual(queued, synced)
        let groups = StoryTray.groups([
            story("s1", queued, at: 200, mine: true),
            story("s2", synced, at: 100, mine: true),
            story("x", "user:bob", at: 900),
        ])
        XCTAssertEqual(groups.map(\.storyIds), [["s2", "s1"], ["x"]], "mine first, beside \"Your story\"")
        XCTAssertFalse(groups[0].unseen, "my own stories are never \"new\"")
    }

    func testAStoryWithoutAnAuthorIsNeverMerged() {
        let a = StoryTray.authorKey(authorId: nil, me: "u-me", messageId: "m1")
        let b = StoryTray.authorKey(authorId: "", me: "u-me", messageId: "m2")
        XCTAssertNotEqual(a, b)
        XCTAssertNotEqual(a, StoryTray.authorKey(authorId: "u-me", me: "u-me", messageId: "m1"))
        // An empty "me" (not signed in) never matches an empty author id.
        XCTAssertNotEqual(StoryTray.authorKey(authorId: "", me: "", messageId: "m3"), "user:")
    }

    func testUnseenAuthorsFirstThenNewest() {
        let groups = StoryTray.groups([
            story("a1", "user:alice", at: 900, seen: true),       // all seen, newest
            story("b1", "user:bob", at: 100, seen: true),
            story("b2", "user:bob", at: 200),                     // one unseen
            story("c1", "user:carol", at: 500),                   // unseen, newer than bob
            story("d1", "user:dave", at: 950, seen: true),        // seen, newest of all
        ])
        XCTAssertEqual(groups.map(\.author), ["user:carol", "user:bob", "user:dave", "user:alice"])
        XCTAssertEqual(groups.map(\.unseen), [true, true, false, false])
    }

    func testRingIsUnseenWhenAnyStoryIsAndOpensAtTheFirstUnseen() {
        let groups = StoryTray.groups([
            story("b1", "user:bob", at: 100, seen: true),
            story("b2", "user:bob", at: 200),
            story("b3", "user:bob", at: 300),
        ])
        XCTAssertTrue(groups[0].unseen)
        XCTAssertEqual(groups[0].startIndex, 1)
        let allSeen = StoryTray.groups([story("b1", "user:bob", at: 100, seen: true), story("b2", "user:bob", at: 200, seen: true)])
        XCTAssertFalse(allSeen[0].unseen)
        XCTAssertEqual(allSeen[0].startIndex, 0, "all seen: from the oldest")
    }

    func testTheViewerWalksAnAuthorThenTheNext() {
        let groups = StoryTray.groups([
            story("b1", "user:bob", at: 100),
            story("b2", "user:bob", at: 200),
            story("c1", "user:carol", at: 50, seen: true),
            story("c2", "user:carol", at: 60),
        ])
        // bob (unseen, newest) then carol (her first unseen is c2).
        XCTAssertEqual(groups.map(\.storyIds), [["b1", "b2"], ["c1", "c2"]])
        typealias P = StoryTray.Position
        XCTAssertEqual(StoryTray.next(P(group: 0, index: 0), in: groups), P(group: 0, index: 1))
        XCTAssertEqual(StoryTray.next(P(group: 0, index: 1), in: groups), P(group: 1, index: 1))
        XCTAssertNil(StoryTray.next(P(group: 1, index: 1), in: groups), "after the last: the viewer closes")
        XCTAssertEqual(StoryTray.previous(P(group: 1, index: 1), in: groups), P(group: 1, index: 0))
        XCTAssertEqual(StoryTray.previous(P(group: 1, index: 0), in: groups), P(group: 0, index: 0))
        XCTAssertEqual(StoryTray.previous(P(group: 0, index: 0), in: groups), P(group: 0, index: 0))
        XCTAssertNil(StoryTray.next(P(group: 5, index: 0), in: groups))
    }

    // MARK: Volume press turns the sound on

    func testFollowsTheSilentSwitchUntilAVolumePress() {
        var s = SongSoundState()
        s.startWatching()
        XCTAssertEqual(s.category(audible: true, watching: true), .soloAmbient)
        XCTAssertFalse(s.volumeReading(0.5, inCall: false), "the first reading is where the volume already was")
        XCTAssertFalse(s.volumeReading(0.5, inCall: false), "no change, no press")
        XCTAssertEqual(s.category(audible: true, watching: true), .soloAmbient)
        XCTAssertTrue(s.volumeReading(0.5625, inCall: false))
        XCTAssertTrue(s.soundOn)
        XCTAssertEqual(s.category(audible: true, watching: true), .playback)
        // It stays on for the rest of the viewing, from story to story.
        XCTAssertEqual(s.category(audible: false, watching: true), .ambient)
        XCTAssertEqual(s.category(audible: true, watching: true), .playback)
        // A volume down is a press too.
        XCTAssertTrue(s.volumeReading(0.5, inCall: false))
    }

    func testTheViewingEndingForgetsIt() {
        var s = SongSoundState()
        s.startWatching()
        _ = s.volumeReading(0.3, inCall: false)
        XCTAssertTrue(s.volumeReading(0.4, inCall: false))
        s.end()
        XCTAssertFalse(s.soundOn)
        XCTAssertEqual(s.category(audible: true, watching: false), .soloAmbient)
        XCTAssertEqual(s.category(audible: false, watching: false), .none)
        // The next viewing's first reading is a baseline again.
        s.startWatching()
        XCTAssertFalse(s.volumeReading(0.9, inCall: false))
    }

    func testNoPressDuringACall() {
        var s = SongSoundState()
        s.startWatching()
        _ = s.volumeReading(0.3, inCall: true)
        XCTAssertFalse(s.volumeReading(0.4, inCall: true), "the call owns the audio")
        XCTAssertFalse(s.soundOn)
    }

    func testUnmuteTapTurnsTheSoundOn() {
        var s = SongSoundState()
        s.unmutedByTap()
        XCTAssertEqual(s.category(audible: true, watching: true), .playback)
    }

    func testMutedStoryInterruptsNothing() {
        // Watching while nothing is heard: ambient (mixes with other apps), never solo.
        XCTAssertEqual(SongSoundState().category(audible: false, watching: true), .ambient)
    }

    func testRestoreOnlyWhatIsStillOurs() {
        XCTAssertTrue(SongSoundState.mayRestore(currentIsOurs: true, inCall: false))
        XCTAssertFalse(SongSoundState.mayRestore(currentIsOurs: false, inCall: false), "a call took the session")
        XCTAssertFalse(SongSoundState.mayRestore(currentIsOurs: true, inCall: true))
    }
}
