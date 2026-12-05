import XCTest

/// Owner's call (0.55.2): "if I send a message before the preview loads it never shows; it should
/// always show automatically". Send never waits; a preview still loading follows the sent message
/// and is put on it by an edit from the sender's device, which isn't shown as "edited".
@MainActor
final class LatePreviewTests: XCTestCase {
    private var defaults: UserDefaults!
    private let suite = "io.skwod.logic-tests.late-preview"
    private let link = "https://example.com/a"

    override func setUp() async throws {
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDown() async throws { defaults.removePersistentDomain(forName: suite) }

    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        var count: Int { lock.withLock { n } }
        func hit() { lock.withLock { n += 1 } }
    }

    private func model(_ r: Recorder, delay: Duration = .milliseconds(100), fails: Bool = false) -> ComposerLinkPreview {
        ComposerLinkPreview(fetch: { url in
            r.hit()
            try? await Task.sleep(for: delay)
            return fails ? nil : LinkPreview(url: url, title: "Title", summary: "Text")
        }, defaults: defaults, debounce: .seconds(5))   // the pause never ends within a test
    }

    // MARK: pending at send

    /// Pending → sent → attached: the link was typed, Send pressed before the pause ended; the
    /// send gets a fetch, and its result becomes the sent message's edit, marked late.
    func testSendBeforeThePauseStillGetsThePreview() async throws {
        let r = Recorder()
        let m = model(r)
        let draft = "@sam see \(link) "
        m.draftChanged(draft)
        XCTAssertEqual(m.scheduledURL, link)
        let pending = try XCTUnwrap(m.pendingAtSend(draft), "a typed link gets its preview after the send")
        m.reset()   // what the composer does once the text has gone
        let value = await pending.task.value
        let preview = try XCTUnwrap(value, "reset does not cancel a fetch the send took")
        XCTAssertEqual(r.count, 1)
        // The sent message, as it is now (with a mention trailer, as sends carry).
        let payload = MentionPayload(mentions: [.init(userId: "u-sam", start: 0, length: 4)])
        let sent = MentionCodec.encode(draft, payload)
        let edited = try XCTUnwrap(LatePreviewRule.editedText(current: sent, link: pending.link, preview: preview))
        let got = try XCTUnwrap(LinkPreviewWire.separate(edited).preview)
        XCTAssertEqual(got.title, "Title")
        XCTAssertEqual(got.late, true)
        XCTAssertEqual(MessageMentions.payload(edited).mentions.map(\.userId), ["u-sam"], "mentions are kept")
        XCTAssertEqual(MentionCodec.visible(edited).trimmingCharacters(in: .whitespaces), draft.trimmingCharacters(in: .whitespaces))
    }

    func testAFetchAlreadyRunningIsTakenOverNotRepeated() async throws {
        let r = Recorder()
        let m = ComposerLinkPreview(fetch: { url in
            r.hit(); try? await Task.sleep(for: .milliseconds(200))
            return LinkPreview(url: url, title: "T")
        }, defaults: defaults, debounce: .milliseconds(10))
        m.draftChanged("see \(link) ")
        for _ in 0..<50 where m.loadingURL == nil { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(m.loadingURL, link)
        let pending = try XCTUnwrap(m.pendingAtSend("see \(link) "))
        m.reset()
        let value = await pending.task.value
        XCTAssertNotNil(value)
        XCTAssertEqual(r.count, 1, "one request for the link, not two")
    }

    func testNothingWithTheSettingOff() {
        defaults.set(false, forKey: LinkPreviewSetting.key)
        let m = model(Recorder())
        m.draftChanged("see \(link) ")
        XCTAssertNil(m.pendingAtSend("see \(link) "))
    }

    func testNothingForALoadedDraftAQueryLinkOrAnEdit() {
        let m = model(Recorder())
        m.draftLoaded("kept \(link) ")
        XCTAssertNil(m.pendingAtSend("kept \(link) "), "a draft the app loaded never fetches")
        let q = model(Recorder())
        q.draftChanged("see https://example.com/reset?token=1 ")
        XCTAssertNil(q.pendingAtSend("see https://example.com/reset?token=1 "), "a query link still needs Add preview")
        let e = model(Recorder())
        e.draftChanged("see \(link) ", composing: false)
        XCTAssertNil(e.pendingAtSend("see \(link) ", composing: false))
        let d = model(Recorder())
        d.draftChanged("see \(link) ")
        d.dismiss()
        XCTAssertNil(d.pendingAtSend("see \(link) "), "a removed card stays removed")
    }

    func testAFailedFetchIsNotTriedAgainAtSend() async {
        let r = Recorder()
        let m = ComposerLinkPreview(fetch: { _ in r.hit(); return nil }, defaults: defaults, debounce: .milliseconds(10))
        m.draftChanged("see \(link) ")
        try? await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(r.count, 1)
        XCTAssertNil(m.pendingAtSend("see \(link) "))
        XCTAssertEqual(r.count, 1)
    }

    // MARK: the edit

    func testNotAttachedWhenTheLinkWasEditedAway() {
        let p = LinkPreview(url: link, title: "T")
        XCTAssertNil(LatePreviewRule.editedText(current: "never mind", link: link, preview: p))
        XCTAssertNil(LatePreviewRule.editedText(current: "see https://example.com/ab", link: link, preview: p),
                     "a longer address is not the link")
    }

    func testNotAttachedTwice() throws {
        let p = LinkPreview(url: link, title: "T")
        let once = try XCTUnwrap(LatePreviewRule.editedText(current: "see \(link)", link: link, preview: p))
        XCTAssertNil(LatePreviewRule.editedText(current: once, link: link, preview: p))
        XCTAssertNil(LatePreviewRule.editedText(current: "see \(link)", link: link, preview: LinkPreview(url: "https://other.example/", title: "T")))
    }

    // MARK: "edited", checked by the reader (security review: `late` alone proves nothing)

    private func late(_ text: String, _ url: String? = nil, title: String = "T") -> String {
        // What a sender could put on the wire: `text` with a preview marked late, whatever `text` is.
        var p = LinkPreview(url: url ?? link, title: title)
        p.late = true
        return LinkPreviewWire.attach(text, p)
    }

    private func k(_ id: String, skwod: String = "w1", scope: String = "channel:c1", author: String = "u-ann") -> EditBaseline.Key {
        EditBaseline.Key(skwod: skwod, scope: scope, author: author, id: id)
    }

    func testTheSameIdInAnotherConversationOrSkwodIsNotItsBaseline() {
        let b = EditBaseline()
        // The unedited text was seen in one channel; an "edit" with the same id elsewhere is not checked against it.
        _ = LatePreviewRule.showsEdited(key: k("m1"), isEdited: false, content: "see \(link)", baseline: b)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1", scope: "dm:d1"), isEdited: true, content: late("see \(link)"), baseline: b))
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1", skwod: "w2"), isEdited: true, content: late("see \(link)"), baseline: b))
        // The real one still checks out.
        XCTAssertFalse(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: late("see \(link)"), baseline: b))
    }

    func testAnotherAuthorWithTheSameIdIsShownAsEdited() {
        let b = EditBaseline()
        _ = LatePreviewRule.showsEdited(key: k("m1", author: "u-ann"), isEdited: false, content: "see \(link)", baseline: b)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1", author: "u-mallory"), isEdited: true, content: late("see \(link)"), baseline: b))
    }

    func testAnHonestLatePreviewIsNotShownAsEdited() throws {
        let b = EditBaseline()
        let original = "see \(link)"
        XCTAssertFalse(LatePreviewRule.showsEdited(key: k("m1"), isEdited: false, content: original, baseline: b))
        let edited = try XCTUnwrap(LatePreviewRule.editedText(current: original, link: link, preview: LinkPreview(url: link, title: "T")))
        XCTAssertFalse(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: edited, baseline: b))
        XCTAssertFalse(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: edited, baseline: b), "and on every redraw")
    }

    func testChangedTextWithALateFlagIsShownAsEdited() {
        let b = EditBaseline()
        _ = LatePreviewRule.showsEdited(key: k("m1"), isEdited: false, content: "see \(link)", baseline: b)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: late("I never said that \(link)"), baseline: b))
        let c = EditBaseline()
        _ = LatePreviewRule.showsEdited(key: k("m2"), isEdited: false, content: "see \(link)", baseline: c)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m2"), isEdited: true, content: late("see  \(link)"), baseline: c), "one space more is a change")
    }

    func testAReplacedPreviewIsShownAsEdited() {
        // The original already had a preview: a late one replacing it is an edit.
        let b = EditBaseline()
        let withCard = LinkPreviewWire.attach("see \(link)", LinkPreview(url: link, title: "Old"))
        _ = LatePreviewRule.showsEdited(key: k("m1"), isEdited: false, content: withCard, baseline: b)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: late("see \(link)", title: "New"), baseline: b))
        // A second late update after an honest first one.
        let c = EditBaseline()
        _ = LatePreviewRule.showsEdited(key: k("m2"), isEdited: false, content: "see \(link)", baseline: c)
        XCTAssertFalse(LatePreviewRule.showsEdited(key: k("m2"), isEdited: true, content: late("see \(link)"), baseline: c))
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m2"), isEdited: true, content: late("see \(link)", title: "Other"), baseline: c))
        // A late preview for another address than the text shows is not a preview-only edit.
        XCTAssertFalse(LatePreviewRule.onlyAddedAPreview(previous: "see \(link)", current: late("see \(link)", "https://other.example/")))
    }

    func testUnknownPreviousVersionIsShownAsEdited() {
        let b = EditBaseline()
        // First seen already edited (arrived edited, synced later, after a restart).
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m1"), isEdited: true, content: late("see \(link)"), baseline: b))
        XCTAssertFalse(LatePreviewRule.onlyAddedAPreview(previous: nil, current: late("see \(link)")))
        // A real edit (no preview): edited, as always.
        _ = LatePreviewRule.showsEdited(key: k("m2"), isEdited: false, content: "see \(link)", baseline: b)
        XCTAssertTrue(LatePreviewRule.showsEdited(key: k("m2"), isEdited: true, content: "see \(link) fixed", baseline: b))
    }

    func testOlderAppsStillReadTheLateCard() throws {
        // The `l` key is one more optional key: within the trailer older apps accept, `t`/`d` as always.
        let edited = try XCTUnwrap(LatePreviewRule.editedText(current: "see \(link)", link: link, preview: LinkPreview(url: link, title: "T", summary: "D")))
        let p = try XCTUnwrap(LinkPreviewWire.separate(edited).preview)
        XCTAssertEqual([p.title, p.summary], ["T", "D"])
    }
}
