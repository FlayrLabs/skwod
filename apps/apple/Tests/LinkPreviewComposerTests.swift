import XCTest

/// 0.55 (owner's call): a link preview is made automatically, after a pause in typing — no
/// first-time explanation (that is stated under the setting now). Security review: only for a
/// link the person typed or pasted, once it looks finished, and only for a link without a query
/// (or a provider link, rebuilt without it); any other link with a query keeps "Add preview".
/// Still: only the first link, never for an edit, never with the setting off, never again for a
/// removed card, and sending never waits for a fetch.
@MainActor
final class LinkPreviewComposerTests: XCTestCase {
    private var defaults: UserDefaults!
    private let suite = "io.skwod.logic-tests.link-preview-composer"
    /// Short in tests; the app uses `ComposerLinkPreview.defaultDebounce`.
    private let debounce: Duration = .milliseconds(150)

    override func setUp() async throws {
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDown() async throws {
        defaults.removePersistentDomain(forName: suite)
    }

    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var urls: [String] = []
        var fetched: [String] { lock.withLock { urls } }
        var count: Int { fetched.count }
        func hit(_ u: String) { lock.withLock { urls.append(u) } }
    }

    private func model(_ r: Recorder, delay: Duration = .zero, fails: Bool = false) -> ComposerLinkPreview {
        ComposerLinkPreview(fetch: { url in
            r.hit(url)
            if delay > .zero { try? await Task.sleep(for: delay) }
            return fails ? nil : LinkPreview(url: url, title: "Title", summary: "", site: "")
        }, defaults: defaults, debounce: debounce)
    }

    private func yieldALittle() async { for _ in 0..<20 { await Task.yield() } }
    /// Long enough for the debounce and the (instant) fetch to finish.
    private func pastDebounce() async { await yieldALittle(); try? await Task.sleep(for: .milliseconds(400)); await yieldALittle() }

    func testDefaultDebounceIsAShortPause() {
        XCTAssertGreaterThanOrEqual(ComposerLinkPreview.defaultDebounce, .milliseconds(600))
        XCTAssertLessThanOrEqual(ComposerLinkPreview.defaultDebounce, .milliseconds(800))
    }

    func testALinkIsFetchedAutomaticallyAfterThePause() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("see https://example.com/a")
        XCTAssertEqual(m.scheduledURL, "https://example.com/a", "a fetch is scheduled")
        await yieldALittle()
        XCTAssertEqual(r.count, 0, "nothing before the pause is over")
        await pastDebounce()
        XCTAssertEqual(r.fetched, ["https://example.com/a"])
        XCTAssertEqual(m.preview?.url, "https://example.com/a")
        XCTAssertNil(m.loadingURL)
        XCTAssertNotEqual(m.text(for: "see https://example.com/a"), "see https://example.com/a", "the card goes with the send")
    }

    func testTypingThatChangesTheLinkRestartsTheWaitAndOnlyTheLastIsFetched() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")               // pasted: scheduled
        XCTAssertEqual(m.scheduledURL, "https://example.com/a")
        for draft in ["https://example.com/ab", "https://example.com/abc"] {   // typed on: not finished
            m.draftChanged(draft)
            await yieldALittle()
        }
        XCTAssertNil(m.scheduledURL)
        m.draftChanged("https://example.com/abc ")            // a space after it: finished
        XCTAssertEqual(m.scheduledURL, "https://example.com/abc")
        await pastDebounce()
        XCTAssertEqual(r.fetched, ["https://example.com/abc"])
    }

    func testTypingAroundTheSameLinkDoesNotFetchAgain() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        await pastDebounce()
        for draft in ["https://example.com/a and", "https://example.com/a and more", "hi https://example.com/a and more https://example.org/b"] {
            m.draftChanged(draft)
        }
        await pastDebounce()
        XCTAssertEqual(r.count, 1, "only the first link, and only once")
        XCTAssertEqual(m.preview?.url, "https://example.com/a", "the card stays")
    }

    func testALinkGoneBeforeThePauseEndsIsNeverFetched() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        m.draftChanged("no link any more")
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        XCTAssertNil(m.preview)
    }

    func testRemovedLinkIsNotFetchedAgainInThisDraft() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        await pastDebounce()
        m.dismiss()
        XCTAssertNil(m.preview)
        XCTAssertEqual(m.text(for: "https://example.com/a"), "https://example.com/a")
        m.draftChanged("https://example.com/a ")
        XCTAssertNil(m.scheduledURL)
        // A → B → A: B is fetched, A is still removed.
        m.draftChanged("https://example.com/b ")
        await pastDebounce()
        m.draftChanged("https://example.com/a")
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.fetched, ["https://example.com/a", "https://example.com/b"])
        XCTAssertNil(m.preview)
        // A new draft (after a send or a new chat) starts clean.
        m.reset()
        m.draftChanged("https://example.com/a")
        XCTAssertEqual(m.scheduledURL, "https://example.com/a")
    }

    func testRemovingDuringThePauseCancelsTheFetch() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        m.dismiss()
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
    }

    func testSettingOffMeansNothingIsScheduledOrFetched() async {
        let r = Recorder()
        let m = model(r)
        defaults.set(false, forKey: LinkPreviewSetting.key)
        m.draftChanged("https://example.com/a")
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        XCTAssertEqual(m.text(for: "https://example.com/a"), "https://example.com/a")
        XCTAssertTrue(LinkPreviewSetting.isOn(UserDefaults(suiteName: suite + ".fresh")!), "on by default")
    }

    func testSettingTurnedOffDuringThePauseFetchesNothing() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        defaults.set(false, forKey: LinkPreviewSetting.key)
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
    }

    func testEditingFetchesNothing() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("old message https://example.com/a", composing: false)
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        // A scheduled fetch is dropped when an edit starts.
        m.draftChanged("https://example.com/b ")
        XCTAssertEqual(m.scheduledURL, "https://example.com/b")
        m.draftLoaded("https://example.com/b ", composing: false)
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
    }

    func testFailedFetchShowsNothingAndIsNotRetried() async {
        let r = Recorder()
        let m = model(r, fails: true)
        m.draftChanged("https://example.com/a")
        await pastDebounce()
        XCTAssertNil(m.preview); XCTAssertNil(m.loadingURL)
        m.draftChanged("https://example.com/a more")
        await pastDebounce()
        XCTAssertEqual(r.count, 1)
    }

    func testRestoredDraftWithALinkFetchesNothingUntilAnEdit() async {
        let r = Recorder()
        let m = model(r)
        // Reopening a chat with a kept draft, or text given back after a failed send.
        m.draftLoaded("kept https://example.com/a")
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.count, 0, "no fetch without the person's own edit")
        // Another load (the app's own change) still fetches nothing.
        m.draftLoaded("kept https://example.com/a!")
        m.draftLoaded("kept https://example.com/b")
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        // The person types: now the link in the draft is fetched (once).
        m.draftChanged("kept https://example.com/b and")
        XCTAssertEqual(m.scheduledURL, "https://example.com/b")
        m.draftLoaded("kept https://example.com/b and")   // the same change, seen by onChange
        await pastDebounce()
        XCTAssertEqual(r.fetched, ["https://example.com/b"])
        XCTAssertEqual(m.preview?.url, "https://example.com/b")
        // A load that drops the link takes the card away.
        m.draftLoaded("")
        XCTAssertNil(m.preview)
    }

    func testResetThenLoadedDraftFetchesNothing() async {
        let r = Recorder()
        let m = model(r)
        m.draftChanged("https://example.com/a")
        m.reset()                                      // another conversation opened
        m.draftLoaded("https://example.com/a")         // its kept draft
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
    }

    func testATypedLinkWaitsUntilItLooksFinished() async {
        let r = Recorder()
        let m = model(r)
        var draft = "see "
        m.draftChanged(draft)
        for ch in "https://example.com/a" { draft.append(ch); m.draftChanged(draft) }
        XCTAssertNil(m.scheduledURL, "the cursor is still at the link")
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        m.draftChanged(draft + " ")
        XCTAssertEqual(m.scheduledURL, "https://example.com/a")
        // Each edit restarts the wait: fetched once, after the typing stops.
        for word in [" n", " no", " now"] { m.draftChanged(draft + word); await yieldALittle() }
        await pastDebounce()
        XCTAssertEqual(r.fetched, ["https://example.com/a"])
    }

    func testOnlyLinksWithoutAQueryOrFromAProviderAreAutomatic() {
        XCTAssertTrue(ComposerLinkPreview.autoFetchAllowed("https://example.com/a"))
        XCTAssertTrue(ComposerLinkPreview.autoFetchAllowed("https://example.com/a#part?x=1"), "the fragment is never sent")
        XCTAssertFalse(ComposerLinkPreview.autoFetchAllowed("https://example.com/login?token=abc"))
        XCTAssertFalse(ComposerLinkPreview.autoFetchAllowed("https://example.com/reset?"))
        XCTAssertTrue(ComposerLinkPreview.autoFetchAllowed("https://x.com/someone/status/1234567890?s=20"))
        XCTAssertTrue(ComposerLinkPreview.autoFetchAllowed("https://www.youtube.com/watch?v=dQw4w9WgXcQ"))
        XCTAssertFalse(ComposerLinkPreview.autoFetchAllowed("https://x.com/settings?token=abc"), "not a post: not a provider link")
    }

    func testProviderLinkWithAQueryIsAutomaticAndTheQueryIsNeverSent() async throws {
        let link = "https://x.com/someone/status/1234567890?s=20"
        let match = try XCTUnwrap(LinkPreviewProviders.match(try XCTUnwrap(URL(string: link))))
        XCTAssertFalse(match.steps.isEmpty)
        for step in match.steps { XCTAssertFalse(step.url.absoluteString.contains("s=20"), step.url.absoluteString) }
        let r = Recorder()
        let m = model(r)
        m.draftChanged(link)
        XCTAssertNil(m.offeredURL)
        await pastDebounce()
        XCTAssertEqual(r.fetched, [link])
    }

    func testUnknownLinkWithATokenOffersTheChipAndFetchesOnlyOnATap() async {
        let r = Recorder()
        let m = model(r)
        let link = "https://example.com/login?token=abc123"
        m.draftChanged("sign in: \(link) ")
        XCTAssertEqual(m.offeredURL, link, "the chip, for this link only")
        XCTAssertNil(m.scheduledURL)
        await pastDebounce()
        XCTAssertEqual(r.count, 0, "never fetched by itself")
        m.addTapped()                                   // no explanation first
        await yieldALittle(); try? await Task.sleep(for: .milliseconds(50)); await yieldALittle()
        XCTAssertEqual(r.fetched, [link])
        XCTAssertEqual(m.preview?.url, link)
        XCTAssertNil(m.offeredURL)
        // A plain link next: automatic again.
        m.draftChanged("https://example.com/plain ")
        XCTAssertNil(m.offeredURL)
        XCTAssertEqual(m.scheduledURL, "https://example.com/plain")
    }

    func testRestoredDraftWithATokenLinkFetchesNothing() async {
        let r = Recorder()
        let m = model(r)
        m.draftLoaded("https://example.com/share?key=s3cret")
        m.draftChanged("https://example.com/share?key=s3cret and more")
        await pastDebounce()
        XCTAssertEqual(r.count, 0)
        XCTAssertEqual(m.offeredURL, "https://example.com/share?key=s3cret")
    }

    func testSendingNeverWaitsAndALateResultIsDropped() async {
        let r = Recorder()
        let m = model(r, delay: .milliseconds(300))
        m.draftChanged("https://example.com/a")
        try? await Task.sleep(for: .milliseconds(250))
        await yieldALittle()
        XCTAssertEqual(m.loadingURL, "https://example.com/a", "the fetch is running")
        // Send now: the text as typed, at once.
        XCTAssertEqual(m.text(for: "https://example.com/a"), "https://example.com/a")
        m.reset()
        try? await Task.sleep(for: .milliseconds(500))
        await yieldALittle()
        XCTAssertNil(m.preview, "the late card is not kept")
        XCTAssertNil(m.loadingURL)
    }
}
