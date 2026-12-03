import XCTest

/// Build 54 review (H1): a link preview is fetched only when the person taps "Add preview".
@MainActor
final class LinkPreviewComposerTests: XCTestCase {
    private var defaults: UserDefaults!
    private let suite = "io.skwod.logic-tests.link-preview-composer"

    override func setUp() async throws {
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDown() async throws {
        defaults.removePersistentDomain(forName: suite)
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        var count: Int { lock.withLock { n } }
        func hit() { lock.withLock { n += 1 } }
    }

    private func model(_ counter: Counter) -> ComposerLinkPreview {
        ComposerLinkPreview(fetch: { url in
            counter.hit()
            return LinkPreview(url: url, title: "Title", summary: "", site: "")
        }, defaults: defaults)
    }

    private func settle() async { for _ in 0..<20 { await Task.yield() }; try? await Task.sleep(for: .milliseconds(50)) }

    func testTypingPastingAndSendingFetchNothing() async {
        let counter = Counter()
        let m = model(counter)
        for draft in ["h", "https", "see https://example.com/a", "see https://example.com/a and more"] {
            m.draftChanged(draft)
        }
        m.draftChanged("pasted https://example.org/page")
        await settle()
        XCTAssertEqual(counter.count, 0)
        XCTAssertEqual(m.offeredURL, "https://example.org/page", "a chip is offered")
        XCTAssertNil(m.preview)
        // Sending without the card: the text as typed, still nothing fetched.
        XCTAssertEqual(m.text(for: "pasted https://example.org/page"), "pasted https://example.org/page")
        m.reset()
        await settle()
        XCTAssertEqual(counter.count, 0)
    }

    func testFirstTapExplainsThenFetchesOnlyAfterAddPreview() async {
        let counter = Counter()
        let m = model(counter)
        m.draftChanged("https://example.com/x")
        m.addTapped()
        XCTAssertTrue(m.explaining)
        m.explanationAnswered(add: false)
        await settle()
        XCTAssertEqual(counter.count, 0, "Not now fetches nothing")
        XCTAssertEqual(m.offeredURL, "https://example.com/x")
        m.addTapped()
        XCTAssertTrue(m.explaining, "not accepted yet: asked again")
        m.explanationAnswered(add: true)
        await settle()
        XCTAssertEqual(counter.count, 1)
        XCTAssertEqual(m.preview?.url, "https://example.com/x")
        XCTAssertNil(m.offeredURL)
        XCTAssertNotEqual(m.text(for: "https://example.com/x"), "https://example.com/x", "the added card goes with the send")
        // Later links: one tap, no explanation.
        m.draftChanged("https://example.com/y")
        XCTAssertNil(m.preview)
        m.addTapped()
        XCTAssertFalse(m.explaining)
        await settle()
        XCTAssertEqual(counter.count, 2)
    }

    func testRemovedCardIsNotOfferedAgainForThatLink() async {
        let counter = Counter()
        let m = model(counter)
        LinkPreviewSetting.markExplained(defaults)
        m.draftChanged("https://example.com/x")
        m.addTapped()
        await settle()
        m.dismiss()
        XCTAssertNil(m.preview); XCTAssertNil(m.offeredURL)
        XCTAssertEqual(m.text(for: "https://example.com/x"), "https://example.com/x")
        m.draftChanged("https://example.com/x ")
        XCTAssertNil(m.offeredURL)
        XCTAssertEqual(counter.count, 1)
    }

    func testSettingOffMeansNoChipAndNoFetch() async {
        let counter = Counter()
        let m = model(counter)
        defaults.set(false, forKey: LinkPreviewSetting.key)
        LinkPreviewSetting.markExplained(defaults)
        m.draftChanged("https://example.com/x")
        XCTAssertNil(m.offeredURL)
        m.addTapped()
        await settle()
        XCTAssertEqual(counter.count, 0)
        XCTAssertTrue(LinkPreviewSetting.isOn(UserDefaults(suiteName: suite + ".fresh")!), "on by default")
    }
}
