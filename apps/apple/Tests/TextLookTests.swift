import SwiftUI
import XCTest

/// Each account's text size, font and letter spacing (`TextLook`).
final class TextLookTests: XCTestCase {
    private var defaults: UserDefaults!
    private let suite = "TextLookTests.\(UUID().uuidString)"

    override func setUp() { defaults = UserDefaults(suiteName: suite) }
    override func tearDown() { defaults.removePersistentDomain(forName: suite) }

    func testTheStandardLookIsTodaysType() {
        let look = TextLook.standard
        XCTAssertEqual(look.size, 0)
        XCTAssertEqual(look.family, .system)
        XCTAssertNil(look.family.design)
        XCTAssertEqual(look.spacing.tracking, 0)
        XCTAssertEqual(look.macScale, 1)
        XCTAssertEqual(look.shifted(.large), .large)
        XCTAssertEqual(look.shifted(.accessibility3), .accessibility3)
        XCTAssertTrue(look.isStandard)
    }

    func testSizeIsClampedAndShiftsDynamicTypeWithinRange() {
        XCTAssertEqual(TextLook(size: 99).size, TextLook.sizes.upperBound)
        XCTAssertEqual(TextLook(size: -99).size, TextLook.sizes.lowerBound)
        XCTAssertEqual(TextLook(size: 2).shifted(.large), .xxLarge)
        XCTAssertEqual(TextLook(size: -2).shifted(.large), .small)
        // Never past the ends of Dynamic Type.
        XCTAssertEqual(TextLook(size: 4).shifted(.accessibility4), .accessibility5)
        XCTAssertEqual(TextLook(size: -2).shifted(.xSmall), .xSmall)
        XCTAssertEqual(TextLook.macScales.count, TextLook.sizes.count)
        XCTAssertLessThan(TextLook(size: -1).macScale, 1)
        XCTAssertGreaterThan(TextLook(size: 1).macScale, 1)
    }

    func testThePinchedSizeAndTheStepAdd() {
        // A pinch to index 5 plus the account's +1 shows index 6 (combined, not replaced).
        XCTAssertEqual(TextLook(size: 1).shifted(5), 6)
        XCTAssertEqual(TextLook(size: 4).shifted(ChatTextZoom.sizes.count - 1), ChatTextZoom.sizes.count - 1)
    }

    func testKeptPerAccountAndNothingStoredForTheStandard() {
        let mine = TextLook(size: 2, family: .serif, spacing: .wide)
        TextLook.save(mine, workspaceId: "w1", userId: "u1", to: defaults)
        XCTAssertEqual(TextLook.load(workspaceId: "w1", userId: "u1", from: defaults), mine)
        // Another account in the same skwod, and the same user in another skwod: their own.
        XCTAssertEqual(TextLook.load(workspaceId: "w1", userId: "u2", from: defaults), .standard)
        XCTAssertEqual(TextLook.load(workspaceId: "w2", userId: "u1", from: defaults), .standard)
        // No account: nothing kept, nothing read.
        TextLook.save(mine, workspaceId: nil, userId: "u1", to: defaults)
        TextLook.save(mine, workspaceId: "w3", userId: "", to: defaults)
        XCTAssertNil(defaults.object(forKey: TextLook.key(workspaceId: "w3")))
        XCTAssertEqual(TextLook.load(workspaceId: nil, userId: nil, from: defaults), .standard)
        // Back to standard removes it.
        TextLook.save(.standard, workspaceId: "w1", userId: "u1", to: defaults)
        XCTAssertNil(defaults.object(forKey: TextLook.key(workspaceId: "w1")))
    }

    func testWipingTheSkwodTakesTheLooksAlong() {
        TextLook.save(TextLook(size: 1), workspaceId: "w1", userId: "u1", to: defaults)
        XCTAssertTrue(WorkspaceItems.defaultsKeys("w1").contains(TextLook.key(workspaceId: "w1")))
        WorkspaceItems.wipe(workspaceId: "w1", deleteSecret: { _ in }, defaults: defaults, shared: defaults)
        XCTAssertEqual(TextLook.load(workspaceId: "w1", userId: "u1", from: defaults), .standard)
    }

    func testUnknownOrOutOfRangeStoredPartsFallBackOneByOne() throws {
        let json = #"{"size": 40, "family": "comic", "spacing": "wide"}"#
        let look = try JSONDecoder().decode(TextLook.self, from: Data(json.utf8))
        XCTAssertEqual(look, TextLook(size: TextLook.sizes.upperBound, family: .system, spacing: .wide))
        defaults.set(["u1": Data("not json".utf8)], forKey: TextLook.key(workspaceId: "w1"))
        XCTAssertEqual(TextLook.load(workspaceId: "w1", userId: "u1", from: defaults), .standard)
    }
}
