import XCTest

// The iPhone's board above the chat: how big it may be so the newest messages and the composer
// stay in view (ChessSplitLayout.swift).
final class ChessSplitLayoutTests: XCTestCase {
    private let chrome: CGFloat = 104   // two compact player rows, the control row, padding

    func testABigPhoneGetsAFullWidthBoardAndRoomForTheChat() {
        // iPhone 16: 393 wide; ~620 shared between the board and the list with the keyboard down.
        let p = ChessSplitLayout.plan(width: 393, shared: 620, chrome: chrome)
        XCTAssertEqual(p.side, 393 - 2 * ChessSplitLayout.margin)
        XCTAssertFalse(p.scrolls)
        XCTAssertEqual(p.panelHeight, p.side + chrome)
        XCTAssertGreaterThanOrEqual(620 - p.panelHeight, ChessSplitLayout.minChatBase)
    }

    func testASmallPhoneShrinksTheBoardSoTheChatKeepsTwoMessages() {
        // iPhone SE: 375 wide, ~480 shared.
        let p = ChessSplitLayout.plan(width: 375, shared: 480, chrome: chrome)
        XCTAssertLessThan(p.side, 375 - 2 * ChessSplitLayout.margin)
        XCTAssertEqual(480 - p.panelHeight, ChessSplitLayout.minChatBase, accuracy: 0.01)
        XCTAssertFalse(p.scrolls)
    }

    func testTheKeyboardShrinksTheBoardToItsFloorThenThePanelScrolls() {
        // SE with the keyboard up: ~290 shared. The chat keeps its minimum; the board stops at
        // its floor and the panel scrolls rather than pushing the composer under the keyboard.
        let p = ChessSplitLayout.plan(width: 375, shared: 290, chrome: chrome)
        XCTAssertEqual(p.side, ChessSplitLayout.minBoard)
        XCTAssertTrue(p.scrolls)
        XCTAssertEqual(p.panelHeight, 290 - ChessSplitLayout.minChatBase, accuracy: 0.01)
    }

    func testTheChatAlwaysKeepsItsMinimum() {
        for shared in stride(from: CGFloat(0), through: 900, by: 37) {
            let p = ChessSplitLayout.plan(width: 375, shared: shared, chrome: chrome)
            XCTAssertGreaterThanOrEqual(p.panelHeight, 0)
            XCTAssertLessThanOrEqual(p.panelHeight, max(0, shared - ChessSplitLayout.minChatBase) + 0.01, "shared \(shared)")
        }
    }

    func testLargerTextKeepsMoreChat() {
        let normal = ChessSplitLayout.plan(width: 375, shared: 480, chrome: chrome)
        let large = ChessSplitLayout.plan(width: 375, shared: 480, chrome: chrome + 30, minChat: 190)
        XCTAssertLessThan(large.side, normal.side)
        XCTAssertGreaterThanOrEqual(480 - large.panelHeight, 190 - 0.01)
    }

    func testTheBoardIsNeverWiderThanThePanel() {
        let p = ChessSplitLayout.plan(width: 100, shared: 900, chrome: chrome)
        XCTAssertEqual(p.side, 100 - 2 * ChessSplitLayout.margin)
    }
}
