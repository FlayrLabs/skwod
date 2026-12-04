import XCTest
import SwiftUI

/// Next version (Apple follow-ups): a text pinch at the newest message holds the end while the
/// rows settle, the pinched size resets to the system's, and chat videos play in their bubble one
/// at a time, only while they can be seen.
final class NextAppleTests: XCTestCase {

    // MARK: holding the end after a size step

    func testNotHoldingNeverMovesTheList() {
        XCTAssertEqual(ChatTextZoom.settle(anchoring: false, pinching: false,
                                           oldOffset: 0, newOffset: 0, oldEnd: 100, newEnd: 400), .none)
    }

    func testTheEndMovingAwayPutsTheListBackAtIt() {
        // Rows measured taller after the one scroll a step makes: the end moved past the offset.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 300, newOffset: 300, oldEnd: 300, newEnd: 360), .reanchor)
        // Also while the fingers are still down.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: true,
                                           oldOffset: 300, newOffset: 300, oldEnd: 300, newEnd: 360), .reanchor)
        // Shrinking text: the end comes up past the offset — the list is clamped there anyway.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 300, newOffset: 260, oldEnd: 300, newEnd: 260), .none)
    }

    func testOurOwnScrollReachingTheEndIsNotTheReaderScrolling() {
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 300, newOffset: 360, oldEnd: 360, newEnd: 360), .none)
        // Our scroll landing short of the end (moving DOWN, toward it) keeps the hold.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 300, newOffset: 340, oldEnd: 360, newEnd: 360), .none)
    }

    func testTheReaderScrollingUpLetsGo() {
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 360, newOffset: 320, oldEnd: 360, newEnd: 360), .release)
        // Two fingers drift while pinching: that is not the reader leaving.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: true,
                                           oldOffset: 360, newOffset: 340, oldEnd: 360, newEnd: 360), .none)
        // Sub-point jitter is not a scroll.
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 360, newOffset: 359.5, oldEnd: 360, newEnd: 360), .none)
    }

    func testABrokenGeometryDoesNothing() {
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: .nan, newOffset: 0, oldEnd: 0, newEnd: 100), .none)
        XCTAssertEqual(ChatTextZoom.settle(anchoring: true, pinching: false,
                                           oldOffset: 0, newOffset: 0, oldEnd: 0, newEnd: .infinity), .none)
    }

    func testTheHoldIsShort() {
        XCTAssertGreaterThan(ChatTextZoom.settleSeconds, 0)
        XCTAssertLessThanOrEqual(ChatTextZoom.settleSeconds, 1)
    }

    // MARK: pinched size: range and reset

    func testResetFollowsTheSystemAgain() {
        // "Reset text size" (Settings) stores `followSystem`, which stands for no pinched size.
        XCTAssertNil(ChatTextZoom.sanitize(ChatTextZoom.followSystem))
        XCTAssertEqual(ChatTextZoom.followSystem, -1)
    }

    func testAStoredSizeOutOfRangeFollowsTheSystem() {
        XCTAssertNil(ChatTextZoom.sanitize(ChatTextZoom.sizes.count))
        XCTAssertNil(ChatTextZoom.sanitize(-7))
        XCTAssertNil(ChatTextZoom.sanitize(Int.max))
        XCTAssertEqual(ChatTextZoom.sanitize(0), 0)
        XCTAssertEqual(ChatTextZoom.sanitize(ChatTextZoom.sizes.count - 1), ChatTextZoom.sizes.count - 1)
    }

    func testClampKeepsTheSizeInRange() {
        XCTAssertEqual(ChatTextZoom.clampIndex(-3), 0)
        XCTAssertEqual(ChatTextZoom.clampIndex(999), ChatTextZoom.sizes.count - 1)
        XCTAssertEqual(ChatTextZoom.clampIndex(2), 2)
    }

    func testAPinchAfterAResetStartsFromTheSystemSize() {
        let system = ChatTextZoom.index(of: .xLarge)
        let start = ChatTextZoom.sanitize(ChatTextZoom.followSystem) ?? system
        XCTAssertEqual(start, system)
        XCTAssertEqual(ChatTextZoom.step(from: start, magnification: 1), system)
    }

    // MARK: inline video: one at a time

    func testStartingAVideoStopsTheOneThatPlayed() {
        var rule = InlineVideoRule<String>()
        XCTAssertNil(rule.play("a"))
        XCTAssertEqual(rule.active, "a")
        XCTAssertEqual(rule.play("b"), "a")
        XCTAssertEqual(rule.active, "b")
    }

    func testPlayingTheSameVideoAgainStopsNothing() {
        var rule = InlineVideoRule<String>()
        _ = rule.play("a")
        XCTAssertNil(rule.play("a"))
        XCTAssertEqual(rule.active, "a")
    }

    func testAStaleStopChangesNothing() {
        var rule = InlineVideoRule<String>()
        _ = rule.play("a")
        _ = rule.play("b")
        // "a" scrolls off after "b" took the player: "b" keeps playing.
        XCTAssertFalse(rule.stop("a"))
        XCTAssertEqual(rule.active, "b")
        XCTAssertTrue(rule.stop("b"))
        XCTAssertNil(rule.active)
        XCTAssertFalse(rule.stop("b"))
    }

    // MARK: inline video: only while seen

    func testAVideoStopsWhenItCannotBeSeen() {
        typealias R = InlineVideoRule<String>
        XCTAssertTrue(R.keeps(visible: true, chatOnScreen: true, inBackground: false, fullScreen: false))
        XCTAssertFalse(R.keeps(visible: false, chatOnScreen: true, inBackground: false, fullScreen: false))
        XCTAssertFalse(R.keeps(visible: true, chatOnScreen: false, inBackground: false, fullScreen: false))
        XCTAssertFalse(R.keeps(visible: true, chatOnScreen: true, inBackground: true, fullScreen: false))
    }

    func testFullScreenCoveringTheRowKeepsItPlaying() {
        typealias R = InlineVideoRule<String>
        XCTAssertTrue(R.keeps(visible: false, chatOnScreen: true, inBackground: false, fullScreen: true))
        XCTAssertTrue(R.keeps(visible: false, chatOnScreen: false, inBackground: false, fullScreen: true))
    }

    // MARK: inline video: what a tap does

    func testATapPlaysInTheBubbleThenOpensFullScreen() {
        typealias R = InlineVideoRule<String>
        XCTAssertEqual(R.tap(isActive: false, playing: false), .playInline)
        // Another video is playing: this one starts in its bubble (and that one stops).
        XCTAssertEqual(R.tap(isActive: false, playing: true), .playInline)
        XCTAssertEqual(R.tap(isActive: true, playing: true), .openFullScreen)
        // Paused or finished in the bubble: play there again.
        XCTAssertEqual(R.tap(isActive: true, playing: false), .playInline)
    }
}
