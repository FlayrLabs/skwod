import XCTest
import CoreGraphics

/// Build 56: full-screen videos zoom like pictures (1×–4×), a swipe closes a viewer only at 1×,
/// and a text pinch at the newest message stays there.
final class Build56Tests: XCTestCase {

    // MARK: video zoom range

    func testVideoZoomStaysBetweenOneAndFour() {
        XCTAssertEqual(ZoomRule.videoMaxScale, 4)
        XCTAssertEqual(ZoomRule.clamp(0.2, max: ZoomRule.videoMaxScale), 1)
        XCTAssertEqual(ZoomRule.clamp(4.8, max: ZoomRule.videoMaxScale), 4)
        XCTAssertEqual(ZoomRule.clamp(3, max: ZoomRule.videoMaxScale), 3)
        XCTAssertEqual(ZoomRule.clamp(.nan, max: ZoomRule.videoMaxScale), 1)
        XCTAssertEqual(ZoomRule.clamp(-.infinity, max: ZoomRule.videoMaxScale), 1)
        // Pictures keep their 5×.
        XCTAssertEqual(ZoomRule.clamp(4.8), 4.8)
        // A nonsense ceiling never lets the scale go under 1×.
        XCTAssertEqual(ZoomRule.clamp(3, max: 0.5), 1)
    }

    func testVideoDoubleTapTogglesWithinItsRange() {
        XCTAssertEqual(ZoomRule.toggled(1, max: ZoomRule.videoMaxScale), ZoomRule.doubleTapScale)
        XCTAssertEqual(ZoomRule.toggled(3.5, max: ZoomRule.videoMaxScale), 1)
        XCTAssertLessThanOrEqual(ZoomRule.toggled(1, max: 2), 2, "the double tap never goes past the ceiling")
        // Settled a hair above 1× counts as the whole picture.
        XCTAssertEqual(ZoomRule.toggled(1.005), ZoomRule.doubleTapScale)
    }

    func testVideoPanStopsAtTheEdgeOfItsOwnRange() {
        let box = CGSize(width: 400, height: 300)
        // A scale past 4× is treated as 4×: 600 / 450 of slack each way, not 5×'s 800 / 600.
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: 5000, height: -5000), scale: 9, container: box, max: ZoomRule.videoMaxScale),
                       CGSize(width: 600, height: -450))
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: CGFloat.nan, height: CGFloat.infinity), scale: 2, container: box, max: ZoomRule.videoMaxScale),
                       .zero, "nonsense offsets go back to the middle")
        XCTAssertEqual(ZoomRule.clampOffset(CGSize(width: 30, height: 30), scale: 1, container: box, max: ZoomRule.videoMaxScale), .zero)
    }

    // MARK: swipe to close only at 1×

    func testDismissOnlyAtTheWholePicture() {
        XCTAssertTrue(ZoomRule.allowsDismiss(1))
        XCTAssertTrue(ZoomRule.allowsDismiss(1.005))
        XCTAssertFalse(ZoomRule.allowsDismiss(1.5))
        XCTAssertFalse(ZoomRule.allowsDismiss(ZoomRule.videoMaxScale))
    }

    func testASwipeDownClosesAtOneTimesOnly() {
        let far = CGSize(width: 10, height: 200)
        XCTAssertTrue(ZoomRule.shouldDismiss(scale: 1, translation: far, predictedEnd: far))
        XCTAssertFalse(ZoomRule.shouldDismiss(scale: 2, translation: far, predictedEnd: far), "zoomed in, the drag moves around")
        XCTAssertFalse(ZoomRule.shouldDismiss(scale: 1.2, translation: far, predictedEnd: far))
    }

    func testASwipeMustBeDownwardAndFarOrFlicked() {
        // Short and slow: springs back.
        XCTAssertFalse(ZoomRule.shouldDismiss(scale: 1, translation: CGSize(width: 0, height: 60), predictedEnd: CGSize(width: 0, height: 90)))
        // Short but flicked: closes.
        XCTAssertTrue(ZoomRule.shouldDismiss(scale: 1, translation: CGSize(width: 0, height: 60), predictedEnd: CGSize(width: 0, height: 400)))
        // Upward or sideways: never.
        XCTAssertFalse(ZoomRule.shouldDismiss(scale: 1, translation: CGSize(width: 0, height: -200), predictedEnd: CGSize(width: 0, height: -400)))
        XCTAssertFalse(ZoomRule.shouldDismiss(scale: 1, translation: CGSize(width: 300, height: 150), predictedEnd: CGSize(width: 600, height: 300)))
    }

    // MARK: text pinch at the newest message

    func testTextPinchKeepsTheNewestRowWhenItBeganThere() {
        // Began at the bottom: stays, even though the size change moved the list's end.
        XCTAssertTrue(ChatTextZoom.keepsBottom(pinching: true, pinnedToBottom: true, atBottom: false))
        // Began reading further up: left where it is.
        XCTAssertFalse(ChatTextZoom.keepsBottom(pinching: true, pinnedToBottom: false, atBottom: true))
        // Not a pinch (reset from Settings): follows where the reader is now.
        XCTAssertTrue(ChatTextZoom.keepsBottom(pinching: false, pinnedToBottom: false, atBottom: true))
        XCTAssertFalse(ChatTextZoom.keepsBottom(pinching: false, pinnedToBottom: true, atBottom: false))
    }
}
