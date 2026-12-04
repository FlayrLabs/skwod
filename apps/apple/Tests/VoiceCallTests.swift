import XCTest

/// Next version: staying in a voice channel while chatting (`VoiceCallState`). The call is app
/// state: joining connects without taking over the app, the full view minimizes and re-opens,
/// views coming and going never end it, and there is one call at a time.
final class VoiceCallTests: XCTestCase {
    private let general = CallTarget(serverId: "s1")
    private let other = CallTarget(serverId: "s2")

    // MARK: join, minimize, navigate, re-open, leave

    func testJoiningConnectsWithoutTakingOverTheApp() {
        var state = VoiceCallState()
        XCTAssertEqual(state.join(general, workspaceId: "w1", showFull: false), .start(general))
        XCTAssertEqual(state.target, general)
        XCTAssertEqual(state.workspaceId, "w1")
        XCTAssertFalse(state.fullView, "the Voice row connects and shows the panel, not the full view")
        XCTAssertTrue(state.inCall)
    }

    func testAnsweringARingOpensTheFullView() {
        var state = VoiceCallState()
        XCTAssertEqual(state.join(general, workspaceId: "w1", showFull: true), .start(general))
        XCTAssertTrue(state.fullView)
    }

    func testMinimizeNavigateReopenLeave() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: true)

        state.minimize()
        XCTAssertFalse(state.fullView)
        XCTAssertEqual(state.target, general, "minimizing keeps the call")

        // Navigating: other channels, DMs, the feed — the sheet and every screen go away.
        state.viewDisappeared()
        state.viewDisappeared()
        XCTAssertEqual(state.target, general)

        state.openFull()
        XCTAssertTrue(state.fullView)
        XCTAssertEqual(state.target, general)

        XCTAssertEqual(state.leave(), .end)
        XCTAssertNil(state.target)
        XCTAssertNil(state.workspaceId)
        XCTAssertFalse(state.fullView)
        XCTAssertFalse(state.inCall)
    }

    func testTappingTheRoomYouAreInOpensTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.join(general, workspaceId: "w1", showFull: false), .none, "no second connect")
        XCTAssertTrue(state.fullView)
    }

    func testOpeningWithNoCallDoesNothing() {
        var state = VoiceCallState()
        state.openFull()
        XCTAssertFalse(state.fullView)
        XCTAssertEqual(state.leave(), .none, "leaving no call disconnects nothing")
    }

    // MARK: the view lifecycle never ends a call

    func testViewLifecycleNeverEndsTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: true)
        for _ in 0..<5 {
            state.viewDisappeared()   // sheet swiped down, window re-created, view rebuilt
            state.openFull()
        }
        state.viewDisappeared()
        XCTAssertEqual(state.target, general)
        XCTAssertEqual(state.workspaceId, "w1")
        XCTAssertFalse(state.fullView)
    }

    // MARK: switching channels, one call at a time

    func testJoiningAnotherRoomAsksFirst() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.join(other, workspaceId: "w1", showFull: false), .askToMove(from: general, to: other))
        XCTAssertEqual(state.target, general, "nothing moves before the user says so")
        XCTAssertEqual(state.pendingSwitch, other)
    }

    func testConfirmingMovesTheOneCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        _ = state.join(other, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.confirmMove(to: other), .move(other))
        XCTAssertEqual(state.target, other)
        XCTAssertNil(state.pendingSwitch)
        XCTAssertFalse(state.fullView, "the user stays where they were")
    }

    func testConfirmingSurvivesTheDialogClearingFirst() {
        // A dialog may clear its "presented" state before its button's action runs.
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        _ = state.join(other, workspaceId: "w1", showFull: false)
        state.cancelMove()
        XCTAssertEqual(state.confirmMove(to: other), .move(other))
        XCTAssertEqual(state.target, other)
    }

    func testStayingKeepsTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        _ = state.join(other, workspaceId: "w1", showFull: false)
        state.cancelMove()
        XCTAssertEqual(state.target, general)
        XCTAssertNil(state.pendingSwitch)
    }

    func testConfirmingWithNoCallOrTheSameRoomStartsNothing() {
        var none = VoiceCallState()
        XCTAssertEqual(none.confirmMove(to: other), .none)
        XCTAssertNil(none.target)

        var same = VoiceCallState()
        _ = same.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(same.confirmMove(to: general), .none)
        XCTAssertEqual(same.target, general)
    }

    func testOnlyOneCallAtATime() {
        var state = VoiceCallState()
        var starts = 0
        for room in [general, other, general, other] {
            switch state.join(room, workspaceId: "w1", showFull: false) {
            case .start: starts += 1
            case .askToMove(_, let to): _ = state.confirmMove(to: to)
            default: break
            }
        }
        XCTAssertEqual(starts, 1, "a second room is always a move of the one call, never a second call")
        XCTAssertEqual(state.target, other)
    }

    // MARK: what does end a call

    func testSwitchingSkwodsEndsTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.skwodChanged(to: "w1", signedOut: false), .none, "the same skwod again keeps it")
        XCTAssertEqual(state.skwodChanged(to: "w2", signedOut: false), .end)
        XCTAssertNil(state.target)
    }

    func testSigningOutEndsTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.skwodChanged(to: "w1", signedOut: true), .end)

        var gone = VoiceCallState()
        _ = gone.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(gone.skwodChanged(to: nil, signedOut: true), .end)
    }

    func testAppLockEndsTheCall() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(state.appLocked(), .end)
        XCTAssertNil(state.target)
        var idle = VoiceCallState()
        XCTAssertEqual(idle.appLocked(), .none)
    }

    func testAFailedCallShowsWhyInFrontAndIsLetGoBehind() {
        var front = VoiceCallState()
        _ = front.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(front.failed(appInFront: true), .none)
        XCTAssertTrue(front.fullView, "the reason is shown")
        XCTAssertEqual(front.target, general, "until the user closes it")

        var behind = VoiceCallState()
        _ = behind.join(general, workspaceId: "w1", showFull: false)
        XCTAssertEqual(behind.failed(appInFront: false), .end)
        XCTAssertNil(behind.target)
    }

    func testANewCallAfterLeavingStartsClean() {
        var state = VoiceCallState()
        _ = state.join(general, workspaceId: "w1", showFull: true)
        _ = state.join(other, workspaceId: "w1", showFull: false)
        _ = state.leave()
        XCTAssertNil(state.pendingSwitch)
        XCTAssertEqual(state.join(other, workspaceId: "w2", showFull: false), .start(other))
        XCTAssertEqual(state.workspaceId, "w2")
        XCTAssertFalse(state.fullView)
    }

    // MARK: the panel's words

    func testPanelWords() {
        XCTAssertEqual(VoicePanelText.room(server: "Weekend Crew"), "General · Weekend Crew")
        XCTAssertEqual(VoicePanelText.room(server: nil), "General")
        XCTAssertEqual(VoicePanelText.title(server: ""), "Call · General")
        XCTAssertEqual(VoiceLinkQuality.excellent.bars, 3)
        XCTAssertEqual(VoiceLinkQuality.poor.bars, 1)
        XCTAssertEqual(VoiceLinkQuality.lost.bars, 0)
    }
}
