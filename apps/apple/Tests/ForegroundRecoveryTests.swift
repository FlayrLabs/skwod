import XCTest

// 0.55.2: "I open the app from a notification and it's empty until I force close it." The app's own
// phase decides what follows the app into the front (the privacy cover first), and a safety net puts
// up what is missing for the skwod on screen.
final class ForegroundRecoveryTests: XCTestCase {

    // MARK: The app's phase, whoever reports it

    /// A process started in the background by a push is never told its scene became active. UIKit
    /// says so: that alone lifts the cover and runs the work of coming to the front — once.
    func testThePhaseFollowsEachChangeAndRepeatsChangeNothing() {
        var relay = PhaseRelay(.background)
        XCTAssertEqual(relay.report(.inactive), .inactive)    // will enter foreground
        XCTAssertEqual(relay.report(.active), .active)        // did become active
        XCTAssertNil(relay.report(.active), "the same phase reported again runs nothing twice")
        XCTAssertEqual(relay.current, .active)
        XCTAssertEqual(relay.report(.inactive), .inactive)    // control centre / switcher
        XCTAssertEqual(relay.report(.background), .background)
        XCTAssertNil(relay.report(.background))
    }

    private func covers(app: AppPhase, scene: AppPhase, window: AppPhase?, hide: Bool = true) -> Bool {
        ShieldRule.covers(hideInSwitcher: hide, appPhase: app, scenePhase: scene, windowScene: window)
    }

    /// Either source saying this window is not in front covers it: the switcher snapshot is never
    /// taken uncovered while "Hide in app switcher" is on.
    func testTheCoverIsUpWhenEitherSourceSaysTheWindowIsNotInFront() {
        XCTAssertTrue(covers(app: .active, scene: .inactive, window: nil), "scene inactive, app active: covered")
        XCTAssertTrue(covers(app: .active, scene: .inactive, window: .inactive), "scene inactive, app active: covered")
        XCTAssertTrue(covers(app: .active, scene: .active, window: .inactive),
                      "UIKit says this window is going inactive before SwiftUI does: covered")
        XCTAssertTrue(covers(app: .background, scene: .active, window: nil), "scene stale-active, app background: covered")
        XCTAssertTrue(covers(app: .background, scene: .active, window: .active), "scene stale-active, app background: covered")
        XCTAssertTrue(covers(app: .inactive, scene: .active, window: .active), "app going inactive (switcher): covered")
        XCTAssertTrue(covers(app: .active, scene: .background, window: .background),
                      "one iPad window in the background while another is in front: covered")
        XCTAssertFalse(covers(app: .active, scene: .active, window: .active), "both active: not covered")
        XCTAssertFalse(covers(app: .active, scene: .active, window: nil), "both active: not covered")
    }

    func testTheUserCanTurnTheCoverOff() {
        XCTAssertFalse(covers(app: .background, scene: .background, window: .background, hide: false))
    }

    /// The bug as a sequence: launched by a push in the background, SwiftUI's phase stays
    /// "background"; the app comes to the front. Keyed on SwiftUI's phase alone, the cover never
    /// lifted. UIKit's report for the same window shows that phase is stale, and only then it lifts.
    func testLaunchedByAPushThenOpenedTheCoverLifts() {
        var app = PhaseRelay(.background)
        _ = app.report(.inactive)
        _ = app.report(.active)
        let staleSwiftUIPhase: AppPhase = .background   // never told
        XCTAssertTrue(covers(app: app.current, scene: staleSwiftUIPhase, window: nil),
                      "without UIKit's word for the window, a not-active SwiftUI phase keeps it covered")
        XCTAssertFalse(covers(app: app.current, scene: staleSwiftUIPhase, window: .active),
                       "UIKit says this window is in front: the stale phase no longer covers it")
    }

    // MARK: The safety net

    private func state(_ change: (inout ForegroundRecovery.State) -> Void = { _ in }) -> ForegroundRecovery.State {
        var s = ForegroundRecovery.State(inFront: true, restoring: false, signedIn: true,
                                         activating: false, bound: .open, listsMounted: true, listsLoading: false,
                                         listsRead: true, attempts: 0)
        change(&s)
        return s
    }

    func testEverythingUpMeansNothingToDo() {
        XCTAssertEqual(ForegroundRecovery.decide(state()), .nothing)
    }

    func testNoClientInFrontIsActivatedAgain() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .none }), .activate)
    }

    /// The key could not be read (the phone still locked, a call answered on the lock screen) and a
    /// client without its cache was left up: it read nothing, and nothing tried again.
    func testAClientWithoutItsCacheIsActivatedAgain() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .withoutCache }), .activate)
    }

    /// The cache is open but the read of the lists through this client failed once (a throw that was
    /// swallowed): the same bind turn never read them again.
    func testListsNotReadThroughTheClientThatIsUpAreReadAgain() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.listsRead = false }), .reloadLists)
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.listsRead = false; $0.listsLoading = true }), .wait,
                       "a read on its way decides")
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.listsRead = false; $0.listsMounted = false }), .nothing,
                       "behind the app lock nothing is mounted: unlocking mounts and reads them")
    }

    func testWhatIsOnItsWayDecidesFirst() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .none; $0.activating = true }), .wait)
    }

    /// The launch restore puts everything up itself. Not started yet means the app lock is up (the
    /// splash that starts it is not mounted): nothing is opened or dialed behind the lock screen.
    func testNothingIsStartedWhileTheLaunchRestoreHasTheSay() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.restoring = true; $0.bound = .none }), .nothing)
    }

    func testNotInFrontSignedOutOrOutOfTriesDoesNothing() {
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .none; $0.inFront = false }), .nothing,
                       "the cache is held in front only")
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .none; $0.signedIn = false }), .nothing,
                       "the log-in screen is not an empty state")
        XCTAssertEqual(ForegroundRecovery.decide(state { $0.bound = .none; $0.attempts = ForegroundRecovery.maxAttempts }), .nothing,
                       "never a loop")
    }

    func testTheTriesWaitLongerEachTime() {
        XCTAssertLessThan(ForegroundRecovery.delay(attempt: 0), ForegroundRecovery.delay(attempt: 1))
        XCTAssertLessThan(ForegroundRecovery.delay(attempt: 1), ForegroundRecovery.delay(attempt: 2))
        XCTAssertEqual(ForegroundRecovery.delay(attempt: 9), ForegroundRecovery.delay(attempt: 2))
    }

    /// The warm path: opened from a notification with the cache key unreadable at first. The net
    /// activates, the next bind opens the cache, its lists are read, and it stops.
    func testOpenedFromANotificationTheNetEndsWithTheListsUp() {
        var s = state { $0.bound = .withoutCache; $0.listsRead = false }
        XCTAssertEqual(ForegroundRecovery.decide(s), .activate)
        s.attempts = 1; s.activating = true
        XCTAssertEqual(ForegroundRecovery.decide(s), .wait)
        s.activating = false; s.bound = .open; s.listsLoading = true
        XCTAssertEqual(ForegroundRecovery.decide(s), .wait)
        s.listsLoading = false; s.listsRead = true
        XCTAssertEqual(ForegroundRecovery.decide(s), .nothing)
    }
}
