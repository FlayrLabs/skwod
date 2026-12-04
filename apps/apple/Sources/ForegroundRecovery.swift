import Foundation

// 0.55.2: the app opened from a notification must show its conversations. Foundation only: the
// app and the logic tests compile this file.

/// Where the app is, as UIKit itself says (`UIApplication` notifications) — not SwiftUI's
/// `scenePhase`. A process the system started in the background (a call push, a silent push) is
/// told of its scene's phase late or not at all, so anything that keys on `scenePhase` alone can
/// stay in its "not in front" state after the app is plainly in front: the privacy cover stays
/// over everything (an empty screen with the logo), and what runs on "became active" never runs.
enum AppPhase: String, Equatable {
    case active, inactive, background
}

/// One phase change at a time, whichever source says it first (`UIApplication` and the scene).
/// A source that repeats what is already in effect changes nothing; so the work of a change runs
/// once, also when both sources report it, and also when only one of them ever does.
struct PhaseRelay: Equatable {
    private(set) var current: AppPhase

    init(_ initial: AppPhase) { current = initial }

    /// The phase to act on, or nil (nothing changed).
    mutating func report(_ phase: AppPhase) -> AppPhase? {
        guard phase != current else { return nil }
        current = phase
        return phase
    }
}

/// The privacy cover (Privacy → "Hide in app switcher"), for one window. It is up when EITHER the app
/// or that window is not in front, so the switcher snapshot of a window going inactive is always
/// covered, whatever the other source says yet.
///
/// The window's state is UIKit's own report for that window's scene (`UIScene` notifications with
/// the scene as their object), which is delivered also in a process the system started in the
/// background. SwiftUI's `scenePhase` stands in for it only until that report is known. So the one
/// thing the app's phase can lift is a SwiftUI phase that UIKit's report for the same window shows
/// to be stale — the cover that stayed over the whole app (an empty screen with the logo).
enum ShieldRule {
    /// `windowScene`: UIKit's report for this window's scene (nil: not known yet).
    static func covers(hideInSwitcher: Bool, appPhase: AppPhase, scenePhase: AppPhase, windowScene: AppPhase?) -> Bool {
        guard hideInSwitcher else { return false }
        if appPhase != .active { return true }
        return (windowScene ?? scenePhase) != .active
    }
}

/// The safety net behind every way the app comes to the front (a notification opened, the icon, the
/// switcher): when it is in front, signed in, and nothing is up for the skwod it shows — no client,
/// a client without its cache, or lists that were never read through the client that is up — it is
/// put up again, through the one way that is done (`AppState.activate`: the ticket, the bind turn,
/// the cache lock). Never while an activation is running, never past a few tries, and never
/// anything about the app lock or the keys' protection classes.
enum ForegroundRecovery {
    enum Bound: Equatable {
        /// No client for the skwod that is shown.
        case none
        /// A client is up but its cache is not open (the key could not be read, the extension
        /// held the cache, the file would not open): it reads nothing.
        case withoutCache
        /// Up with its cache (or held back on purpose: a pin that could not be applied).
        case open
    }

    struct State: Equatable {
        var inFront: Bool
        /// Restoring the saved session at launch (or not started yet: the app lock is up and the
        /// splash that starts it is not mounted — nothing is opened behind the lock).
        var restoring: Bool
        /// A signed-in skwod is shown (not the log-in screen, not "device stopped").
        var signedIn: Bool
        /// An activation is on its way: it decides, not this.
        var activating: Bool
        var bound: Bound
        /// The lists are mounted (the app is unlocked and its main screen is up).
        var listsMounted: Bool
        /// They are being read right now.
        var listsLoading: Bool
        /// Those lists were read through the client that is up now.
        var listsRead: Bool
        /// Tries made since the app last came to the front.
        var attempts: Int
    }

    enum Action: Equatable {
        case nothing
        /// Something that decides is on its way (an activation, a read): look again.
        case wait
        case activate, reloadLists
    }

    static let maxAttempts = 3

    /// How long to let the normal way finish before looking (per try: later tries wait longer).
    static func delay(attempt: Int) -> TimeInterval {
        [2, 5, 12][min(max(attempt, 0), 2)]
    }

    static func decide(_ s: State) -> Action {
        guard s.inFront, s.attempts < maxAttempts else { return .nothing }
        // The launch restore decides, and puts everything up itself (it runs once, in a task of its
        // own; not started yet means the app lock is up — nothing is started behind it).
        guard !s.restoring, s.signedIn else { return .nothing }
        if s.activating { return .wait }
        switch s.bound {
        case .none, .withoutCache: return .activate
        case .open:
            guard s.listsMounted, !s.listsRead else { return .nothing }
            return s.listsLoading ? .wait : .reloadLists
        }
    }
}
