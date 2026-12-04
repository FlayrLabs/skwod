import Foundation

/// Which voice room a call is in: a server's (one room per server, "General").
struct CallTarget: Identifiable, Equatable, Sendable {
    let serverId: String
    var id: String { serverId }
}

/// Staying in voice while chatting (next version).
///
/// The call is app state, not a screen's: joining a voice room connects and shows the "voice
/// connected" panel (the bottom of the sidebar on Mac and iPad, a slim bar on iPhone), and the
/// user goes on reading and writing anywhere in the app. The full call view is a sheet over the
/// app that can be minimized back to the panel at any time. Only these end a call:
///
/// - **Leave** (the red button in the full view, the panel or the bar), or the system call screen;
/// - joining another server's room, after the user confirmed the move (one call at a time);
/// - the app switching to another skwod, or this skwod's session ending: the call's keys travel
///   through that skwod's client and rotate as people come and go, so a call is never left
///   running on a skwod the app is no longer bound to (fail closed);
/// - the app lock locking: while locked nothing of the app is mounted, and before this version
///   that took the call down with its screen. It still does: a locked app has no microphone.
///
/// A view appearing or disappearing never ends a call (`viewDisappeared`). The rules are pure so
/// they can be tested without a call (`VoiceCallTests`); `AppState` performs the effects.
struct VoiceCallState: Equatable {
    /// The room this device is in (connecting, connected or failed). nil = no call.
    private(set) var target: CallTarget?
    /// The skwod whose client carries the call.
    private(set) var workspaceId: String?
    /// The full call view is up (else the call runs behind the panel / bar).
    private(set) var fullView = false
    /// Another room the user asked to join while in this one: waiting for "Move".
    private(set) var pendingSwitch: CallTarget?

    /// What the app has to do after an event.
    enum Effect: Equatable {
        case none
        /// Connect to this room (no call was up).
        case start(CallTarget)
        /// Disconnect the call that was up.
        case end
        /// Disconnect the call that was up, then connect to this room.
        case move(CallTarget)
        /// Ask before moving: the user is in `from` and asked for `to`.
        case askToMove(from: CallTarget, to: CallTarget)
    }

    var inCall: Bool { target != nil }

    /// The user asked for a voice room (the Voice row, an answered ring). `showFull`: open the
    /// full call view as well — a ring answered on this device does; the Voice row does not.
    mutating func join(_ room: CallTarget, workspaceId: String?, showFull: Bool) -> Effect {
        guard let current = target else {
            target = room
            self.workspaceId = workspaceId
            fullView = showFull
            pendingSwitch = nil
            return .start(room)
        }
        if current == room {
            // Already there: tapping it again opens the call.
            pendingSwitch = nil
            fullView = true
            return .none
        }
        pendingSwitch = room
        return .askToMove(from: current, to: room)
    }

    /// "Move" in the confirmation: leave this room for `next` (the room the confirmation was
    /// asked about — passed in, so the order in which a dialog clears its state can't lose it).
    /// The full view stays as it was: the user is wherever they were.
    mutating func confirmMove(to next: CallTarget) -> Effect {
        pendingSwitch = nil
        guard let current = target, current != next else { return .none }
        target = next
        return .move(next)
    }

    mutating func cancelMove() { pendingSwitch = nil }

    /// Back to chatting: the call keeps running behind the panel / bar.
    mutating func minimize() { fullView = false }

    /// The panel or the bar was tapped: the full call view again.
    mutating func openFull() {
        guard target != nil else { return }
        fullView = true
    }

    /// The call view (or any view) went away — a sheet swiped down, a window re-created, a
    /// navigation. A call does not end with a view: at most the full view counts as closed.
    mutating func viewDisappeared() { fullView = false }

    /// Leave (any surface's red button, the system call screen, a failed call closed).
    mutating func leave() -> Effect {
        guard target != nil else { self = VoiceCallState(); return .none }
        self = VoiceCallState()
        return .end
    }

    /// The skwod in front changed, or its session ended. A call is only ever carried by the skwod
    /// it was started in.
    mutating func skwodChanged(to workspaceId: String?, signedOut: Bool) -> Effect {
        guard target != nil else { return .none }
        if signedOut || workspaceId == nil || workspaceId != self.workspaceId { return leave() }
        return .none
    }

    /// The app lock locked the app.
    mutating func appLocked() -> Effect { leave() }

    /// The call failed (could not connect, or the room went away). The reason is in the full
    /// view: shown at once when the app is in front, and nothing is kept up behind it when the
    /// app is not (a failed call must not keep the app counted as "in a call").
    mutating func failed(appInFront: Bool) -> Effect {
        guard target != nil else { return .none }
        guard appInFront else { return leave() }
        fullView = true
        return .none
    }
}

/// How well this device's link to the call is doing (the call server's own measure), for the
/// voice panel: four steps and a word, never a number from the network.
enum VoiceLinkQuality: Int, Equatable, Sendable {
    case unknown, lost, poor, good, excellent

    /// Bars out of three (0 for unknown / lost).
    var bars: Int {
        switch self {
        case .unknown, .lost: return 0
        case .poor: return 1
        case .good: return 2
        case .excellent: return 3
        }
    }

    var label: String {
        switch self {
        case .unknown: return "Connected"
        case .lost: return "Reconnecting…"
        case .poor: return "Poor connection"
        case .good: return "Good connection"
        case .excellent: return "Excellent connection"
        }
    }
}

/// The words of the voice panel, the bar and the call view's title.
enum VoicePanelText {
    /// The voice room's name ("General": one per server) and, when known, its server's.
    static func room(server: String?) -> String {
        guard let server, !server.isEmpty else { return "General" }
        return "General · \(server)"
    }

    /// The call view's title.
    static func title(server: String?) -> String {
        guard let server, !server.isEmpty else { return "Call · General" }
        return "General · \(server)"
    }
}
