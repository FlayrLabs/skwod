import Foundation

/// Build 55: where a conversation stands with a contact's KEYS, and every sentence the app says
/// about it. When any contact's security key changes (a new phone, a reinstall, a reset — or
/// someone posing as them), the core holds messages to and from the new key until THIS user
/// accepts or verifies it (`ContactStatus.sendsHeld`). Decided from the core's `contact_status`
/// and the outbox — never from an `identity_changed` notice alone: that notice is also raised
/// for a refused impersonation, after which nothing is held and there is nothing to accept.
enum IdentityHold: Equatable {
    /// Nothing waits on a decision.
    case none
    /// Messages with them are on hold: the banner, with Verify / Accept new key / Block this key.
    case onHold
    /// The user blocked their new key and nothing else is held: a quiet line with Undo.
    case keyBlocked

    /// - `sendsHeld`, `keyBlocked`: `ContactStatus`.
    /// - `heldSends`: a queued send of this conversation is `held` (it waits for the decision).
    static func decide(sendsHeld: Bool, keyBlocked: Bool, heldSends: Bool) -> IdentityHold {
        if sendsHeld || heldSends { return .onHold }
        if keyBlocked { return .keyBlocked }
        return .none
    }

    /// The held members of a channel or group as their notes were DRAWN: user id → the key-set
    /// fingerprint (`ContactStatus.acceptFingerprint`) read with them. Accept / Block pass
    /// exactly that; nothing re-reads it at the tap (a set that changed is refused by the core).
    struct Shown: Equatable {
        private(set) var byUser: [String: String] = [:]
        mutating func note(_ userId: String, fingerprint: String) { byUser[userId] = fingerprint }
        func contains(_ userId: String) -> Bool { byUser[userId] != nil }
        func fingerprint(_ userId: String) -> String? { byUser[userId] }
    }

    /// The fingerprint a conversation banner decides for. Captured when the hold is first drawn
    /// and KEPT while it stays up (`current` non-empty): a later read (`read`) does not replace
    /// it — the core refuses a stale one, and the view then clears `current` to draw again.
    /// Cleared when nothing is held.
    static func frozenShown(current: String, read: String, held: Bool) -> String {
        guard held else { return "" }
        return current.isEmpty ? read : current
    }

    // MARK: the conversation banner

    static func title(name: String) -> String { "\(name)'s security key changed" }

    static func body(name: String) -> String {
        "Messages to and from \(name) are on hold. This happens when they get a new phone, reinstall Skwod or reset their account — or if someone is trying to pose as them. Only accept if you've confirmed it with \(name) another way (in person or a call)."
    }

    static let verifyLabel = "Verify"
    static let acceptLabel = "Accept new key"
    static let blockLabel = "Block this key"

    /// What the user can do in this state — the SAME on iPhone, iPad and Mac (no platform
    /// condition anywhere in this file or in the views that draw it).
    enum Action: Equatable { case verify, accept, block, unblock }
    var actions: [Action] {
        switch self {
        case .none: return []
        case .onHold: return [.verify, .accept, .block]
        case .keyBlocked: return [.unblock]
        }
    }

    /// Accept asks once.
    static func acceptConfirmTitle(name: String) -> String { "Accept \(name)'s new key?" }
    static func acceptConfirmMessage(name: String) -> String {
        "Only accept if you've confirmed it with \(name) another way. Messages on hold will then be delivered."
    }

    static func blockedNote(name: String) -> String { "You blocked \(name)'s new key. Messages from it are discarded." }
    static let unblockLabel = "Undo"

    // MARK: rows

    /// Under a message of mine that waits (`PendingSend.state == "held"`).
    static func heldOutgoing(name: String) -> String { "On hold — waiting for you to accept \(name)'s new key" }

    /// ONE row for everything the new key sent (`ContactStatus.heldIncoming`); nil when nothing.
    static func heldIncoming(count: UInt32, name: String) -> String? {
        switch count {
        case 0: return nil
        case 1: return "1 message from \(name)'s new key — held until you accept"
        default: return "\(count) messages from \(name)'s new key — held until you accept"
        }
    }

    /// In a channel or group, by that member's name or messages. Everyone else chats as usual.
    static func channelNote(name: String) -> String { "\(name)'s new key is on hold for you" }

    // MARK: notifications

    /// A held message makes at most this — never its content — and only with a name the app
    /// trusts for that user (`nil` name: no notification at all).
    static func notification(name: String?) -> (title: String, body: String)? {
        guard let name, !name.isEmpty else { return nil }
        return ("Message held", "\(name)'s security key changed")
    }

    // MARK: the identity_changed alert

    /// The alert for `identity_changed`. With no device named, a hold started (the banner's
    /// words); with one, a different key was presented for a known device and refused.
    static func alert(name: String, deviceNamed: Bool, wasVerified: Bool) -> (title: String, message: String) {
        if !deviceNamed {
            return (title(name: name), body(name: name) + (wasVerified ? " You had verified \(name)." : ""))
        }
        return (title(name: name),
                "Someone presented a different security key for one of \(name)'s devices. Skwod refused it and nothing changed. If messages with \(name) are on hold, your conversation lets you decide — check with \(name) another way first."
                    + (wasVerified ? " You had verified \(name)." : ""))
    }

    /// The core outbox's sentence for an operation refused on a contact's keys that is NOT on
    /// hold (e.g. their new key was blocked) — and builds ≤ 54's sentence for a held send.
    static func isIdentityFailure(_ reason: String) -> Bool {
        reason.localizedCaseInsensitiveContains("safety number") || reason.localizedCaseInsensitiveContains("security key")
    }
}
