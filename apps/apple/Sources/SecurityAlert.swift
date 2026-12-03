import Foundation

// What the user reads for a core security notice, and what its one button does. Foundation
// only, so the logic tests compile it (`SecurityAlertTests`).

/// Why the recovery-key flow is on screen. Decides its header line and whether "Not now" is offered.
enum RecoveryKeyReason: String, Identifiable, Equatable {
    /// First run: this device is set up and the account has no recovery key.
    case firstRun
    /// The user opened it from Profile.
    case manual
    /// A device was removed from the account, which retired the key.
    case deviceRemoved
    /// The user reported the key compromised.
    case compromised
    /// The core says no recovery key is in force (`recovery_key_needed`).
    case needed

    var id: String { rawValue }

    var header: String? {
        switch self {
        case .firstRun, .manual: return nil
        case .deviceRemoved: return "Your old recovery key was retired with that device."
        case .compromised: return "Your old recovery key no longer works."
        case .needed: return "Your account has no recovery key now."
        }
    }
}

/// A security event to put in front of the user (see `AppState.securityNotice`).
struct SecurityAlert: Equatable {
    /// Something the user can do about the notice (nil = just acknowledge it).
    enum Action: Equatable {
        /// Open the direct conversation with a contact, where the hold banner shows every key
        /// on hold with the fingerprint Accept is bound to (build 54 review, L2). A per-device
        /// notice names ONE device, but accepting takes on every held key of the contact, so
        /// the notice itself offers no Accept.
        case openConversation(userId: String, workspaceId: String)
        /// Reach a p2p skwod through its (proven) https address for this launch.
        case useFallback(workspaceId: String)
        /// Open the recovery-key flow.
        case saveRecoveryKey(RecoveryKeyReason)

        var label: String {
            switch self {
            case .openConversation: return "Open conversation"
            case .useFallback: return "Connect"
            case .saveRecoveryKey(let reason): return reason == .deviceRemoved ? "Make a new key" : "Save a recovery key"
            }
        }
    }

    let title: String
    let message: String
    var action: Action? = nil

    /// A device shown by a short, recognisable prefix of its id.
    static func device(_ id: String) -> String { id.isEmpty ? "a device" : "device \(id.prefix(8))…" }

    /// What the user reads for one core security notice. One alert per notice.
    static func from(kind: String, userId: String, deviceId: String, wasVerified: Bool, serverId: String?,
                     name: (String) -> String, deviceName: String? = nil, workspaceId: String = "") -> SecurityAlert? {
        let who = name(userId)
        // One of this account's own devices: by the name its owner gave it, when known.
        let own = deviceName.map { "“\($0)”" } ?? device(deviceId).prefix(1).uppercased() + device(deviceId).dropFirst()
        switch kind {
        case "account_restored":
            return SecurityAlert(title: "Your account was restored on a new device",
                message: "\(own) was restored from your recovery key, or came back after being erased. If that wasn't you, remove it in Devices and change your password.")
        case "device_removed":
            return SecurityAlert(title: "A device was removed",
                message: "\(own) was removed from your account and your recovery key was retired. Make a new recovery key.",
                action: .saveRecoveryKey(.deviceRemoved))
        case "recovery_key_changed":
            return SecurityAlert(title: "Your recovery key changed",
                message: "The recovery key for your account was changed, removed or retired. If that wasn't you: restore with your old key within 7 days, or report it compromised in Profile → Encryption.")
        case "recovery_key_needed":
            return SecurityAlert(title: "Save a new recovery key",
                message: "Your account has no recovery key now.", action: .saveRecoveryKey(.needed))
        case "owner_changed":
            return SecurityAlert(title: "A skwod's owner changed",
                message: "After your restore, a skwod reports a different owner than the one this account trusted. Its owner is unconfirmed until you check with them.")
        case "protocol_upgraded":
            return SecurityAlert(title: "Encryption upgraded",
                message: "Skwod now uses the Signal protocol. This device has new encryption keys, so your contacts will see that your safety number changed — and theirs changed for you. Your message history on this device is kept. If you verified anyone before, verify them again.")
        case "reset_blocked":
            return SecurityAlert(title: "Blocked an account reset",
                message: "Someone signed in to your account tried to reset its encryption and remove your devices. This device cancelled it. If that wasn't you, change your password now.")
        case "unverified_device":
            return SecurityAlert(title: "Unrecognised device on your account",
                message: "The server lists \(device(deviceId)) on your account that none of your devices approved. Skwod is ignoring it: nothing is sent to it and nothing from it is trusted. If you did not try to add a device, change your password.")
        case "device_linked":
            return SecurityAlert(title: "New device linked",
                message: "A device (\(device(deviceId))) was linked to your account and can now read your new messages. If that wasn't you, remove it and change your password.")
        case "new_device":
            return SecurityAlert(title: "\(who) added a device",
                message: "\(who) linked \(device(deviceId)), vouched for by a device of theirs you already trust. Their messages may now come from it, and yours reach it too.")
        case "unverified_contact_device":
            let verifiedNote = wasVerified ? " You had verified \(who): nothing at all is sent to them until you decide." : ""
            return SecurityAlert(title: "Unverified device for \(who)",
                message: "The server lists \(device(deviceId)) for \(who), but none of their devices vouched for it. Skwod sends it nothing and is holding anything it sends.\(verifiedNote) Open the conversation to see every key on hold and decide there — accept only if \(who) confirms, outside Skwod, that it is theirs.",
                action: .openConversation(userId: userId, workspaceId: workspaceId))
        case "identity_changed":
            // Build 55: with no device named, a hold started — any contact's key change is held
            // until the user decides, and the alert says so in the banner's words. With a device,
            // a different key was presented for a known device and refused (nothing held).
            let alert = IdentityHold.alert(name: who, deviceNamed: !deviceId.isEmpty, wasVerified: wasVerified)
            return SecurityAlert(title: alert.title, message: alert.message)
        case "channel_remap_refused":
            // `device_id` is the channel, `server_id` where this device has it confirmed.
            return SecurityAlert(title: "A channel was claimed by another skwod space",
                message: "The server listed a channel you already have under a different space. Skwod kept it where you first opened it, so a clear or deletion from the other space cannot touch it.")
        case "owner_change_refused":
            return SecurityAlert(title: "An invite claims a different owner",
                message: "An invite pointed to a space you are already in, but named a different host as its owner. Nothing was changed. If the space really has a new owner, leave it and join again with a fresh invite.")
        case "restored_devices_unconfirmed":
            return SecurityAlert(title: "Confirm your other devices",
                message: "This device was restored from a backup, which may be older than your account. Nothing is synced to the devices it lists until you confirm them: open Profile → Encryption → Devices and answer “Is this still your device?” for each one that is.")
        case "recovery_multiple":
            return SecurityAlert(title: "More than one install is trying to restore your account",
                message: "Several restore requests are waiting for the same device, each with its own code. Approve only the one whose code matches the screen in front of you and block the rest. If none of them is you, block them all and change your password.")
        case "backup_fetched":
            return SecurityAlert(title: "Your key backup was downloaded",
                message: "A sign-in that is not one of your devices downloaded your encrypted key backup. If this was not you, change your password and save a new recovery key.",
                action: .saveRecoveryKey(.manual))
        default:
            return nil
        }
    }
}
