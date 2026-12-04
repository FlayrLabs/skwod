import Foundation

/// What both devices say while one pairs by QR (build 48). Foundation only (logic-tested).
///
/// Anyone can print a QR. So a scanned one is never a reason to type a password (pairing needs
/// none), and nothing claims the code came from "your other device" — the new device names the
/// host by its key (or by a name this device already knows it by) and asks before it dials, and
/// the person picks the matching emoji on the device they already use.
enum PairingCopy {
    /// "A new Skwod · moesz7…xbmo · @alice" — what the QR names, nothing more.
    static func header(shortKey: String, username: String, known: Bool) -> String {
        "\(known ? "A Skwod you use" : "A new Skwod") · \(shortKey) · @\(username)"
    }

    /// Asked before the new device dials anything. `knownName` comes only from a workspace this
    /// device already has for that host — never from the QR or the host itself.
    static func joinPrompt(knownName: String?, shortKey: String, username: String) -> String {
        let name = knownName.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.flatMap { $0.isEmpty ? nil : $0 }
        return "Join \(name ?? shortKey) as @\(username)?"
    }

    static let joinDetail = "Continue only if you just scanned this on a device of yours. Anyone can print a QR code, and one from someone else would add this device to their account instead."

    static let waitingForOther = "Waiting for your other device to see this one…"

    static func confirmInstruction() -> String {
        "On the device you already use, pick the set that matches these five. If none of them match, choose “None of these” there."
    }

    /// Shown once approved, before this device enters the account.
    static func approved(shortKey: String) -> String {
        "Approved on your other device · \(shortKey)"
    }

    static let notApproved = "This device wasn't added: it was denied on your other device, or the code expired. Make a new code there to try again."

    /// The app was sent away while pairing.
    static let left = "Pairing stopped because you left Skwod. Make a new code on your other device and keep Skwod open until it says you're approved."

    static let mismatch = "This device wasn't added: the code didn't check out, so someone may have tampered with it. Make a new code on your other device."

    /// What to show when pairing stops with `detail` (the core's error text): a refusal, an expiry
    /// or a failed check reads as such, and nothing reads as a raw protocol message.
    static func failure(detail: String) -> String {
        let d = detail.lowercased()
        if isPairingOff(d) { return pairingOff }
        if d.contains("did not match") { return mismatch }
        if d.contains("not approved") || d.contains("expired") { return notApproved }
        if d.hasPrefix("protocol error:") {
            let rest = detail.dropFirst("protocol error:".count).trimmingCharacters(in: .whitespaces)
            return rest.prefix(1).uppercased() + rest.dropFirst()
        }
        return detail
    }

    /// The host has QR pairing off (`SKWOD_QR_PAIRING`): the core turns its 404 into these words.
    static func isPairingOff(_ detail: String) -> Bool {
        detail.lowercased().contains("hasn't turned on adding devices by qr")
    }

    /// The new device, when the host has pairing off: what to ask for, and the other way in
    /// (sign in with the password, then approve this device on the other one).
    static let pairingOff = "Adding a device by code is turned off on this skwod. Ask the host to turn on “Add a device by QR”. Or sign in with your username and password, and approve this device on your other one."

    // MARK: pasting the code (a Mac has no camera)

    static let pasteCodeButton = "Paste a code from your other device"
    /// The clipboard holds something else.
    static let notAPairingCode = "That isn't a code from “Add a device”. On your other device: Profile → Devices → Add a device → Copy."
    /// Under the QR on the device that shows it.
    static let copyHint = "No camera on the new device? Copy this code, then choose “Paste a code from your other device” there."

    /// On the device that already has the account, wherever it shows, copies or approves a code
    /// (build 54 review): a code sent to someone else adds THEIR device to this account.
    static let neverSend = "Never send this code to anyone. Only continue if the new device is in your hand."

    /// Is `text` (from the clipboard) a pairing code? The same check a scanned QR goes through
    /// follows (`pairingQrDecode`); this only decides which message a wrong paste gets.
    static func looksLikePairingCode(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("skwod-pair:")
    }

    // MARK: the device that shows the QR

    static let pickTitle = "Which set does the new device show?"
    static let pickHint = "Pick the five emoji on the device in your hand. Picking a set it doesn't show refuses it. It will be able to read your new messages."
    static let noneOfThese = "None of these"

    /// Seconds left before an offer made at `expiresAt` (unix seconds) is void.
    static func secondsLeft(expiresAt: UInt64, now: Date = Date()) -> Int {
        max(0, Int(expiresAt) - Int(now.timeIntervalSince1970))
    }
}

/// One "Add a device" (0.55 hotfix), on the device already on the account. Two ways, one screen:
/// the QR the new device scans (when the host allows it), or — secondary, and the only way when it
/// doesn't — the new device signs in with username and password and shows a code that is scanned
/// or typed here. Both are exactly as safe as before; only the names changed (no "link").
enum AddDeviceCopy {
    static let title = "Add a device"
    static let where_ = "Profile → Devices → Add a device"
    /// The secondary path while a QR is shown.
    static let scanInstead = "Scan the new device's code instead"
    static let showQRInstead = "Show a code for the new device instead"
    /// Shown instead of the QR when the host doesn't allow it (or the skwod isn't reachable by its key).
    static let noQR = "Sign in on the new device with your username and password, then scan its code here."
    static let scanIntro = "On the new device, open Skwod and sign in to this Skwod with your username and password. It then shows a code. Scan it here, or type it. Only add a device you are holding: it will be able to read your new messages."
    static let addButton = "Add device"
    static let added = "Added. The new device is setting itself up."
    static let notWaiting = "No device is waiting with that code. Check the code on the new device — it expires after 10 minutes."
    static let notACode = "That isn't a Skwod device code."

    // The new device (signed in with username and password, showing its code).
    static let newDeviceTitle = "Add this device"
    static let newDeviceInstruction = "Your account is already set up on another device. Open Skwod there, go to \(where_) → “\(scanInstead)”, and scan this — or type the code:"
    static let useOtherDevice = "Use your other device"
    static let useOtherDeviceInstead = "Use your other device instead"
    static let alreadyHasDevice = "This account already has a device. Add this one from it: \(where_)."

    // The request notice on the existing device.
    static let requestTitle = "A device wants to join your account"
    static let requestMessage = "Someone signed in to your account on a new device and is asking to add a device to your account. If that is you, open \(where_), choose “\(scanInstead)” and enter the code shown on the new device. If it isn't, change your password."
    static let requestNotificationTitle = "Add a device?"
}
