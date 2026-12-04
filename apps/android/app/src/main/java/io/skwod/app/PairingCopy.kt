package io.skwod.app

/**
 * What both devices say while one pairs by QR (build 48). Anyone can print a QR, so a scanned
 * one is never a reason to type a password (pairing needs none), and nothing claims the code came
 * from "your other device": the new device names the host by its key (or by a name this device
 * already knows it by) and asks before it dials, and the person picks the matching emoji on the
 * device they already use. Same words as the Apple app's `PairingCopy`.
 */
object PairingCopy {
    fun header(shortKey: String, username: String, known: Boolean): String =
        "${if (known) "A Skwod you use" else "A new Skwod"} · $shortKey · @$username"

    /**
     * Asked before the new device dials anything. [knownName] comes only from a workspace this
     * device already has for that host — never from the QR or the host itself.
     */
    fun joinPrompt(knownName: String?, shortKey: String, username: String): String =
        "Join ${knownName?.trim()?.takeIf { it.isNotEmpty() } ?: shortKey} as @$username?"

    const val JOIN_DETAIL = "Continue only if you just scanned this on a device of yours. Anyone can print a QR code, and one from someone else would add this device to their account instead."

    const val WAITING_FOR_OTHER = "Waiting for your other device to see this one…"

    const val CONFIRM = "On the device you already use, pick the set that matches these five. If none of them match, choose “None of these” there."

    /** Shown once approved, before this device enters the account. */
    fun approved(shortKey: String): String = "Approved on your other device · $shortKey"

    const val NOT_APPROVED = "This device wasn't added: it was denied on your other device, or the code expired. Make a new code there to try again."

    const val MISMATCH = "This device wasn't added: the code didn't check out, so someone may have tampered with it. Make a new code on your other device."

    /** What to show when pairing stops with [detail]: each refusal reads as what it is. */
    fun failure(detail: String): String {
        val d = detail.lowercase()
        return when {
            isPairingOff(d) -> PAIRING_OFF
            d.contains("did not match") -> MISMATCH
            d.contains("not approved") || d.contains("expired") -> NOT_APPROVED
            d.startsWith("protocol error:") -> detail.substring("protocol error:".length).trim().replaceFirstChar { it.uppercase() }
            else -> detail
        }
    }

    /** The host has QR pairing off (`SKWOD_QR_PAIRING`): the core turns its 404 into these words. */
    fun isPairingOff(detail: String): Boolean = detail.lowercase().contains("hasn't turned on adding devices by qr")

    /** The new device, when the host has pairing off: what to ask for, and the other way in. */
    const val PAIRING_OFF = "Adding a device by code is turned off on this skwod. Ask the host to turn on “Add a device by QR”. Or sign in with your username and password, and approve this device on your other one."

    // Pasting the code (a device with no camera).
    const val PASTE_CODE = "Paste a code from your other device"
    const val NOT_A_PAIRING_CODE = "That isn't a code from “Add a device”. On your other device: Profile → Devices → Add a device → Copy."
    /** Beside the Copy button, on the emoji pick and on the approve step of the device already in use: against a code phished out of someone. */
    const val NEVER_SEND = "Never send this code to anyone. Only continue if the new device is in your hand."
    const val COPY_HINT = "No camera on the new device? Copy this code, then choose “Paste a code from your other device” there."

    /** Is [text] (from the clipboard) a pairing code? The same decode a scanned QR goes through follows. */
    fun looksLikePairingCode(text: String): Boolean = text.trim().startsWith("skwod-pair:")

    // The device that shows the QR.
    const val PICK_TITLE = "Which set does the new device show?"
    const val PICK_HINT = "Pick the five emoji on the device in your hand. Picking a set it doesn't show refuses it. It will be able to read your new messages."
    const val NONE_OF_THESE = "None of these"
}

/**
 * One "Add a device" (owner's call, same as the Apple app), on the device already on the account.
 * Two ways, one dialog: the QR the new device scans (when the host allows it), or — secondary, and
 * the only way when it doesn't — the new device signs in with username and password and shows a
 * code, scanned or typed here. Both are exactly as safe as before; only the names changed.
 */
object AddDeviceCopy {
    const val TITLE = "Add a device"
    const val WHERE = "Profile → Devices → Add a device"
    const val SCAN_INSTEAD = "Scan the new device's code instead"
    const val SHOW_QR_INSTEAD = "Show a code for the new device instead"
    const val NO_QR = "Sign in on the new device with your username and password, then scan its code here."
    const val SCAN_INTRO = "1. On the new device, open Skwod and sign in to this Skwod with your username and password.\n2. It then shows a code. Scan it here, or type it.\n\nOnly add a device you are holding: it will be able to read your new messages."
    const val ADD_BUTTON = "Add device"
    const val ADDED = "Added. The new device is setting itself up."
    const val NOT_WAITING = "No device is waiting with that code. Check the code on the new device — it expires after 10 minutes."
    const val NOT_A_CODE = "That isn't a Skwod device code."
    const val WAITING = "Add a device (a device is waiting)"

    // The new device (signed in with username and password, showing its code).
    const val USE_OTHER_DEVICE = "Use your other device"
    const val USE_OTHER_DEVICE_INSTEAD = "Use your other device instead"
    const val NEW_DEVICE_INSTRUCTION = "Open Skwod on a device you're signed in on, go to $WHERE → “$SCAN_INSTEAD”, and scan this — or type the code:"
    const val ALREADY_HAS_DEVICE = "This account already has a device. Add this one from it: $WHERE."
}
