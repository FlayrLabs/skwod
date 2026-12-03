package io.skwod.app

import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

/**
 * 0.54 security review (M1): the screens that show a secret — the recovery key and backup
 * passphrase, the pairing code and emoji pick, the device-link QR and code, and the safety
 * number — block screenshots, screen recording and casting while they are shown, whatever the
 * "Block screenshots" setting says.
 *
 * Each of them is a dialog, and a dialog has a window of its own: FLAG_SECURE on the activity
 * does not cover it. So the flag is set on the dialog's window, through its properties
 * ([SecureFlagPolicy.SecureOn]), and goes away with the dialog. Everything else is the default
 * [DialogProperties], so the dialogs look exactly as before.
 */
object SecretDialog {
    val properties: DialogProperties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
}
