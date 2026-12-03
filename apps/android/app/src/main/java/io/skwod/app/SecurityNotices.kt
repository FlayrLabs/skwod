package io.skwod.app

/** A security event to put in front of the user, with (optionally) something to do about it. */
data class SecurityAlert(val title: String, val message: String, val action: NoticeAction? = null)

sealed class NoticeAction {
    abstract val label: String

    /**
     * Open the conversation with a contact whose unvouched device the notice names. The notice
     * no longer offers "Accept" (0.54 review L2): the core accepts a contact's held keys only as
     * a whole set, so an Accept here would take on every held key, not just the device this
     * notice describes. The conversation's banner shows that whole set, and its Accept / Verify
     * / Block are bound to it.
     */
    data class OpenConversation(val userId: String) : NoticeAction() {
        override val label = "Open conversation"
    }

    /** Open the recovery-key flow: the account has no key in force any more. */
    data class RecoveryKey(val reason: RecoveryKeyReason) : NoticeAction() {
        override val label = if (reason == RecoveryKeyReason.DEVICE_REMOVED) "Make a new key" else "Save a recovery key"
    }
}

/**
 * Turns the core's security notices into what the user reads. One alert per notice: the app
 * queues all of them (a second notice must never be dropped because a first one is on screen).
 */
object SecurityNotices {
    const val BACKUP_FETCHED_TITLE = "Your key backup was downloaded"
    const val RECOVERY_MULTIPLE_TITLE = "More than one install is trying to restore your account"
    const val RECOVERY_MULTIPLE_MESSAGE = "Several restore requests are waiting for the same device, each with its own code. Approve only the one whose code matches the screen in front of you and block the rest. If none of them is you, block them all and change your password."
    const val BACKUP_FETCHED_MESSAGE = "Your key backup was downloaded by a sign-in that is not one of your devices. If this was not you, change your password and save a new recovery key."

    /** A skwod named by its id in a notice (the app has no trusted name for it here). */
    private fun serverName(serverId: String?): String = if (serverId.isNullOrEmpty()) "another skwod" else "skwod ${serverId.take(8)}…"

    /** A device shown by a short, recognisable prefix of its id. */
    fun device(id: String): String = if (id.isEmpty()) "a device" else "device ${id.take(8)}…"

    /**
     * [deviceLabel] names one of THIS account's devices (its name from `listDevices` when known,
     * else [device]); a contact's device is always shown by its short id.
     */
    fun alert(kind: String, userId: String, deviceId: String, wasVerified: Boolean, serverId: String?, nameOf: (String) -> String,
              fingerprint: String? = null, deviceLabel: (String) -> String = ::device): SecurityAlert? =
        when (kind) {
            "account_restored" -> SecurityAlert("Your account was restored on a new device",
                "${deviceLabel(deviceId).replaceFirstChar { it.uppercase() }} was restored from your recovery key, or came back after being erased. If that wasn't you, remove it in Devices and change your password.")
            "device_removed" -> SecurityAlert("A device was removed",
                "${deviceLabel(deviceId).replaceFirstChar { it.uppercase() }} was removed from your account and your recovery key was retired. Make a new recovery key.",
                NoticeAction.RecoveryKey(RecoveryKeyReason.DEVICE_REMOVED))
            "recovery_key_changed" -> SecurityAlert("Your recovery key changed",
                "The recovery key for your account was changed, removed or retired. If that wasn't you: restore with your old key within 7 days, or report it compromised in Profile → Encryption.")
            "recovery_key_needed" -> SecurityAlert("Save a new recovery key", "Your account has no recovery key now.",
                NoticeAction.RecoveryKey(RecoveryKeyReason.NEEDED))
            "owner_changed" -> SecurityAlert("A skwod's owner changed",
                "After your restore, a skwod reports a different owner than the one this account trusted. Its owner is unconfirmed until you check with them.")
            // Never an alert to tap away: it is a sheet with the code and Approve / Block. This
            // is how it reads in the Security activity list.
            "recovery_requested" -> SecurityAlert("A restore was requested", "Code ${fingerprint ?: ""}.")
            "protocol_upgraded" -> SecurityAlert("Encryption upgraded",
                "Skwod now uses the Signal protocol. This device has new encryption keys, so your contacts will see that your safety number changed — and theirs changed for you. Your message history on this device is kept. If you verified anyone before, verify them again.")
            "reset_blocked" -> SecurityAlert("Blocked an account reset",
                "Someone signed in to your account tried to reset its encryption and remove your devices. This device cancelled it. If that wasn't you, change your password now.")
            "unverified_device" -> SecurityAlert("Unrecognised device on your account",
                "The server lists ${device(deviceId)} on your account that none of your devices approved. Skwod is ignoring it: nothing is sent to it and nothing from it is trusted. If you did not try to add a device, change your password.")
            "device_linked" -> SecurityAlert("New device linked",
                "${device(deviceId).replaceFirstChar { it.uppercase() }} was linked to your account and can now read your new messages. If that wasn't you, remove it and change your password.")
            "new_device" -> SecurityAlert("${nameOf(userId)} added a device",
                "${nameOf(userId)} linked ${device(deviceId)}, vouched for by a device of theirs you already trust. Their messages may now come from it, and yours reach it too.")
            "unverified_contact_device" -> SecurityAlert("Unverified device for ${nameOf(userId)}",
                "The server lists ${device(deviceId)} for ${nameOf(userId)}, but none of their devices vouched for it. Skwod sends it nothing and is holding anything it sends." +
                    (if (wasVerified) " You had verified ${nameOf(userId)}: nothing at all is sent to them until you decide." else "") +
                    " Only accept it if ${nameOf(userId)} confirms — outside Skwod — that the device is theirs.",
                NoticeAction.OpenConversation(userId))
            // Since build 45 this is ALSO "someone presented another key for this device and it
            // was refused" (sends not held, safety number unchanged) — the notice cannot tell the
            // two apart, so the wording fits both; the conversation's banner is decided by
            // `contactStatus` ([IdentityHold]).
            "identity_changed" -> IdentityHold.alert(nameOf(userId), deviceId.isNotEmpty(), wasVerified).let { (t, m) -> SecurityAlert(t, m) }
            // Raised by the app from the realtime `backup_fetched` event (the server's word only).
            "backup_fetched" -> SecurityAlert(BACKUP_FETCHED_TITLE, BACKUP_FETCHED_MESSAGE)
            // Raised by the app from the realtime `device_recovery_multiple` event (server L1).
            "recovery_multiple" -> SecurityAlert(RECOVERY_MULTIPLE_TITLE, RECOVERY_MULTIPLE_MESSAGE)
            // Raised by the core after a restore whose devices wait for confirmation (audit M2).
            "restored_devices_unconfirmed" -> SecurityAlert("Confirm your other devices",
                "This device was restored from a backup, which may be older than your account. Nothing is synced to the devices it lists until you confirm them: open Profile → Encryption → Devices and answer “Is this still your device?” for each one that is.")
            // `channel_opened` was refused: the channel is already confirmed in another skwod.
            "channel_remap_refused" -> SecurityAlert("A channel claimed to move to another skwod",
                "You opened a channel that this device already knows as part of ${serverName(serverId)}. The server now lists it under a different skwod. Skwod kept it where it was confirmed: a clear or deletion from the other skwod's owner does not apply to it.")
            "owner_change_refused" -> SecurityAlert("An invite claimed a different owner",
                "The invite you used names a different owner for a skwod this device already knows. Nothing was changed. If its owner really changed, leave it and join again from a fresh invite.")
            // "join_request" is not an alert: it shows in the members view ("Waiting to join").
            else -> null
        }

    /**
     * The JSON of a persistent system row (content STX + `skwod/sys|` + JSON) as the conversation
     * shows it, or null if it is not one this build knows. Same wording as the Apple app's
     * `SecurityAlert.systemMessage`.
     *
     * This only READS a row that is already known to be a system row. Whether a row is one is
     * decided by `Message.isSystem` — what the core recorded when it wrote the row — and never
     * by this text or by the author id: any member can send a body that starts with
     * `skwod/sys|`, and such a message is an ordinary message ([RowKind]).
     */
    fun systemRow(content: String, nameOf: (String) -> String): SystemRowInfo? {
        val i = content.indexOf("skwod/sys|")
        if (i < 0 || i > 1) return null
        val o = try { org.json.JSONObject(content.substring(i + "skwod/sys|".length)) } catch (_: Exception) { return null }
        val kind = o.optString("kind")
        val userId = o.optString("user_id")
        val user = nameOf(userId)
        val dev = device(o.optString("device_id"))
        val by = (if (o.isNull("by_user_id")) "" else o.optString("by_user_id")).takeIf { it.isNotEmpty() }?.let(nameOf)
        val wasVerified = o.optBoolean("was_verified")
        return when (kind) {
            "member_joined" -> SystemRowInfo(kind, userId,
                if (by != null) "$user joined (let in by ${if (by == "You") "you" else by})." else "$user joined.", SystemRowIcon.JOINED)
            "device_added", "new_device" -> SystemRowInfo(kind, userId,
                "$user added a device ($dev). It was vouched for by a device of theirs you already trust.", SystemRowIcon.DEVICE)
            "member_held" -> SystemRowInfo(kind, userId,
                "$user is waiting to join. The server lists them as a member, but nobody you trust has let them in, so this device has not given them any keys.",
                SystemRowIcon.HELD, warning = true, actionLabel = "Review")
            "unverified_contact_device" -> SystemRowInfo(kind, userId,
                "The server lists $dev for $user, but none of their devices vouched for it. Nothing is sent to it and what it sends is held.",
                SystemRowIcon.ALERT, warning = true, actionLabel = "View safety number")
            "identity_changed" -> if (o.optString("device_id").isEmpty()) SystemRowInfo(kind, userId,
                    "${IdentityHold.title(user)}. Messages to and from them were put on hold until you accept or verify the new key.",
                    SystemRowIcon.ALERT, warning = true, actionLabel = "View safety number")
                else SystemRowInfo(kind, userId,
                    "Someone presented a different security key for $user's $dev. Skwod refused it.",
                    SystemRowIcon.ALERT, warning = wasVerified, actionLabel = "View safety number")
            else -> null
        }
    }
}

enum class SystemRowIcon { JOINED, DEVICE, HELD, ALERT, SHIELD }

/**
 * "X is waiting to join" stays in history after it is settled (let in, declined or gone): then it
 * is a past event, not a warning with something to do. [stillWaiting] = the user is in the
 * "Waiting to join" list right now.
 */
fun SystemRowInfo.settledIfNotWaiting(stillWaiting: Boolean, nameOf: (String) -> String): SystemRowInfo =
    if (kind != "member_held" || stillWaiting) this
    else copy(
        text = "${nameOf(userId)} was listed by the server before anyone had let them in. They got no keys from this device while that was so.",
        warning = false, actionLabel = null,
    )

/** How a system row looks and what it offers (see [SecurityNotices.systemRow]). */
data class SystemRowInfo(
    /** The core's event kind: `member_joined`, `device_added`, `member_held`, `identity_changed`, … */
    val kind: String,
    /** Who the event is about. */
    val userId: String,
    val text: String,
    val icon: SystemRowIcon,
    /** Needs a decision (amber) rather than being a routine event. */
    val warning: Boolean = false,
    val actionLabel: String? = null,
)

/** The realtime `backup_fetched` event, de-duplicated by its time (pure). */
object BackupFetched {
    /** [last] = the newest `at` already shown; an event at or before it is a repeat. An event with no time is always shown. */
    fun alreadySaid(last: Long?, at: Long): Boolean = at > 0 && last != null && at <= last
}

/**
 * Build 55: where a conversation stands with a contact's KEYS, and every sentence the app says
 * about it (pure, unit-tested). When any contact's security key changes (a new phone, a
 * reinstall, a reset — or someone posing as them), the core holds messages to and from the new
 * key until THIS user accepts or verifies it (`ContactStatus.sendsHeld`). Decided from
 * `contactStatus` and the outbox — never from an `identity_changed` notice alone: that notice is
 * also raised for a refused impersonation, after which nothing is held.
 */
object IdentityHold {
    enum class Banner {
        NONE,
        /** Messages with them are on hold: the banner, with Verify / Accept new key / Block this key. */
        HELD,
        /** The user blocked their new key and nothing else is held: a quiet line with Undo. */
        KEY_BLOCKED,
    }

    /** [heldSends]: a queued send of this conversation is `held` (waits for the decision). */
    fun banner(sendsHeld: Boolean, keyBlocked: Boolean, heldSends: Boolean): Banner = when {
        sendsHeld || heldSends -> Banner.HELD
        keyBlocked -> Banner.KEY_BLOCKED
        else -> Banner.NONE
    }

    /**
     * What a channel / group note decides for: the fingerprint captured when the note was DRAWN
     * ([drawn]: user id → `acceptFingerprint` read with the held members), never one read at the
     * tap. Null: no note was drawn for them — nothing to decide.
     */
    fun shownFor(userId: String, drawn: Map<String, String>): String? = drawn[userId]

    /**
     * The fingerprint a conversation banner decides for: captured when the hold is first drawn
     * and KEPT while it stays up ([current] non-empty) — a later read ([read]) does not replace
     * it. The core refuses a stale one; the screen then clears [current] to draw again.
     */
    fun frozenShown(current: String, read: String, held: Boolean): String =
        if (!held) "" else current.ifEmpty { read }

    fun title(name: String): String = "$name's security key changed"

    fun body(name: String): String =
        "Messages to and from $name are on hold. This happens when they get a new phone, reinstall Skwod or reset their account — or if someone is trying to pose as them. Only accept if you've confirmed it with $name another way (in person or a call)."

    const val VERIFY = "Verify"
    const val ACCEPT = "Accept new key"
    const val BLOCK = "Block this key"
    const val UNBLOCK = "Undo"

    /** Accept asks once. */
    fun acceptConfirmTitle(name: String): String = "Accept $name's new key?"
    fun acceptConfirmMessage(name: String): String =
        "Only accept if you've confirmed it with $name another way. Messages on hold will then be delivered."

    fun blockedNote(name: String): String = "You blocked $name's new key. Messages from it are discarded."

    /** Under a message of mine that waits ([SendState.Held]). */
    fun heldOutgoing(name: String): String = "On hold — waiting for you to accept $name's new key"

    /** ONE row for everything the new key sent (`ContactStatus.heldIncoming`); null when nothing. */
    fun heldIncoming(count: Int, name: String): String? = when {
        count <= 0 -> null
        count == 1 -> "1 message from $name's new key — held until you accept"
        else -> "$count messages from $name's new key — held until you accept"
    }

    /** In a channel or group, by that member's name. Everyone else chats as usual. */
    fun channelNote(name: String): String = "$name's new key is on hold for you"

    /**
     * A held message makes at most this — never its content — and only with a name the app
     * trusts for that user (null: no notification at all).
     */
    fun notification(name: String?): Pair<String, String>? =
        name?.takeIf { it.isNotBlank() }?.let { "Message held" to "$it's security key changed" }

    /** The `identity_changed` alert: with no device named a hold started; with one, a key was refused. */
    fun alert(name: String, deviceNamed: Boolean, wasVerified: Boolean): Pair<String, String> {
        val tail = if (wasVerified) " You had verified $name." else ""
        return if (!deviceNamed) title(name) to body(name) + tail
        else title(name) to "Someone presented a different security key for one of $name's devices. Skwod refused it and nothing changed. If messages with $name are on hold, your conversation lets you decide — check with $name another way first.$tail"
    }

    /** A sentence for a send refused on a contact's keys that is NOT on hold (or a build ≤ 54 one). */
    fun isHeldFailure(reason: String): Boolean =
        reason.contains("safety number", ignoreCase = true) || reason.contains("security key", ignoreCase = true)

    /** Failed sends of a conversation to try again once it is decided (builds ≤ 54 failed them). */
    fun toRetry(states: Map<String, SendState>): List<String> =
        states.values.filterIsInstance<SendState.Failed>().filter { isHeldFailure(it.reason) }.map { it.localId }.distinct()
}

/** Each recovery-key change is announced once per device, ever — not once per app start. */
object RecoveryNoticeRule {
    /** [seen] is the stored time of the change last shown (null = none). */
    fun isNew(seen: String?, changedAtMs: Long): Boolean = seen?.toLongOrNull() != changedAtMs
}
