package io.skwod.app

/**
 * One way in (build 53.1): paste or open a link, type a username and password, "Continue".
 *
 * Each skwod is its own server with its own accounts: an account on one skwod does not exist on
 * another. What "Continue" sends first depends on where the link points ([firstRequest]):
 * - a skwod this device already knows: sign in. A refused sign-in (401: the host answers the same
 *   for an unknown username and a wrong password, so nothing tells whether a username exists) on
 *   an invite OFFERS a new account, created only after the person says so and types the password
 *   again; without a code it explains that a new account needs an invite link.
 * - a NEW skwod, with an invite code: create the account (the password twice). A password is never
 *   tried there as a sign-in unless the person taps "Sign in" (their username is taken there): a
 *   link to someone's own host must not collect the password a person uses elsewhere.
 * - a NEW skwod, no code (a Skwod link): sign in, after a one-time "Sign in to …?" with the key.
 * And no password goes anywhere whose pinned key failed its check ([maySendPassword]).
 * Same rules and words as the Apple app's `AccountFlow`. Pure (no android.*, no FFI): unit-tested
 * on the JVM (`AccountFlowTest`).
 */
object AccountFlow {
    /** What "Continue" sends. */
    enum class Request { SIGN_IN, SIGN_UP, CONFIRM_HOST }

    /**
     * [knownHost]: a workspace of this device, or a skwod it signed into before (by key).
     * [hostConfirmed]: the person already said yes to "Sign in to …?" for this host.
     * [chosenSignIn]: the person tapped "Sign in" after "already taken" on a new skwod.
     */
    fun firstRequest(knownHost: Boolean, hasInviteCode: Boolean, hostConfirmed: Boolean, chosenSignIn: Boolean): Request = when {
        knownHost -> Request.SIGN_IN
        hasInviteCode -> if (chosenSignIn) Request.SIGN_IN else Request.SIGN_UP
        else -> if (hostConfirmed) Request.SIGN_IN else Request.CONFIRM_HOST
    }

    /** What the host's key check said, before any request that carries a password. */
    enum class PinCheck {
        /** A p2p host: the connection only succeeds if the other end holds the key in the link. */
        KEY_PROVEN,
        /** A classic https host this device has no pin for (nothing to compare yet). */
        UNPINNED,
        /** It claims to be a skwod this device is in, but failed the pinned-key proof. */
        MISMATCH,
    }

    fun maySendPassword(pin: PinCheck): Boolean = pin != PinCheck.MISMATCH

    /**
     * On a new skwod's invite, when to offer the explicit "Sign in" (the only way a password is
     * tried there as a sign-in): the username is taken there, or the invite can't make an account
     * any more (spent, expired, refused — 403) — a member who reinstalled still gets back in.
     */
    fun offersSignIn(afterSignUpError: String?, inviteRefused: Boolean): Boolean {
        if (inviteRefused) return true
        val d = afterSignUpError ?: return false
        if (isTaken(d)) return true
        SessionRefusal.httpStatus(d)?.let { return it == 403 }
        return d.contains("forbidden", ignoreCase = true)
    }

    /** Under a refused invite on a new skwod, beside "Sign in". */
    fun inviteRefusedSignIn(known: String?): String = "Already have an account on ${name(known)}? Sign in instead."

    /** A sign-up refused because the username is taken there (409). */
    fun isTaken(detail: String?): Boolean {
        val d = detail ?: return false
        SessionRefusal.httpStatus(d)?.let { return it == 409 }
        return d.contains("409") || d.contains("conflict", ignoreCase = true)
    }

    /** What the form shows after "Continue". */
    enum class Outcome {
        /** Signed in: the usual device step follows (link approval, pairing). */
        SIGNED_IN,
        /** Bad credentials, and the link carries an invite code: offer Create account / Try again. */
        OFFER_CREATE,
        /** Bad credentials, no invite code: explain that a new account needs an invite link. */
        NEEDS_INVITE,
        /** Anything else: the usual sentence for that error. */
        FAILED,
    }

    fun afterSignIn(succeeded: Boolean, detail: String?, hasInviteCode: Boolean): Outcome = when {
        succeeded -> Outcome.SIGNED_IN
        !isBadCredentials(detail) -> Outcome.FAILED
        hasInviteCode -> Outcome.OFFER_CREATE
        else -> Outcome.NEEDS_INVITE
    }

    /**
     * The core's error for a refused sign-in: the host answers 401 for a wrong password and for a
     * username it doesn't have alike (`http status 401: …`). The status decides when there is one.
     */
    fun isBadCredentials(detail: String?): Boolean {
        val d = detail ?: return false
        SessionRefusal.httpStatus(d)?.let { return it == 401 }
        return d.contains("unauthorized", ignoreCase = true)
    }

    /** Why a confirmed create can't go ahead yet. [CreateCheck.OK] is the ONLY answer that may sign up. */
    enum class CreateCheck { OK, NOT_CONFIRMED, NO_INVITE_CODE, BAD_USERNAME, TOO_SHORT, MISMATCH }

    fun createCheck(confirmed: Boolean, inviteCode: String?, username: String, password: String, passwordAgain: String): CreateCheck = when {
        !confirmed -> CreateCheck.NOT_CONFIRMED
        inviteCode.isNullOrEmpty() -> CreateCheck.NO_INVITE_CODE
        username.length !in 3..32 || !username.all { it.isDigit() || it in 'a'..'z' || it == '_' } -> CreateCheck.BAD_USERNAME
        password.length < 8 -> CreateCheck.TOO_SHORT
        password != passwordAgain -> CreateCheck.MISMATCH
        else -> CreateCheck.OK
    }

    private const val THIS_SKWOD = "this skwod"

    /**
     * The skwod's name as these sentences use it: the name this device already knows for it (or a
     * classic server's domain), else "this skwod". Never a name taken from the link, and never the
     * placeholder "My Skwod". The host tells its name to members only.
     */
    fun name(known: String?): String {
        val n = known?.trim().orEmpty()
        return if (n.isEmpty() || n.lowercase() in setOf("my skwod", "skwod")) THIS_SKWOD else n
    }

    const val CONTINUE = "Continue"
    const val SIGN_IN = "Sign in"
    const val CANCEL = "Cancel"

    /** Above the fields, on a new skwod opened from an invite. */
    fun newHere(known: String?): String =
        "New to ${name(known)}? Choose a username and a new password for it — don't reuse a password from another skwod."

    fun taken(known: String?, username: String): String =
        "$username is already taken on ${name(known)}. If that's your account here, sign in instead."

    /** The one-time question before a password goes to a new skwod reached by a link without a code. */
    fun confirmHost(known: String?): String =
        "Sign in to ${name(known)}? Only continue if this link came from one of your own devices or someone you trust."
    const val CREATE = "Create account"
    const val TRY_AGAIN = "Try again"
    const val PASSWORD_AGAIN = "Password again"

    fun offerCreate(known: String?, username: String): String =
        "No account with that username and password on ${name(known)}. Create a new account “$username” here? Accounts don't carry over between skwods."

    fun needsInvite(known: String?): String =
        "Wrong username or password for ${name(known)}. To create an account here you need an invite link from its owner or an admin."

    /** Under the "Password again" field, for each check that is not OK. */
    fun problem(check: CreateCheck): String? = when (check) {
        CreateCheck.OK, CreateCheck.NOT_CONFIRMED -> null
        CreateCheck.NO_INVITE_CODE -> "Creating an account needs an invite link from the owner or an admin."
        CreateCheck.BAD_USERNAME -> "Usernames are 3–32 characters: a–z, 0–9, underscore."
        CreateCheck.TOO_SHORT -> "Passwords need at least 8 characters. Go back and pick a longer one."
        CreateCheck.MISMATCH -> "The passwords don't match."
    }
}

/**
 * "Invite people": who may create invites, and what a failed one says. The host lets only members
 * with Manage Invites (or Administrator, or the owner) create them (`create_invite`, 403
 * otherwise); everyone can still copy the Skwod link (no code) to sign in on their own devices.
 * Same rules and words as the Apple app's `InviteRule`.
 */
/**
 * Who sees role management (Manage permissions, Create a role, deleting and assigning roles): the
 * owner, and members whose roles grant Manage Roles or Administrator — what the host requires for
 * every one of those requests. Same rule as the Apple app's `RoleRule`.
 */
object RoleRule {
    const val MANAGE_ROLES = 2L

    fun mayManageRoles(isOwner: Boolean, permissions: Long): Boolean =
        isOwner || permissions and (MANAGE_ROLES or InviteRule.ADMINISTRATOR) != 0L
}

object InviteRule {
    const val MANAGE_INVITES = 1024L
    const val ADMINISTRATOR = 8192L

    fun mayCreateInvites(isOwner: Boolean, permissions: Long): Boolean =
        isOwner || permissions and (MANAGE_INVITES or ADMINISTRATOR) != 0L

    enum class Failure { NO_PERMISSION, OFFLINE, OTHER }

    /** From the core's error text: the HTTP status when there is one, else the transport's words. */
    fun failure(detail: String?): Failure {
        val d = detail.orEmpty()
        SessionRefusal.httpStatus(d)?.let { return if (it == 403) Failure.NO_PERMISSION else Failure.OTHER }
        val l = d.lowercase()
        if (l.contains("forbidden")) return Failure.NO_PERMISSION
        val offline = listOf("could not reach", "couldn't reach", "unreachable", "timed out", "timeout", "connect",
            "network", "offline", "dns", "not connected")
        return if (offline.any { l.contains(it) }) Failure.OFFLINE else Failure.OTHER
    }

    const val NO_PERMISSION = "Only members who can manage invites can create links here. Ask the host for one, or use Copy link to sign in on your own devices."
    const val OFFLINE = "Couldn't reach the host."
    const val OTHER = "Couldn't create the invite."
    const val COPY_LINK = "Copy Skwod link"
    /** For members who may invite: the menu item copies the server's standing invite link instead. */
    const val COPY_INVITE_LINK = "Copy invite link"

    fun message(detail: String?): String = when (failure(detail)) {
        Failure.NO_PERMISSION -> NO_PERMISSION
        Failure.OFFLINE -> OFFLINE
        Failure.OTHER -> OTHER
    }
}

/**
 * The server's standing invite link (owner's call, same as the Apple app): one per server, never
 * expires, no use limit, but everyone it brings in waits for approval and the host's pending cap
 * still holds. For the owner and members with Manage Invites or Administrator ([InviteRule]); the
 * host answers everyone else 403. Read and changed over `api/servers/<id>/standing-invite`.
 */
object StandingInvite {
    data class State(val enabled: Boolean, val code: String?, val waiting: Int, val cap: Int, val full: Boolean)
    enum class Action { GET, RESET, TURN_OFF }

    fun request(action: Action, serverId: String): Pair<String, String> {
        val path = "api/servers/$serverId/standing-invite"
        return when (action) {
            Action.GET -> "GET" to path
            Action.RESET -> "POST" to "$path/reset"
            Action.TURN_OFF -> "DELETE" to path
        }
    }

    /** The host's answer, or null when it isn't one. An enabled answer must carry a valid code. */
    fun parse(body: String?): State? {
        val o = try { org.json.JSONObject(body ?: return null) } catch (_: Exception) { return null }
        if (!o.has("enabled")) return null
        val enabled = o.optBoolean("enabled", false)
        val code = if (o.isNull("code")) null else o.optString("code")
        if (enabled && (code == null || !InviteLink.isValidCode(code))) return null
        return State(enabled, if (enabled) code else null, o.optInt("waiting", 0), o.optInt("waiting_cap", 0), o.optBoolean("waiting_full", false))
    }

    const val TITLE = "Invite link"
    const val CAPTION = "Never expires · anyone with it can ask to join · you approve each person"
    const val OFF = "The invite link is off. Turn it on to get a new one; the old link stays dead."
    const val RESET = "Reset link"
    const val TURN_OFF = "Turn off"
    const val TURN_ON = "Turn on"
    const val RESET_DONE = "New link made. The old one no longer works."
    const val TURNED_OFF = "Invite link turned off. Nobody can use it any more."
    const val FAILED = "Couldn't change the invite link. Check your connection and try again."
    const val OTHER_INVITES = "Or make an invite that works for 7 days"

    fun waiting(s: State): String? = when {
        s.full -> "${s.waiting} waiting — nobody else can join with this link until you let them in, or reset it."
        s.waiting > 0 -> "${s.waiting} waiting to be let in"
        else -> null
    }
}

/**
 * What every copy of a link or code does besides copying: the button says "Copied" with a
 * checkmark for about two seconds. Android 13+ shows its own clipboard confirmation, so the app
 * adds a toast only on older releases, and only where no button can show it (a menu that closed).
 */
object CopyFeedback {
    const val SHOWN_MS = 2_000L
    fun systemConfirms(sdk: Int): Boolean = sdk >= 33
}
