package io.skwod.app

import android.content.Context
import androidx.compose.runtime.mutableStateOf

/**
 * Device-local preferences. Nothing secret lives here (tokens and keys are in the Keystore-backed
 * store in [AppModel]); these are behaviour switches, kept in app-private storage that is excluded
 * from backup and device transfer.
 */
class AppSettings(ctx: Context) {
    private val prefs = ctx.getSharedPreferences("skwod-settings", Context.MODE_PRIVATE)

    private fun flag(key: String, default: Boolean) = object {
        val state = mutableStateOf(prefs.getBoolean(key, default))
        var value: Boolean
            get() = state.value
            set(v) { state.value = v; prefs.edit().putBoolean(key, v).apply() }
    }

    private val hideContentFlag = flag("hideMessageContent", false)
    private val blobEmojiFlag = flag("blobEmoji", true)
    private val squidEmojiFlag = flag("squidEmoji", true)
    // The CRT effect is off for new installs. Before 0.54.10 it was on by default without being
    // saved: an install that had saved any setting keeps it on, unless it was turned off.
    private val crtLookFlag = flag("crtLook", CrtDefault.of(prefs.contains("crtLook"), prefs.all.isNotEmpty()))
    /** Preferences: the theme. Live; the usual look by default. ("skwod98" is the 0.54.4–7 switch.) */
    var look: Look
        get() = Skwod98.look
        set(v) { Skwod98.look = v; prefs.edit().putString("look", v.name).apply() }
    init {
        Skwod98.look = if (prefs.contains("look")) Look.of(prefs.getString("look", null))
            else if (prefs.getBoolean("skwod98", false)) Look.SKWOD98 else Look.USUAL
    }
    /** Preferences: draw emoji as Google's old "blob" emoji (Blobmoji). Applies after a restart. */
    var blobEmoji: Boolean
        get() = blobEmojiFlag.value
        set(v) { blobEmojiFlag.value = v }

    /** Faces drawn as the Skwod squid (Outline set); every other emoji keeps the blob font. Live. */
    var squidEmoji: Boolean
        get() = squidEmojiFlag.value
        set(v) { squidEmojiFlag.value = v }

    /** Settings → Appearance → Songs. Live. */
    private val songAppState = androidx.compose.runtime.mutableStateOf(SongApp.of(prefs.getString("songApp", null)))
    var songApp: SongApp
        get() = songAppState.value
        set(v) { songAppState.value = v; songPrompt.value = songPrompt.value.answered(); saveSongPrompt(); prefs.edit().putString("songApp", v.name).apply() }
    /** "Spotify or Apple Music?", once, after the first server joined on this phone. */
    val songPrompt = androidx.compose.runtime.mutableStateOf(
        if (prefs.contains("songApp")) SongPrompt.ANSWERED else SongPrompt.of(prefs.getString("songPrompt", null)))
    private fun saveSongPrompt() = prefs.edit().putString("songPrompt", songPrompt.value.name).apply()
    fun serverJoined() { songPrompt.value = songPrompt.value.joined(); saveSongPrompt() }
    fun songPromptDismissed() { songPrompt.value = songPrompt.value.answered(); saveSongPrompt() }

    /** Settings → Appearance → Emoji: the phone's own, blobs, or squid faces (with blobs for the rest). */
    var emojiChoice: EmojiChoice
        get() = EmojiChoice.of(blob = blobEmoji, squid = squidEmoji)
        set(v) { blobEmoji = v.blobFont; squidEmoji = v.squidFaces }

    /** Preferences: the analogue-display look (scanlines, phosphor grille, vignette, grain). Live. */
    var crtLook: Boolean
        get() = crtLookFlag.value
        set(v) { crtLookFlag.value = v }
    /**
     * Screen privacy: only an explicit choice is stored (under its own key, written only by the
     * switch). With nothing stored, the CURRENT default applies ([ScreenSecurityDefault]), so a
     * changed default reaches every install that never touched the switch.
     */
    private fun choice(key: String) = object {
        val state = mutableStateOf(if (prefs.contains(key)) prefs.getBoolean(key, false) else null)
        var value: Boolean?
            get() = state.value
            set(v) { state.value = v; if (v == null) prefs.edit().remove(key).apply() else prefs.edit().putBoolean(key, v).apply() }
    }

    init {
        // Builds before 0.54 wrote the screenshot default into "screenSecurity" as if it were a
        // choice. Once: an "on" is kept as a choice (never weaken it); an "off" is forgotten, so
        // the current default applies.
        if (prefs.contains(LEGACY_SCREEN_SECURITY)) {
            val kept = ScreenSecurityDefault.migratedChoice(prefs.getBoolean(LEGACY_SCREEN_SECURITY, false))
            val edit = prefs.edit().remove(LEGACY_SCREEN_SECURITY)
            if (kept != null && !prefs.contains(SCREEN_SECURITY_CHOICE)) edit.putBoolean(SCREEN_SECURITY_CHOICE, kept)
            edit.apply()
        }
    }

    private val screenSecurityChoice = choice(SCREEN_SECURITY_CHOICE)
    private val recentsPrivacyChoice = choice("recentsPrivacy")   // only ever written by the switch
    private val publicFallbackFlag = flag("p2pPublicFallback", true)
    private val keepConnectedFlag = flag("keepConnected", true)
    private val batteryAskedFlag = flag("batteryAsked", false)
    private val autoUpdateCheckFlag = flag("autoUpdateCheck", true)
    private val soundSentFlag = flag("soundSent", true)
    private val soundReceivedFlag = flag("soundReceived", true)

    /** A soft sound once a message the user wrote has been accepted by the server. */
    var soundSent: Boolean
        get() = soundSentFlag.value
        set(v) { soundSentFlag.value = v }

    /** A short sound (the app's, or the notification's) for a message in a chat not on screen. */
    var soundReceived: Boolean
        get() = soundReceivedFlag.value
        set(v) { soundReceivedFlag.value = v }

    private val typingIndicatorsFlag = flag(TypingState.SETTING_KEY, true)

    /** "Send typing indicators" (on by default): off = neither sent nor shown ([TypingState]). */
    var typingIndicators: Boolean
        get() = typingIndicatorsFlag.value
        set(v) { typingIndicatorsFlag.value = v }

    private val linkPreviewsFlag = flag(LinkPreviewFetcher.SETTING_KEY, prefs.getBoolean("linkPreviews", true))   // (an earlier "off" stays off)

    /**
     * "Link previews" (on by default): on = the composer offers "Add preview" for a link, and
     * only a tap on it fetches; off = no offer, this device fetches nothing and sends no preview.
     */
    var linkPreviews: Boolean
        get() = linkPreviewsFlag.value
        set(v) { linkPreviewsFlag.value = v }

    private val fcmPushFlag = flag("fcmPush", true)

    /**
     * "Push through Google (FCM)" (on by default where it is available, [FcmPush.available]):
     * Google's push service wakes the phone and the persistent connection stops. Off: no FCM
     * token, every credential revoked, and the connection carries everything as before.
     */
    var fcmPush: Boolean
        get() = fcmPushFlag.value
        set(v) { fcmPushFlag.value = v }

    private val linkPreviewExplainedFlag = flag("linkPreviewExplained", false)

    /** The one-time "Adding a preview loads the page from this device…" was answered with Add preview. */
    var linkPreviewExplained: Boolean
        get() = linkPreviewExplainedFlag.value
        set(v) { linkPreviewExplainedFlag.value = v }

    private val storyMusicTapToPlayFlag = flag("storyMusicTapToPlay", false)

    /**
     * "Play story music only when I tap": nothing is fetched for a story's song until the viewer
     * taps it ([StoryMusicPolicy]). Off by default — the song starts when the story opens.
     */
    var storyMusicTapToPlay: Boolean
        get() = storyMusicTapToPlayFlag.value
        set(v) { storyMusicTapToPlayFlag.value = v }

    /** Notifications say "New message" instead of showing who wrote what. */
    var hideMessageContent: Boolean
        get() = hideContentFlag.value
        set(v) { hideContentFlag.value = v }

    /**
     * FLAG_SECURE: no screenshots, screen recording or casting of the app. The user's choice if
     * they made one, else the current default ([ScreenSecurityDefault.SCREENSHOTS_BLOCKED], off).
     * The recovery key, pairing and device-link codes and safety numbers block screenshots
     * whatever this says ([SecretDialog]).
     */
    var screenSecurity: Boolean
        get() = ScreenSecurityDefault.value(screenSecurityChoice.value)
        set(v) { screenSecurityChoice.value = v }

    private val appLockFlag = flag("appLock", false)

    /** Ask for the fingerprint / face / device passcode to open Skwod. */
    var appLock: Boolean
        get() = appLockFlag.value
        set(v) { appLockFlag.value = v }

    private val appLockMinutesState = mutableStateOf(AppLockPolicy.normalized(prefs.getInt("appLockMinutes", AppLockPolicy.DEFAULT_MINUTES)))

    /** "Lock after": minutes in the background before the lock closes again (0 = immediately). */
    var appLockMinutes: Int
        get() = appLockMinutesState.value
        set(v) { val m = AppLockPolicy.normalized(v); appLockMinutesState.value = m; prefs.edit().putInt("appLockMinutes", m).apply() }

    /**
     * Hide the app's content in the recent-apps overview. The user's choice if they made one,
     * else the current default ([ScreenSecurityDefault.RECENTS_HIDDEN], off).
     */
    var recentsPrivacy: Boolean
        get() = ScreenSecurityDefault.recents(recentsPrivacyChoice.value)
        set(v) { recentsPrivacyChoice.value = v }

    /**
     * Whether a relay may carry the connection when no direct route to the host exists (default
     * on: it is what makes joining work behind almost any router). Off = direct connections only.
     */
    var publicFallback: Boolean
        get() = publicFallbackFlag.value
        set(v) { publicFallbackFlag.value = v }

    /** Keep the connection open in the background (foreground service) so messages notify. */
    var keepConnected: Boolean
        get() = keepConnectedFlag.value
        set(v) { keepConnectedFlag.value = v }

    /** The battery-optimization explanation was shown once already. */
    var batteryAsked: Boolean
        get() = batteryAskedFlag.value
        set(v) { batteryAskedFlag.value = v }

    /**
     * Look for a new version once a day (one anonymous request to GitHub, which sees this
     * device's IP address). On by default; off = only when the user taps "Check for updates".
     */
    var autoUpdateCheck: Boolean
        get() = autoUpdateCheckFlag.value
        set(v) { autoUpdateCheckFlag.value = v }

    /** Bookkeeping for the daily check: when it last ran, and which build it found / announced. */
    var updateLastCheck: Long
        get() = prefs.getLong("updateLastCheck", 0L)
        set(v) { prefs.edit().putLong("updateLastCheck", v).apply() }
    var updateKnownBuild: Int
        get() = prefs.getInt("updateKnownBuild", 0)
        set(v) { prefs.edit().putInt("updateKnownBuild", v).apply() }
    /** The newest build whose banner was swiped away ([UpdateBannerRule]); a newer one shows again. */
    var updateDismissedBuild: Int
        get() = prefs.getInt("updateDismissedBuild", 0)
        set(v) { prefs.edit().putInt("updateDismissedBuild", v).apply() }
    var updateNotifiedBuild: Int
        get() = prefs.getInt("updateNotifiedBuild", 0)
        set(v) { prefs.edit().putInt("updateNotifiedBuild", v).apply() }

    /** Conversation text size from the pinch, relative to the system size (1 = unchanged). */
    var chatTextScale: Float
        get() = ChatComfort.sanitize(prefs.getFloat("chatTextScale", 1f))
        set(v) { prefs.edit().putFloat("chatTextScale", ChatComfort.sanitize(v)).apply() }

    companion object {
        /** Where builds before 0.54 kept the screenshot switch, default included. */
        private const val LEGACY_SCREEN_SECURITY = "screenSecurity"
        /** The screenshot switch, written only when the user sets it. */
        private const val SCREEN_SECURITY_CHOICE = "screenSecurityChoice"
        @Volatile private var instance: AppSettings? = null
        fun get(ctx: Context): AppSettings =
            instance ?: synchronized(this) { instance ?: AppSettings(ctx.applicationContext).also { instance = it } }
    }
}

/** The emoji styles offered in Settings → Appearance. Pure (unit-tested). */
enum class EmojiChoice(val label: String, val blobFont: Boolean, val squidFaces: Boolean) {
    SQUID("Squid (outline)", true, true),
    BLOB("Blob", true, false),
    PHONE("Phone's own", false, false);

    companion object {
        fun of(blob: Boolean, squid: Boolean): EmojiChoice = when {
            !blob -> PHONE
            squid -> SQUID
            else -> BLOB
        }
    }
}

/** Unit-tested in CrtDefaultTest. Only used when "crtLook" was never saved. */
object CrtDefault {
    fun of(saved: Boolean, existingInstall: Boolean): Boolean = !saved && existingInstall
}
