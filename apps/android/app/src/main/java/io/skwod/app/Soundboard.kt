package io.skwod.app

import org.json.JSONObject

/**
 * The in-conversation soundboard (Android maintainer's feature, apps/android/AGENTS.md).
 *
 * Someone presses sounds; everyone else in the conversation sees a faint, shaking, MUTED speaker
 * and hears nothing until they tap it. Listening never sticks: it switches off again when the app
 * leaves the screen, the phone locks, the conversation closes, or the speaker is tapped again. The
 * person pressing sees who is listening.
 *
 * On the wire a press is a hidden channel message on the game lane (`\u0002skwod/game|` + JSON,
 * see [GAME_TAG]): end-to-end encrypted like chat, never shown in chat, never a notification on
 * any platform (the core files the game lane as hidden + quiet), and no server change. The JSON
 * deliberately has no "kind" key, so the chess and whiteboard readers (here and on Apple) ignore it.
 * Only the sound's id travels; the sounds themselves are in the app.
 */
object Soundboard {
    data class Sound(val id: String, val label: String, val emoji: String, val raw: Int)

    /** The test pack. Ids are what travel; an id this app doesn't know is ignored. */
    val pack: List<Sound> = listOf(
        Sound("horn", "Horn", "📯", R.raw.sb_horn),
        Sound("boing", "Boing", "🌀", R.raw.sb_boing),
        Sound("laser", "Laser", "⚡", R.raw.sb_laser),
        Sound("boom", "Boom", "💥", R.raw.sb_boom),
        Sound("ding", "Ding", "🔔", R.raw.sb_ding),
        Sound("quack", "Quack", "🦆", R.raw.sb_quack),
        Sound("snare", "Snare", "🥁", R.raw.sb_snare),
        Sound("womp", "Womp", "📉", R.raw.sb_womp),
    )

    fun sound(id: String): Sound? = pack.firstOrNull { it.id == id }

    /** After the last sound, the speaker stays this long, then fades over [FADE_MS]. Long enough to reach it. */
    const val SHOW_MS = 8_000L
    const val FADE_MS = 2_000L
    /** The speaker shakes this long after each sound. */
    const val SHAKE_MS = 900L
    /** "Still listening", resent this often while unmuted… */
    const val HEARTBEAT_MS = 30_000L
    /** …and a listener who goes quiet this long (app killed, no network) no longer counts. */
    const val LISTEN_TTL_MS = 75_000L
    /** A press older than this when it reaches us (a catch-up after being offline) isn't played. */
    const val STALE_MS = 20_000L
    /** Fastest a person can fire sounds (the rest of a spam burst still plays locally). */
    const val MIN_GAP_MS = 120L
}

/** What travels. */
sealed class SoundboardMsg {
    data class Play(val soundId: String) : SoundboardMsg()
    data class Listen(val on: Boolean) : SoundboardMsg()

    fun toJson(): String = when (this) {
        is Play -> JSONObject().put("sb", "play").put("s", soundId)
        is Listen -> JSONObject().put("sb", "listen").put("on", on)
    }.toString()

    companion object {
        fun fromJson(s: String): SoundboardMsg? = try {
            val o = JSONObject(s)
            when (o.optString("sb")) {
                "play" -> o.optString("s").takeIf { it.isNotEmpty() && it.length <= 32 }?.let { Play(it) }
                "listen" -> if (o.has("on")) Listen(o.getBoolean("on")) else null
                else -> null
            }
        } catch (_: Exception) { null }
    }
}

/** One message off the wire: who, when (ms), what. */
data class SoundboardEvent(val userId: String, val at: Long, val msg: SoundboardMsg)

/**
 * Everything the screen shows, from the events seen so far. Immutable; pure (unit-tested).
 * [lastPlayAt]/[lastPlayBy]: the latest sound someone ELSE pressed. [listening]: user → last "on" time.
 */
data class SoundboardBook(
    val lastPlayAt: Long = 0,
    val lastPlayBy: String? = null,
    val listening: Map<String, Long> = emptyMap(),
) {
    /** Takes in one event (not mine). Returns the new book and the sound to play now, if any. */
    fun take(e: SoundboardEvent, me: String, now: Long, unmuted: Boolean): Pair<SoundboardBook, Soundboard.Sound?> {
        if (e.userId.isEmpty() || e.userId == me) return this to null
        return when (val m = e.msg) {
            is SoundboardMsg.Listen ->
                copy(listening = if (m.on) listening + (e.userId to e.at) else listening - e.userId) to null
            is SoundboardMsg.Play -> {
                val sound = Soundboard.sound(m.soundId) ?: return this to null
                if (now - e.at > Soundboard.STALE_MS) return this to null
                copy(lastPlayAt = maxOf(lastPlayAt, now), lastPlayBy = e.userId) to sound.takeIf { unmuted }
            }
        }
    }

    /** Who is listening to MY sounds right now. */
    fun listeners(now: Long): List<String> = listening.filterValues { now - it < Soundboard.LISTEN_TTL_MS }.keys.sorted()
}

/** The faint speaker on the listener's screen. Pure (unit-tested). */
object SpeakerRule {
    /** Shown while someone is pressing (and for [Soundboard.SHOW_MS] after), and always while listening, so it can be muted. */
    fun shown(now: Long, lastPlayAt: Long, unmuted: Boolean): Boolean =
        unmuted || (lastPlayAt > 0 && now - lastPlayAt < Soundboard.SHOW_MS + Soundboard.FADE_MS)

    /** How see-through: faint when muted, a bit stronger when listening, fading out at the end. */
    fun alpha(now: Long, lastPlayAt: Long, unmuted: Boolean): Float {
        val base = if (unmuted) 0.8f else 0.5f
        if (unmuted || lastPlayAt <= 0) return if (unmuted) base else 0f
        val since = now - lastPlayAt
        return when {
            since < Soundboard.SHOW_MS -> base
            since < Soundboard.SHOW_MS + Soundboard.FADE_MS -> base * (1f - (since - Soundboard.SHOW_MS).toFloat() / Soundboard.FADE_MS)
            else -> 0f
        }
    }

    fun shaking(now: Long, lastPlayAt: Long): Boolean = lastPlayAt > 0 && now - lastPlayAt < Soundboard.SHAKE_MS

    /** Listening switches off whenever the conversation isn't on screen and in front (app away, screen locked, left). */
    fun keepListening(unmuted: Boolean, onScreen: Boolean): Boolean = unmuted && onScreen

    /** "Listening: Sam, Kim" for the person pressing; null when nobody is. */
    fun listenersLine(names: List<String>): String? = when (names.size) {
        0 -> null
        1, 2, 3 -> "Listening: " + names.joinToString(", ")
        else -> "Listening: ${names.take(2).joinToString(", ")} and ${names.size - 2} more"
    }
}
