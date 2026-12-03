package io.skwod.app

/**
 * Build 55: the decisions behind playing a song's preview in a story or a post, kept apart from
 * the player so they can be tested.
 *
 * Why a song sometimes did not play after the first open:
 * - "In a call" was read from the phone's audio MODE. A finished call (or another calling app)
 *   can leave the mode at in-communication, and from then on every story was silent. It is now
 *   the app's own call state ([CallState.active]).
 * - A brief loss of audio focus (a notification sound, an assistant) paused the song for good:
 *   nothing resumed it. Focus coming back now resumes it, unless the story is being held.
 * - Every open asked the host again (the host allows 120 an hour, its cache hits included). The
 *   preview is now kept on this phone for a while ([MusicPreviewCache]), so opening the same
 *   story or post again plays at once and needs no answer from the host.
 *
 * The music files are not touched by the decrypted-attachment wipe or its 24-hour expiry
 * (`cacheDir/skwod-attachments`): they live in their own folder, which the sign-out purge now
 * clears too.
 */
object MusicPlaybackRules {
    /** Previews kept on the phone (about 1 MB each). */
    const val CACHE_FILES = 6
    /** How long a kept preview is used before it is fetched again. */
    const val CACHE_MAX_AGE_MS = 24L * 60 * 60 * 1000

    /** The file a preview URL is kept under: a hash, so the folder does not list song URLs. */
    fun cacheName(url: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(url.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }.take(32) + ".m4a"
    }

    /** Whether a kept file (last used at [usedAtMs]) may still be played. */
    fun fresh(usedAtMs: Long, nowMs: Long): Boolean = nowMs - usedAtMs in 0 until CACHE_MAX_AGE_MS

    /** Which kept files to delete, given (name, last used): the stale, then the least recently used past [keep]. */
    fun evict(files: List<Pair<String, Long>>, nowMs: Long, keep: Int = CACHE_FILES): List<String> {
        val (live, stale) = files.partition { fresh(it.second, nowMs) }
        return stale.map { it.first } + live.sortedByDescending { it.second }.drop(keep).map { it.first }
    }

    enum class FocusAction { PAUSE, RESUME, NONE }

    /** What a change of audio focus does to a song that is [playing] (or was paused by focus) and [held]. */
    fun onFocusChange(gained: Boolean, pausedByFocus: Boolean, held: Boolean): FocusAction = when {
        !gained -> FocusAction.PAUSE
        pausedByFocus && !held -> FocusAction.RESUME
        else -> FocusAction.NONE
    }

    /**
     * The part of the preview a POST plays, once (start, end in ms): the author's [clip] when the
     * post carries one (build 55 composers), else the whole preview from its start.
     */
    fun postWindow(clip: MusicClip?, previewMs: Int?): Pair<Int, Int> =
        clip?.window(previewMs) ?: (0 to (previewMs?.takeIf { it > 0 } ?: MusicClip.ASSUMED_PREVIEW_MS))

    /** A post's song stops once the end of its part is reached (stories loop instead). */
    fun postFinished(positionMs: Int, window: Pair<Int, Int>): Boolean = positionMs >= window.second
}
