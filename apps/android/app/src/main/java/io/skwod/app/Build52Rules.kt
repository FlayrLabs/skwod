package io.skwod.app

/**
 * Build 52: how long to wait before trying the host (or the live socket) again after a failure.
 * While the app is in front the wait is capped at about 10 s, so a host that comes back is found
 * quickly; in the background the longer cap stands; coming back to the front starts again from
 * the short wait. The replacement of a connection behind a front follows the same caps in the
 * core (`p2pSetInFront`). Same rule as the Apple app's `ReconnectWait`.
 */
object ReconnectWait {
    const val FIRST_MS = 5_000L
    const val FRONT_CAP_MS = 10_000L
    const val BACKGROUND_CAP_MS = 60_000L

    fun next(currentMs: Long, inFront: Boolean): Long = (currentMs * 2).coerceAtMost(if (inFront) FRONT_CAP_MS else BACKGROUND_CAP_MS)

    /** The wait to use from now on, the app having just come to the front. */
    fun onFront(currentMs: Long): Long = currentMs.coerceAtMost(FIRST_MS)
}
