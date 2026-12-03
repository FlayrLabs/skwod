package io.skwod.app

import androidx.compose.runtime.mutableIntStateOf

/**
 * The update banner can be swiped away: that build's banner stays away (also after a restart), and
 * the next build's shows again. Settings → App updates keeps offering a dismissed one.
 */
object UpdateBannerRule {
    /** Mirrors [AppSettings.updateDismissedBuild] so the banner goes at once. */
    val dismissed = mutableIntStateOf(0)
    fun shows(build: Int, dismissedBuild: Int): Boolean = build > dismissedBuild
}
