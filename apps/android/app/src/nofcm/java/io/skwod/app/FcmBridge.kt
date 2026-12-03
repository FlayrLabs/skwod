package io.skwod.app

import android.content.Context

/**
 * A build without FCM (no Firebase configuration; app/build.gradle.kts): there is no Firebase
 * code in it, nothing here talks to Google, and the persistent connection is the only transport.
 * The FCM build has the same names in src/fcm.
 */
object FcmBridge {
    /** Firebase could be started (never, here). */
    fun init(ctx: Context): Boolean = false
    /** Google Play services are on this phone and usable (not asked, here). */
    fun playServices(ctx: Context): Boolean = false
    suspend fun token(): String? = null
    /** Forget the FCM token and this install's Firebase Installation. */
    suspend fun forget() {}
}
