package io.skwod.app

import android.content.Context
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.installations.FirebaseInstallations
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * The only place Firebase is touched (an FCM build; src/nofcm has the same names doing nothing).
 * Firebase is started by hand from the build's four values — never by the SDK's start-up
 * provider, which the manifest removes — and only when push is actually wanted ([FcmPush]).
 */
object FcmBridge {
    @Volatile private var started = false

    fun init(ctx: Context): Boolean = synchronized(this) {
        if (started) return true
        if (!BuildConfig.SKWOD_FCM) return false
        try {
            val app = ctx.applicationContext
            if (FirebaseApp.getApps(app).isEmpty()) {
                FirebaseApp.initializeApp(app, FirebaseOptions.Builder()
                    .setProjectId(BuildConfig.FCM_PROJECT_ID)
                    .setApplicationId(BuildConfig.FCM_APP_ID)
                    .setApiKey(BuildConfig.FCM_API_KEY)
                    .setGcmSenderId(BuildConfig.FCM_SENDER_ID)
                    .build())
            }
            started = true
            true
        } catch (_: Throwable) { false }
    }

    fun playServices(ctx: Context): Boolean = try {
        GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(ctx.applicationContext) == ConnectionResult.SUCCESS
    } catch (_: Throwable) { false }

    /** The FCM token, created now if there is none (auto-init stays off otherwise). */
    suspend fun token(): String? {
        if (!started) return null
        return try {
            val m = FirebaseMessaging.getInstance()
            m.isAutoInitEnabled = true
            suspendCancellableCoroutine { k ->
                m.token.addOnCompleteListener { t -> if (k.isActive) k.resume(if (t.isSuccessful) t.result else null) }
            }
        } catch (_: Throwable) { null }
    }

    /** Nothing of this install stays at Google: the token, auto-init and the Installation go. */
    suspend fun forget() {
        if (!started) return
        try {
            val m = FirebaseMessaging.getInstance()
            suspendCancellableCoroutine { k -> m.deleteToken().addOnCompleteListener { if (k.isActive) k.resume(Unit) } }
            m.isAutoInitEnabled = false
            suspendCancellableCoroutine { k -> FirebaseInstallations.getInstance().delete().addOnCompleteListener { if (k.isActive) k.resume(Unit) } }
        } catch (_: Throwable) {}
    }
}

/**
 * Data-only wakes from the blind gateway: `skwod_challenge`, or `kind` + `skwod_cred`. Nothing
 * in them is content; [FcmPush] decides what a wake may make the phone do.
 */
class SkwodMessagingService : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) {
        FcmBridge.init(this)
        FcmPush.onMessage(applicationContext, message.data)
    }

    override fun onDeletedMessages() {
        FcmBridge.init(this)
        FcmPush.onMessage(applicationContext, mapOf(PushRules.DELETED to "1"))
    }

    override fun onNewToken(token: String) {
        FcmPush.onNewToken(applicationContext, token)
    }
}
