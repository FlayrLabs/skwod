package io.skwod.app

import android.content.Context
import android.content.Intent
import androidx.emoji2.text.DefaultEmojiCompatConfig
import androidx.emoji2.text.EmojiCompat
import androidx.emoji2.text.MetadataRepo

/**
 * Which emoji the app draws: Google's old "blob" emoji (the bundled Blobmoji font, SIL OFL —
 * assets/licenses) or the phone's own. Compose text is drawn through EmojiCompat, so setting it
 * up once here changes every emoji in the app: messages, reactions, the picker, names.
 *
 * EmojiCompat is set up once per process, so a change in Preferences applies after a restart
 * ([restartApp]). Only this phone is affected: an emoji is a character, and everyone else's
 * device draws its own style.
 */
object EmojiStyle {
    const val BLOB_FONT = "BlobmojiCompat.ttf"

    /** The style this process was started with (what is on screen), or null before [init]. */
    @Volatile var applied: Boolean? = null
        private set

    fun init(ctx: Context) {
        if (applied != null) return
        val app = ctx.applicationContext
        val blob = AppSettings.get(app).blobEmoji
        applied = blob
        try {
            if (blob) EmojiCompat.init(blobConfig(app))
            // Off: what the library's automatic initializer did (the phone's downloadable emoji font).
            else DefaultEmojiCompatConfig.create(app)?.let { EmojiCompat.init(it) }
        } catch (_: Throwable) { /* no EmojiCompat: the phone draws its own emoji, as before */ }
    }

    private fun blobConfig(app: Context): EmojiCompat.Config =
        object : EmojiCompat.Config(EmojiCompat.MetadataRepoLoader { cb ->
            // Off the main thread: the font is ~13 MB. Text redraws by itself once it has loaded.
            Thread({
                try { cb.onLoaded(MetadataRepo.create(app.assets, BLOB_FONT)) }
                catch (t: Throwable) { cb.onFailed(t) }
            }, "blob-emoji").start()
        }) {}
            // Every emoji, including the ones the phone could draw itself, is drawn as a blob.
            .setReplaceAll(true)

    /** Relaunch Skwod so a new emoji style takes effect. */
    fun restartApp(ctx: Context) {
        val launch = ctx.packageManager.getLaunchIntentForPackage(ctx.packageName) ?: return
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        ctx.startActivity(launch)
        Runtime.getRuntime().exit(0)
    }
}

/** Pure rule (unit-tested): a restart is needed when the chosen style isn't the one on screen. */
object EmojiRestartRule {
    fun needed(applied: Boolean?, wanted: Boolean): Boolean = applied != null && applied != wanted
}
