package io.skwod.app

import android.Manifest
import android.content.ContentUris
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.util.Size

/** One photo or video saved on the phone. */
data class RecentItem(val id: Long, val uri: Uri, val video: Boolean, val durationMs: Long)

/** Pure rules for the attach panel (unit-tested in RecentMediaTest). */
object AttachRules {
    /** How many can go at once. */
    const val MAX_PICKS = 10
    /** How far back the panel goes; older ones are in the gallery. */
    const val RECENTS = 300

    /** Tapping [id]: picked ones are un-picked; a new one goes last, unless [MAX_PICKS] are picked already. */
    fun <T> toggle(picks: List<T>, id: T): List<T> = when {
        id in picks -> picks - id
        picks.size >= MAX_PICKS -> picks
        else -> picks + id
    }

    enum class Access { NONE, SOME, ALL }
    /** What the phone lets the app see. Android 14+ can allow only chosen items. */
    fun access(sdk: Int, granted: (String) -> Boolean): Access = when {
        sdk < 33 -> if (granted(Manifest.permission.READ_EXTERNAL_STORAGE)) Access.ALL else Access.NONE
        granted(Manifest.permission.READ_MEDIA_IMAGES) && granted(Manifest.permission.READ_MEDIA_VIDEO) -> Access.ALL
        granted(Manifest.permission.READ_MEDIA_IMAGES) || granted(Manifest.permission.READ_MEDIA_VIDEO) -> Access.SOME
        sdk >= 34 && granted(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) -> Access.SOME
        else -> Access.NONE
    }

    fun permissions(sdk: Int): Array<String> = when {
        sdk < 33 -> arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        sdk < 34 -> arrayOf(Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_VIDEO)
        else -> arrayOf(Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_VIDEO,
            Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED)
    }
}

/**
 * The phone's newest photos and videos, for the attach panel. Read only while the panel is open,
 * only on this phone; nothing leaves it until the user sends a picked item.
 */
object RecentMedia {
    fun access(ctx: Context) = AttachRules.access(Build.VERSION.SDK_INT) {
        ctx.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
    }

    /** Newest first. Blocking: call off the main thread. */
    fun load(ctx: Context): List<RecentItem> {
        val f = MediaStore.Files.FileColumns.MEDIA_TYPE
        val image = MediaStore.Files.FileColumns.MEDIA_TYPE_IMAGE
        val video = MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO
        val out = ArrayList<RecentItem>()
        try {
            ctx.contentResolver.query(MediaStore.Files.getContentUri("external"),
                arrayOf(MediaStore.MediaColumns._ID, f, MediaStore.Video.VideoColumns.DURATION),
                "$f IN ($image, $video)", null, "${MediaStore.MediaColumns.DATE_ADDED} DESC, ${MediaStore.MediaColumns._ID} DESC")?.use { c ->
                while (out.size < AttachRules.RECENTS && c.moveToNext()) {
                    val id = c.getLong(0)
                    val isVideo = c.getInt(1) == video
                    val base = if (isVideo) MediaStore.Video.Media.EXTERNAL_CONTENT_URI else MediaStore.Images.Media.EXTERNAL_CONTENT_URI
                    out += RecentItem(id, ContentUris.withAppendedId(base, id), isVideo, if (isVideo) c.getLong(2) else 0)
                }
            }
        } catch (_: Exception) {}
        return out
    }

    /** A small picture of [item]. Blocking; null when it can't be made. */
    @Suppress("DEPRECATION")
    fun thumb(ctx: Context, item: RecentItem): Bitmap? = try {
        if (Build.VERSION.SDK_INT >= 29) ctx.contentResolver.loadThumbnail(item.uri, Size(320, 320), null)
        else if (item.video) MediaStore.Video.Thumbnails.getThumbnail(ctx.contentResolver, item.id, MediaStore.Video.Thumbnails.MINI_KIND, null)
        else MediaStore.Images.Thumbnails.getThumbnail(ctx.contentResolver, item.id, MediaStore.Images.Thumbnails.MINI_KIND, null)
    } catch (_: Exception) { null }
}
