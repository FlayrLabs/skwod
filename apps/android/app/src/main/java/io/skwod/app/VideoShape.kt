package io.skwod.app

import android.graphics.Bitmap
import android.graphics.Matrix
import android.media.MediaMetadataRetriever

/**
 * A video's shape as it PLAYS. Phones record portrait video as landscape frames plus a rotation
 * tag; some devices hand back the frame without applying it, which made covers sideways-shaped
 * (a portrait video in a landscape box, with black bars). Unit-tested in VideoShapeTest.
 */
object VideoShape {
    /** The displayed width and height: stored size, swapped for a 90° / 270° rotation. */
    fun displayed(width: Int, height: Int, rotation: Int): Pair<Int, Int> =
        if (((rotation % 360) + 360) % 360 in setOf(90, 270)) height to width else width to height

    /** True when a frame of [frameW]×[frameH] still has to be turned to match the displayed shape. */
    fun needsTurn(frameW: Int, frameH: Int, shownW: Int, shownH: Int): Boolean =
        frameW > 0 && frameH > 0 && shownW > 0 && shownH > 0 && frameW != frameH && shownW != shownH &&
            (frameW > frameH) != (shownW > shownH)

    /** [frame] turned upright when the retriever didn't apply the video's rotation itself. */
    fun upright(r: MediaMetadataRetriever, frame: Bitmap?): Bitmap? {
        frame ?: return null
        return try {
            val w = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: return frame
            val h = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: return frame
            val rot = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
            val (sw, sh) = displayed(w, h, rot)
            if (!needsTurn(frame.width, frame.height, sw, sh)) frame
            else Bitmap.createBitmap(frame, 0, 0, frame.width, frame.height, Matrix().apply { postRotate(rot.toFloat()) }, true)
        } catch (_: Exception) { frame }
    }

    /** A video file's displayed width and height, or 0×0 when it can't be read. */
    fun of(file: java.io.File): Pair<Int, Int> {
        val r = MediaMetadataRetriever()
        return try {
            r.setDataSource(file.path)
            fun n(key: Int) = r.extractMetadata(key)?.toIntOrNull() ?: 0
            displayed(n(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH), n(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT),
                n(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION))
        } catch (_: Exception) { 0 to 0 } finally { try { r.release() } catch (_: Exception) {} }
    }
}
