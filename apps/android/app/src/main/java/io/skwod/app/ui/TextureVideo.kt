package io.skwod.app

import android.content.Context
import android.graphics.SurfaceTexture
import android.media.MediaPlayer
import android.net.Uri
import android.view.Surface
import android.view.TextureView

/**
 * A video that can be turned (full screen turns a sideways video without rotating the phone's
 * screen). Android's VideoView can't: its picture is a separate window. Keeps the video's shape
 * inside the space it is given, like VideoView.
 */
class TextureVideo(ctx: Context) : TextureView(ctx), TextureView.SurfaceTextureListener {
    private var uri: Uri? = null
    private var mp: MediaPlayer? = null
    private var surface: Surface? = null
    private var ready = false
    private var vw = 0
    private var vh = 0
    /** Asked for before the player was ready, or where it was when the surface went away. */
    private var pendingSeek = 0
    var onPrepared: ((MediaPlayer) -> Unit)? = null
    var onCompleted: (() -> Unit)? = null

    init { surfaceTextureListener = this }

    fun setVideo(u: Uri) { uri = u; open() }

    private fun open() {
        val u = uri ?: return
        val s = surface ?: return
        stopPlayback()
        val p = MediaPlayer()
        mp = p
        try {
            p.setDataSource(context, u)
            p.setSurface(s)
            p.setScreenOnWhilePlaying(false)
            keepScreenOn = true
            p.setOnVideoSizeChangedListener { _, w, h -> if (w > 0 && h > 0) { vw = w; vh = h; requestLayout() } }
            p.setOnPreparedListener {
                ready = true
                if (pendingSeek > 0) { seek(it, pendingSeek); pendingSeek = 0 }
                onPrepared?.invoke(it)
            }
            p.setOnCompletionListener { onCompleted?.invoke() }
            p.setOnErrorListener { _, _, _ -> ready = false; true }
            p.prepareAsync()
        } catch (_: Exception) { stopPlayback() }
    }

    private fun seek(p: MediaPlayer, ms: Int) = try { p.seekTo(ms.toLong(), MediaPlayer.SEEK_CLOSEST) } catch (_: Exception) {}

    fun start() { if (ready) try { mp?.start() } catch (_: Exception) {} }
    fun pause() { if (ready) try { mp?.pause() } catch (_: Exception) {} }
    fun seekTo(ms: Int) { val p = mp; if (ready && p != null) seek(p, ms) else pendingSeek = ms }
    /** Null until it has loaded (so an unloaded player never reads as "back at the start"). */
    val currentPosition: Int? get() = if (ready) try { mp?.currentPosition } catch (_: Exception) { null } else null

    fun stopPlayback() {
        ready = false
        mp?.let { try { it.release() } catch (_: Exception) {} }
        mp = null
        keepScreenOn = false
    }

    override fun onMeasure(wSpec: Int, hSpec: Int) {
        val w = MeasureSpec.getSize(wSpec); val h = MeasureSpec.getSize(hSpec)
        val (fw, fh) = VideoRules.fit(vw, vh, w, h)
        setMeasuredDimension(fw, fh)
    }

    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) { surface = Surface(st); open() }
    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
    override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
        pendingSeek = currentPosition ?: pendingSeek
        stopPlayback(); surface?.release(); surface = null
        return true
    }
    override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
}
