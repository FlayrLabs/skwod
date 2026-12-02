package io.skwod.app

import android.media.MediaPlayer
import android.net.Uri
import android.widget.VideoView
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Fullscreen
import androidx.compose.material.icons.filled.FullscreenExit
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.VolumeOff
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import java.io.File

/** Pure rules for the in-chat video player (unit-tested in VideoPlayerTest). */
object VideoRules {
    /** What fits in the control bar: everything, or (narrow in-chat video) mute + seek + full screen, or just the two buttons. */
    enum class Bar { FULL, COMPACT, BUTTONS }
    fun barLayout(widthDp: Float): Bar = when {
        widthDp >= 280f -> Bar.FULL
        widthDp >= 150f -> Bar.COMPACT
        else -> Bar.BUTTONS
    }

    /** How long the controls stay up after the last touch while the video plays. */
    const val CONTROLS_HIDE_MS = 3_000L

    /** "1:05", or "1:02:05" past an hour. A negative or unknown time reads as 0:00. */
    fun clock(ms: Int): String {
        val total = (ms.coerceAtLeast(0) / 1000)
        val h = total / 3600; val m = (total % 3600) / 60; val s = total % 60
        return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%d:%02d".format(m, s)
    }

    /** The seek bar's position (0..1); 0 while the length is unknown. */
    fun fraction(positionMs: Int, durationMs: Int): Float =
        if (durationMs <= 0) 0f else (positionMs.toFloat() / durationMs).coerceIn(0f, 1f)

    /** Where a drag of the seek bar to [fraction] lands, in ms. */
    fun seekTarget(fraction: Float, durationMs: Int): Int =
        if (durationMs <= 0) 0 else (fraction.coerceIn(0f, 1f) * durationMs).toInt()
}

/** What carries over between the inline player and full screen: where it is, and whether it's muted. */
class VideoSession {
    var positionMs by mutableIntStateOf(0)
    var muted by mutableStateOf(false)
    var playing by mutableStateOf(true)
}

/**
 * A decrypted video with controls: tap to show or hide them; play/pause; a seek bar with the time;
 * mute; full screen. [onToggleFullscreen] switches between the inline player and the full-screen one.
 */
@Composable
fun VideoWithControls(file: File, session: VideoSession, fullscreen: Boolean, onToggleFullscreen: () -> Unit,
                      onClose: (() -> Unit)? = null, modifier: Modifier = Modifier) {
    var view by remember { mutableStateOf<VideoView?>(null) }
    var player by remember { mutableStateOf<MediaPlayer?>(null) }
    var duration by remember { mutableIntStateOf(0) }
    var position by remember { mutableIntStateOf(session.positionMs) }
    var controls by remember { mutableStateOf(true) }
    var dragging by remember { mutableStateOf<Float?>(null) }
    var lastTouch by remember { mutableStateOf(System.currentTimeMillis()) }
    var ended by remember { mutableStateOf(false) }
    val touched = { lastTouch = System.currentTimeMillis(); controls = true }

    fun applyMute(p: MediaPlayer?, muted: Boolean) {
        try { if (muted) p?.setVolume(0f, 0f) else p?.setVolume(1f, 1f) } catch (_: Exception) {}
    }

    Box(modifier.background(Color.Black).clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {
        if (controls) controls = false else touched()
    }, contentAlignment = Alignment.Center) {
        AndroidView(
            factory = { c ->
                VideoView(c).apply {
                    setVideoURI(Uri.fromFile(file))
                    setOnPreparedListener { mp ->
                        player = mp; duration = mp.duration
                        applyMute(mp, session.muted)
                        if (session.positionMs > 0) seekTo(session.positionMs)
                        if (session.playing) start()
                    }
                    setOnCompletionListener { session.playing = false; ended = true; controls = true }
                    view = this
                }
            },
            // Not filling the box: the VideoView then keeps the video's own shape, centred.
            modifier = Modifier.align(Alignment.Center),
        )

        // Keep the clock moving, remember where we are, and hide idle controls while playing.
        LaunchedEffect(view) {
            while (true) {
                view?.let { v ->
                    try {
                        if (dragging == null) position = v.currentPosition
                        session.positionMs = position
                    } catch (_: Exception) {}
                }
                if (session.playing && controls && dragging == null &&
                    System.currentTimeMillis() - lastTouch > VideoRules.CONTROLS_HIDE_MS) controls = false
                delay(250)
            }
        }
        DisposableEffect(Unit) { onDispose { try { view?.stopPlayback() } catch (_: Exception) {} } }

        if (controls) {
            // Play / pause in the middle.
            IconButton(onClick = {
                touched()
                val v = view ?: return@IconButton
                if (session.playing) { v.pause(); session.playing = false }
                else { if (ended) { v.seekTo(0); ended = false }; v.start(); session.playing = true }
            }, modifier = Modifier.size(64.dp).background(Color.Black.copy(alpha = 0.45f), CircleShape)) {
                Icon(if (session.playing) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                    if (session.playing) "Pause" else "Play", tint = Color.White, modifier = Modifier.size(40.dp))
            }
            if (onClose != null) {
                IconButton(onClick = onClose, modifier = Modifier.align(Alignment.TopEnd).padding(8.dp)
                    .background(Color.Black.copy(alpha = 0.45f), CircleShape)) {
                    Icon(Icons.Filled.Close, "Close", tint = Color.White)
                }
            }
            ControlBar(
                positionMs = dragging?.let { VideoRules.seekTarget(it, duration) } ?: position,
                durationMs = duration,
                muted = session.muted, fullscreen = fullscreen,
                onSeekDrag = { touched(); dragging = it },
                onSeekDone = {
                    val target = VideoRules.seekTarget(dragging ?: 0f, duration)
                    view?.seekTo(target); position = target; session.positionMs = target; ended = false; dragging = null
                },
                onMute = { touched(); session.muted = !session.muted; applyMute(player, session.muted) },
                onFullscreen = {
                    try { view?.let { session.positionMs = it.currentPosition } } catch (_: Exception) {}
                    onToggleFullscreen()
                },
            )
        }
    }
}

@Composable
private fun BoxScope.ControlBar(positionMs: Int, durationMs: Int, muted: Boolean, fullscreen: Boolean,
                                onSeekDrag: (Float) -> Unit, onSeekDone: () -> Unit, onMute: () -> Unit, onFullscreen: () -> Unit) {
    // A portrait video in the chat is narrow: the bar drops the times (then the seek bar) so mute
    // and FULL SCREEN always fit — full screen is never pushed off the edge.
    androidx.compose.foundation.layout.BoxWithConstraints(Modifier.align(Alignment.BottomCenter).fillMaxWidth()) {
        val layout = VideoRules.barLayout(maxWidth.value)
        val button = if (layout == VideoRules.Bar.FULL) 48.dp else 36.dp
        Row(Modifier.fillMaxWidth()
            .background(Brush.verticalGradient(listOf(Color.Transparent, Color.Black.copy(alpha = 0.7f))))
            .padding(horizontal = 2.dp), verticalAlignment = Alignment.CenterVertically) {
            if (layout == VideoRules.Bar.FULL)
                Text(VideoRules.clock(positionMs), color = Color.White, fontSize = 11.sp, modifier = Modifier.padding(horizontal = 6.dp))
            else IconButton(onClick = onMute, modifier = Modifier.size(button)) {
                Icon(if (muted) Icons.Filled.VolumeOff else Icons.Filled.VolumeUp, if (muted) "Unmute" else "Mute", tint = Color.White, modifier = Modifier.size(20.dp))
            }
            if (layout != VideoRules.Bar.BUTTONS) {
                Slider(value = VideoRules.fraction(positionMs, durationMs), onValueChange = onSeekDrag, onValueChangeFinished = onSeekDone,
                    enabled = durationMs > 0, modifier = Modifier.weight(1f),
                    colors = SliderDefaults.colors(thumbColor = Color.White, activeTrackColor = SkAccent, inactiveTrackColor = Color.White.copy(alpha = 0.3f)))
            } else Spacer(Modifier.weight(1f))
            if (layout == VideoRules.Bar.FULL) {
                Text(VideoRules.clock(durationMs), color = Color.White.copy(alpha = 0.8f), fontSize = 11.sp, modifier = Modifier.padding(horizontal = 6.dp))
                IconButton(onClick = onMute) {
                    Icon(if (muted) Icons.Filled.VolumeOff else Icons.Filled.VolumeUp, if (muted) "Unmute" else "Mute", tint = Color.White)
                }
            }
            IconButton(onClick = onFullscreen, modifier = Modifier.size(button)) {
                Icon(if (fullscreen) Icons.Filled.FullscreenExit else Icons.Filled.Fullscreen,
                    if (fullscreen) "Exit full screen" else "Full screen", tint = Color.White)
            }
        }
    }
}

/** The same video over the whole screen, on black; back, the close button or the exit icon return to the chat. */
@Composable
fun FullscreenVideo(file: File, session: VideoSession, onExit: () -> Unit) {
    // True full screen: the dialog's window covers the whole display (cutout included) and the
    // status and navigation bars are hidden; a swipe from an edge shows them briefly over the video.
    Dialog(onDismissRequest = onExit, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        val view = androidx.compose.ui.platform.LocalView.current
        DisposableEffect(view) {
            val window = (view.parent as? androidx.compose.ui.window.DialogWindowProvider)?.window
            if (window != null) {
                window.setLayout(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.MATCH_PARENT)
                window.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.BLACK))
                window.attributes = window.attributes.apply {
                    if (android.os.Build.VERSION.SDK_INT >= 28)
                        layoutInDisplayCutoutMode = android.view.WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
                }
                androidx.core.view.WindowCompat.setDecorFitsSystemWindows(window, false)
                androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
                    systemBarsBehavior = androidx.core.view.WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                    hide(androidx.core.view.WindowInsetsCompat.Type.systemBars())
                }
            }
            onDispose {}
        }
        // The controls stay clear of the edge-swipe zones (back gesture, home bar).
        Box(Modifier.fillMaxSize().background(Color.Black).padding(horizontal = 12.dp, vertical = 20.dp)) {
            VideoWithControls(file, session, fullscreen = true, onToggleFullscreen = onExit, onClose = onExit,
                modifier = Modifier.fillMaxSize())
        }
    }
}
