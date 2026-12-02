package io.skwod.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/*
 * Conversation comfort on Android: the list follows the keyboard, the text can be pinched bigger
 * or smaller, and a profile picture can be tapped to see it large. Shared by channels and DMs.
 */

/** Pure rules (unit-tested in ChatComfortTest). */
object ChatComfort {
    /** Smallest and largest text size the pinch allows, relative to the system text size. */
    const val MIN_TEXT_SCALE = 0.8f
    const val MAX_TEXT_SCALE = 2.0f

    /** Space kept between the newest message and the message box. */
    val BOTTOM_GAP = 14.dp

    /** The text scale after one pinch step of [zoom] (1 = no change), kept within the limits. */
    fun scaled(current: Float, zoom: Float): Float =
        (current * zoom).coerceIn(MIN_TEXT_SCALE, MAX_TEXT_SCALE)

    /** A stored value that is missing, broken or out of range reads as the default (1 = system size). */
    fun sanitize(stored: Float): Float =
        if (stored.isNaN() || stored < MIN_TEXT_SCALE || stored > MAX_TEXT_SCALE) 1f else stored

    /**
     * How far to scroll forward when the list's visible height changes from [old] to [new] px, so
     * whatever sat at the bottom edge stays there (the keyboard opening shrinks the list from
     * below). Growing needs nothing: the list fills the new room on its own.
     */
    fun followDelta(old: Int, new: Int): Int = if (old > 0 && new in 1 until old) old - new else 0

    /**
     * Does the reader still have the newest message in view? True at the very end, and also when
     * the newest row is at least half on screen, so a small nudge of the thumb doesn't count as
     * "scrolled up to read history" (which would stop new messages from being followed).
     * [lastIndex]/[lastOffset]/[lastSize]: the last VISIBLE row; [total]: rows in the list.
     */
    fun showsNewest(canScrollForward: Boolean, lastIndex: Int?, total: Int, lastOffset: Int, lastSize: Int, viewportEnd: Int): Boolean =
        !canScrollForward || lastIndex == null ||
            (lastIndex == total - 1 && lastOffset + lastSize / 2 <= viewportEnd)
}

/** [ChatComfort.showsNewest] for a live list. */
fun LazyListState.showsNewest(): Boolean {
    val info = layoutInfo
    val last = info.visibleItemsInfo.lastOrNull()
    return ChatComfort.showsNewest(canScrollForward, last?.index, info.totalItemsCount, last?.offset ?: 0, last?.size ?: 0, info.viewportEndOffset)
}

/**
 * Keeps the bottom of the conversation in view while the list gets shorter — the keyboard opening,
 * a reply banner appearing — instead of letting the newest messages slide under the message box.
 * Uses a raw scroll, which is not a user scroll: it never closes the keyboard or counts as the
 * reader leaving the bottom.
 */
@Composable
fun KeepBottomInView(listState: LazyListState) {
    LaunchedEffect(listState) {
        var last = 0
        snapshotFlow { listState.layoutInfo.viewportSize.height }.collect { h ->
            val d = ChatComfort.followDelta(last, h)
            if (d > 0) listState.dispatchRawDelta(d.toFloat())
            last = h
        }
    }
}

/** The pinch-to-zoom text size of conversations, shared by every chat and kept across launches. */
class ChatTextScale(private val settings: AppSettings) {
    var live by mutableStateOf(settings.chatTextScale)
        private set

    fun pinch(zoom: Float) { live = ChatComfort.scaled(live, zoom) }

    /** Stored once the fingers lift, not on every frame of the pinch. */
    fun commit() { settings.chatTextScale = live }
}

@Composable
fun rememberChatTextScale(): ChatTextScale {
    val ctx = LocalContext.current
    return remember { ChatTextScale(AppSettings.get(ctx)) }
}

/**
 * Two fingers on the conversation make its text bigger or smaller. One finger is left alone
 * (scrolling, taps and the long-press menu work as before); while two are down the list does not
 * scroll, so the pinch doesn't also jump the conversation.
 */
fun Modifier.pinchToScaleText(scale: ChatTextScale): Modifier = this.pointerInput(scale) {
    awaitEachGesture {
        awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
        var pinched = false
        do {
            val ev = awaitPointerEvent(PointerEventPass.Initial)
            if (ev.changes.count { it.pressed } >= 2) {
                val zoom = ev.calculateZoom()
                if (zoom != 1f) { scale.pinch(zoom); pinched = true }
                ev.changes.forEach { it.consume() }
            }
        } while (ev.changes.any { it.pressed })
        if (pinched) scale.commit()
    }
}

/** Draws [content] with its text (sp) scaled by the pinch; sizes in dp — pictures, spacing — stay. */
@Composable
fun ScaledChatText(scale: ChatTextScale, content: @Composable () -> Unit) {
    val d = LocalDensity.current
    CompositionLocalProvider(LocalDensity provides Density(d.density, d.fontScale * scale.live)) { content() }
}

/** A profile picture that opens large on a tap; a tap anywhere closes it. */
@Composable
fun TappableAvatar(key: String?, name: String, size: Int) {
    var open by remember { mutableStateOf(false) }
    Box(Modifier.clickable(
        interactionSource = remember { MutableInteractionSource() }, indication = null,
        onClickLabel = "View $name's picture") { open = true }) {
        AvatarImage(key, name, size = size)
    }
    if (open) AvatarLarge(key, name) { open = false }
}

@Composable
fun AvatarLarge(key: String?, name: String, onClose: () -> Unit) {
    val close by rememberUpdatedState(onClose)
    Dialog(onDismissRequest = close, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(Modifier.fillMaxSize().background(Color.Black.copy(alpha = 0.6f))
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { close() },
            contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                AvatarImage(key, name, size = 280)
                Spacer(Modifier.height(14.dp))
                Text(name, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 18.sp)
            }
        }
    }
}
