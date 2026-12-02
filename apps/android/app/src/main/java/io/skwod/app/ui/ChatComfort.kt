package io.skwod.app

import androidx.compose.material.icons.Icons
import kotlinx.coroutines.launch
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.composed
import androidx.compose.ui.unit.IntSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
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

/**
 * Android's back button / back gesture, the standard way: a game or whiteboard closes first, then
 * an open chat goes back to the main screen, and only from the main screen does back leave the app.
 */
object BackRule {
    enum class Step { CLOSE_GAME, TO_MAIN, LEAVE_APP }
    fun next(onChatPage: Boolean, gameOpen: Boolean): Step = when {
        gameOpen -> Step.CLOSE_GAME
        onChatPage -> Step.TO_MAIN
        else -> Step.LEAVE_APP
    }
}

/** Pure rules (unit-tested in ChatComfortTest). */
object ChatComfort {
    /** Smallest and largest text size the pinch allows, relative to the system text size. */
    const val MIN_TEXT_SCALE = 0.7f
    const val MAX_TEXT_SCALE = 3.0f

    /** How strongly the text follows the fingers (1 = one-to-one, which felt like nothing happened). */
    const val PINCH_GAIN = 2.0f

    /** Space kept between the newest message and the message box. */
    val BOTTOM_GAP = 14.dp

    /**
     * Message rows: the picture and name sit on a header line and the text runs the full width
     * BELOW them, flush with the picture's left edge (no column kept free under the picture).
     */
    const val AVATAR = 34
    /** The picture grows and shrinks with the pinched text size, within these bounds (dp). */
    fun avatarSize(textScale: Float): Int = (AVATAR * textScale).toInt().coerceIn(22, 96)
    val AVATAR_GAP = 8.dp
    /** The text starts a little in from the picture's left edge: well left of the old column, not flush. */
    val BODY_INDENT = 12.dp
    /** Space between the screen edge and the picture. */
    val ROW_START = 8.dp

    /** The slim message box and the buttons beside it. */
    val COMPOSER_MIN_HEIGHT = 40.dp
    val SEND_BUTTON = 38.dp
    val COMPOSER_ICON = 40.dp

    /** The text scale after one pinch step of [zoom] (1 = no change), kept within the limits. */
    fun scaled(current: Float, zoom: Float): Float =
        (current * Math.pow(zoom.toDouble(), PINCH_GAIN.toDouble()).toFloat()).coerceIn(MIN_TEXT_SCALE, MAX_TEXT_SCALE)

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
 * Two fingers on the conversation make its text bigger or smaller ([io.skwod.app.ChatPinch], which
 * listens at the window so the list's scrolling can't take the touch). This marks where the
 * conversation is and connects the pinch to [scale] while it's on screen.
 */
fun Modifier.pinchToScaleText(scale: ChatTextScale): Modifier = composed {
    val owner = androidx.compose.runtime.remember { Any() }
    androidx.compose.runtime.DisposableEffect(scale) {
        io.skwod.app.ChatPinch.attach(owner, onScale = { scale.pinch(it) }, onEnd = { scale.commit() })
        onDispose { io.skwod.app.ChatPinch.detach(owner) }
    }
    onGloballyPositioned { c ->
        val r = c.boundsInWindow()
        io.skwod.app.ChatPinch.place(owner, floatArrayOf(r.left, r.top, r.right, r.bottom))
    }
}

/** The pinched text size of the conversation on screen (1 = normal): profile pictures follow it. */
val LocalChatTextScale = androidx.compose.runtime.compositionLocalOf { 1f }

/** Draws [content] with its text (sp) scaled by the pinch; sizes in dp — pictures, spacing — stay. */
@Composable
fun ScaledChatText(scale: ChatTextScale, content: @Composable () -> Unit) {
    val d = LocalDensity.current
    // Linear on purpose: Android 14+ scales big text sizes "non-linearly" (a 2x font scale makes
    // 15sp only ~1.5x bigger), which made the pinch feel like it did almost nothing.
    val f = d.fontScale * scale.live
    val linear = remember(d.density, f) { LinearTextDensity(d.density, f) }
    CompositionLocalProvider(LocalDensity provides linear, LocalChatTextScale provides scale.live) { content() }
}

/** A density whose sp → dp is exactly fontScale × sp, with no non-linear curve. */
private class LinearTextDensity(override val density: Float, override val fontScale: Float) : Density {
    override fun androidx.compose.ui.unit.TextUnit.toDp(): androidx.compose.ui.unit.Dp =
        androidx.compose.ui.unit.Dp(value * fontScale)
    override fun androidx.compose.ui.unit.Dp.toSp(): androidx.compose.ui.unit.TextUnit =
        androidx.compose.ui.unit.TextUnit(value / fontScale, androidx.compose.ui.unit.TextUnitType.Sp)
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

/**
 * The message box: slim (about 40 dp for one line, growing to [maxLines]), square-ish corners and a
 * hairline border that brightens while typing. Replaces Material's 56 dp outlined field.
 */
@Composable
fun SlimMessageField(value: String, onValueChange: (String) -> Unit, placeholder: String,
                     modifier: Modifier = Modifier, maxLines: Int = 5) {
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val shape = RoundedCornerShape(2.dp)
    BasicTextField(
        value = value, onValueChange = onValueChange, maxLines = maxLines,
        interactionSource = interaction,
        textStyle = TextStyle(color = Color.White, fontSize = 15.sp),
        cursorBrush = SolidColor(SkAccent),
        modifier = modifier.defaultMinSize(minHeight = ChatComfort.COMPOSER_MIN_HEIGHT)
            .background(Color.Black.copy(alpha = 0.35f), shape)
            .bevel(raised = false)
            .border(1.dp, if (focused) SkAccent.copy(alpha = 0.45f) else Color.Transparent, shape),
        decorationBox = { inner ->
            Box(Modifier.padding(horizontal = 12.dp, vertical = 9.dp), contentAlignment = Alignment.CenterStart) {
                if (value.isEmpty()) Text(placeholder, color = Color.White.copy(alpha = 0.4f), fontSize = 15.sp, maxLines = 1)
                inner()
            }
        },
    )
}

/** Pure rules for the photo viewer's zoom (unit-tested in ChatComfortTest). */
object ImageZoom {
    const val MAX = 6f
    const val DOUBLE_TAP = 2.5f
    fun scale(current: Float, zoom: Float): Float = (current * zoom).coerceIn(1f, MAX)
    /** Keep the zoomed picture covering the screen: no dragging it off into empty black. */
    fun clampPan(offset: Float, scale: Float, viewport: Int): Float {
        val max = (scale - 1f) * viewport / 2f
        return offset.coerceIn(-max, max)
    }
}

/** A photo that zooms (pinch, double-tap) and pans; a single tap calls [onTap]. */
@Composable
fun ZoomableImage(bitmap: ImageBitmap, description: String, onTap: () -> Unit) {
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    var box by remember { mutableStateOf(IntSize.Zero) }
    fun clamp(o: Offset, s: Float) = Offset(ImageZoom.clampPan(o.x, s, box.width), ImageZoom.clampPan(o.y, s, box.height))
    Box(Modifier.fillMaxSize().onSizeChanged { box = it }
        .pointerInput(Unit) {
            detectTapGestures(
                onTap = { onTap() },
                onDoubleTap = { if (scale > 1f) { scale = 1f; offset = Offset.Zero } else scale = ImageZoom.DOUBLE_TAP },
            )
        }
        .pointerInput(Unit) {
            detectTransformGestures { _, pan, zoom, _ ->
                val s = ImageZoom.scale(scale, zoom)
                scale = s
                offset = if (s == 1f) Offset.Zero else clamp(offset + pan, s)
            }
        }, contentAlignment = Alignment.Center) {
        Image(bitmap, description, Modifier.fillMaxSize().graphicsLayer(
            scaleX = scale, scaleY = scale, translationX = offset.x, translationY = offset.y), contentScale = ContentScale.Fit)
    }
}

/** A full-resolution camera photo: a private file the camera app writes, deleted once encrypted. */
object CameraCapture {
    private fun dir(ctx: android.content.Context) = java.io.File(ctx.cacheDir, "skwod-camera")
    fun newUri(ctx: android.content.Context): android.net.Uri {
        val d = dir(ctx).apply { mkdirs(); listFiles()?.forEach { it.delete() } }   // nothing left over
        val f = java.io.File(d, "photo-${System.currentTimeMillis()}.jpg")
        return androidx.core.content.FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", f)
    }
    fun discard(ctx: android.content.Context, uri: android.net.Uri) {
        uri.lastPathSegment?.let { java.io.File(dir(ctx), it).delete() }
    }
}

/** A round arrow in the corner while the newest message is out of view; tap to scroll to it. */
@Composable
fun BoxScope.JumpToLatestArrow(listState: LazyListState, modifier: Modifier = Modifier) {
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val away by androidx.compose.runtime.remember { androidx.compose.runtime.derivedStateOf { !listState.showsNewest() } }
    androidx.compose.animation.AnimatedVisibility(away, modifier, enter = androidx.compose.animation.fadeIn(), exit = androidx.compose.animation.fadeOut()) {
        androidx.compose.material3.SmallFloatingActionButton(
            onClick = { scope.launch { val n = listState.layoutInfo.totalItemsCount; if (n > 0) listState.animateScrollToItem(n - 1) } },
            containerColor = Color(0xFF100E1C), contentColor = SkAccent, shape = androidx.compose.foundation.shape.CircleShape,
        ) { androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Filled.KeyboardArrowDown, "Jump to newest message") }
    }
}
