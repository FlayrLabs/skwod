package io.skwod.app

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntRect
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupPositionProvider
import androidx.compose.ui.window.PopupProperties

/**
 * A message's menu (hold a message): compact, at the phone's own size whatever the chat's pinch
 * zoom, and always directly under the message. Before it opens, the conversation scrolls so the
 * message and the whole menu fit ([MessageMenuRule.heightDp]); the message is highlighted while open.
 */
object MessageMenuRule {
    const val ITEM_DP = 38
    const val REACTIONS_DP = 44
    const val PADDING_DP = 8
    /** From the left edge of the message, so the menu sits under its text, not the avatar. */
    const val INDENT_DP = 40
    const val MARGIN_DP = 8

    /** The menu's height: the quick reactions, then [items] rows. */
    fun heightDp(items: Int): Int = REACTIONS_DP + items * ITEM_DP + PADDING_DP

    /**
     * Where the menu goes: directly under the message ([anchor]), its left edge a little in, kept
     * on screen. Only if it can't fit below even so (a message taller than the screen) is it moved up.
     */
    fun position(anchor: IntRect, window: IntSize, menu: IntSize, indentPx: Int, marginPx: Int): IntOffset {
        val x = (anchor.left + indentPx).coerceAtMost(window.width - menu.width - marginPx).coerceAtLeast(marginPx)
        val below = anchor.bottom
        val y = if (below + menu.height <= window.height - marginPx) below
            else (window.height - marginPx - menu.height).coerceAtLeast(marginPx)
        return IntOffset(x, y)
    }
}

/** The phone's own density, not the conversation's pinch-zoomed one. */
@Composable
fun phoneDensity(): Density {
    val ctx = LocalContext.current
    val conf = LocalConfiguration.current
    return remember(conf) { Density(ctx.resources.displayMetrics.density, conf.fontScale) }
}

class MessageMenuItem(val label: String, val icon: ImageVector, val danger: Boolean = false, val onClick: () -> Unit)

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun MessageMenuPopup(
    quick: List<String>, onReact: (String) -> Unit, onMore: () -> Unit,
    items: List<MessageMenuItem>, onDismiss: () -> Unit,
) {
    val density = phoneDensity()
    val provider = remember(density) {
        object : PopupPositionProvider {
            override fun calculatePosition(anchorBounds: IntRect, windowSize: IntSize, layoutDirection: LayoutDirection, popupContentSize: IntSize) =
                MessageMenuRule.position(anchorBounds, windowSize, popupContentSize,
                    (MessageMenuRule.INDENT_DP * density.density).toInt(), (MessageMenuRule.MARGIN_DP * density.density).toInt())
        }
    }
    Popup(popupPositionProvider = provider, onDismissRequest = onDismiss, properties = PopupProperties(focusable = true)) {
        CompositionLocalProvider(LocalDensity provides density) {
            val shape = skCorner(4.dp, 16.dp)
            Surface(shape = shape, color = MaterialTheme.colorScheme.surfaceContainer, shadowElevation = 8.dp,
                modifier = Modifier.width(IntrinsicSize.Max).widthIn(min = 200.dp, max = 330.dp).border(1.dp, SkInk.copy(alpha = 0.10f), shape)) {
                Column(Modifier.padding(vertical = (MessageMenuRule.PADDING_DP / 2).dp)) {
                    Row(Modifier.fillMaxWidth().height(MessageMenuRule.REACTIONS_DP.dp).padding(horizontal = 6.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        for (e in quick) EmojiGlyph(e, 20.sp, modifier = Modifier
                            .combinedClickable(onClick = { onReact(e) }, onLongClick = {}).padding(4.dp))
                        Text("＋", fontSize = 20.sp, color = inkA(0.8f), modifier = Modifier
                            .combinedClickable(onClick = onMore, onLongClick = {}).padding(4.dp))
                    }
                    for (it in items) {
                        val tint = if (it.danger) skTone(Color(0xFFF87171)) else SkInk
                        Row(Modifier.fillMaxWidth().height(MessageMenuRule.ITEM_DP.dp).clickable(onClick = it.onClick).padding(horizontal = 14.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Icon(it.icon, null, tint = tint.copy(alpha = 0.8f), modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(12.dp))
                            Text(it.label, color = tint, fontSize = 14.sp, maxLines = 1)
                        }
                    }
                }
            }
        }
    }
}
