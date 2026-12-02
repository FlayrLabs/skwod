package io.skwod.app

import android.content.Context
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.InlineTextContent
import androidx.compose.foundation.text.appendInlineContent
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.Placeholder
import androidx.compose.ui.text.PlaceholderVerticalAlign
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.em

/**
 * Drawing the squid faces ([SquidEmoji]) in messages, reactions and the emoji picker. A face sits
 * in the text as an inline picture 1.3× the text size, so it grows and shrinks with pinch-to-zoom.
 */
object SquidEmojiViews {
    private const val INLINE = "squid:"
    private const val SIZE = 1.3f
    private val cache = HashMap<String, ImageBitmap?>()

    fun bitmap(ctx: Context, name: String): ImageBitmap? = synchronized(cache) {
        cache.getOrPut(name) {
            try { ctx.assets.open("${SquidEmoji.DIR}/$name.png").use { BitmapFactory.decodeStream(it) }?.asImageBitmap() }
            catch (_: Throwable) { null }
        }
    }

    /** Appends [a], with every squid face in it as an inline picture (its emoji stays the alternate text). */
    fun AnnotatedString.Builder.appendSquid(a: AnnotatedString) {
        for (p in SquidEmoji.split(a.text)) {
            if (p.name == null) append(a.subSequence(p.start, p.end))
            else appendInlineContent(INLINE + p.name, a.text.substring(p.start, p.end))
        }
    }

    /** The inline pictures [appendSquid] refers to: pass to Text(inlineContent = …). */
    val inline: Map<String, InlineTextContent> by lazy {
        SquidEmoji.names.associate { name ->
            INLINE + name to InlineTextContent(Placeholder(SIZE.em, SIZE.em, PlaceholderVerticalAlign.TextCenter)) {
                SquidPicture(name, Modifier.fillMaxSize())
            }
        }
    }
}

/** Squid faces on, as chosen in Settings → Appearance → Emoji. */
@Composable
fun squidEmojiOn(): Boolean = AppSettings.get(LocalContext.current).squidEmoji

@Composable
fun SquidPicture(name: String, modifier: Modifier) {
    val ctx = LocalContext.current
    val bmp = remember(name) { SquidEmojiViews.bitmap(ctx, name) } ?: return
    Image(bmp, contentDescription = null, modifier = modifier)
}

/**
 * One emoji on its own (a reaction, the picker): the squid face when it has one and squid faces
 * are on, otherwise the emoji as text, exactly as before.
 */
@Composable
fun EmojiGlyph(emoji: String, fontSize: TextUnit, modifier: Modifier = Modifier, color: Color = Color.Unspecified) {
    val name = if (squidEmojiOn()) SquidEmoji.nameFor(emoji) else null
    if (name == null) {
        Text(emoji, fontSize = fontSize, color = color, textAlign = TextAlign.Center, modifier = modifier)
        return
    }
    val side = with(LocalDensity.current) { (fontSize * 1.3f).toDp() }
    Box(modifier, contentAlignment = Alignment.Center) { SquidPicture(name, Modifier.size(side)) }
}
