package io.skwod.app

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** The preview card for the first https link in [text] (when Link previews is on), or null while there is none. */
@Composable
fun rememberLinkPreview(text: String): LinkPreview? {
    val ctx = LocalContext.current
    if (!AppSettings.get(ctx).linkPreviews) return null
    val url = remember(text) { LinkPolicy.firstPreviewable(text) } ?: return null
    val preview by produceState(LinkPreviewFetcher.cached(url), url) { value = LinkPreviewFetcher.preview(url) }
    return preview
}

/** The card itself (see [rememberLinkPreview]). */
@Composable
fun LinkPreviewFor(p: LinkPreview) = LinkPreviewCard(p)

@Composable
private fun LinkPreviewCard(p: LinkPreview) {
    var confirm by remember { mutableStateOf(false) }
    val image by produceState<android.graphics.Bitmap?>(null, p.imageUrl) {
        value = p.imageUrl?.let { LinkPreviewFetcher.image(it) }
    }
    val shape = RoundedCornerShape(3.dp)
    Column(
        Modifier.padding(top = 6.dp).widthIn(max = MediaPreview.MAX_WIDTH + 40.dp)
            .clip(shape).background(Color.White.copy(alpha = 0.05f), shape)
            .border(1.dp, Color.White.copy(alpha = 0.10f), shape)
            .clickable { confirm = true }
    ) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            // The logo-cyan bar down the left edge.
            Box(Modifier.width(3.dp).fillMaxHeight().background(SkAccent.copy(alpha = 0.8f)))
            Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                p.siteName?.let {
                    Text(it, color = SkAccent, fontSize = 12.sp, fontFamily = PixelFont, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Text(p.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                p.description?.let {
                    Spacer(Modifier.height(2.dp))
                    Text(it, color = Color.White.copy(alpha = 0.65f), fontSize = 13.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        image?.let { bmp ->
            Image(bmp.asImageBitmap(), null,
                Modifier.fillMaxWidth().heightIn(max = 200.dp).aspectRatio(MediaPreview.aspect(bmp.width, bmp.height).coerceAtLeast(1.2f)),
                contentScale = ContentScale.Crop)
        }
    }
    // Same as tapping the link itself: show the full address, ask before opening.
    if (confirm) ConfirmLinkDialog(p.url, onClose = { confirm = false })
}
