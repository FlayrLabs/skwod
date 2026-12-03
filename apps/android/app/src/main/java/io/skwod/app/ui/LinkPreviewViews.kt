package io.skwod.app

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.testTag
import kotlinx.coroutines.launch

/**
 * Build 54: a link preview as a card. Drawn only from what the sender
 * sent — nothing is fetched to show it. In a message a tap asks "Open this link?" first; in the
 * composer [onRemove] adds the × that drops it.
 */
@Composable
fun LinkPreviewCard(p: LinkPreview, onRemove: (() -> Unit)? = null) {
    var confirm by remember { mutableStateOf(false) }
    val picture = remember(p.image) { p.image?.let { SafeImage.decodeInbound(it, 300) }?.asImageBitmap() }
    // The origin line: always the real host of the address the card opens (never og:site_name).
    val host = remember(p.url) { LinkPreviewWire.originHost(p.url) ?: p.url }
    // Android maintainer's card: the logo-cyan bar, the site in the pixel font, the picture full width below.
    val shape = RoundedCornerShape(3.dp)
    Column(Modifier.widthIn(max = MediaPreview.MAX_WIDTH + 40.dp)
        .clip(shape).background(Color.White.copy(alpha = 0.05f), shape)
        .border(1.dp, Color.White.copy(alpha = 0.10f), shape)
        .then(if (onRemove == null) Modifier.clickable { confirm = true } else Modifier)) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(Modifier.width(3.dp).fillMaxHeight().background(SkAccent.copy(alpha = 0.8f)))
            Column(Modifier.weight(1f, fill = false).padding(horizontal = 10.dp, vertical = 8.dp)) {
                Text(host, color = SkAccent, fontSize = 12.sp, fontFamily = PixelFont, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (p.title.isNotEmpty()) Text(p.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                if (p.summary.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text(p.summary, color = Color.White.copy(alpha = 0.65f), fontSize = 13.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
            if (onRemove != null) {
                IconButton(onClick = onRemove, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.Close, "Don't send this preview", tint = Color.White.copy(alpha = 0.5f))
                }
            }
        }
        // (In the composer the picture is small: the keyboard leaves little room.)
        picture?.let {
            val box = if (onRemove == null) Modifier.fillMaxWidth().heightIn(max = 200.dp).aspectRatio(MediaPreview.aspect(it.width, it.height).coerceAtLeast(1.2f))
                else Modifier.padding(start = 13.dp, bottom = 8.dp).size(56.dp)
            Image(it, null, box, contentScale = ContentScale.Crop, filterQuality = androidx.compose.ui.graphics.FilterQuality.High)
        }
    }
    if (confirm) ConfirmLinkDialog(p.url, onClose = { confirm = false })
}

/**
 * The composer's preview (build 54 review): nothing is fetched while the person types or
 * pastes. When the draft holds an https link and "Link previews" is on, an "Add preview" chip
 * is offered ([chipLink]); only a tap on it fetches ([add]), and the card then shows with its ×.
 * Nothing is fetched at send time: [text] carries a preview only if one was already added.
 */
class ComposerLinkPreview {
    var preview by mutableStateOf<LinkPreview?>(null)
        internal set
    /** The link a fetch is running for (the chip shows a spinner). */
    var loading by mutableStateOf<String?>(null)
        internal set
    /** The first https link in the draft, when previews are on (else null). */
    var link by mutableStateOf<String?>(null)
        private set
    /** Links whose card was removed, or that gave no preview: no chip for them again. */
    internal var dismissed = mutableStateListOf<String>()

    /** The draft changed: never fetches. A card for a link no longer in the draft goes. */
    fun draftChanged(draft: String, enabled: Boolean) {
        val now = if (enabled) LinkPreviewWire.firstLink(draft) else null
        if (now == link) return
        link = now
        if (preview?.url != now) preview = null
        if (loading != now) loading = null
    }

    /** The link to offer "Add preview" for, or null. */
    val chipLink: String?
        get() = link?.takeIf { preview == null && loading == null && it !in dismissed }

    /** The person tapped "Add preview": the one fetch, for the link in the draft. */
    suspend fun add(fetch: suspend (String) -> LinkPreview?) {
        val l = chipLink ?: return
        loading = l
        val p = try { fetch(l) } finally { if (loading == l) loading = null }
        if (link != l || l in dismissed) return
        if (p == null) dismissed.add(l) else preview = p
    }

    fun dismiss() { (preview?.url ?: link)?.let { dismissed.add(it) }; preview = null; loading = null }

    /** The text to send: [draft] with the preview inside it, if one was added for a link still in it. */
    fun text(draft: String, enabled: Boolean): String {
        val p = preview ?: return draft
        return if (enabled && draft.contains(p.url)) LinkPreviewWire.attach(draft, p) else draft
    }

    fun reset() { preview = null; loading = null; link = null; dismissed.clear() }
}

@Composable
fun rememberComposerLinkPreview(draft: String, enabled: Boolean, conversation: String): ComposerLinkPreview {
    val state = remember(conversation) { ComposerLinkPreview() }
    // Only notes the link; a fetch happens on a tap of "Add preview" alone.
    SideEffect { state.draftChanged(draft, enabled) }
    return state
}

/** What a site sees when a preview is added: shown once, before the first fetch ever. */
const val LINK_PREVIEW_EXPLAINER = "Adding a preview loads the page from this device, so that site sees your IP address. The people you send it to never load it."

/**
 * Above the composer: the added card with its ×, or the "Add preview" chip. The first tap ever
 * explains what adding a preview means ([LINK_PREVIEW_EXPLAINER]) before anything is fetched.
 */
@Composable
fun ComposerLinkPreviewSlot(state: ComposerLinkPreview, settings: AppSettings) {
    val scope = rememberCoroutineScope()
    var explain by remember { mutableStateOf(false) }
    fun fetch() { scope.launch { state.add { LinkPreviewFetcher.preview(it, settings.linkPreviews) } } }
    state.preview?.let { p ->
        Box(Modifier.padding(start = 8.dp, bottom = 6.dp)) { LinkPreviewCard(p, onRemove = { state.dismiss() }) }
        return
    }
    val offered = state.chipLink ?: state.loading ?: return
    Box(Modifier.padding(start = 8.dp, bottom = 6.dp)) {
        Surface(color = Color.White.copy(alpha = 0.05f), shape = RoundedCornerShape(3.dp),
            modifier = Modifier.bevel().clickable(enabled = state.loading == null) {
                if (settings.linkPreviewExplained) fetch() else explain = true
            }.testTag("composer.addPreview")) {
            Row(Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                if (state.loading == offered) {
                    CircularProgressIndicator(Modifier.size(12.dp), color = SkAccent, strokeWidth = 1.5.dp)
                    Spacer(Modifier.width(6.dp))
                }
                Text("Add preview", color = SkLink, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
    if (explain) AlertDialog(
        onDismissRequest = { explain = false },
        text = { Text(LINK_PREVIEW_EXPLAINER, color = Color.White.copy(alpha = 0.8f), style = MaterialTheme.typography.bodyMedium) },
        confirmButton = {
            TextButton(onClick = { explain = false; settings.linkPreviewExplained = true; fetch() }) { Text("Add preview") }
        },
        dismissButton = { TextButton(onClick = { explain = false }) { Text("Not now") } },
    )
}
