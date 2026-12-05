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
import kotlinx.coroutines.async
import kotlinx.coroutines.isActive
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
        .clip(shape).background(SkInk.copy(alpha = 0.05f), shape)
        .border(1.dp, SkInk.copy(alpha = 0.10f), shape)
        .then(if (onRemove == null) Modifier.clickable { confirm = true } else Modifier)) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(Modifier.width(3.dp).fillMaxHeight().background(SkAccent.copy(alpha = 0.8f)))
            Column(Modifier.weight(1f, fill = false).padding(horizontal = 10.dp, vertical = 8.dp)) {
                Text(host, color = SkAccent, fontSize = 12.sp, fontFamily = PixelFont, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (p.title.isNotEmpty()) Text(p.title, color = SkInk, fontWeight = FontWeight.SemiBold, fontSize = 14.sp,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                if (p.summary.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text(p.summary, color = inkA(0.65f), fontSize = 13.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
            if (onRemove != null) {
                IconButton(onClick = onRemove, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Filled.Close, "Don't send this preview", tint = inkA(0.5f))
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
 * The composer's preview (0.55, owner's call: made automatically where it is safe to).
 *
 * Automatic when all of these hold: "Link previews" is on and the message is not an edit; the
 * person typed or pasted the link ([typed]): a draft the app set (kept from before, given back
 * after a failed send) is only noted ([draftChanged]) and never fetched for until the person
 * edits it; the link has no query string, or a big site's provider rebuilds its requests from the
 * post's id without the query ([autoFetchAllowed]): a query can carry a one-time token (sign-in
 * links, password resets, private shares); the link looks finished (something typed after it,
 * or it arrived in one paste); then [DEBOUNCE_MS] with no further edit ([pending], [tick],
 * [autoFetch]).
 *
 * Any other link with a query gets the "Add preview" chip ([chipLink]); only a tap fetches it
 * ([add]). The card shows with its ×; a removed card's link, or one that gave no preview, is not
 * fetched again for this draft. Sending never waits: a card already there goes with the message
 * ([text]); one still loading (or not yet started) follows it and is put on the sent message by an
 * edit ([pendingAtSend], [LatePreviewSender]).
 */
class ComposerLinkPreview {
    var preview by mutableStateOf<LinkPreview?>(null)
        internal set
    /** The link a fetch is running for. */
    var loading by mutableStateOf<String?>(null)
        internal set
    /** The first https link in the draft, when previews are on (else null). */
    var link by mutableStateOf<String?>(null)
        private set
    /** The link an automatic fetch is scheduled for (after the person's edit); null: none. */
    var pending by mutableStateOf<String?>(null)
        private set
    /** Bumped by each edit while [pending] waits: the wait starts over. */
    var tick by mutableStateOf(0)
        private set
    /** A link with a query, fetched only on a tap of "Add preview". */
    var offered by mutableStateOf<String?>(null)
        private set
    /** Links whose card was removed, or that gave no preview: not fetched again. */
    internal var dismissed = mutableStateListOf<String>()
    /** The link (== [link]) whose fetch already started in this draft. */
    private var attempted: String? = null
    private var lastDraft = ""
    /** The link the person typed or pasted in this draft (never one the app set): the only one a send may still fetch for. */
    private var typedLink: String? = null
    /** The fetch running for [link], outside any screen's scope so a send can take it over ([pendingAtSend]). */
    private var inflight: Pair<String, kotlinx.coroutines.Deferred<LinkPreview?>>? = null

    /** Any draft change (the app's own included): never schedules a fetch. A card for a link no longer in the draft goes. */
    fun draftChanged(draft: String, enabled: Boolean) = observe(draft, enabled, byUser = false)

    /** The person edited the draft (typing, pasting): its first link may be scheduled. */
    fun typed(draft: String, enabled: Boolean) = observe(draft, enabled, byUser = true)

    private fun observe(draft: String, enabled: Boolean, byUser: Boolean) {
        val previous = lastDraft
        lastDraft = draft
        val now = if (enabled) LinkPreviewWire.firstLink(draft) else null
        if (now != link) {
            link = now
            pending = null; offered = null; attempted = null; typedLink = null
            inflight?.second?.cancel(); inflight = null
            if (preview?.url != now) preview = null
            if (loading != now) loading = null
        }
        val l = link ?: return
        if (byUser) typedLink = l
        if (preview != null || loading != null || l in dismissed || attempted == l) return
        if (!autoFetchAllowed(l)) { offered = l; return }
        if (!byUser) return
        val pasted = !previous.contains(l) && draft.length - previous.length >= PASTE_MIN
        if (!pasted && !linkFinished(l, draft)) { pending = null; return }   // still being typed
        pending = l; tick++
    }

    /** The link to offer "Add preview" for, or null. */
    val chipLink: String?
        get() = offered?.takeIf { it == link && preview == null && loading == null && it !in dismissed }

    /** The person tapped "Add preview": the one fetch, for the link in the draft. */
    suspend fun add(fetch: suspend (String) -> LinkPreview?) {
        val l = chipLink ?: return
        run(l, fetch)
    }

    /** The scheduled fetch: after [debounceMs] with [l] still scheduled, fetch it (once). */
    suspend fun autoFetch(l: String, debounceMs: Long, fetch: suspend (String) -> LinkPreview?) {
        kotlinx.coroutines.delay(debounceMs)
        if (pending != l || link != l || preview != null || l in dismissed || attempted == l) return
        run(l, fetch)
    }

    private suspend fun run(l: String, fetch: suspend (String) -> LinkPreview?) {
        attempted = l
        loading = l
        val running = LatePreviewSender.scope.async { fetch(l) }
        inflight = l to running
        // A fetch cancelled because the link left the draft gives nothing (this coroutine goes on).
        val p = try { running.await() } catch (e: kotlinx.coroutines.CancellationException) {
            if (!kotlin.coroutines.coroutineContext.isActive) throw e
            null
        } finally { if (loading == l) loading = null; if (inflight?.first == l) inflight = null }
        if (link != l || l in dismissed) return
        if (p == null) dismissed.add(l) else preview = p
    }

    fun dismiss() { (preview?.url ?: link)?.let { dismissed.add(it) }; preview = null; loading = null; pending = null; offered = null }

    /** The text to send: [draft] with the preview inside it, if one is there for a link still in it. */
    fun text(draft: String, enabled: Boolean): String {
        val p = preview ?: return draft
        return if (enabled && draft.contains(p.url)) LinkPreviewWire.attach(draft, p) else draft
    }

    /**
     * Send was pressed with no card yet (owner's call: sending never waits, and the preview still
     * comes): the fetch running for the draft's link, or one started now for a link the person typed
     * or pasted that may be fetched without a tap ([autoFetchAllowed]). Its result is put on the sent
     * message ([LatePreviewSender]). Null: setting off, an edit, no link, the card removed, a fetch that
     * gave nothing, a link the app set, or a link with a query whose "Add preview" was not tapped.
     */
    fun pendingAtSend(draft: String, enabled: Boolean, fetch: suspend (String) -> LinkPreview?): LatePreviewPending? {
        val l = link ?: return null
        if (!enabled || preview != null || LinkPreviewWire.firstLink(draft) != l || l in dismissed) return null
        inflight?.let { (k, running) -> if (k == l) { inflight = null; return LatePreviewPending(l, running) } }
        if (typedLink != l || !autoFetchAllowed(l) || attempted == l) return null
        attempted = l
        return LatePreviewPending(l, LatePreviewSender.scope.async { fetch(l) })
    }

    fun reset() {
        preview = null; loading = null; link = null; pending = null; offered = null
        attempted = null; lastDraft = ""; dismissed.clear()
        inflight?.second?.cancel(); inflight = null; typedLink = null
    }

    companion object {
        /** How long the draft has to stay unedited before the link is fetched. */
        const val DEBOUNCE_MS = 700L
        /** An edit that adds at least this many characters, the link among them, is a paste. */
        const val PASTE_MIN = 8

        /**
         * May [link] be fetched without a tap? No query string (the fragment is never sent), or a
         * provider link, whose requests are rebuilt from the post's id without the query. Pure.
         */
        fun autoFetchAllowed(link: String): Boolean =
            !link.substringBefore('#').contains('?') || LinkPreviewProviders.match(link) != null

        /** Does the link look finished: is anything typed after it? Pure. */
        fun linkFinished(link: String, draft: String): Boolean {
            val at = draft.indexOf(link)
            return at >= 0 && at + link.length < draft.length
        }
    }
}

@Composable
fun rememberComposerLinkPreview(draft: String, enabled: Boolean, conversation: String): ComposerLinkPreview {
    val state = remember(conversation) { ComposerLinkPreview() }
    val on by rememberUpdatedState(enabled)
    // Only notes the link; a fetch is scheduled by the person's own edit ([ComposerLinkPreview.typed]).
    SideEffect { state.draftChanged(draft, enabled) }
    // A new scheduled link, or another edit while it waits, starts the wait over (cancelling it).
    LaunchedEffect(state, state.pending, state.tick) {
        val l = state.pending ?: return@LaunchedEffect
        state.autoFetch(l, ComposerLinkPreview.DEBOUNCE_MS) { LinkPreviewFetcher.preview(it, on) }
    }
    return state
}

/** What a site sees when a preview is made: stated under Settings → Link previews. */
const val LINK_PREVIEW_EXPLAINER = "Adding a preview loads the page from this device, so that site (or, for some big sites, its preview service) sees your IP address. The people you send it to never load it."

/**
 * Above the composer: the card with its ×, or, for a link with a query, the "Add preview" chip
 * (a tap fetches; no explanation first). Nothing shows while an automatic fetch runs.
 */
@Composable
fun ComposerLinkPreviewSlot(state: ComposerLinkPreview, settings: AppSettings) {
    val scope = rememberCoroutineScope()
    state.preview?.let { p ->
        Box(Modifier.padding(start = 8.dp, bottom = 6.dp)) { LinkPreviewCard(p, onRemove = { state.dismiss() }) }
        return
    }
    val offered = state.chipLink ?: state.loading?.takeIf { it == state.offered } ?: return
    Box(Modifier.padding(start = 8.dp, bottom = 6.dp)) {
        Surface(color = SkInk.copy(alpha = 0.05f), shape = RoundedCornerShape(3.dp),
            modifier = Modifier.bevel().clickable(enabled = state.loading == null) {
                scope.launch { state.add { LinkPreviewFetcher.preview(it, settings.linkPreviews) } }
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
}
