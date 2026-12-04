package io.skwod.app

import android.content.Context
import androidx.compose.runtime.mutableStateMapOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * How many messages in each channel this device hasn't read (like the iPhone's UnreadCenter):
 * counted from the encrypted cache and the channel's read marker, never from the network. A
 * channel never opened here counts from the moment counting began on this phone
 * ([ChannelUnreadRule.baseline]), so an update doesn't light up every old channel.
 */
class ChannelUnreads(private val model: AppModel, private val ctx: Context) {
    /** channel id → unread messages, for the skwod that is open. */
    val counts = mutableStateMapOf<String, Int>()
    private var workspace: String? = null
    private val prefs by lazy { ctx.getSharedPreferences("skwod-unread-baseline", Context.MODE_PRIVATE) }

    private fun baseline(wid: String): Long {
        if (prefs.contains(wid)) return prefs.getLong(wid, 0L)
        val now = System.currentTimeMillis(); prefs.edit().putLong(wid, now).apply(); return now
    }

    suspend fun recount(channelId: String) {
        val c = model.client ?: return
        val wid = model.current?.id ?: return
        val me = model.session?.userId ?: return
        if (wid != workspace) { workspace = wid; counts.clear() }
        val topic = "channel:$channelId"
        if (model.realtime.appActive && model.realtime.focusedTopic == topic) { counts[channelId] = 0; return }
        val n = withContext(Dispatchers.IO) {
            val marker = ReadMarker.decode(try { c.kvRead(UnreadRule.storageKey(wid, channelId)) } catch (_: Exception) { null })
            val rows = try { c.historyPage(topic, Long.MAX_VALUE, 150u) } catch (_: Exception) { return@withContext null }
            ChannelUnreadRule.count(rows.sortedBy { it.createdAt }.filter { !it.isDeleted && !it.isUndecryptable && !(it.content ?: "").let { t -> t.isEmpty() || isFeedHidden(t) } }
                .map { UnreadItem(it.messageId, it.createdAt, it.authorId == me || it.authorId == "__me__", it.isSystem) }, marker, baseline(wid))
        } ?: return
        if (model.current?.id == wid) counts[channelId] = n
    }

    /** Counts [channelIds] now, then again whenever a message arrives in one (after the notifier has fetched it). */
    suspend fun watch(channelIds: List<String>) = coroutineScope {
        for (id in channelIds) recount(id)
        launch {
            model.realtime.events.collect { e ->
                val id = e.topic.removePrefix("channel:")
                if (e.topic.startsWith("channel:") && id in channelIds) launch { delay(2_000); recount(id) }
            }
        }
        while (true) { delay(30_000); for (id in channelIds) recount(id) }
    }
}

/** Pure: unit-tested in ChannelUnreadRuleTest. */
object ChannelUnreadRule {
    /** No marker (never opened here): everything after [baseline] is new, nothing before it. */
    fun count(rows: List<UnreadItem>, marker: ReadMarker?, baseline: Long): Int =
        UnreadRule.unreadCount(rows, marker ?: ReadMarker("", baseline))

    fun label(n: Int): String? = if (n <= 0) null else if (n > 99) "99+" else n.toString()
}
