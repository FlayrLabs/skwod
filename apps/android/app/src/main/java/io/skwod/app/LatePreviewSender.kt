package io.skwod.app

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** A preview still being fetched when its message was sent ([ComposerLinkPreview.pendingAtSend]). */
class LatePreviewPending(val link: String, val result: Deferred<LinkPreview?>)

/**
 * Puts a preview that was still loading when Send was pressed onto the sent message
 * ([LatePreviewRule]), as the Apple app does. Only on the sender's device, only for the link that was
 * in the sent text, and only while the message still exists and still shows that link. Runs outside
 * any screen, so leaving the conversation doesn't stop it; if the app is killed first, the message
 * stays without a preview. One fetch, one retry of the edit at most; a failure ends it quietly.
 */
object LatePreviewSender {
    /** Outside every screen: a fetch a send took over goes on after the composer and screen are gone. */
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Where the sent message is. */
    sealed class Place {
        data class Channel(val channelId: String) : Place()
        data class Direct(val conversationId: String, val peers: List<String>) : Place()
    }

    /** [sentText] was queued as [messageId]: follow [pending] to it, if it is for a link in that text. */
    fun follow(model: AppModel, workspaceId: String, place: Place, messageId: String, sentText: String, pending: LatePreviewPending?) {
        pending ?: return
        val visible = Mentions.decode(LinkPreviewWire.separate(sentText).rest).text
        if (pending.link !in LinkPreviewWire.linkTokens(visible)) { pending.result.cancel(); return }
        scope.launch { try { attach(model, workspaceId, place, messageId, pending) } catch (_: Exception) { /* quietly nothing */ } }
    }

    private suspend fun attach(model: AppModel, workspaceId: String, place: Place, messageId: String, pending: LatePreviewPending) {
        run {
            val preview = try { pending.result.await() } catch (_: Exception) { null } ?: return
            if (!model.settings.linkPreviews) return
            val scopeKey = when (place) { is Place.Channel -> "channel:${place.channelId}"; is Place.Direct -> "dm:${place.conversationId}" }
            fun client() = Compose.sender(model.bound, workspaceId)?.client
            // Anything of the person's own still queued for it (the send, an edit, a delete): an edit
            // made over a pending one of theirs could undo it.
            suspend fun waiting() = client()?.pendingSends(scopeKey)?.any { it.messageId == messageId && it.kind != "reaction" } ?: true
            // The edit goes after the message itself has left (an edit of a send that then fails would
            // be an orphan). At most a minute.
            var tries = 0
            while (tries++ < 60 && waiting()) delay(1000)
            repeat(2) { attempt ->
                // Read again each time: the person may have edited or deleted it meanwhile.
                if (waiting()) return
                val c = client() ?: return
                val row = c.history(scopeKey).firstOrNull { it.messageId == messageId } ?: return
                if (row.isDeleted) return
                val text = LatePreviewRule.editedText(row.content ?: return, pending.link, preview) ?: return
                try {
                    when (place) {
                        is Place.Channel -> c.queueChannelEdit(place.channelId, messageId, text)
                        is Place.Direct -> c.queueDmEdit(place.conversationId, place.peers, messageId, text)
                    }
                    Outbox.kick(model)
                    return
                } catch (_: Exception) {
                    if (attempt == 0) delay(2000)
                }
            }
        }
    }
}
