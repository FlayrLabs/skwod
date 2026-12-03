package io.skwod.app

import android.content.Context
import kotlinx.coroutines.Job
import java.io.File

/**
 * Build 54 review: the full picture of a newly SYNCED chat message is downloaded then — when it
 * arrives, whether or not anyone looks at it — so a download never tells the host that (or
 * when) a message was viewed. Only what [AttachmentLimits.mayAutoDownload] allows: pictures up
 * to 15 MB, never on a metered or Data Saver connection, never for the feed (whose posts are not
 * `skwod/attach|` messages). Everything else waits for a tap.
 *
 * Guarded three ways:
 *  - only messages someone else sent and this device shows ([eligible]): never its own, a
 *    system row, an undecryptable or deleted one. A blocked account's message is fetched under
 *    the SAME rule — or the host could read the block list off the downloads that never come —
 *    but its blob is thrown away unread: never decrypted, stored or shown ([AttachmentService.fetchAndDiscard]);
 *  - a job is tied to the skwod it was queued for — its id, its bound client and its blob
 *    store, all taken together when the message synced — and does nothing once another is
 *    bound ([stillFor]);
 *  - a wipe of the attachment cache cancels every job first ([cancelAll], called by
 *    [AttachmentService.purgeCache]) and bumps the cache generation: a download that finishes
 *    across a wipe is never put in place, and is deleted.
 */
object AttachmentPrefetch {
    /** What a synced message says about itself, for [eligible]. */
    data class Synced(
        val text: String?,
        val authorId: String?,
        val fromSelf: Boolean = false,
        val system: Boolean = false,
        val undecryptable: Boolean = false,
        val deleted: Boolean = false,
    )

    /** A text whose picture may be fetched; [discard] = from a blocked account: fetched, never read. */
    data class Eligible(val text: String, val discard: Boolean = false)

    /**
     * The texts whose pictures may be fetched: from someone else, shown. Whether the author is
     * blocked does not decide WHETHER it is fetched (the host would see the difference), only
     * that it is discarded unread. Pure.
     */
    fun eligible(rows: List<Synced>, me: String?, isBlocked: (String?) -> Boolean): List<Eligible> =
        rows.filter { r ->
            !r.fromSelf && !r.system && !r.undecryptable && !r.deleted &&
                r.authorId != null && r.authorId != me && r.authorId != "__me__"
        }.mapNotNull { r -> r.text?.let { Eligible(it, discard = isBlocked(r.authorId)) } }

    /** The attachments in [texts] that may be fetched now, by the rule. Pure. */
    fun wanted(texts: List<String>, costly: Boolean): List<ChatAttachment> =
        wantedItems(texts.map { Eligible(it) }, costly).map { it.first }

    /** [wanted], keeping which are to be discarded, in order — blocked or not, one rule. Pure. */
    fun wantedItems(items: List<Eligible>, costly: Boolean): List<Pair<ChatAttachment, Boolean>> =
        items.mapNotNull { e -> ChatTags.parse(e.text).attachment?.let { it to e.discard } }
            .filter { (a, _) -> a.thumbB64 != null && UploadRules.uploadId(a.blobId) == null }
            .filter { (a, _) -> AttachmentLimits.mayAutoDownload(a.kind, a.size, inFeed = false, costly = costly) }
            .distinctBy { it.first.blobId }

    /**
     * Blobs fetched and thrown away (blocked authors) since the cache was last wiped: like a
     * cached picture, each is fetched once, not again every time its message is seen.
     */
    private val discarded = HashSet<String>()

    /** Already fetched for nothing? Then, like a cached picture, it is not fetched again. */
    private fun alreadyHave(ctx: Context, a: ChatAttachment, discard: Boolean): Boolean =
        if (discard) synchronized(discarded) { a.blobId in discarded } else AttachmentService.cachedFile(ctx, a) != null

    /** Where a job belongs: the skwod, the bound client and the store taken when it synced. */
    class Target(val workspaceId: String, val bound: Any, val store: BlobStore, val generation: Long)

    /** Is [t] still what the app is bound to, with the same cache generation? Pure. */
    fun stillFor(t: Target, boundNow: Any?, workspaceNow: String?, generationNow: Long): Boolean =
        boundNow === t.bound && workspaceNow == t.workspaceId && generationNow == t.generation

    private val jobs = HashSet<Job>()

    /** Stop every queued or running prefetch (before the attachment cache is wiped). */
    fun cancelAll() {
        val running = synchronized(jobs) { jobs.toList().also { jobs.clear() } }
        running.forEach { it.cancel() }
        synchronized(discarded) { discarded.clear() }
    }

    /**
     * Queue the fetch of what [rows] may carry. [asked] is the client the rows were synced
     * through: it must still be the bound one (same skwod, same bind) — otherwise nothing is
     * queued, and the job carries that skwod's id and store, never "whatever is current".
     */
    fun synced(ctx: Context, model: AppModel, asked: BoundClient<*>, rows: List<Synced>) {
        val workspaceId = asked.workspaceId
        val bound = model.bound ?: return
        if (bound !== asked || model.current?.id != workspaceId) return
        val me = model.current?.userId
        val texts = eligible(rows, me, model::isBlockedUser)
        if (texts.isEmpty()) return
        val store = model.blobStore() ?: return
        val target = Target(workspaceId, bound, store, AttachmentService.cacheGeneration())
        // Re-checked right before it is queued.
        if (!stillFor(target, model.bound, model.current?.id, AttachmentService.cacheGeneration())) return
        lateinit var job: Job
        job = model.launchJob {
            try { fetch(ctx, model, target, texts) } finally { synchronized(jobs) { jobs.remove(job) } }
        }
        synchronized(jobs) { if (job.isActive) jobs.add(job) }
    }

    private suspend fun fetch(ctx: Context, model: AppModel, t: Target, texts: List<Eligible>) {
        val list = wantedItems(texts, AttachmentService.isCostly(ctx))
        fun ok() = stillFor(t, model.bound, model.current?.id, AttachmentService.cacheGeneration())
        for ((a, discard) in list) {
            if (!ok()) return
            if (alreadyHave(ctx, a, discard)) continue
            if (discard) {
                // Downloaded exactly like the others, then deleted: never decrypted or kept.
                try { AttachmentService.fetchAndDiscard(a, t.store, maxBytes = AttachmentLimits.AUTO_MAX_BYTES) }
                catch (e: kotlinx.coroutines.CancellationException) { throw e }
                catch (_: Exception) { continue }
                synchronized(discarded) { discarded.add(a.blobId) }
                continue
            }
            val file: File = try {
                AttachmentService.localFile(ctx, a, t.store, maxBytes = AttachmentLimits.AUTO_MAX_BYTES, generation = t.generation)
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { continue }
            // Something changed while it downloaded: the file is not this skwod's to keep.
            if (!ok()) { file.delete(); return }
        }
    }
}
