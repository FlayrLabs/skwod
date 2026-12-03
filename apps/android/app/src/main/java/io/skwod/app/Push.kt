package io.skwod.app

import android.content.Context
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Push through Google (FCM) and the blind gateway (apps/android/PUSH-GATEWAY-SPEC.md,
 * docs/PUSH.md "Android (FCM)"). The decisions, pure and unit-tested. Google sees WHEN this
 * phone is woken and an opaque per-registration id (`skwod_cred`) — never content, the sender
 * or which skwod. A wake carries only `kind` and `skwod_cred`; the skwod is found here.
 */
object PushRules {
    /** The gateway's `topic`: the applicationId, not the Kotlin namespace. */
    const val TOPIC = "com.skwod.app"
    /** What [SkwodMessagingService] hands over for `onDeletedMessages` (not a gateway key). */
    const val DELETED = "__deleted"
    /** A challenge is good for 10 minutes, once. */
    const val CHALLENGE_TTL_MS = 10 * 60_000L
    /** How long a registration waits for its challenge. */
    const val CHALLENGE_WAIT_MS = 45_000L
    private const val BACKOFF_FIRST_MS = 10 * 60_000L
    private const val BACKOFF_MAX_MS = 6 * 60 * 60_000L

    /** The build's gateway: https only, no spaces; empty = no push. */
    fun gatewayUsable(url: String): Boolean =
        url.startsWith("https://") && url.length > "https://".length && url.none { it.isWhitespace() }

    /** Can this phone use push at all: an FCM build, a gateway, Google Play services. */
    fun available(fcmBuilt: Boolean, gateway: String, playServices: Boolean): Boolean =
        fcmBuilt && gatewayUsable(gateway) && playServices

    /** Push carries the wakes: available, the user allows it, and the skwod has a live credential. */
    fun pushMode(available: Boolean, userOn: Boolean, registered: Boolean): Boolean = available && userOn && registered

    /** The persistent connection (and its notification) runs unless push carries the wakes. */
    fun keepConnection(keepConnected: Boolean, hasWorkspaces: Boolean, pushMode: Boolean): Boolean =
        keepConnected && hasWorkspaces && !pushMode

    sealed class Wake {
        data class Challenge(val challenge: String) : Wake()
        data class Message(val cred: String) : Wake()
        data class Call(val cred: String) : Wake()
        /** Google dropped pending messages: sync once. */
        data object Resync : Wake()
        /** Unknown or missing `skwod_cred`, or not a wake at all: nobody's. Nothing is dialled. */
        data object Nobody : Wake()
    }

    /** What a data message may make the phone do. [known]: the `skwod_cred`s this install holds. */
    fun wake(data: Map<String, String>, known: Set<String>): Wake {
        if (data[DELETED] != null) return Wake.Resync
        data["skwod_challenge"]?.let { c -> return if (c.startsWith("c1.") && c.length in 8..2048) Wake.Challenge(c) else Wake.Nobody }
        val cred = data["skwod_cred"]
        if (cred.isNullOrEmpty() || cred !in known) return Wake.Nobody
        return when (data["kind"]) {
            "message" -> Wake.Message(cred)
            "call" -> Wake.Call(cred)
            else -> Wake.Nobody
        }
    }

    /** An FCM token as the gateway takes it (never trimmed or lower-cased). */
    fun validToken(t: String?): Boolean = t != null && t.length in 32..512 && t.all { it.isLetterOrDigit() && it.code < 128 || it == '_' || it == ':' || it == '-' }

    /** Renew when less than a third of the credential's lifetime is left. */
    fun renewDue(issuedAt: Long, expiresAt: Long, now: Long): Boolean = now >= expiresAt - (expiresAt - issuedAt) / 3

    /** A kept challenge may be spent: for this token, arrived less than 10 minutes ago. */
    fun challengeUsable(c: PushState.Challenge?, token: String, now: Long): Boolean =
        c != null && c.token == token && now - c.at in 0 until CHALLENGE_TTL_MS

    /** After [failures] challenge timeouts in a row: wait 10 minutes, doubling, at most 6 hours. */
    fun backoffMs(failures: Int): Long =
        if (failures <= 0) 0 else minOf(BACKOFF_MAX_MS, BACKOFF_FIRST_MS shl minOf(failures - 1, 10))

    enum class Gateway { OK, FORBIDDEN, REJECTED, RETRY, UNAVAILABLE }

    /** The gateway's answer, as `PushRegistration.gatewayAnswer` reads it. */
    fun gatewayAnswer(status: Int, error: String?): Gateway = when {
        status in 200..299 -> Gateway.OK
        status == 403 -> Gateway.FORBIDDEN
        status == 400 || status == 410 -> Gateway.REJECTED
        status == 503 && error == "unavailable" -> Gateway.UNAVAILABLE
        else -> Gateway.RETRY
    }

    enum class Skwod { DONE, DEAD, UNSUPPORTED, LATER }

    /** The skwod's answer to `POST /api/push/register`. */
    fun skwodAnswer(status: Int): Skwod = when (status) {
        in 200..299 -> Skwod.DONE
        410 -> Skwod.DEAD
        400, 422 -> Skwod.UNSUPPORTED
        else -> Skwod.LATER
    }

}

/** What this install holds for push (kept in the encrypted store, `push.fcm`). */
data class PushState(
    val token: String? = null,
    val creds: Map<String, Cred> = emptyMap(),
    val challenge: Challenge? = null,
    val failures: Int = 0,
    val notBefore: Long = 0,
    /** Revoke tokens whose `/v1/revoke` did not get an answer yet. */
    val revokeQueue: List<String> = emptyList(),
) {
    data class Cred(val credential: String, val revoke: String, val id: String, val issuedAt: Long, val expiresAt: Long, val token: String)
    data class Challenge(val value: String, val token: String, val at: Long)

    /** The `skwod_cred`s a wake may name. */
    fun known(): Set<String> = creds.values.map { it.id }.toSet()

    /** The skwod a `skwod_cred` belongs to. */
    fun workspaceOf(id: String): String? = creds.entries.firstOrNull { it.value.id == id }?.key

    /** A live credential for [workspaceId] under the current token. */
    fun registered(workspaceId: String?, nowSec: Long): Boolean {
        val t = token ?: return false
        val held = if (workspaceId != null) listOfNotNull(creds[workspaceId]) else creds.values.toList()
        return held.any { it.token == t && it.expiresAt > nowSec }
    }

    fun encode(): String = JSONObject().apply {
        token?.let { put("token", it) }
        put("creds", JSONObject().apply {
            for ((w, c) in creds) put(w, JSONObject().put("credential", c.credential).put("revoke", c.revoke).put("id", c.id)
                .put("issued_at", c.issuedAt).put("expires_at", c.expiresAt).put("token", c.token))
        })
        challenge?.let { put("challenge", JSONObject().put("value", it.value).put("token", it.token).put("at", it.at)) }
        put("failures", failures); put("not_before", notBefore)
        put("revoke_queue", JSONArray(revokeQueue))
    }.toString()

    companion object {
        /** Anything unreadable is "nothing held" (the next foreground registers again). */
        fun decode(json: String?): PushState = try {
            if (json.isNullOrBlank()) PushState() else {
                val o = JSONObject(json)
                val cs = o.optJSONObject("creds")
                val creds = cs?.keys()?.asSequence()?.mapNotNull { w ->
                    val c = cs.optJSONObject(w) ?: return@mapNotNull null
                    w to Cred(c.getString("credential"), c.getString("revoke"), c.getString("id"), c.getLong("issued_at"),
                        c.getLong("expires_at"), c.getString("token"))
                }?.toMap() ?: emptyMap()
                val ch = o.optJSONObject("challenge")?.let { Challenge(it.getString("value"), it.getString("token"), it.getLong("at")) }
                val q = o.optJSONArray("revoke_queue")?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
                PushState(o.optString("token").ifEmpty { null }, creds, ch, o.optInt("failures"), o.optLong("not_before"), q)
            }
        } catch (_: Exception) { PushState() }
    }
}

/**
 * The flow (the Apple app's `PushManager`, for the skwod in front): an FCM token, a challenge
 * from the gateway, a credential for this skwod, handed to the skwod as
 * `{ provider: "gateway", gateway, wake_credential }`. With a live credential the persistent
 * connection stops ([ConnectionService.sync]); without one — no Play services, no
 * configuration, the user said no, or registration failed — it stays, exactly as before.
 */
object FcmPush {
    private const val KEY = "push.fcm"
    /** The time a wake may use before a generic notification is shown instead. */
    private const val WAKE_MS = 9_000L
    private val lock = Mutex()
    @Volatile private var waiting: CompletableDeferred<String>? = null

    private val gateway: String get() = BuildConfig.SKWOD_PUSH_GATEWAY.trimEnd('/')

    /** This phone can use push (the Preferences switch is shown only then). */
    fun available(ctx: Context): Boolean =
        PushRules.available(BuildConfig.SKWOD_FCM, BuildConfig.SKWOD_PUSH_GATEWAY, BuildConfig.SKWOD_FCM && FcmBridge.playServices(ctx))

    /** Push carries the wakes for the skwod in front (or, with none open yet, for one of them). */
    fun active(ctx: Context): Boolean {
        if (!BuildConfig.SKWOD_FCM) return false
        val app = ctx.applicationContext
        val model = AppModel.get(app)
        val registered = load(model).registered(model.current?.id, System.currentTimeMillis() / 1000)
        return PushRules.pushMode(available(app), AppSettings.get(app).fcmPush, registered)
    }

    private fun load(model: AppModel) = PushState.decode(model.secretGet(KEY))
    private fun save(model: AppModel, s: PushState) = model.secretPut(KEY, s.encode())

    /** In front with a skwod bound: make sure it has a live credential. */
    suspend fun ensure(ctx: Context) {
        val app = ctx.applicationContext
        if (!AppSettings.get(app).fcmPush || !available(app) || !FcmBridge.init(app)) return
        val model = AppModel.get(app)
        lock.withLock {
            val token = FcmBridge.token()?.takeIf { PushRules.validToken(it) } ?: return
            var s = load(model)
            if (s.token != null && s.token != token) s = cutOff(model, s)
            s = s.copy(token = token)
            s = drainRevokes(s)
            save(model, s)
            val w = model.current ?: return
            val store = model.blobStore() ?: return
            val now = System.currentTimeMillis()
            val held = s.creds[w.id]?.takeIf { it.token == token }
            if (held != null && !PushRules.renewDue(held.issuedAt, held.expiresAt, now / 1000)) return
            // Renewing: the held revoke token is the proof. Refused (or none): a challenge.
            var cred = held?.let { register(token, "revoke" to it.revoke) }
            if (cred == null) {
                val challenge = challenge(model, token) ?: return
                s = load(model).copy(challenge = null)   // spent once the gateway answers about it
                save(model, s)
                cred = register(token, "challenge" to challenge) ?: return
            }
            when (PushRules.skwodAnswer(store.pushRegister(gateway, cred.credential))) {
                PushRules.Skwod.DONE -> {
                    s = load(model)
                    save(model, s.copy(creds = s.creds + (w.id to cred)))
                    // Only now that the skwod has the new one: the old one goes.
                    held?.let { revoke(model, it.revoke) }
                }
                PushRules.Skwod.UNSUPPORTED -> { store.pushUnregister(); revoke(model, cred.revoke) }
                PushRules.Skwod.DEAD, PushRules.Skwod.LATER -> revoke(model, cred.revoke)
            }
        }
        ConnectionService.sync(app)
    }

    /** "Push through Google" turned off: every credential revoked, the token deleted, back to the connection. */
    suspend fun disable(ctx: Context) {
        val app = ctx.applicationContext
        val model = AppModel.get(app)
        lock.withLock {
            val s = load(model)
            model.blobStore()?.let { store -> if (model.current?.id in s.creds) store.pushUnregister() }
            for (c in s.creds.values) revoke(model, c.revoke)
            save(model, PushState(revokeQueue = load(model).revokeQueue))
            if (FcmBridge.init(app)) FcmBridge.forget()
        }
        ConnectionService.sync(app)
    }

    /** Signed out of, left or erased: its wakes are no longer ours, and its credential is revoked. */
    fun release(ctx: Context, workspaceId: String) {
        if (!BuildConfig.SKWOD_FCM) return
        val model = AppModel.get(ctx.applicationContext)
        model.launchIO {
            lock.withLock {
                val s = load(model)
                val c = s.creds[workspaceId] ?: return@withLock
                save(model, s.copy(creds = s.creds - workspaceId))
                revoke(model, c.revoke)
            }
        }
    }

    /** The FCM token changed: the old one is cut off, and the skwod in front registers again. */
    fun onNewToken(ctx: Context, token: String) {
        if (!BuildConfig.SKWOD_FCM) return
        val model = AppModel.get(ctx.applicationContext)
        model.launchIO {
            lock.withLock {
                val s = load(model)
                if (s.token != null && s.token != token) save(model, cutOff(model, s).copy(token = null))
            }
            ConnectionService.sync(ctx)
        }
    }

    /** A data message from the gateway ([SkwodMessagingService]; runs on its worker thread). */
    fun onMessage(ctx: Context, data: Map<String, String>) {
        val app = ctx.applicationContext
        val model = AppModel.get(app)
        val s = load(model)
        when (val w = PushRules.wake(data, s.known())) {
            is PushRules.Wake.Challenge -> {
                // Kept, asked for or not: while one is outstanding the gateway sends no other.
                val token = s.token ?: return
                save(model, s.copy(challenge = PushState.Challenge(w.challenge, token, System.currentTimeMillis())))
                waiting?.complete(w.challenge)
            }
            is PushRules.Wake.Message -> if (!runBlocking { wakeSync(model, s.workspaceOf(w.cred), call = false) })
                Notifications.message(app, "push", "Skwod", "New message", NotifyPolicy.Text.FIXED)
            is PushRules.Wake.Call -> if (!runBlocking { wakeSync(model, s.workspaceOf(w.cred), call = true) })
                Notifications.message(app, "push", "Skwod call", "Open Skwod to answer.", NotifyPolicy.Text.FIXED)
            PushRules.Wake.Resync -> runBlocking { wakeSync(model, model.current?.id, call = false) }
            PushRules.Wake.Nobody -> {}
        }
    }

    /**
     * Woken for [workspaceId]: bring the session up, sync, and announce as the connection does
     * ([MessageNotifier]); a call rings from the ring the server keeps. False when that could not
     * be done in time (or the wake is for a skwod not in front): the caller shows the generic line.
     */
    private suspend fun wakeSync(model: AppModel, workspaceId: String?, call: Boolean): Boolean =
        withTimeoutOrNull(WAKE_MS) {
            if (!model.restoreOnce()) return@withTimeoutOrNull false
            if (workspaceId == null || model.current?.id != workspaceId) return@withTimeoutOrNull false
            // Reachable, not just open: with no base the sync below would do nothing, silently.
            while (model.client == null || model.baseUrl == null) delay(200)
            if (model.current?.id != workspaceId) return@withTimeoutOrNull false
            model.syncDmsNow()
            model.notifier.catchUp()
            if (call) model.checkPendingRings()
            true
        } ?: false

    // ---- the gateway ----

    private suspend fun challenge(model: AppModel, token: String): String? {
        val now = System.currentTimeMillis()
        val s = load(model)
        if (PushRules.challengeUsable(s.challenge, token, now)) return s.challenge!!.value
        if (now < s.notBefore) return null
        val wait = CompletableDeferred<String>().also { waiting = it }
        val (status, error) = post("/v1/challenge", JSONObject().put("fcm_token", token).put("topic", PushRules.TOPIC))
        if (PushRules.gatewayAnswer(status, error) != PushRules.Gateway.OK) { waiting = null; return null }
        val got = withTimeoutOrNull(PushRules.CHALLENGE_WAIT_MS) { wait.await() }
        waiting = null
        val after = load(model)
        save(model, if (got == null) after.copy(failures = after.failures + 1, notBefore = now + PushRules.backoffMs(after.failures + 1))
                    else after.copy(failures = 0, notBefore = 0))
        return got
    }

    /** `/v1/register`. No `tag`: the gateway would seal it but never forwards it to FCM; `skwod_cred` alone names the skwod, here. */
    private fun register(token: String, proof: Pair<String, String>): PushState.Cred? {
        val body = JSONObject().put("fcm_token", token).put("topic", PushRules.TOPIC).put(proof.first, proof.second)
        val (status, _, answer) = postFull("/v1/register", body)
        if (PushRules.gatewayAnswer(status, null) != PushRules.Gateway.OK) return null
        return try {
            val o = JSONObject(answer ?: return null)
            PushState.Cred(o.getString("credential"), o.getString("revoke"), o.getString("id"),
                System.currentTimeMillis() / 1000, o.getLong("expires_at"), token)
        } catch (_: Exception) { null }
    }

    /** `/v1/revoke`; unanswered ones are queued and retried before the next registration. */
    private fun revoke(model: AppModel, revokeToken: String) {
        val (status, _) = post("/v1/revoke", JSONObject().put("revoke", revokeToken))
        if (status in 200..299 || status == 400 || status == 410) return
        val s = load(model)
        save(model, s.copy(revokeQueue = (s.revokeQueue + revokeToken).distinct().takeLast(64)))
    }

    private fun drainRevokes(s: PushState): PushState {
        val left = s.revokeQueue.filter { r ->
            val (status, _) = post("/v1/revoke", JSONObject().put("revoke", r))
            !(status in 200..299 || status == 400 || status == 410)
        }
        return s.copy(revokeQueue = left)
    }

    /** The old token is dead: `/v1/revoke-all` for it with any revoke token held for it, and forget it all. */
    private fun cutOff(model: AppModel, s: PushState): PushState {
        val old = s.token ?: return s
        val proof = s.creds.values.firstOrNull { it.token == old }?.revoke
        if (proof != null) {
            val (status, _) = post("/v1/revoke-all", JSONObject().put("fcm_token", old).put("topic", PushRules.TOPIC).put("revoke", proof))
            if (status !in 200..299) for (c in s.creds.values.filter { it.token == old }) revoke(model, c.revoke)
        }
        return s.copy(creds = s.creds.filterValues { it.token != old }, challenge = null)
    }

    private fun post(path: String, body: JSONObject): Pair<Int, String?> = postFull(path, body).let { (s, e, _) -> s to e }

    /** One gateway request: status, its `error`, and the body. Status 0 = no answer. */
    private fun postFull(path: String, body: JSONObject): Triple<Int, String?, String?> {
        if (!PushRules.gatewayUsable(gateway)) return Triple(0, null, null)
        return try {
            val c = URL(gateway + path).openConnection() as HttpURLConnection
            try {
                c.requestMethod = "POST"; c.doOutput = true
                c.connectTimeout = 10_000; c.readTimeout = 10_000
                c.instanceFollowRedirects = false
                c.setRequestProperty("content-type", "application/json")
                c.outputStream.use { it.write(body.toString().toByteArray()) }
                val status = c.responseCode
                val text = (if (status in 200..299) c.inputStream else c.errorStream)?.use { s ->
                    val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(4096)
                    while (out.size() < 16 * 1024) { val n = s.read(buf); if (n < 0) break; out.write(buf, 0, n) }
                    out.toString("UTF-8")
                }
                val error = try { text?.let { JSONObject(it).optString("error").ifEmpty { null } } } catch (_: Exception) { null }
                Triple(status, error, text)
            } finally { c.disconnect() }
        } catch (_: Exception) { Triple(0, null, null) }
    }
}
