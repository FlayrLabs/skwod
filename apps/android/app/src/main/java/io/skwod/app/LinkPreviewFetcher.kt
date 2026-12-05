package io.skwod.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.ConnectionPool
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Build 54: fetches a page for a link preview, on the SENDER's device only. Recipients never
 * call this — they draw the card the sender put inside the encrypted message.
 *
 *  - https only; redirects (at most 3) are followed by hand, each only to an https address that
 *    passes the same checks — never to http.
 *  - The host must pass [LinkPreviewRules.hostAllowed], and EVERY address it resolves to must
 *    be public. The check is the client's own resolver ([PublicOnlyDns]), so the addresses
 *    checked are the ones connected to (no second lookup to rebind); and the socket's address
 *    is checked again before anything is sent on it (a network interceptor), which also covers
 *    literal hosts, which the HTTP client doesn't resolve. Every redirect hop and the picture
 *    go through the same client and checks.
 *  - Never through a proxy: none is used ([java.net.Proxy.NO_PROXY]), and with one configured
 *    nothing is fetched at all ([systemProxyConfigured]), as on Apple.
 *  - A client of its own per preview ([newClient]: no pooled connection, no TLS session
 *    resumption); no cookies, no cache, no Accept-Language, a fixed generic user agent; 8 seconds in all; at most 512 KB of HTML,
 *    128 KB of JSON and 1 MB of picture. The picture is redrawn as a small JPEG with no metadata ([thumbnail]).
 */
object LinkPreviewFetcher {
    const val SETTING_KEY = "privacy.linkPreviews"

    /** Every resolved address public, or no address at all. */
    object PublicOnlyDns : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            if (!LinkPreviewRules.hostAllowed(hostname)) throw UnknownHostException("refused")
            val all = Dns.SYSTEM.lookup(hostname)
            if (all.isEmpty() || !all.all { LinkPreviewRules.publicAddress(it.address) }) throw UnknownHostException("refused")
            return all
        }
    }

    /** The socket actually connected (literal hosts bypass [Dns]): public, or nothing is read. */
    private val connectedPublic = okhttp3.Interceptor { chain ->
        val addr = chain.connection()?.socket()?.inetAddress?.address
        if (addr == null || !LinkPreviewRules.publicAddress(addr)) throw java.io.IOException("refused")
        chain.proceed(chain.request())
    }

    /**
     * A client of its own for every preview, so two previews can't be linked to one device by
     * the connection or the TLS session: a new connection pool that keeps nothing idle, and a
     * new [SSLContext] whose session cache starts empty and is thrown away with it (no session
     * id or ticket is ever offered again). (A session timeout of 0 would mean "never expires"
     * in JSSE, so the context itself is what is fresh.)
     */
    internal fun newClient(): OkHttpClient {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as java.security.KeyStore?)
        val trust = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val tls = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
        return OkHttpClient.Builder()
            .dns(PublicOnlyDns)
            // Never through a proxy (and [preview] refuses when one is configured).
            .proxy(java.net.Proxy.NO_PROXY)
            .addNetworkInterceptor(connectedPublic)
            .sslSocketFactory(tls.socketFactory, trust)
            .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
            .followRedirects(false).followSslRedirects(false)
            .cookieJar(CookieJar.NO_COOKIES)
            .cache(null)
            .retryOnConnectionFailure(false)
            .callTimeout(LinkPreviewRules.TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
            .connectTimeout(LinkPreviewRules.TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(LinkPreviewRules.TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
            .build()
    }

    /**
     * The one request: a fixed generic user agent, Accept, identity encoding (no transparent
     * gzip, which would name the client library) — no Accept-Language, no cookies.
     */
    internal fun request(url: String, html: Boolean): Request = request(url, if (html) "text/html,application/xhtml+xml" else "image/*")

    internal fun request(url: String, accept: String): Request = Request.Builder().url(url)
        .header("User-Agent", LinkPreviewRules.USER_AGENT)
        .header("Accept", accept)
        .header("Accept-Encoding", "identity")
        .build()

    private enum class Want(val accept: String) { HTML("text/html,application/xhtml+xml"), JSON("application/json"), IMAGE("image/*") }

    /**
     * The preview for [link], or null (setting off, refused, nothing usable, too slow). A link to
     * one of the big sites in [LinkPreviewProviders] goes through that site's own steps (its page,
     * its oEmbed, its embed page; for X a third party only when X's page gives nothing); any other
     * link through its page. Every request goes through [get].
     */
    suspend fun preview(link: String, enabled: Boolean): LinkPreview? {
        if (!enabled || !LinkPreviewRules.fetchable(link) || systemProxyConfigured(link)) return null
        // The text read so far: a slow picture costs only the picture, never the text.
        var textOnly: LinkPreview? = null
        return withTimeoutOrNull(LinkPreviewRules.TIMEOUT_MS.toLong()) {
            withContext(Dispatchers.IO) {
                // One budget for everything: each request may use only what is left of it.
                val deadline = System.nanoTime() + LinkPreviewRules.TIMEOUT_MS * 1_000_000L
                runCatching {
                    val client = newClient()
                    var match = LinkPreviewProviders.match(link)
                    var steps = match?.steps ?: listOf(LinkPreviewProviders.Step(LinkPreviewProviders.Kind.PAGE, link))
                    var got = LinkPreviewRules.Page()
                    var i = 0
                    var stop = false
                    /** Asks the next step; sets [stop] when a short link leads nowhere. */
                    fun next() {
                        val step = steps[i++]
                        val m = match
                        // A provider's steps go only to the allowlisted hosts (a plain link: its own page).
                        if (m != null) {
                            if (!LinkPreviewProviders.stepAllowed(step)) return
                            if (step.kind == LinkPreviewProviders.Kind.RESOLVE) {
                                val location = redirect(client, step.url, deadline)
                                val resolved = location?.let { LinkPreviewProviders.resolved(it, m.provider) }
                                if (resolved == null) { stop = true; return }
                                match = resolved; steps = resolved.steps; i = 0
                                return
                            }
                        }
                        val only = if (m == null) null else LinkPreviewProviders.ENDPOINT_HOSTS
                        val answer = runCatching {
                            if (step.kind.isJson) get(client, step.url, LinkPreviewRules.MAX_JSON_BYTES, Want.JSON, deadline, only)
                            else get(client, step.url, LinkPreviewRules.MAX_HTML_BYTES, Want.HTML, deadline, only)
                        }.getOrNull()
                        if (answer != null) got = LinkPreviewProviders.merge(got, LinkPreviewProviders.parse(step.kind, answer.first, answer.second, m?.provider))
                        if (got.title.isNotEmpty() || got.summary.isNotEmpty()) textOnly = preview(link, got, null)
                    }
                    while (i < steps.size && !stop && !LinkPreviewProviders.complete(got)) next()
                    if (stop || (got.title.isEmpty() && got.summary.isEmpty())) return@runCatching null
                    // The picture: every candidate in order (the post's small rendition, then as given, then
                    // its other media and its author); when all fail, the next step not yet asked may know another.
                    var image: ByteArray? = null
                    val tried = HashSet<String>()
                    while (image == null) {
                        for (c in LinkPreviewProviders.pictureCandidates(got, match?.provider)) {
                            if (!tried.add(c)) continue
                            image = runCatching { get(client, c, LinkPreviewRules.MAX_IMAGE_BYTES, Want.IMAGE, deadline, null, pictureOf = match?.provider)?.first }
                                .getOrNull()?.let { thumbnail(it, LinkPreviewWire.imageBudget(preview(link, got, null))) }
                            if (image != null) break
                        }
                        if (image != null || i >= steps.size) break
                        next()
                        if (stop) break
                    }
                    preview(link, got, image)
                }.getOrNull()
            }
        } ?: textOnly
    }

    /** The preview from what the steps read: the fields every app reads and, since rich previews, author, title to show, full text, video. */
    fun preview(link: String, got: LinkPreviewRules.Page, image: ByteArray?) = LinkPreview(link, got.title, got.summary, got.site, image,
        // The full text: what the steps read with its line breaks, else the description in full
        // ([LinkPreview.summary] goes as one line of 300, [LinkPreview.body] up to MAX_BODY).
        author = got.author.ifEmpty { null }, heading = got.heading, body = got.body ?: got.summary, video = got.video)

    /**
     * A short or share link's target: ONE request through the same client and checks, and only its
     * redirect's address is used — nothing of the answer is read, nothing more is followed.
     */
    private fun redirect(client: OkHttpClient, url: String, deadline: Long): String? {
        if (!LinkPreviewRules.fetchable(url)) return null
        val left = (deadline - System.nanoTime()) / 1_000_000L
        if (left <= 0) return null
        client.newBuilder().callTimeout(left, TimeUnit.MILLISECONDS).build().newCall(request(url, html = true)).execute().use { r ->
            if (!r.isRedirect) return null
            val next = r.header("Location")?.let { r.request.url.resolve(it)?.toString() } ?: return null
            return next.takeIf(LinkPreviewRules::fetchable)
        }
    }

    /**
     * Body (bounded) and the address it finally came from; null if refused or not what was asked.
     * HTML is cut at its cap; JSON and pictures past theirs are refused. [onlyHosts]: a provider's
     * endpoint, whose redirects may lead only to another of them.
     */
    private fun get(client: OkHttpClient, start: String, cap: Int, want: Want, deadline: Long, onlyHosts: Set<String>?,
                    pictureOf: LinkPreviewProviders.Provider? = null): Pair<ByteArray, String>? {
        var url = start
        repeat(4) { hop ->
            if (!LinkPreviewRules.fetchable(url)) return null
            if (!LinkPreviewProviders.hostListed(url, onlyHosts)) return null
            // A provider's picture: it and every redirect only on that provider's image hosts.
            if (!LinkPreviewProviders.pictureHopAllowed(url, pictureOf)) return null
            val req = request(url, want.accept)
            val left = (deadline - System.nanoTime()) / 1_000_000L
            if (left <= 0) return null
            client.newBuilder().callTimeout(left, TimeUnit.MILLISECONDS).build().newCall(req).execute().use { r ->
                if (r.isRedirect) {
                    if (hop == 3) return null
                    val next = r.header("Location") ?: return null
                    url = r.request.url.resolve(next)?.toString() ?: return null
                    return@use
                }
                if (!r.isSuccessful) return null
                val body = r.body ?: return null
                val type = body.contentType()?.let { "${it.type}/${it.subtype}" }?.lowercase() ?: ""
                when (want) {
                    Want.HTML -> if (type.isNotEmpty() && !type.contains("html")) return null
                    Want.JSON -> if (!type.contains("json")) return null
                    Want.IMAGE -> if (type.isNotEmpty() && !type.startsWith("image/")) return null
                }
                val html = want == Want.HTML
                if (body.contentLength() > cap && !html) return null
                val src = body.byteStream()
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = src.read(buf); if (n < 0) break
                    out.write(buf, 0, n)
                    // A long page is read only as far as its head needs; a large answer or picture is refused.
                    if (out.size() >= cap) { if (html) break else return null }
                }
                return out.toByteArray() to url
            }
        }
        return null
    }

    /** A system or network proxy is set for [link] (or it can't be told): no preview. */
    internal fun systemProxyConfigured(link: String): Boolean = try {
        LinkPreviewRules.proxyConfigured(java.net.ProxySelector.getDefault()?.select(java.net.URI(link))) { System.getProperty(it) }
    } catch (_: Exception) { true }

    /**
     * ≤ 300 px JPEG of the pixels only, within [maxBytes] ([LinkPreview.MAX_IMAGE_BYTES], less when a
     * long text needs the room: [LinkPreviewWire.imageBudget]); null if it can't be.
     */
    fun thumbnail(data: ByteArray, maxBytes: Int = LinkPreview.MAX_IMAGE_BYTES): ByteArray? {
        // Checked BEFORE anything is decoded: an allowed format by its own header, and a pixel
        // size read from that header only.
        val format = SafeImage.sniff(data)
        if (format == SafeImage.Format.OTHER || format == SafeImage.Format.HEIF) return null
        val (w, h) = SafeImage.size(data) ?: return null
        if (!LinkPreviewRules.imageAllowed(format, w, h)) return null
        for ((edge, q) in listOf(300 to 60, 300 to 45, 220 to 45, 160 to 40, 160 to 30, 120 to 30)) {
            val jpeg = SafeImage.jpeg(data, edge, q) ?: return null
            if (jpeg.size <= minOf(maxBytes, LinkPreview.MAX_IMAGE_BYTES)) return jpeg
        }
        return null
    }
}
