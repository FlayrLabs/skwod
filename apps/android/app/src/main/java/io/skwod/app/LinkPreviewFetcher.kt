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
 *    resumption); no cookies, no cache, no Accept-Language, a fixed generic user agent; 5 seconds in all; at most 512 KB of HTML and
 *    1 MB of picture. The picture is redrawn as a small JPEG with no metadata ([thumbnail]).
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
    internal fun request(url: String, html: Boolean): Request = Request.Builder().url(url)
        .header("User-Agent", LinkPreviewRules.USER_AGENT)
        .header("Accept", if (html) "text/html,application/xhtml+xml" else "image/*")
        .header("Accept-Encoding", "identity")
        .build()

    /** The preview for [link], or null (setting off, refused, nothing usable, too slow). */
    suspend fun preview(link: String, enabled: Boolean): LinkPreview? {
        if (!enabled || !LinkPreviewRules.fetchable(link) || systemProxyConfigured(link)) return null
        return withTimeoutOrNull(LinkPreviewRules.TIMEOUT_MS.toLong()) {
            withContext(Dispatchers.IO) {
                // One budget for everything: each request may use only what is left of it.
                val deadline = System.nanoTime() + LinkPreviewRules.TIMEOUT_MS * 1_000_000L
                runCatching {
                    val client = newClient()
                    // YouTube and Reddit hide their tags from anything but a browser: their own preview
                    // endpoint instead (same site, same checks).
                    LinkPreviewRules.oEmbedEndpoint(link)?.let { endpoint ->
                        val (json, _) = get(client, endpoint, 64 * 1024, html = false, deadline, json = true) ?: return@runCatching null
                        val page = LinkPreviewRules.parseOEmbed(String(json, Charsets.UTF_8)) ?: return@runCatching null
                        val image = page.image?.let { get(client, it, LinkPreviewRules.MAX_IMAGE_BYTES, html = false, deadline)?.first }?.let(::thumbnail)
                        return@runCatching LinkPreview(link, page.title, page.summary, page.site, image)
                    }
                    val (bytes, finalUrl) = get(client, link, LinkPreviewRules.MAX_HTML_BYTES, html = true, deadline) ?: return@runCatching null
                    val page = LinkPreviewRules.page(String(bytes, Charsets.UTF_8), finalUrl)
                    val image = page.image?.let { get(client, it, LinkPreviewRules.MAX_IMAGE_BYTES, html = false, deadline)?.first }?.let(::thumbnail)
                    LinkPreview(link, page.title, page.summary, page.site, image)
                        .takeIf { it.title.isNotEmpty() || it.summary.isNotEmpty() }
                }.getOrNull()
            }
        }
    }

    /** Body (bounded) and the address it finally came from; null if refused or not what was asked. */
    private fun get(client: OkHttpClient, start: String, cap: Int, html: Boolean, deadline: Long, json: Boolean = false): Pair<ByteArray, String>? {
        var url = start
        repeat(4) { hop ->
            if (!LinkPreviewRules.fetchable(url)) return null
            val req = request(url, html).let { if (json) it.newBuilder().header("Accept", "application/json").build() else it }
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
                if (html && type.isNotEmpty() && !type.contains("html")) return null
                if (json) { if (type.isNotEmpty() && !type.contains("json")) return null }
                else if (!html && type.isNotEmpty() && !type.startsWith("image/")) return null
                if (body.contentLength() > cap && !html) return null
                val src = body.byteStream()
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = src.read(buf); if (n < 0) break
                    out.write(buf, 0, n)
                    // A long page is read only as far as its head needs; a large picture is refused.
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

    /** ≤ 300 px JPEG of the pixels only, within [LinkPreview.MAX_IMAGE_BYTES]; null if it can't be. */
    fun thumbnail(data: ByteArray): ByteArray? {
        // Checked BEFORE anything is decoded: an allowed format by its own header, and a pixel
        // size read from that header only.
        val format = SafeImage.sniff(data)
        if (format == SafeImage.Format.OTHER || format == SafeImage.Format.HEIF) return null
        val (w, h) = SafeImage.size(data) ?: return null
        if (!LinkPreviewRules.imageAllowed(format, w, h)) return null
        for ((edge, q) in listOf(300 to 60, 300 to 45, 220 to 45, 160 to 40)) {
            val jpeg = SafeImage.jpeg(data, edge, q) ?: return null
            if (jpeg.size <= LinkPreview.MAX_IMAGE_BYTES) return jpeg
        }
        return null
    }
}
