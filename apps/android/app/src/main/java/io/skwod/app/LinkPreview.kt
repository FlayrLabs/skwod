package io.skwod.app

import android.graphics.Bitmap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URI
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/** What a link preview card shows. */
data class LinkPreview(
    val url: String,
    val siteName: String?,
    val title: String,
    val description: String?,
    val imageUrl: String?,
)

/**
 * Link previews are made ON THIS PHONE (docs/SECURITY.md invariant 5): the Skwod server never
 * fetches a link for anyone. The phone loads the page itself, so the site sees this phone's IP
 * address, exactly as if the link had been opened; that is said in Preferences, where previews
 * can be turned off.
 *
 * Pure rules here (unit-tested in LinkPreviewRulesTest); network in [LinkPreviewFetcher].
 */
object LinkPreviewRules {
    const val MAX_HTML_BYTES = 512 * 1024
    const val MAX_IMAGE_BYTES = 3 * 1024 * 1024
    const val MAX_REDIRECTS = 4
    const val TIMEOUT_MS = 6_000
    const val MAX_TITLE = 160
    const val MAX_DESCRIPTION = 280

    private val LOCAL_SUFFIXES = listOf(".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".localhost")

    /**
     * May a preview be fetched from this address at all? https only, no user:password, the
     * standard port, and a public-looking host name. Never this phone (127.0.0.1 is Skwod's own
     * in-process connection), the home network, or a bare IP address.
     */
    fun hostAllowed(url: String): Boolean {
        val u = try { URI(url) } catch (_: Exception) { return false }
        if (!u.scheme.equals("https", ignoreCase = true)) return false
        if (u.rawUserInfo != null) return false
        if (u.port != -1 && u.port != 443) return false
        val host = u.host?.lowercase()?.trimEnd('.') ?: return false
        if (host.isEmpty() || !host.contains('.')) return false               // "router", "localhost"
        if (host == "localhost" || LOCAL_SUFFIXES.any { host.endsWith(it) }) return false
        if (host.startsWith("[") || host.contains(':')) return false          // IPv6 literal
        if (host.all { it.isDigit() || it == '.' }) return false              // IPv4 literal
        return true
    }

    /** Is this resolved address on the public internet (not this phone, the home network, or CGNAT)? */
    fun addressAllowed(b: ByteArray): Boolean = when (b.size) {
        4 -> {
            val a = b[0].toInt() and 0xFF; val c = b[1].toInt() and 0xFF
            !(a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 100 && c in 64..127) ||          // carrier-grade NAT (Tailscale lives here)
                (a == 169 && c == 254) ||              // link-local
                (a == 172 && c in 16..31) ||
                (a == 192 && c == 168) ||
                (a == 192 && c == 0 && (b[2].toInt() and 0xFF) == 0) ||
                (a == 198 && (c == 18 || c == 19)))
        }
        16 -> {
            val first = b[0].toInt() and 0xFF; val second = b[1].toInt() and 0xFF
            val allZeroTo = { n: Int -> (0 until n).all { b[it].toInt() == 0 } }
            val mappedV4 = allZeroTo(10) && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF
            when {
                mappedV4 -> addressAllowed(b.copyOfRange(12, 16))
                allZeroTo(15) -> false                                       // :: and ::1
                (first and 0xFE) == 0xFC -> false                            // fc00::/7 unique local
                first == 0xFE && (second and 0xC0) == 0x80 -> false          // fe80::/10 link-local
                first == 0xFF -> false                                       // multicast
                else -> true
            }
        }
        else -> false
    }

    private val META = Regex("""<meta\b[^>]*>""", RegexOption.IGNORE_CASE)
    private val ATTR = Regex("""([a-zA-Z:-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""")
    private val TITLE = Regex("""<title[^>]*>([\s\S]*?)</title>""", RegexOption.IGNORE_CASE)

    /** The card for a page, from its Open Graph / Twitter / plain tags; null when it has no title. */
    fun parse(html: String, pageUrl: String): LinkPreview? {
        val tags = HashMap<String, String>()
        for (m in META.findAll(html)) {
            val attrs = HashMap<String, String>()
            for (a in ATTR.findAll(m.value)) {
                val v = a.groupValues[3].ifEmpty { a.groupValues[4].ifEmpty { a.groupValues[5] } }
                attrs[a.groupValues[1].lowercase()] = v
            }
            val key = (attrs["property"] ?: attrs["name"])?.lowercase() ?: continue
            val content = attrs["content"] ?: continue
            if (key !in tags && content.isNotBlank()) tags[key] = content
        }
        fun tag(vararg keys: String) = keys.firstNotNullOfOrNull { tags[it] }?.let { clean(decodeEntities(it)) }?.takeIf { it.isNotEmpty() }
        val title = tag("og:title", "twitter:title")
            ?: TITLE.find(html)?.groupValues?.get(1)?.let { clean(decodeEntities(it)) }?.takeIf { it.isNotEmpty() }
            ?: return null
        val description = tag("og:description", "twitter:description", "description")
        val site = tag("og:site_name") ?: try { URI(pageUrl).host?.removePrefix("www.") } catch (_: Exception) { null }
        val image = tag("og:image:secure_url", "og:image", "twitter:image", "twitter:image:src")
            ?.let { resolve(pageUrl, it) }?.takeIf { hostAllowed(it) }
        return LinkPreview(pageUrl, site, title.take(MAX_TITLE), description?.take(MAX_DESCRIPTION), image)
    }

    fun resolve(base: String, ref: String): String? = try { URI(base).resolve(ref.trim()).toString() } catch (_: Exception) { null }

    private fun clean(s: String) = s.replace(Regex("\\s+"), " ").trim().filter { !it.isISOControl() }

    fun decodeEntities(s: String): String {
        if (!s.contains('&')) return s
        return Regex("&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp|#39);").replace(s) { m ->
            when (val e = m.groupValues[1]) {
                "amp" -> "&"; "lt" -> "<"; "gt" -> ">"; "quot" -> "\""; "apos", "#39" -> "'"; "nbsp" -> " "
                else -> {
                    val cp = if (e.startsWith("#x")) e.drop(2).toIntOrNull(16) else e.drop(1).toIntOrNull()
                    if (cp != null && Character.isValidCodePoint(cp) && cp >= 0x20) String(Character.toChars(cp)) else ""
                }
            }
        }
    }

    /**
     * Sites that hide their preview tags from anything but a full browser but publish an official
     * preview endpoint (oEmbed) instead: the endpoint for [url], or null for an ordinary page.
     */
    fun oEmbedEndpoint(url: String): String? {
        val u = try { URI(url) } catch (_: Exception) { return null }
        val host = u.host?.lowercase() ?: return null
        val q = java.net.URLEncoder.encode(url, "UTF-8")
        return when {
            host == "youtu.be" || host == "youtube.com" || host.endsWith(".youtube.com") ->
                "https://www.youtube.com/oembed?format=json&url=$q"
            (host == "reddit.com" || host.endsWith(".reddit.com")) && (u.path ?: "").contains("/comments/") ->
                "https://www.reddit.com/oembed?format=json&url=$q"
            else -> null
        }
    }

    /** The card from an oEmbed answer (title required; thumbnail only from an allowed https host). */
    fun parseOEmbed(json: String, pageUrl: String): LinkPreview? = try {
        val o = org.json.JSONObject(json)
        val title = clean(o.optString("title")).takeIf { it.isNotEmpty() }
        if (title == null) null else LinkPreview(
            url = pageUrl,
            siteName = clean(o.optString("provider_name")).takeIf { it.isNotEmpty() }?.replaceFirstChar { it.uppercase() },
            title = title.take(MAX_TITLE),
            description = clean(o.optString("author_name")).takeIf { it.isNotEmpty() },
            imageUrl = o.optString("thumbnail_url").takeIf { it.isNotEmpty() && hostAllowed(it) },
        )
    } catch (_: Exception) { null }

    /** The charset named in a Content-Type header, or UTF-8. */
    fun charset(contentType: String?): java.nio.charset.Charset =
        Regex("charset=([\\w-]+)", RegexOption.IGNORE_CASE).find(contentType ?: "")?.groupValues?.get(1)
            ?.let { try { java.nio.charset.Charset.forName(it) } catch (_: Exception) { null } } ?: Charsets.UTF_8
}

/**
 * Loads previews: one request per address at a time, results (and failures) remembered for this
 * run of the app, redirects followed by hand so every hop is checked again ([LinkPreviewRules]).
 */
object LinkPreviewFetcher {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pages = ConcurrentHashMap<String, Deferred<LinkPreview?>>()
    private val images = ConcurrentHashMap<String, Deferred<Bitmap?>>()
    private const val CACHE_MAX = 200

    /** A preview already loaded for [url], without waiting (so a card that's ready shows at once). */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    fun cached(url: String): LinkPreview? = pages[url]?.takeIf { it.isCompleted }?.let { d ->
        try { d.getCompleted() } catch (_: Exception) { null }
    }

    suspend fun preview(url: String): LinkPreview? {
        if (pages.size > CACHE_MAX) pages.clear()
        return pages.getOrPut(url) { scope.async { try { load(url) } catch (_: Throwable) { null } } }.await()
    }

    suspend fun image(url: String): Bitmap? {
        if (images.size > CACHE_MAX / 2) images.clear()
        return images.getOrPut(url) {
            scope.async {
                try {
                    val (bytes, type) = get(url, LinkPreviewRules.MAX_IMAGE_BYTES, accept = "image/*") ?: return@async null
                    if (type?.startsWith("image/", ignoreCase = true) != true) null else SafeImage.decodeInbound(bytes, 720)
                } catch (_: Throwable) { null }
            }
        }.await()
    }

    private fun load(url: String): LinkPreview? {
        LinkPreviewRules.oEmbedEndpoint(url)?.let { endpoint ->
            val (json, _) = get(endpoint, 64 * 1024, accept = "application/json") ?: return null
            return LinkPreviewRules.parseOEmbed(String(json, Charsets.UTF_8), url)
        }
        val (bytes, type) = get(url, LinkPreviewRules.MAX_HTML_BYTES, accept = "text/html,application/xhtml+xml") ?: return null
        if (type != null && !type.contains("html", ignoreCase = true)) return null
        return LinkPreviewRules.parse(String(bytes, LinkPreviewRules.charset(type)), url)
    }

    /** GET with every redirect hop re-checked; at most [max] bytes. Returns (body, content type). */
    private fun get(start: String, max: Int, accept: String): Pair<ByteArray, String?>? {
        var url = start
        repeat(LinkPreviewRules.MAX_REDIRECTS + 1) {
            if (!LinkPreviewRules.hostAllowed(url)) return null
            val host = URI(url).host
            val addrs = try { InetAddress.getAllByName(host) } catch (_: Exception) { return null }
            if (addrs.isEmpty() || addrs.any { !LinkPreviewRules.addressAllowed(it.address) }) return null
            val c = (URL(url).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = LinkPreviewRules.TIMEOUT_MS; readTimeout = LinkPreviewRules.TIMEOUT_MS
                useCaches = false
                // Honest about what it is; sites serve preview tags to it as readily as to a browser.
                setRequestProperty("User-Agent", "Mozilla/5.0 (compatible; SkwodLinkPreview/1.0)")
                setRequestProperty("Accept", accept)
                setRequestProperty("Accept-Language", "en")
            }
            try {
                val code = c.responseCode
                if (code in 300..399) {
                    url = c.getHeaderField("Location")?.let { LinkPreviewRules.resolve(url, it) } ?: return null
                    return@repeat
                }
                if (code !in 200..299) return null
                if (c.contentLengthLong > max * 4L) return null
                return readCapped(c.inputStream, max) to c.contentType
            } finally { c.disconnect() }
        }
        return null
    }

    private fun readCapped(input: InputStream, max: Int): ByteArray = input.use {
        val out = ByteArrayOutputStream(); val buf = ByteArray(16 * 1024)
        while (out.size() < max) { val n = it.read(buf, 0, minOf(buf.size, max - out.size())); if (n < 0) break; out.write(buf, 0, n) }
        out.toByteArray()
    }
}
