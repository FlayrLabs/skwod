package io.skwod.app

import java.net.URI

/**
 * Build 54: a link preview — the page's title, description and a small picture — made by the
 * SENDER's device and carried inside the end-to-end encrypted message. Recipients never fetch
 * the page or its picture. Same format as the Apple app (`LinkPreviewWire.swift`).
 */
data class LinkPreview(
    val url: String,
    val title: String,
    val summary: String = "",
    val site: String = "",
    /** A small JPEG made on the sender's device (≤ 300 px, metadata-free), or null. */
    val image: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean = other is LinkPreview && url == other.url && title == other.title &&
        summary == other.summary && site == other.site && image.contentEquals(other.image)
    override fun hashCode() = listOf(url, title, summary, site).hashCode() * 31 + (image?.contentHashCode() ?: 0)

    companion object {
        const val MAX_TITLE = 200
        const val MAX_SUMMARY = 300
        const val MAX_SITE = 80
        const val MAX_URL = 2048
        const val MAX_IMAGE_BYTES = 9 * 1024
    }
}

/**
 * Where a preview rides: the core's message record is decoded strictly (a new field would make
 * older devices refuse the whole message), so it rides in the text as an invisible trailer like
 * the mentions' ([Mentions]): a space, U+2063, then `P1` + ASCII JSON as Unicode TAG characters,
 * BEFORE any mention trailer, which stays last. 0.53 apps take only the last trailer: alone,
 * the preview's is stripped; before mentions, it stays invisible and the mentions still work.
 * The space stops an older app's link detection at the link.
 *
 * JSON: `{"u":url,"t":title,"d":summary,"s":site,"i":base64 JPEG}` (`d`, `s`, `i` optional).
 */
object LinkPreviewWire {
    const val PREFIX = "P1"
    private const val SEPARATOR = '\u2063'
    private const val TAG_BASE = 0xE0000
    const val MAX_TRAILER = 16 * 1024
    /** The core's limit on a message's text, in UTF-8 bytes (`skwod_sync::MAX_TEXT`). */
    const val MAX_MESSAGE_BYTES = 150 * 1024
    /** Room kept for a mention trailer after the preview (4096 tags + separator). */
    const val MENTION_ROOM = 4096 * 4 + 3

    private fun isTag(cp: Int) = cp in (TAG_BASE + 0x20)..(TAG_BASE + 0x7E)

    /** [text] with [preview] appended invisibly (unchanged if it can't be carried). */
    fun attach(text: String, preview: LinkPreview): String {
        val p = sanitized(preview, text) ?: return text
        val o = org.json.JSONObject()
        o.put("u", p.url); o.put("t", p.title)
        if (p.summary.isNotEmpty()) o.put("d", p.summary)
        if (p.site.isNotEmpty()) o.put("s", p.site)
        p.image?.let { o.put("i", java.util.Base64.getEncoder().encodeToString(it)) }
        val ascii = PREFIX + asciiEscaped(o.toString().replace("\\/", "/"))
        if (ascii.length > MAX_TRAILER) return text
        val sb = StringBuilder(text)
        if (text.isNotEmpty() && !text.last().isWhitespace()) sb.append(' ')
        sb.append(SEPARATOR)
        for (ch in ascii) sb.appendCodePoint(TAG_BASE + ch.code)
        // A preview never costs the message itself: past the limit, the text goes without it.
        val out = sb.toString()
        return if (out.toByteArray(Charsets.UTF_8).size + MENTION_ROOM <= MAX_MESSAGE_BYTES) out else text
    }

    data class Separated(val rest: String, val preview: LinkPreview?)

    /**
     * A received text without its preview trailer ([Separated.rest], any mention trailer kept)
     * and what that carried, if readable and for an https address in the shown text. Ours is
     * the last trailer, or the one just before a mention trailer; it is always removed.
     */
    fun separate(raw: String): Separated {
        var end = raw.length
        repeat(2) {
            val sep = raw.lastIndexOf(SEPARATOR, end - 1)
            if (sep < 0) return Separated(raw, null)
            val cps = raw.substring(sep + 1, end).codePoints().toArray()
            if (cps.isEmpty() || !cps.all(::isTag)) return Separated(raw, null)
            val ascii = String(CharArray(cps.size) { (cps[it] - TAG_BASE).toChar() })
            if (ascii.startsWith(PREFIX)) {
                var start = sep
                if (start > 0 && raw[start - 1] == ' ') start--
                val rest = raw.substring(0, start) + raw.substring(end)
                return Separated(rest, read(ascii, Mentions.decode(rest).text, cps.size))
            }
            end = sep
        }
        return Separated(raw, null)
    }

    private fun read(ascii: String, shown: String, size: Int): LinkPreview? {
        if (size > MAX_TRAILER) return null
        return try {
            val o = org.json.JSONObject(ascii.substring(PREFIX.length))
            val url = o.opt("u") as? String ?: return null
            val title = o.opt("t") as? String ?: return null
            val image = when (val i = o.opt("i")) {
                null -> null
                is String -> {
                    if (i.length > (LinkPreview.MAX_IMAGE_BYTES + 2) / 3 * 4) return null
                    java.util.Base64.getDecoder().decode(i)
                }
                else -> return null
            }
            sanitized(LinkPreview(url, title, o.opt("d") as? String ?: "", o.opt("s") as? String ?: "", image), shown)
        } catch (_: Exception) { null }
    }

    /** The preview as it may be shown, or null: an https address in [text], strings bounded and flattened. */
    fun sanitized(p: LinkPreview, text: String): LinkPreview? {
        if (p.url.length > LinkPreview.MAX_URL || p.url !in linkTokens(text)) return null
        val u = try { URI(p.url) } catch (_: Exception) { return null }
        if (!u.scheme.equals("https", ignoreCase = true) || originHost(p.url) == null || u.rawUserInfo != null) return null
        fun clean(s: String, max: Int): String {
            val flat = buildString {
                s.codePoints().forEach { c ->
                    when {
                        Character.getType(c) == Character.FORMAT.toInt() -> {}   // bidi overrides, zero-width, tags
                        Character.isISOControl(c) || c == 0x2028 || c == 0x2029 -> append(' ')
                        else -> appendCodePoint(c)
                    }
                }
            }
            return flat.split(' ').filter { it.isNotEmpty() }.joinToString(" ").take(max)
        }
        val out = LinkPreview(p.url, clean(p.title, LinkPreview.MAX_TITLE), clean(p.summary, LinkPreview.MAX_SUMMARY),
            clean(p.site, LinkPreview.MAX_SITE), p.image?.takeIf { it.size <= LinkPreview.MAX_IMAGE_BYTES })
        return if (out.title.isEmpty() && out.summary.isEmpty()) null else out
    }

    private fun asciiEscaped(json: String) = buildString {
        for (c in json) if (c.code < 0x80) append(c) else append("\\u%04x".format(c.code))
    }

    /**
     * The https links a message text shows as themselves: what the message's own link detection
     * ([LinkPolicy.pieces]) makes a link whose visible text IS the address. A card is shown
     * only for one of these — never for a substring of a longer address or a label that points
     * elsewhere.
     */
    fun linkTokens(text: String): List<String> = LinkPolicy.pieces(text).filterIsInstance<LinkPolicy.Piece.Link>()
        .filter { it.shownTarget == null && it.label == it.url && it.url.startsWith("https://", ignoreCase = true) }
        .map { it.url }

    /** The first https address in the composer's text that the message will show as a link. */
    fun firstLink(text: String): String? = linkTokens(text).firstOrNull { originHost(it) != null }

    /** The card's origin line: its own address's host, lowercased, plain ASCII only (punycode). */
    fun originHost(url: String): String? {
        val host = try { URI(url).host } catch (_: Exception) { null } ?: return null
        val h = host.lowercase()
        return h.takeIf { it.isNotEmpty() && it.all { c -> c in 'a'..'z' || c in '0'..'9' || c in "-.:[]" } }
    }
}

/** Which addresses the sender's device asks for a preview, and what it reads from a page. Pure. */
object LinkPreviewRules {
    const val MAX_HTML_BYTES = 512 * 1024
    const val MAX_IMAGE_BYTES = 1024 * 1024
    /** A page's picture larger than this (in pixels, from its header) is not decoded at all. */
    const val MAX_IMAGE_PIXELS = 16_000_000L

    /**
     * May a page's picture be decoded for the card? Only JPEG, PNG, WebP and GIF — by the bytes'
     * own header, never the server's Content-Type — and at most [MAX_IMAGE_PIXELS]. The page
     * chooses this picture, so nothing else reaches the decoder (0.54 review L6). Pure.
     */
    fun imageAllowed(format: SafeImage.Format, width: Int, height: Int): Boolean =
        format in setOf(SafeImage.Format.JPEG, SafeImage.Format.PNG, SafeImage.Format.WEBP, SafeImage.Format.ANIMATED_WEBP, SafeImage.Format.GIF) &&
            width > 0 && height > 0 && width.toLong() * height.toLong() <= MAX_IMAGE_PIXELS

    /**
     * Is a proxy configured for [link]? Then nothing is fetched — neither around the proxy nor
     * through it — as on Apple. [selected] is what the system's proxy selector answers (null if
     * it could not be asked: counted as a proxy, fail closed); [property] reads the JVM proxy
     * properties Android sets from the network's proxy. Pure.
     */
    fun proxyConfigured(selected: List<java.net.Proxy>?, property: (String) -> String?): Boolean =
        selected == null || selected.any { it.type() != java.net.Proxy.Type.DIRECT } ||
            listOf("http.proxyHost", "https.proxyHost", "socksProxyHost").any { !property(it).isNullOrBlank() }
    /** The whole preview — every request, picture included (5 s until 0.54; a big site may take two small requests first). */
    const val TIMEOUT_MS = 8_000
    /** A provider's answer (oEmbed, a post's JSON) larger than this is refused. */
    const val MAX_JSON_BYTES = 128 * 1024
    const val USER_AGENT = "Mozilla/5.0 (compatible; LinkPreview)"

    /** [fallbacks]: the post's other pictures, tried in order when [image] fails (a later answer's, the author's). */
    data class Page(val title: String = "", val summary: String = "", val site: String = "", val image: String? = null,
                    val fallbacks: List<String> = emptyList())

    /**
     * May the device ask this host at all (before DNS)? Fails closed: a local name, a zone id,
     * an address the OS might read differently (`0177.0.0.1`, `0x7f.1`, `127.1`, `2130706433`),
     * an unparsable `:` host, or a literal that is not public. Passing this is not enough:
     * every resolved address, and the address actually connected to, are checked too
     * ([LinkPreviewFetcher]).
     */
    fun hostAllowed(host: String): Boolean {
        var h = host.lowercase()
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length - 1)
        h = h.trimEnd('.')
        if (h.isEmpty() || h == "localhost" || h.contains('%')) return false
        if (h.contains(':')) return ipv6(h)?.let(::publicAddress) ?: false
        for (suffix in listOf(".local", ".localhost", ".internal", ".lan", ".home", ".arpa", ".onion")) if (h.endsWith(suffix)) return false
        if (!h.contains('.')) return false
        val last = h.substringAfterLast('.')
        if (last.all { it in '0'..'9' } || last.startsWith("0x")) return ipv4(h)?.let(::publicAddress) ?: false
        return true
    }

    /** A dotted quad as inet_pton reads it: four decimal parts, 0–255, no leading zeros. */
    fun ipv4(s: String): ByteArray? {
        val parts = s.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for ((i, p) in parts.withIndex()) {
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' } || (p.length > 1 && p[0] == '0')) return null
            val v = p.toInt(); if (v > 255) return null
            out[i] = v.toByte()
        }
        return out
    }

    /** A literal IPv6 address (hex, ':' and a dotted tail only — never a DNS lookup), or null. */
    fun ipv6(s: String): ByteArray? {
        if (!s.contains(':') || s.contains('%') || !s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) return null
        return try { java.net.InetAddress.getByName("[$s]").address } catch (_: Exception) { null }
    }

    /**
     * Public internet only. IPv4: not 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
     * 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4.
     * IPv6: global unicast 2000::/3 only, minus Teredo 2001::/32, 6to4 2002::/16 and
     * documentation 2001:db8::/32; `::ffff:a.b.c.d` and NAT64 `64:ff9b::a.b.c.d` are judged as
     * their IPv4 address.
     */
    fun publicAddress(b: ByteArray): Boolean {
        fun u(i: Int) = b[i].toInt() and 0xFF
        if (b.size == 4) {
            val a = u(0); val c = u(1)
            return when {
                a == 0 || a == 10 || a == 127 -> false
                a == 100 && c in 64..127 -> false
                a == 169 && c == 254 -> false
                a == 172 && c in 16..31 -> false
                a == 192 && c == 168 -> false
                a == 192 && c == 0 && (u(2) == 0 || u(2) == 2) -> false
                a == 198 && c in 18..19 -> false
                a == 198 && c == 51 && u(2) == 100 -> false
                a == 203 && c == 0 && u(2) == 113 -> false
                else -> a < 224
            }
        }
        if (b.size != 16) return false
        if ((0 until 10).all { u(it) == 0 } && u(10) == 0xFF && u(11) == 0xFF) return publicAddress(b.copyOfRange(12, 16))
        // NAT64, the well-known prefix 64:ff9b::/96 only: judged as the IPv4 address it carries.
        if (u(0) == 0 && u(1) == 0x64 && u(2) == 0xFF && u(3) == 0x9B && (4 until 12).all { u(it) == 0 }) return publicAddress(b.copyOfRange(12, 16))
        if (u(0) and 0xE0 != 0x20) return false                                       // 2000::/3 only
        if (u(0) == 0x20 && u(1) == 0x01 && u(2) == 0 && u(3) == 0) return false       // Teredo
        if (u(0) == 0x20 && u(1) == 0x01 && u(2) == 0x0D && u(3) == 0xB8) return false // documentation
        if (u(0) == 0x20 && u(1) == 0x02) return false                                 // 6to4
        return true
    }

    /** https, an allowed host, the default port, no credentials. */
    fun fetchable(url: String): Boolean {
        val u = try { URI(url) } catch (_: Exception) { return false }
        if (!u.scheme.equals("https", ignoreCase = true) || u.rawUserInfo != null) return false
        val host = u.rawAuthority?.let { it.substringAfterLast('@') }?.let { a ->
            if (a.startsWith("[")) a.substringBefore(']') + "]" else a.substringBefore(':')
        } ?: return false
        if (u.host == null) return false
        if (!hostAllowed(host)) return false
        return u.port == -1 || u.port == 443
    }

    /**
     * Only this much of a page (in characters, from the start) is ever parsed. The parse is plain
     * index searches — no regular expression — so it is linear in this, whatever the page holds
     * (thousands of unclosed `<title>` or `<meta` tags included).
     */
    const val MAX_PARSED_CHARS = 64 * 1024

    private fun wordChar(c: Char) = c.isLetterOrDigit() || c == '_'

    /** Where the next `<name` tag starts at or after [from] (the name ends there), or -1. */
    internal fun tagAt(s: String, name: String, from: Int): Int {
        var i = from
        while (true) {
            val at = s.indexOf(name, i, ignoreCase = true)
            if (at < 0) return -1
            val after = at + name.length
            if (after >= s.length || !wordChar(s[after])) return at
            i = after
        }
    }

    private fun nameChar(c: Char) = c in 'a'..'z' || c in 'A'..'Z' || c == '_' || c == ':' || c == '.' || c == '-'

    /** A tag's attributes (`name=value`, quoted or not), read in one pass. */
    internal fun attributes(t: String): Map<String, String> {
        val out = HashMap<String, String>()
        var i = 0
        val n = t.length
        while (i < n) {
            if (!nameChar(t[i])) { i++; continue }
            val ns = i
            while (i < n && nameChar(t[i])) i++
            val name = t.substring(ns, i)
            var j = i
            while (j < n && t[j].isWhitespace()) j++
            if (j >= n || t[j] != '=') continue
            j++
            while (j < n && t[j].isWhitespace()) j++
            if (j >= n) break
            val q = t[j]
            val value: String
            if (q == '"' || q == '\'') {
                val close = t.indexOf(q, j + 1)
                if (close < 0) { i = j + 1; continue }
                value = t.substring(j + 1, close); i = close + 1
            } else {
                val vs = j
                while (j < n && !t[j].isWhitespace() && t[j] != '"' && t[j] != '\'' && t[j] != '>') j++
                if (j == vs) { i = j + 1; continue }
                value = t.substring(vs, j); i = j
            }
            out[name.lowercase()] = value
        }
        return out
    }

    /** Where the tag whose attributes start at [from] ends: the first `>` not inside a quoted value; -1 if it never closes. */
    internal fun tagEnd(s: String, from: Int, to: Int = s.length): Int {
        var i = from
        var afterEquals = false
        while (i < to) {
            val c = s[i]
            if (c == '>') return i
            if (c == '=') { afterEquals = true; i++; continue }
            if (afterEquals && (c == '"' || c == '\'')) {
                val k = s.indexOf(c, i + 1)
                if (k < 0 || k >= to) return -1
                i = k + 1; afterEquals = false; continue
            }
            if (!(c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\u000C')) afterEquals = false
            i++
        }
        return -1
    }

    /**
     * Title, description, site and picture address: og: first, then twitter:, then
     * <title>/description, then `<link rel="image_src">`. [metaOnly] (a big site's page,
     * [LinkPreviewProviders]): only its og:/twitter: tags count, never its <title> (on a login wall
     * or a bot check that is just the site's name, a junk card).
     */
    fun page(html: String, base: String, metaOnly: Boolean = false): Page {
        val capped = if (html.length > MAX_PARSED_CHARS) html.substring(0, MAX_PARSED_CHARS) else html
        val bodyAt = tagAt(capped, "<body", 0)
        val head = if (bodyAt >= 0) capped.substring(0, bodyAt) else capped
        val metas = HashMap<String, String>()
        var at = 0
        while (true) {
            val m = tagAt(head, "<meta", at)
            if (m < 0) break
            val close = tagEnd(head, m + 5)
            if (close < 0) break
            val attrs = attributes(head.substring(m + 5, close))
            at = close + 1
            val content = attrs["content"] ?: continue
            // `property` (Open Graph) and `name` (Twitter cards, description): either, in either
            // order; a tag naming both is read under both.
            for (key in listOfNotNull(attrs["property"], attrs["name"])) metas.putIfAbsent(key.lowercase(), decodeEntities(content))
        }
        var imageSrc: String? = null
        at = 0
        while (imageSrc == null) {
            val l = tagAt(head, "<link", at)
            if (l < 0) break
            val close = tagEnd(head, l + 5)
            if (close < 0) break
            val attrs = attributes(head.substring(l + 5, close))
            at = close + 1
            if (attrs["rel"]?.lowercase()?.split(' ')?.contains("image_src") == true) imageSrc = attrs["href"]?.let(::decodeEntities)
        }
        fun first(keys: List<String>) = keys.firstNotNullOfOrNull { k -> metas[k]?.takeIf { it.isNotBlank() } } ?: ""
        var title = first(listOf("og:title", "twitter:title"))
        if (title.isEmpty() && !metaOnly) {
            // The first `<title`, the next `>`, the next `</title>` — nothing else is tried.
            val t = tagAt(head, "<title", 0)
            val gt = if (t >= 0) head.indexOf('>', t + 6) else -1
            val end = if (gt >= 0) head.indexOf("</title>", gt + 1, ignoreCase = true) else -1
            if (end >= 0) title = decodeEntities(head.substring(gt + 1, end))
        }
        val image = first(listOf("og:image:secure_url", "og:image", "og:image:url", "twitter:image", "twitter:image:src"))
            .ifEmpty { imageSrc ?: "" }
        val summary = first(if (metaOnly) listOf("og:description", "twitter:description") else listOf("og:description", "twitter:description", "description"))
        return Page(tidy(title), tidy(summary), tidy(first(listOf("og:site_name"))), resolvedImage(image, base))
    }

    internal fun tidy(s: String) = s.split(' ', '\t', '\n', '\r', '\u000B', '\u000C').filter { it.isNotEmpty() }.joinToString(" ")

    /** A picture address as written on a page, resolved against the page's address; null unless fetchable. */
    fun resolvedImage(raw: String, base: String): String? = raw.trim().takeIf { it.isNotEmpty() }
        ?.let { runCatching { URI(base).resolve(it).toString() }.getOrNull() }
        ?.takeIf(::fetchable)

    private val NAMED = mapOf("amp" to "&", "lt" to "<", "gt" to ">", "quot" to "\"", "apos" to "'", "nbsp" to " ",
        "ndash" to "–", "mdash" to "—", "hellip" to "…", "rsquo" to "’", "lsquo" to "‘", "rdquo" to "”", "ldquo" to "“", "middot" to "·",
        "bull" to "•", "laquo" to "«", "raquo" to "»", "copy" to "©", "reg" to "®", "trade" to "™")

    fun decodeEntities(s: String): String {
        if (!s.contains('&')) return s
        val out = StringBuilder()
        var i = 0
        while (i < s.length) {
            if (s[i] == '&') {
                val semi = s.indexOf(';', i)
                if (semi in (i + 2)..(i + 12)) {
                    val name = s.substring(i + 1, semi)
                    val cp = when {
                        name.startsWith("#x", true) -> name.substring(2).toIntOrNull(16)
                        name.startsWith("#") -> name.substring(1).toIntOrNull()
                        else -> null
                    }
                    val rep = if (cp != null && Character.isValidCodePoint(cp)) String(Character.toChars(cp)) else NAMED[name.lowercase()]
                    if (rep != null) { out.append(rep); i = semi + 1; continue }
                }
            }
            out.append(s[i]); i++
        }
        return out.toString()
    }
}
