package io.skwod.app

import java.net.URI

/**
 * Link previews for the big sites whose pages don't say what they show to a plain request
 * (0.55). Pure, so the unit tests cover all of it; [LinkPreviewFetcher] does the network part,
 * with the same pinned, sender-only fetch as any page. The Apple app's `LinkPreviewProviders` is
 * the same, and both are tested against the same fixtures (`apps/link-preview-fixtures`).
 *
 * Measured with the fetcher's own requests (same user agent, headers and limits):
 *  - X serves its status pages with og: tags: the page is asked first. Only if it gives no
 *    picture or no text is a third party asked (`api.fxtwitter.com`, a public open-source
 *    service that reads a public post), then X's own oEmbed (text only).
 *  - YouTube's watch page has no tags in its first 512 KB: its oEmbed gives title, channel, thumbnail.
 *  - Reddit answers a plain request with a script challenge, its `.json` with 403: its oEmbed
 *    gives title and author, its embed page (`embed.reddit.com`) the post's picture.
 *  - TikTok's page has no tags and its oEmbed no title or picture: the page carries both in its
 *    own data (`"shareMeta"`, `"cover"`), read as plain JSON strings.
 *  - Instagram's post pages carry og: tags: the page itself, its <title> ignored.
 *
 * Only [ENDPOINT_HOSTS] are ever asked on a site's behalf, with the post's id rebuilt into a fixed
 * address (a share link's own query — `?s=`, `?t=`, `?si=`, `?igsh=` — never goes along), and a
 * provider's answer is believed about a picture only on that provider's own image hosts.
 */
object LinkPreviewProviders {
    enum class Provider(val id: String) { X("x"), YOUTUBE("youtube"), REDDIT("reddit"), TIKTOK("tiktok"), INSTAGRAM("instagram") }

    enum class Kind(val id: String, val isJson: Boolean = false) {
        PAGE("page"), FX_TWITTER("fxTwitter", true), X_OEMBED("xOEmbed", true), YOUTUBE_OEMBED("youtubeOEmbed", true),
        REDDIT_OEMBED("redditOEmbed", true), REDDIT_EMBED("redditEmbed"), TIKTOK_PAGE("tiktokPage"), RESOLVE("resolve");
        companion object { fun of(id: String) = entries.firstOrNull { it.id == id } }
    }

    data class Step(val kind: Kind, val url: String)
    data class Match(val provider: Provider, val steps: List<Step>)

    /** Every host a provider step may ask; a redirect from one of these may lead only to another. */
    val ENDPOINT_HOSTS = setOf(
        "x.com", "api.fxtwitter.com", "publish.x.com",
        "www.youtube.com",
        "www.reddit.com", "embed.reddit.com",
        "www.tiktok.com", "vm.tiktok.com", "vt.tiktok.com",
        "www.instagram.com",
    )

    /** Where a provider's answer may point for the picture (a page's own og:image: any public host). */
    fun imageHostAllowed(host: String, provider: Provider): Boolean {
        val h = host.lowercase()
        return when (provider) {
            Provider.X -> h == "pbs.twimg.com"
            Provider.YOUTUBE -> h == "i.ytimg.com"
            Provider.REDDIT -> h in setOf("i.redd.it", "preview.redd.it", "external-preview.redd.it")
            Provider.TIKTOK -> h.endsWith(".tiktokcdn.com") || h.endsWith(".tiktokcdn-us.com")
            Provider.INSTAGRAM -> h.endsWith(".cdninstagram.com") || h.endsWith(".fbcdn.net")
        }
    }

    /** May this step be fetched at all: a host in [ENDPOINT_HOSTS] and a fetchable address. */
    fun stepAllowed(step: Step): Boolean {
        val host = hostOf(step.url) ?: return false
        return host in ENDPOINT_HOSTS && LinkPreviewRules.fetchable(step.url)
    }

    /** May a provider's request (or a redirect it gives) go to [url]? Only to a listed host; null [hosts]: any. */
    fun hostListed(url: String, hosts: Set<String>?): Boolean = hosts == null || hostOf(url)?.let { it in hosts } == true

    internal fun hostOf(url: String): String? = try { URI(url).host?.lowercase() } catch (_: Exception) { null }

    // which site

    private val X_HOSTS = setOf("x.com", "www.x.com", "mobile.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com")
    private val YOUTUBE_HOSTS = setOf("youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com")
    private val REDDIT_HOSTS = setOf("reddit.com", "www.reddit.com", "old.reddit.com", "new.reddit.com", "np.reddit.com", "m.reddit.com", "sh.reddit.com")
    private val TIKTOK_HOSTS = setOf("tiktok.com", "www.tiktok.com", "m.tiktok.com")
    private val INSTAGRAM_HOSTS = setOf("instagram.com", "www.instagram.com")

    /** A big site's host (any page of it): its page is read for tags only, never its <title>. */
    fun isProviderHost(host: String): Boolean {
        val h = host.lowercase()
        return h in X_HOSTS || h in YOUTUBE_HOSTS || h == "youtu.be" || h in REDDIT_HOSTS || h == "redd.it" ||
            h in TIKTOK_HOSTS || h == "vm.tiktok.com" || h == "vt.tiktok.com" || h in INSTAGRAM_HOSTS
    }

    /** The steps for a link to one of the sites above, or null (any other link: its page). */
    fun match(link: String, fromRedirect: Boolean = false): Match? {
        val u = try { URI(link) } catch (_: Exception) { return null }
        if (!u.scheme.equals("https", ignoreCase = true) || u.rawUserInfo != null || (u.port != -1 && u.port != 443)) return null
        val host = u.host?.lowercase() ?: return null
        val parts = (u.rawPath ?: "").split('/').filter { it.isNotEmpty() }

        if (host in X_HOSTS) {
            var user = ""; var id = ""
            if (parts.size >= 3 && parts[0] == "i" && parts[1] == "status") { user = "i"; id = parts[2] }
            else if (parts.size >= 4 && parts[0] == "i" && parts[1] == "web" && parts[2] == "status") { user = "i"; id = parts[3] }
            else if (parts.size >= 3 && parts[1] in setOf("status", "statuses") && isHandle(parts[0])) { user = parts[0]; id = parts[2] }
            if (!isDigits(id, 25) || user.isEmpty()) return null
            val page = "https://x.com/$user/status/$id"
            return Match(Provider.X, listOf(
                Step(Kind.PAGE, page),
                Step(Kind.FX_TWITTER, "https://api.fxtwitter.com/$user/status/$id"),
                Step(Kind.X_OEMBED, "https://publish.x.com/oembed?url=${encoded(page)}&omit_script=1&dnt=true"),
            ))
        }

        if (host in YOUTUBE_HOSTS || host == "youtu.be") {
            val id = when {
                host == "youtu.be" -> parts.firstOrNull()
                parts.firstOrNull() == "watch" -> query(u.rawQuery, "v")
                parts.size >= 2 && parts[0] in setOf("shorts", "live", "embed", "v") -> parts[1]
                else -> null
            }
            if (id == null || !isYouTubeId(id)) return null
            val watch = "https://www.youtube.com/watch?v=$id"
            return Match(Provider.YOUTUBE, listOf(Step(Kind.YOUTUBE_OEMBED, "https://www.youtube.com/oembed?format=json&url=${encoded(watch)}")))
        }

        if (host in REDDIT_HOSTS || host == "redd.it") {
            // Only a link that names its subreddit: Reddit's oEmbed refuses `/comments/<id>` alone
            // and its embed page shows nothing for it (measured), and `redd.it` leads there.
            var sub: String? = null; var id: String? = null
            if (parts.size >= 4 && parts[0] == "r" && parts[2] == "comments") { sub = parts[1]; id = parts[3] }
            else if (parts.size >= 4 && parts[0] == "r" && parts[2] == "s" && isSubreddit(parts[1]) && isAlnum(parts[3], 20) && !fromRedirect) {
                return Match(Provider.REDDIT, listOf(Step(Kind.RESOLVE, "https://www.reddit.com/r/${parts[1]}/s/${parts[3]}")))
            }
            if (id == null || sub == null || !isRedditId(id) || !isSubreddit(sub)) return null
            val path = "r/$sub/comments/$id/"
            return Match(Provider.REDDIT, listOf(
                Step(Kind.REDDIT_OEMBED, "https://www.reddit.com/oembed?url=${encoded("https://www.reddit.com/$path")}"),
                Step(Kind.REDDIT_EMBED, "https://embed.reddit.com/$path"),
            ))
        }

        if (host in TIKTOK_HOSTS) {
            if (parts.size >= 3 && parts[0].startsWith("@") && isHandle(parts[0].drop(1), 40, dots = true) &&
                parts[1] in setOf("video", "photo") && isDigits(parts[2], 25)) {
                return Match(Provider.TIKTOK, listOf(Step(Kind.TIKTOK_PAGE, "https://www.tiktok.com/${parts[0]}/${parts[1]}/${parts[2]}")))
            }
            if (parts.size >= 2 && parts[0] == "t" && isAlnum(parts[1], 20) && !fromRedirect) {
                return Match(Provider.TIKTOK, listOf(Step(Kind.RESOLVE, "https://www.tiktok.com/t/${parts[1]}/")))
            }
            return null
        }
        if (host == "vm.tiktok.com" || host == "vt.tiktok.com") {
            if (parts.isEmpty() || !isAlnum(parts[0], 20) || fromRedirect) return null
            return Match(Provider.TIKTOK, listOf(Step(Kind.RESOLVE, "https://$host/${parts[0]}/")))
        }

        if (host in INSTAGRAM_HOSTS) {
            var kind: String? = null; var code: String? = null
            if (parts.size >= 2 && parts[0] in setOf("p", "reel", "reels", "tv")) { kind = parts[0]; code = parts[1] }
            else if (parts.size >= 3 && parts[1] in setOf("p", "reel")) { kind = parts[1]; code = parts[2] }
            if (kind == null || code == null || !isShortcode(code)) return null
            val k = if (kind == "reels") "reel" else kind
            return Match(Provider.INSTAGRAM, listOf(Step(Kind.PAGE, "https://www.instagram.com/$k/$code/")))
        }
        return null
    }

    // answers

    /** What one provider answer says. Strings tidied; the picture only on the provider's own image hosts. */
    fun parse(kind: Kind, body: ByteArray, url: String, provider: Provider?): LinkPreviewRules.Page {
        val text = String(body, Charsets.UTF_8)
        var title = ""; var summary = ""; var site = ""; var image: String? = null; var fallbacks = emptyList<String>()
        var author = ""; var heading: String? = null; var body: String? = null; var video = false
        when (kind) {
            Kind.PAGE -> {
                val p = LinkPreviewRules.page(text, url, metaOnly = provider != null || hostOf(url)?.let(::isProviderHost) == true)
                // A provider's own page (X, Instagram): its picture only from that provider's image hosts.
                val q = if (provider != null && p.image != null && imageFor(p.image, provider) == null) p.copy(image = null) else p
                return when (provider) {
                    Provider.X -> postFromXPage(q)
                    Provider.INSTAGRAM -> postFromInstagramPage(q, url)
                    else -> q
                }
            }
            Kind.FX_TWITTER -> {
                val tweet = obj(text)?.optJSONObject("tweet") ?: return LinkPreviewRules.Page()
                val user = tweet.optJSONObject("author")
                val name = str(user?.opt("name")); val handle = str(user?.opt("screen_name"))
                title = listOf(name, if (handle.isEmpty()) "" else "(@$handle)").filter { it.isNotEmpty() }.joinToString(" ")
                summary = str(tweet.opt("text"))
                site = "X"
                author = title; heading = ""; body = LinkPreviewRules.tidyText(summary)
                val media = tweet.optJSONObject("media")
                val all = media?.optJSONArray("all")
                val kinds = (0 until (all?.length() ?: 0)).map { str(all!!.optJSONObject(it)?.opt("type")) }
                video = (media?.optJSONArray("videos")?.length() ?: 0) > 0 || "video" in kinds || "gif" in kinds
                val photo = media?.optJSONArray("photos")?.optJSONObject(0)?.let { str(it.opt("url")) }
                val videoCover = media?.optJSONArray("videos")?.optJSONObject(0)?.let { str(it.opt("thumbnail_url")) }
                val any = media?.optJSONArray("all")?.optJSONObject(0)?.let { str(it.opt("thumbnail_url")).ifEmpty { str(it.opt("url")) } }
                val pictures = listOfNotNull(photo, videoCover, any, str(user?.opt("avatar_url"))).mapNotNull { imageFor(smallTwitterImage(it), Provider.X) }.distinct()
                image = pictures.firstOrNull()
                fallbacks = pictures.drop(1)
            }
            Kind.X_OEMBED -> {
                val o = obj(text) ?: return LinkPreviewRules.Page()
                title = str(o.opt("author_name")); summary = firstParagraphText(str(o.opt("html"))); site = "X"
                author = title; heading = ""; body = LinkPreviewRules.tidyText(firstParagraphText(str(o.opt("html")), keepBreaks = true))
            }
            Kind.YOUTUBE_OEMBED -> {
                val o = obj(text) ?: return LinkPreviewRules.Page()
                title = str(o.opt("title")); summary = str(o.opt("author_name")); site = "YouTube"
                image = imageFor(str(o.opt("thumbnail_url")), Provider.YOUTUBE)
                // The channel is the author line, not the text; oEmbed has no description.
                author = summary; body = ""; video = true
            }
            Kind.REDDIT_OEMBED -> {
                val o = obj(text) ?: return LinkPreviewRules.Page()
                title = str(o.opt("title"))
                val poster = str(o.opt("author_name"))
                val target = query(try { URI(url).rawQuery } catch (_: Exception) { null }, "url")?.let { java.net.URLDecoder.decode(it, "UTF-8") }
                val parts = target?.let { runCatching { URI(it).rawPath }.getOrNull() }?.split('/')?.filter { it.isNotEmpty() } ?: emptyList()
                val sub = if (parts.size >= 2 && parts[0] == "r") "r/${parts[1]}" else ""
                summary = listOf(sub, if (poster.isEmpty()) "" else "u/$poster").filter { it.isNotEmpty() }.joinToString(" · ")
                site = "Reddit"
                // The subreddit and poster are the author line; the post's text is in its embed page.
                author = summary
            }
            Kind.REDDIT_EMBED -> {
                image = redditEmbedImage(text)
                body = redditEmbedText(text)
                // A video post's embed has a player (its picture is the poster).
                video = text.indexOf("<shreddit-player", ignoreCase = true).let { it in 0 until LinkPreviewRules.MAX_HTML_BYTES }
            }
            Kind.TIKTOK_PAGE -> {
                val meta = text.indexOf("\"shareMeta\":{")
                if (meta >= 0) {
                    title = jsonString("\"title\":", text, meta, 64) ?: ""
                    summary = jsonString("\"desc\":", text, meta, 4096) ?: ""
                }
                image = jsonString("\"cover\":", text, 0, text.length)?.let { imageFor(it, Provider.TIKTOK) }
                site = "TikTok"
                // "<name> on TikTok" is the author; the handle is the link's own `@user`.
                val parts = (try { URI(url).rawPath } catch (_: Exception) { null } ?: "").split('/').filter { it.isNotEmpty() }
                val name = if (title.endsWith(" on TikTok")) title.removeSuffix(" on TikTok") else ""
                val handle = parts.firstOrNull()?.takeIf { it.startsWith("@") }?.drop(1) ?: ""
                author = authorLine(name, handle)
                heading = if (author.isEmpty()) null else ""
                body = LinkPreviewRules.tidyText(summary)
                video = parts.size >= 2 && parts[1] == "video"
            }
            Kind.RESOLVE -> return LinkPreviewRules.Page()
        }
        title = LinkPreviewRules.tidy(title); summary = LinkPreviewRules.tidy(summary); site = LinkPreviewRules.tidy(site)
        author = LinkPreviewRules.tidy(author)
        if (body == summary) body = null
        // A site's name alone says nothing about the post.
        if (title.isEmpty() && summary.isEmpty()) {
            site = ""; author = ""; heading = null
            if (kind != Kind.REDDIT_EMBED) { video = false; body = null }
        }
        return LinkPreviewRules.Page(title, summary, site, image, fallbacks, author, heading, body, video)
    }

    /** [into] with its empty parts filled from [from] (the earlier answer wins). */
    fun merge(into: LinkPreviewRules.Page, from: LinkPreviewRules.Page): LinkPreviewRules.Page {
        // Every other picture is kept, in order, as a fallback ([pictureCandidates]).
        val all = (listOfNotNull(into.image) + into.fallbacks + listOfNotNull(from.image) + from.fallbacks).distinct()
        return LinkPreviewRules.Page(
            into.title.ifEmpty { from.title }, into.summary.ifEmpty { from.summary }, into.site.ifEmpty { from.site },
            all.firstOrNull(), all.drop(1),
            into.author.ifEmpty { from.author }, into.heading ?: from.heading, into.body ?: from.body, into.video || from.video,
        )
    }

    /**
     * The pictures to try, in order: the page's picture then its fallbacks, an X picture first as
     * its small rendition and then as given. The first that can be fetched and made small is used;
     * a failed one never ends the preview.
     */
    fun pictureCandidates(p: LinkPreviewRules.Page, provider: Provider?): List<String> =
        (listOfNotNull(p.image) + p.fallbacks).flatMap { if (provider == Provider.X) listOf(smallTwitterImage(it), it) else listOf(it) }.distinct()

    /**
     * May a provider's picture be fetched from [url] — the picture itself AND every redirect it
     * gives: only that provider's image hosts (as the Apple app, audit L36). [provider] null (a
     * plain link's own page) means any host the usual checks allow.
     */
    fun pictureHopAllowed(url: String, provider: Provider?): Boolean {
        if (provider == null) return true
        return hostOf(url)?.let { imageHostAllowed(it, provider) } ?: false
    }

    /** Text and a picture: nothing more to ask for. */
    fun complete(p: LinkPreviewRules.Page) = (p.title.isNotEmpty() || p.summary.isNotEmpty()) && p.image != null

    /** Where a resolve step's redirect leads, if it is a post of the same site (not another short link). */
    fun resolved(location: String, provider: Provider): Match? {
        val m = match(location, fromRedirect = true) ?: return null
        return m.takeIf { it.provider == provider && it.steps.none { s -> s.kind == Kind.RESOLVE } }
    }

    // post text and author (rich previews)

    /** "Name (@handle)", or whichever of them is known. */
    fun authorLine(name: String, handle: String): String {
        val n = name.trim(); val h = handle.trim()
        if (h.isEmpty()) return n
        if (n.isEmpty() || n == h) return "@$h"
        return "$n (@$h)"
    }

    /** X's own page: og:title "Name (@handle) on X" is the author line; the post has no title of its own. */
    fun postFromXPage(p: LinkPreviewRules.Page): LinkPreviewRules.Page {
        var q = p
        for (suffix in listOf(" on X", " on Twitter")) if (p.title.endsWith(suffix)) { q = q.copy(author = p.title.removeSuffix(suffix), heading = ""); break }
        val img = p.image
        if (img != null && listOf("/ext_tw_video_thumb/", "/amplify_video_thumb/", "/tweet_video_thumb/").any { img.contains(it) }) q = q.copy(video = true)
        return q
    }

    /**
     * Instagram's own page: og:title is `<name> on Instagram: "<caption>"` and its description
     * `<likes>, <comments> - <handle> on <date>: "<caption>"`. The caption (the longer of the two)
     * is the text, the name and handle the author line; the post has no title of its own.
     */
    fun postFromInstagramPage(p: LinkPreviewRules.Page, url: String): LinkPreviewRules.Page {
        fun caption(s: String): String? {
            val open = s.indexOf(": \""); if (open < 0) return null
            return s.substring(open + 3).removeSuffix("\"")
        }
        val rawTitle = p.title; val rawText = p.body ?: p.summary
        val marker = rawTitle.indexOf(" on Instagram: "); if (marker < 0) return p
        val name = rawTitle.substring(0, marker)
        var handle = ""
        val dash = rawText.indexOf(" - ")
        if (dash >= 0) {
            val on = rawText.indexOf(" on ", dash + 3)
            if (on >= 0) rawText.substring(dash + 3, on).takeIf { isHandle(it, 30, dots = true) }?.let { handle = it }
        }
        val fromText = caption(rawText) ?: ""; val fromTitle = caption(rawTitle) ?: ""
        val best = if (fromText.length >= fromTitle.length) fromText else fromTitle
        val parts = (try { URI(url).rawPath } catch (_: Exception) { null } ?: "").split('/').filter { it.isNotEmpty() }
        return p.copy(author = authorLine(name, handle), heading = "",
            body = if (best.isNotEmpty()) LinkPreviewRules.tidyText(best) else p.body,
            video = p.video || parts.any { it == "reel" || it == "reels" || it == "tv" })
    }

    // helpers

    /** X's original-size picture can be megabytes: its small rendition (≤ 680 px) is asked. */
    fun smallTwitterImage(s: String): String {
        val u = try { URI(s) } catch (_: Exception) { return s }
        // A post's photo, and a video's or GIF's cover: their large renditions can pass the 1 MB cap.
        val renditions = listOf("/media/", "/ext_tw_video_thumb/", "/amplify_video_thumb/", "/tweet_video_thumb/")
        if (u.host != "pbs.twimg.com" || renditions.none { u.rawPath?.startsWith(it) == true }) return s
        val items = (u.rawQuery ?: "").split('&').filter { it.isNotEmpty() && !it.startsWith("name=") && it != "name" } + "name=small"
        return "https://pbs.twimg.com${u.rawPath}?${items.joinToString("&")}"
    }

    /** The post's picture in Reddit's embed page: the first <img> after the title on Reddit's own image hosts. */
    fun redditEmbedImage(html: String): String? {
        val s = if (html.length > LinkPreviewRules.MAX_HTML_BYTES) html.substring(0, LinkPreviewRules.MAX_HTML_BYTES) else html
        var pos = s.indexOf("id=\"embed-title\"", ignoreCase = true).coerceAtLeast(0)
        while (true) {
            val open = LinkPreviewRules.tagAt(s, "<img", pos)
            if (open < 0) return null
            val close = LinkPreviewRules.tagEnd(s, open + 4)
            if (close < 0) return null
            val src = LinkPreviewRules.attributes(s.substring(open + 4, close))["src"]
            pos = close + 1
            src?.let { imageFor(LinkPreviewRules.decodeEntities(it), Provider.REDDIT) }?.let { return it }
        }
    }

    /**
     * A text post's own text in Reddit's embed page (the `…-post-rtjson-content` block), line breaks
     * kept, tags removed, entities decoded; null if there is none. Forward searches only, over at most
     * [LinkPreviewRules.MAX_HTML_BYTES], and at most 64 K chars of the block.
     */
    fun redditEmbedText(html: String): String? {
        val s = if (html.length > LinkPreviewRules.MAX_HTML_BYTES) html.substring(0, LinkPreviewRules.MAX_HTML_BYTES) else html
        val needle = "-post-rtjson-content\""
        val marker = s.indexOf(needle, ignoreCase = true); if (marker < 0) return null
        val gt = LinkPreviewRules.tagEnd(s, marker + needle.length); if (gt < 0) return null
        val end = minOf(s.length, gt + 1 + 64 * 1024)
        val close = s.indexOf("</div", gt + 1, ignoreCase = true); if (close < 0 || close > end) return null
        return blockText(s.substring(gt + 1, close)).ifEmpty { null }
    }

    /** HTML as plain text: a paragraph or heading ends with an empty line, a line break or list item with a line break; other tags go, and the page's own line breaks are spaces. */
    fun blockText(html: String): String {
        val out = StringBuilder(); var inTag = false; val tag = StringBuilder()
        for (c in html) {
            if (c == '<') { inTag = true; tag.setLength(0); continue }
            if (inTag) {
                if (c == '>') {
                    inTag = false
                    val t = tag.toString().lowercase()
                    when {
                        t.startsWith("/p") || t.startsWith("/h") || t.startsWith("/blockquote") -> out.append("\n\n")
                        t.startsWith("br") || t.startsWith("/li") -> out.append('\n')
                        t.startsWith("li") -> out.append("\n• ")
                        else -> out.append(' ')
                    }
                } else if (tag.length < 12) tag.append(c)
                continue
            }
            // The page's own line breaks are layout, not text.
            out.append(if (c == '\n' || c == '\r' || c == '\t') ' ' else c)
        }
        return LinkPreviewRules.tidyText(LinkPreviewRules.decodeEntities(out.toString()))
    }

    /** The text of an oEmbed html's first <p>, tags removed and entities decoded. */
    fun firstParagraphText(html: String, keepBreaks: Boolean = false): String {
        val open = html.indexOf("<p"); if (open < 0) return ""
        val gt = html.indexOf('>', open); if (gt < 0) return ""
        val close = html.indexOf("</p>", gt); if (close < 0) return ""
        val out = StringBuilder(); var inTag = false; val tag = StringBuilder()
        for (c in html.substring(gt + 1, close)) {
            when {
                c == '<' -> { inTag = true; tag.setLength(0) }
                c == '>' -> {
                    inTag = false
                    val name = tag.toString().lowercase().trim('/', ' ')
                    // keepBreaks: a <br> becomes a line break (the full text, rich previews).
                    out.append(if (keepBreaks && (name == "br" || name.startsWith("br "))) '\n' else ' ')
                }
                inTag -> if (tag.length < 8) tag.append(c)
                else -> out.append(c)
            }
        }
        return LinkPreviewRules.decodeEntities(out.toString())
    }

    /** The JSON string value right after the first [key] at or after [from] (within [within] chars), decoded; at most 8 K chars. */
    fun jsonString(key: String, s: String, from: Int, within: Int): String? {
        val k = s.indexOf(key, from)
        if (k < 0 || k - from > within) return null
        var i = k + key.length
        while (i < s.length && (s[i] == ' ' || s[i] == '\t')) i++
        if (i >= s.length || s[i] != '"') return null
        var j = i + 1
        val limit = minOf(s.length, i + 8 * 1024)
        while (j < limit && s[j] != '"') j += if (s[j] == '\\') 2 else 1
        if (j >= limit) return null
        return try { org.json.JSONTokener(s.substring(i, j + 1)).nextValue() as? String } catch (_: Exception) { null }
    }

    private fun imageFor(s: String, provider: Provider): String? {
        val t = s.trim()
        if (!LinkPreviewRules.fetchable(t)) return null
        val host = hostOf(t) ?: return null
        return t.takeIf { imageHostAllowed(host, provider) }
    }

    private fun obj(text: String): org.json.JSONObject? = try {
        org.json.JSONTokener(text).nextValue() as? org.json.JSONObject
    } catch (_: Exception) { null }

    private fun str(v: Any?): String = v as? String ?: ""

    private fun encoded(s: String) = buildString {
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xFF
            if (c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code || c.toChar() in "-._~") append(c.toChar())
            else append("%%%02X".format(c))
        }
    }

    private fun query(raw: String?, name: String): String? =
        raw?.split('&')?.firstOrNull { it.startsWith("$name=") }?.substringAfter('=')

    private fun ascii(s: String, max: Int, ok: (Char) -> Boolean) = s.isNotEmpty() && s.length <= max && s.all { it.code < 128 && ok(it) }
    fun isDigits(s: String, max: Int) = ascii(s, max) { it in '0'..'9' }
    fun isAlnum(s: String, max: Int) = ascii(s, max) { it.isLetterOrDigit() }
    fun isHandle(s: String, max: Int = 15, dots: Boolean = false) = ascii(s, max) { it.isLetterOrDigit() || it == '_' || (dots && it == '.') }
    fun isYouTubeId(s: String) = s.length == 11 && ascii(s, 11) { it.isLetterOrDigit() || it == '_' || it == '-' }
    fun isRedditId(s: String) = ascii(s, 12) { it in 'a'..'z' || it in '0'..'9' }
    fun isSubreddit(s: String) = s.length >= 2 && isHandle(s, 21)
    fun isShortcode(s: String) = s.length >= 5 && ascii(s, 40) { it.isLetterOrDigit() || it == '_' || it == '-' }
}
