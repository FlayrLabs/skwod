package io.skwod.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 0.55: previews of the big sites (X, YouTube, Reddit, TikTok, Instagram) and the sturdier page
 * parser. Saved answers only — no network. The fixtures and what is expected of them are shared
 * with the Apple app (`apps/link-preview-fixtures`, `LinkPreviewProviderTests.swift`).
 */
class LinkPreviewProvidersTest {
    private val dir = File("../../link-preview-fixtures")
    private fun fixture(name: String) = File(dir, name).readBytes()
    private fun json(name: String) = JSONObject(String(fixture(name), Charsets.UTF_8))
    private fun JSONObject.str(k: String): String? = if (isNull(k)) null else optString(k)

    @Test fun everySavedAnswerReadsAsExpected() {
        val cases = json("expected.json").getJSONArray("parse")
        assertTrue(cases.length() >= 13)
        for (n in 0 until cases.length()) {
            val c = cases.getJSONObject(n)
            val file = c.getString("file")
            val kind = LinkPreviewProviders.Kind.of(c.getString("kind"))!!
            val provider = c.str("provider")?.let { id -> LinkPreviewProviders.Provider.entries.first { it.id == id } }
            val p = LinkPreviewProviders.parse(kind, fixture(file), c.getString("base"), provider)
            c.str("title")?.let { assertEquals(file, it, p.title) }
            c.optString("titlePrefix").takeIf { it.isNotEmpty() }?.let { assertTrue("$file: ${p.title}", p.title.startsWith(it)) }
            c.str("summary")?.let { assertEquals(file, it, p.summary) }
            assertEquals(file, c.str("site"), p.site)
            // Rich previews: the rich preview's fields (null: none set).
            if (c.has("author")) assertEquals(file, c.getString("author"), p.author)
            if (c.has("heading")) assertEquals(file, c.str("heading"), p.heading)
            if (c.has("body")) assertEquals(file, c.str("body"), p.body)
            c.optString("bodyPrefix").takeIf { it.isNotEmpty() }?.let { assertTrue("$file: ${p.body}", p.body?.startsWith(it) == true) }
            if (c.has("video")) assertEquals(file, c.getBoolean("video"), p.video)
            val prefix = c.optString("imagePrefix")
            if (prefix.isNotEmpty()) assertTrue("$file: ${p.image}", p.image?.startsWith(prefix) == true)
            else assertEquals(file, c.str("image"), p.image)
        }
    }

    @Test fun everyLinkGoesToTheExpectedSteps() {
        val m = json("matches.json")
        val cases = m.getJSONArray("match")
        for (n in 0 until cases.length()) {
            val c = cases.getJSONObject(n)
            val link = c.getString("link")
            val got = LinkPreviewProviders.match(link)
            assertEquals(link, c.str("provider"), got?.provider?.id)
            val want = c.optJSONArray("steps")?.let { a -> (0 until a.length()).map { a.getJSONArray(it).let { s -> "${s.getString(0)} ${s.getString(1)}" } } }
            assertEquals(link, want, got?.steps?.map { "${it.kind.id} ${it.url}" })
        }
        val resolved = m.getJSONArray("resolved")
        for (n in 0 until resolved.length()) {
            val c = resolved.getJSONObject(n)
            val provider = LinkPreviewProviders.Provider.entries.first { it.id == c.getString("provider") }
            assertEquals(c.getString("location"), c.getBoolean("ok"), LinkPreviewProviders.resolved(c.getString("location"), provider) != null)
        }
    }

    @Test fun theEndpointAllowlistIsExactlyThis() {
        assertEquals(setOf("x.com", "api.fxtwitter.com", "publish.x.com", "www.youtube.com", "www.reddit.com", "embed.reddit.com",
            "www.tiktok.com", "vm.tiktok.com", "vt.tiktok.com", "www.instagram.com"), LinkPreviewProviders.ENDPOINT_HOSTS)
    }

    @Test fun everyStepAnyLinkMakesIsOnTheAllowlist() {
        val cases = json("matches.json").getJSONArray("match")
        for (n in 0 until cases.length()) {
            for (step in LinkPreviewProviders.match(cases.getJSONObject(n).getString("link"))?.steps ?: emptyList()) {
                assertTrue(step.url, LinkPreviewProviders.stepAllowed(step))
                assertTrue(step.url.startsWith("https://"))
            }
        }
        for (url in listOf("https://api.fxtwitter.com.evil.example/a/status/1", "https://evil.example/oembed", "http://www.youtube.com/oembed",
            "https://www.youtube.com:444/oembed", "https://nitter.example/i/status/1", "https://10.0.0.1/oembed")) {
            assertFalse(url, LinkPreviewProviders.stepAllowed(LinkPreviewProviders.Step(LinkPreviewProviders.Kind.FX_TWITTER, url)))
        }
    }

    @Test fun aProvidersRedirectsStayOnTheAllowlist() {
        val hosts = LinkPreviewProviders.ENDPOINT_HOSTS
        assertTrue(LinkPreviewProviders.hostListed("https://publish.x.com/oembed", hosts))
        assertTrue(LinkPreviewProviders.hostListed("https://WWW.YouTube.com/oembed", hosts))
        assertFalse(LinkPreviewProviders.hostListed("https://evil.example/x", hosts))
        assertFalse(LinkPreviewProviders.hostListed("https://old.reddit.com/login/", hosts))
        assertTrue("a plain link: the usual checks only", LinkPreviewProviders.hostListed("https://anything.example/", null))
    }

    @Test fun aProvidersPagePictureOnlyFromItsImageHosts() {
        val html = """<head><meta property="og:title" content="t"><meta property="og:image" content="https://tracker.example/p.jpg"></head>""".toByteArray()
        assertNull(LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, html, "https://www.instagram.com/p/abcde/", LinkPreviewProviders.Provider.INSTAGRAM).image)
        assertEquals("https://tracker.example/p.jpg", LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, html, "https://example.com/", null).image)
    }

    @Test fun providerPicturesOnlyFromTheirOwnImageHosts() {
        assertTrue(LinkPreviewProviders.imageHostAllowed("pbs.twimg.com", LinkPreviewProviders.Provider.X))
        assertFalse(LinkPreviewProviders.imageHostAllowed("pbs.twimg.com.evil.example", LinkPreviewProviders.Provider.X))
        assertFalse(LinkPreviewProviders.imageHostAllowed("i.ytimg.com", LinkPreviewProviders.Provider.X))
        assertTrue(LinkPreviewProviders.imageHostAllowed("i.ytimg.com", LinkPreviewProviders.Provider.YOUTUBE))
        assertTrue(LinkPreviewProviders.imageHostAllowed("preview.redd.it", LinkPreviewProviders.Provider.REDDIT))
        assertFalse(LinkPreviewProviders.imageHostAllowed("styles.redditmedia.com", LinkPreviewProviders.Provider.REDDIT))
        assertTrue(LinkPreviewProviders.imageHostAllowed("p16-sign.tiktokcdn.com", LinkPreviewProviders.Provider.TIKTOK))
        assertFalse(LinkPreviewProviders.imageHostAllowed("tiktokcdn.com.evil.example", LinkPreviewProviders.Provider.TIKTOK))
        val yt = """{"title":"T","author_name":"A","thumbnail_url":"https://evil.example/t.jpg"}""".toByteArray()
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.YOUTUBE_OEMBED, yt, "https://www.youtube.com/oembed", LinkPreviewProviders.Provider.YOUTUBE)
        assertEquals("T", p.title); assertNull(p.image)
        val local = """{"title":"T","thumbnail_url":"https://i.ytimg.com:8443/t.jpg"}""".toByteArray()
        assertNull(LinkPreviewProviders.parse(LinkPreviewProviders.Kind.YOUTUBE_OEMBED, local, "https://www.youtube.com/oembed", LinkPreviewProviders.Provider.YOUTUBE).image)
    }

    @Test fun xOriginalPicturesAreAskedSmall() {
        assertEquals("https://pbs.twimg.com/media/A.jpg?name=small", LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/media/A.jpg?name=orig"))
        assertEquals("https://pbs.twimg.com/media/A?format=jpg&name=small", LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/media/A?format=jpg&name=4096x4096"))
        assertEquals("https://pbs.twimg.com/profile_images/1/a_400x400.jpg", LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/profile_images/1/a_400x400.jpg"))
    }

    @Test fun aPostWithoutMediaShowsItsAuthor() {
        val body = """{"tweet":{"text":"hi","author":{"name":"N","screen_name":"h","avatar_url":"https://pbs.twimg.com/profile_images/1/a.jpg"}}}""".toByteArray()
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.FX_TWITTER, body, "https://api.fxtwitter.com/h/status/1", LinkPreviewProviders.Provider.X)
        assertEquals("N (@h)", p.title)
        assertEquals("https://pbs.twimg.com/profile_images/1/a.jpg", p.image)
    }

    @Test fun junkAnswersGiveNothing() {
        for (kind in listOf(LinkPreviewProviders.Kind.FX_TWITTER, LinkPreviewProviders.Kind.X_OEMBED, LinkPreviewProviders.Kind.YOUTUBE_OEMBED, LinkPreviewProviders.Kind.REDDIT_OEMBED, LinkPreviewProviders.Kind.REDDIT_EMBED, LinkPreviewProviders.Kind.TIKTOK_PAGE)) {
            for (body in listOf("", "not json", "[]", "{\"tweet\":5}", "<html>", "\"shareMeta\":{".repeat(2000))) {
                val p = LinkPreviewProviders.parse(kind, body.toByteArray(), "https://www.youtube.com/oembed", LinkPreviewProviders.Provider.YOUTUBE)
                assertEquals("$kind ${body.take(20)}", LinkPreviewRules.Page(), p)
            }
        }
    }

    @Test fun jsonStringsAreReadBounded() {
        val s = """x "cover":"https://a.tiktokcdn.com/p.jpg" "desc":"unterminated"""
        assertEquals("https://a.tiktokcdn.com/p.jpg", LinkPreviewProviders.jsonString("\"cover\":", s, 0, s.length))
        assertNull(LinkPreviewProviders.jsonString("\"desc\":", s, 0, s.length))
        val long = "\"desc\":\"" + "a".repeat(9000) + "\""
        assertNull("past 8 K: not read", LinkPreviewProviders.jsonString("\"desc\":", long, 0, long.length))
    }

    @Test fun mergeKeepsTheFirstAnswerAndStopsWhenComplete() {
        val a = LinkPreviewRules.Page(title = "page title")
        val b = LinkPreviewRules.Page("api title", "text", "", "https://pbs.twimg.com/media/a.jpg")
        assertFalse(LinkPreviewProviders.complete(a))
        val m = LinkPreviewProviders.merge(a, b)
        assertEquals("page title", m.title); assertEquals("text", m.summary)
        assertTrue(LinkPreviewProviders.complete(m))
    }

    @Test fun aBigSitesLoginWallTitleIsNotACard() {
        val wall = "<html><head><title>Reddit</title><meta name=\"description\" content=\"Log in\"></head><body>".toByteArray()
        assertEquals(LinkPreviewRules.Page(), LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, wall, "https://www.reddit.com/r/a/", null))
        val q = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, wall, "https://example.com/", null)
        assertEquals("Reddit", q.title); assertEquals("Log in", q.summary)
    }

    @Test fun tagEndSkipsQuotedValuesAndStopsOnAnUnclosedOne() {
        val s = """ content="a > b" x='>' y=z>rest"""
        assertEquals(s.indexOf('z') + 1, LinkPreviewRules.tagEnd(s, 0))
        assertEquals(-1, LinkPreviewRules.tagEnd(""" content="never closed >""", 0))
        val stray = " content=it's>"
        assertEquals(stray.length - 1, LinkPreviewRules.tagEnd(stray, 0))
    }

    @Test fun aMetaNamingBothPropertyAndNameIsReadUnderBoth() {
        val html = """<head><meta name="description" property="og:description" content="both"><meta property="og:title" content="t"></head>"""
        assertEquals("both", LinkPreviewRules.page(html, "https://example.com/").summary)
    }

    @Test fun thousandsOfUnclosedQuotesStayLinear() {
        val html = "<head>" + "<meta content=\"".repeat(20_000)
        val start = System.nanoTime()
        LinkPreviewRules.page(html, "https://example.com/")
        assertTrue((System.nanoTime() - start) / 1_000_000 < 1000)
    }

    // 0.55 hotfix: an X post's preview tries every picture until one works.

    @Test fun videoAndGifCoversAreAskedSmallToo() {
        assertEquals("https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/A?format=webp&name=small",
            LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/A?format=webp&name=large"))
        assertEquals("https://pbs.twimg.com/tweet_video_thumb/A.jpg?name=small", LinkPreviewProviders.smallTwitterImage("https://pbs.twimg.com/tweet_video_thumb/A.jpg"))
        assertEquals("https://example.com/media/A.jpg", LinkPreviewProviders.smallTwitterImage("https://example.com/media/A.jpg"))
    }

    @Test fun fxTwitterGivesEveryPictureInOrder() {
        val body = """{"tweet":{"text":"t","author":{"name":"N","screen_name":"h","avatar_url":"https://pbs.twimg.com/profile_images/1/a.jpg"},"media":{"videos":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg"}],"all":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg"}]}}}""".toByteArray()
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.FX_TWITTER, body, "https://api.fxtwitter.com/h/status/1", LinkPreviewProviders.Provider.X)
        assertEquals("https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/V.jpg?name=small", p.image)
        assertEquals(listOf("https://pbs.twimg.com/profile_images/1/a.jpg"), p.fallbacks)
    }

    @Test fun mergeKeepsEveryOtherPictureAsAFallback() {
        val a = LinkPreviewRules.Page(title = "t", image = "https://pbs.twimg.com/media/A?name=large")
        val b = LinkPreviewRules.Page(image = "https://pbs.twimg.com/media/A.jpg?name=small",
            fallbacks = listOf("https://pbs.twimg.com/profile_images/1/a.jpg", "https://pbs.twimg.com/media/A?name=large"))
        val m = LinkPreviewProviders.merge(a, b)
        assertEquals("https://pbs.twimg.com/media/A?name=large", m.image)
        assertEquals(listOf("https://pbs.twimg.com/media/A.jpg?name=small", "https://pbs.twimg.com/profile_images/1/a.jpg"), m.fallbacks)
        assertEquals(listOf("https://pbs.twimg.com/media/A?name=small", "https://pbs.twimg.com/media/A?name=large",
            "https://pbs.twimg.com/media/A.jpg?name=small", "https://pbs.twimg.com/profile_images/1/a.jpg"),
            LinkPreviewProviders.pictureCandidates(m, LinkPreviewProviders.Provider.X))
        assertEquals(listOf(m.image!!) + m.fallbacks, LinkPreviewProviders.pictureCandidates(m, null))
    }

    @Test fun theSharedXPageGivesTheSmallRenditionFirst() {
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, fixture("x-status.html"), "https://x.com/BarackObama/status/266031293945503744", LinkPreviewProviders.Provider.X)
        assertEquals(listOf("https://pbs.twimg.com/media/A7EiDWcCYAAZT1D?format=webp&name=small", "https://pbs.twimg.com/media/A7EiDWcCYAAZT1D?format=webp&name=large"),
            LinkPreviewProviders.pictureCandidates(p, LinkPreviewProviders.Provider.X))
    }

    @Test fun fallbackPicturesStayOnTheProvidersImageHosts() {
        val body = """{"tweet":{"text":"t","author":{"name":"N","avatar_url":"https://tracker.example/a.jpg"},"media":{"photos":[{"url":"https://pbs.twimg.com/media/A.jpg"}]}}}""".toByteArray()
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.FX_TWITTER, body, "https://api.fxtwitter.com/h/status/1", LinkPreviewProviders.Provider.X)
        assertEquals("https://pbs.twimg.com/media/A.jpg?name=small", p.image)
        assertEquals(emptyList<String>(), p.fallbacks)
    }

    /** A provider's picture, and every redirect it gives, stays on that provider's image hosts. */
    @Test fun aProvidersPictureNeverRedirectsOffItsImageHosts() {
        val x = LinkPreviewProviders.Provider.X
        assertTrue(LinkPreviewProviders.pictureHopAllowed("https://pbs.twimg.com/media/a.jpg", x))
        assertFalse(LinkPreviewProviders.pictureHopAllowed("https://tracker.example/a.jpg", x))
        assertFalse(LinkPreviewProviders.pictureHopAllowed("https://i.ytimg.com/vi/a.jpg", x))
        assertTrue(LinkPreviewProviders.pictureHopAllowed("https://p16.tiktokcdn.com/a.jpg", LinkPreviewProviders.Provider.TIKTOK))
        assertFalse(LinkPreviewProviders.pictureHopAllowed("https://tiktokcdn.com.evil.example/a.jpg", LinkPreviewProviders.Provider.TIKTOK))
        assertTrue(LinkPreviewProviders.pictureHopAllowed("https://cdn.example.org/a.jpg", null))
    }
}
