package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkPreviewRulesTest {
    // --- which addresses may be fetched ---

    @Test fun ordinaryHttpsSitesAreAllowed() {
        assertTrue(LinkPreviewRules.hostAllowed("https://www.youtube.com/watch?v=abc"))
        assertTrue(LinkPreviewRules.hostAllowed("https://example.com:443/x"))
    }

    @Test fun plainHttpAndOddPortsAreNot() {
        assertFalse(LinkPreviewRules.hostAllowed("http://example.com/"))
        assertFalse(LinkPreviewRules.hostAllowed("https://example.com:8443/"))
        assertFalse(LinkPreviewRules.hostAllowed("https://user:pw@example.com/"))
    }

    @Test fun thisPhoneAndTheHomeNetworkAreNeverFetched() {
        for (u in listOf("https://127.0.0.1/", "https://192.168.1.1/", "https://10.0.0.5/", "https://localhost/",
                "https://router/", "https://tower.local/", "https://nas.lan/", "https://[::1]/", "https://[fd00::1]/"))
            assertFalse(u, LinkPreviewRules.hostAllowed(u))
    }

    @Test fun resolvedPrivateAddressesAreRefused() {
        fun v4(a: Int, b: Int, c: Int, d: Int) = byteArrayOf(a.toByte(), b.toByte(), c.toByte(), d.toByte())
        assertFalse(LinkPreviewRules.addressAllowed(v4(127, 0, 0, 1)))
        assertFalse(LinkPreviewRules.addressAllowed(v4(192, 168, 1, 70)))
        assertFalse(LinkPreviewRules.addressAllowed(v4(10, 1, 2, 3)))
        assertFalse(LinkPreviewRules.addressAllowed(v4(172, 20, 0, 1)))
        assertFalse(LinkPreviewRules.addressAllowed(v4(100, 100, 1, 1)))   // Tailscale / CGNAT
        assertFalse(LinkPreviewRules.addressAllowed(v4(169, 254, 1, 1)))
        assertTrue(LinkPreviewRules.addressAllowed(v4(142, 250, 80, 46)))
        val loop6 = ByteArray(16).also { it[15] = 1 }
        assertFalse(LinkPreviewRules.addressAllowed(loop6))
        val mapped = ByteArray(16).also { it[10] = -1; it[11] = -1; it[12] = 192.toByte(); it[13] = 168.toByte(); it[14] = 1; it[15] = 1 }
        assertFalse(LinkPreviewRules.addressAllowed(mapped))
        val ula = ByteArray(16).also { it[0] = 0xfd.toByte(); it[15] = 1 }
        assertFalse(LinkPreviewRules.addressAllowed(ula))
    }

    // --- reading the page ---

    @Test fun openGraphTagsMakeTheCard() {
        val html = """<html><head><title>Fallback</title>
            <meta property="og:site_name" content="YouTube">
            <meta property="og:title" content="Rick &amp; Morty &#8211; Clip">
            <meta name="description" content="A plain description">
            <meta property="og:description" content="The OG description">
            <meta property="og:image" content="/img/thumb.jpg"></head></html>"""
        val p = LinkPreviewRules.parse(html, "https://www.youtube.com/watch?v=x")!!
        assertEquals("YouTube", p.siteName)
        assertEquals("Rick & Morty – Clip", p.title)
        assertEquals("The OG description", p.description)
        assertEquals("https://www.youtube.com/img/thumb.jpg", p.imageUrl)
    }

    @Test fun aPlainTitleIsEnoughAndTheHostNamesTheSite() {
        val p = LinkPreviewRules.parse("<title>  Hello\n world </title>", "https://www.example.com/a")!!
        assertEquals("Hello world", p.title)
        assertEquals("example.com", p.siteName)
        assertNull(p.imageUrl)
    }

    @Test fun noTitleNoCard() {
        assertNull(LinkPreviewRules.parse("<html><body>hi</body></html>", "https://example.com/"))
    }

    @Test fun aPreviewImageOnAPrivateOrPlainHttpAddressIsDropped() {
        val html = """<meta property="og:title" content="T"><meta property="og:image" content="http://192.168.1.1/x.png">"""
        assertNull(LinkPreviewRules.parse(html, "https://example.com/")!!.imageUrl)
    }

    // --- finding the link in a message ---

    @Test fun aBareAddressIsPreviewedWithoutTrailingPunctuation() {
        assertEquals("https://example.com/a?b=1", LinkPolicy.firstPreviewable("look at https://example.com/a?b=1. so good"))
        assertEquals("https://example.com/md", LinkPolicy.firstPreviewable("see [this](https://example.com/md)"))
    }

    @Test fun parenthesesInsideAnAddressAreKept() {
        assertEquals("https://en.wikipedia.org/wiki/Squid_(food)", LinkPolicy.trimUrlTail("https://en.wikipedia.org/wiki/Squid_(food)"))
        assertEquals("https://example.com/x", LinkPolicy.trimUrlTail("https://example.com/x)"))
    }

    @Test fun theFirstHttpsLinkIsPreviewedNeverAPrivateOne() {
        assertEquals("https://example.com/", LinkPolicy.firstPreviewable("a http://plain.com b https://example.com/ c"))
        assertNull(LinkPolicy.firstPreviewable("my router https://192.168.1.1/ admin"))
        assertNull(LinkPolicy.firstPreviewable("no links here"))
    }

    // --- YouTube / Reddit ---

    @Test fun youTubeAndRedditPostsUseTheirOfficialPreviewEndpoint() {
        assertEquals("https://www.youtube.com/oembed?format=json&url=https%3A%2F%2Fyoutu.be%2Fabc",
            LinkPreviewRules.oEmbedEndpoint("https://youtu.be/abc"))
        assertTrue(LinkPreviewRules.oEmbedEndpoint("https://m.youtube.com/watch?v=x")!!.startsWith("https://www.youtube.com/oembed"))
        assertTrue(LinkPreviewRules.oEmbedEndpoint("https://www.reddit.com/r/unRAID/comments/abc/x/")!!.startsWith("https://www.reddit.com/oembed"))
        assertNull(LinkPreviewRules.oEmbedEndpoint("https://www.reddit.com/r/unRAID/"))   // not a post
        assertNull(LinkPreviewRules.oEmbedEndpoint("https://example.com/"))
    }

    @Test fun anOEmbedAnswerMakesTheCard() {
        val json = """{"title":"Never Gonna Give You Up","author_name":"Rick Astley","provider_name":"YouTube",
            "thumbnail_url":"https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"}"""
        val p = LinkPreviewRules.parseOEmbed(json, "https://youtu.be/dQw4w9WgXcQ")!!
        assertEquals("YouTube", p.siteName)
        assertEquals("Never Gonna Give You Up", p.title)
        assertEquals("Rick Astley", p.description)
        assertEquals("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", p.imageUrl)
        assertEquals("Reddit", LinkPreviewRules.parseOEmbed("""{"title":"t","provider_name":"reddit"}""", "https://reddit.com/")!!.siteName)
        assertNull(LinkPreviewRules.parseOEmbed("""{"author_name":"x"}""", "https://youtu.be/x"))
        assertNull(LinkPreviewRules.parseOEmbed("not json", "https://youtu.be/x"))
    }

    // --- the address isn't repeated under its card ---

    @Test fun aMessageThatIsOnlyTheLinkShowsOnlyTheCard() {
        assertEquals("", LinkPolicy.withoutPreviewedLink("https://youtu.be/abc", "https://youtu.be/abc"))
        assertEquals("", LinkPolicy.withoutPreviewedLink("  https://youtu.be/abc  ", "https://youtu.be/abc"))
    }

    @Test fun theRestOfTheMessageStays() {
        assertEquals("lol look at this", LinkPolicy.withoutPreviewedLink("lol look at this https://youtu.be/abc", "https://youtu.be/abc"))
        assertEquals("look at this!", LinkPolicy.withoutPreviewedLink("look at https://example.com/a this!", "https://example.com/a"))
        assertEquals("so good.", LinkPolicy.withoutPreviewedLink("https://example.com/a. so good.", "https://example.com/a"))
        assertEquals("check this.", LinkPolicy.withoutPreviewedLink("check this https://example.com/a.", "https://example.com/a"))
        assertEquals("look at, it's good", LinkPolicy.withoutPreviewedLink("look at https://example.com/a, it's good", "https://example.com/a"))
        assertEquals("look\nnice", LinkPolicy.withoutPreviewedLink("look\nhttps://example.com/a\nnice", "https://example.com/a"))
    }

    @Test fun onlyThePreviewedAddressGoes() {
        assertEquals("also https://other.com", LinkPolicy.withoutPreviewedLink("https://example.com/a also https://other.com", "https://example.com/a"))
        assertEquals("see [this](https://example.com/a)", LinkPolicy.withoutPreviewedLink("see [this](https://example.com/a)", "https://example.com/a"))
        assertEquals("nothing here", LinkPolicy.withoutPreviewedLink("nothing here", "https://example.com/a"))
    }
}
