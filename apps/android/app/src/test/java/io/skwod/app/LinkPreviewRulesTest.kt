package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Android maintainer's parts of link previews (the rest is LinkPreviewTest). */
class LinkPreviewRulesTest {
    @Test fun youTubeAndRedditPostsUseTheirOfficialPreviewEndpoint() {
        assertEquals("https://www.youtube.com/oembed?format=json&url=https%3A%2F%2Fyoutu.be%2Fabc",
            LinkPreviewRules.oEmbedEndpoint("https://youtu.be/abc"))
        assertTrue(LinkPreviewRules.oEmbedEndpoint("https://m.youtube.com/watch?v=x")!!.startsWith("https://www.youtube.com/oembed"))
        assertTrue(LinkPreviewRules.oEmbedEndpoint("https://www.reddit.com/r/unRAID/comments/abc/x/")!!.startsWith("https://www.reddit.com/oembed"))
        assertNull(LinkPreviewRules.oEmbedEndpoint("https://www.reddit.com/r/unRAID/"))   // not a post
        assertNull(LinkPreviewRules.oEmbedEndpoint("https://example.com/"))
        assertNull(LinkPreviewRules.oEmbedEndpoint("https://notyoutube.com/x"))
    }

    @Test fun anOEmbedAnswerMakesTheCard() {
        val p = LinkPreviewRules.parseOEmbed("""{"title":"Never  Gonna","author_name":"Rick","provider_name":"YouTube","thumbnail_url":"https://i.ytimg.com/vi/x/hq.jpg"}""")!!
        assertEquals("Never Gonna", p.title); assertEquals("Rick", p.summary); assertEquals("https://i.ytimg.com/vi/x/hq.jpg", p.image)
        assertNull(LinkPreviewRules.parseOEmbed("""{"title":"t","thumbnail_url":"https://192.168.1.1/x.png"}""")!!.image)
        assertNull(LinkPreviewRules.parseOEmbed("""{"author_name":"x"}"""))
        assertNull(LinkPreviewRules.parseOEmbed("not json"))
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
