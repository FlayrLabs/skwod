package io.skwod.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Rich previews (after 0.55.1): rich link previews: author, the post's full text (line breaks kept) and a video flag, in
 * new keys an older app ignores, within the trailer every app since 0.54 accepts. Same as the
 * Apple app's `LinkPreviewRichTests`. (The card's look is unchanged: only the wire and fetcher.)
 */
class LinkPreviewRichTest {
    private val link = "https://x.com/someone/status/123"
    private val text = "look $link"

    private fun trailer(sent: String): Pair<JSONObject, Int> {
        val sep = sent.lastIndexOf('⁣')
        val cps = sent.substring(sep + 1).codePoints().toArray()
        val ascii = String(CharArray(cps.size) { (cps[it] - 0xE0000).toChar() })
        assertTrue(ascii.startsWith("P1"))
        return JSONObject(ascii.substring(2)) to cps.size
    }

    /** What a 0.55 app checks before showing a card at all: 16 K tags, the picture's bound, `u`/`t` strings. */
    private fun olderAppAccepts(sent: String): Boolean {
        val (o, tags) = trailer(sent)
        if (tags > 16 * 1024 || o.opt("u") !is String || o.opt("t") !is String) return false
        val i = o.opt("i") ?: return true
        return i is String && i.length <= (9 * 1024 + 2) / 3 * 4
    }

    @Test fun newFieldsRoundTripAndKeepLineBreaks() {
        val p = LinkPreview(link, "Some One (@someone)", "First line Second line", "X",
            author = "Some One (@someone)", heading = "", body = "First line\n\nSecond line\n\n\n\nThird", video = true)
        val sent = LinkPreviewWire.attach(text, p)
        val got = LinkPreviewWire.separate(sent).preview!!
        assertEquals("Some One (@someone)", got.author)
        assertEquals("", got.heading)
        assertEquals("First line\n\nSecond line\n\nThird", got.body)
        assertTrue(got.video)
        assertEquals("Some One (@someone)", got.title)
        assertEquals("First line Second line", got.summary)
        assertTrue(olderAppAccepts(sent))
    }

    @Test fun anOlderPreviewWritesAndReadsAsBefore() {
        val sent = LinkPreviewWire.attach("see https://example.com/a", LinkPreview("https://example.com/a", "T", "D", "S"))
        assertEquals(setOf("u", "t", "d", "s"), trailer(sent).first.keySet())
        val got = LinkPreviewWire.separate(sent).preview!!
        assertNull(got.author); assertNull(got.heading); assertNull(got.body); assertFalse(got.video)
    }

    @Test fun newKeysOfTheWrongTypeAreIgnoredNotFatal() {
        val json = """{"u":"https://example.com/a","t":"T","d":"D","a":5,"b":["x"],"h":{},"v":"yes","zz":1}"""
        val sb = StringBuilder("see https://example.com/a ⁣")
        for (c in "P1$json") sb.appendCodePoint(0xE0000 + c.code)
        val got = LinkPreviewWire.separate(sb.toString()).preview!!
        assertEquals("T", got.title)
        assertNull(got.author); assertNull(got.body); assertNull(got.heading); assertFalse(got.video)
    }

    @Test fun bodyIsCleanedButKeepsLines() {
        val p = LinkPreview(link, "T", body = "a‮b\r\nc\u0007d   e   f  ")
        assertEquals("ab\nc d\ne f", LinkPreviewWire.separate(LinkPreviewWire.attach(text, p)).preview!!.body)
    }

    @Test fun longNonLatinTextWithAFullPictureFits() {
        val body = "日本語のテキスト😀 ".repeat(400)
        val image = ByteArray(LinkPreview.MAX_IMAGE_BYTES) { 0xAB.toByte() }
        val p = LinkPreview(link, "Some One (@someone)", body.take(300), image = image,
            author = "Some One (@someone)", heading = "", body = body)
        val sent = LinkPreviewWire.attach(text, p)
        assertNotEquals("the card is never dropped for its text", text, sent)
        val got = LinkPreviewWire.separate(sent).preview!!
        assertTrue(image.contentEquals(got.image))
        val b = got.body!!
        assertTrue(b.endsWith("…"))
        assertTrue(b.length > 20)
        assertTrue(body.startsWith(b.dropLast(1).trim()))
        assertTrue(olderAppAccepts(sent))
    }

    @Test fun pictureBudgetLeavesRoomForLongText() {
        val body = (1..80).joinToString("\n") { "Line $it of a long post, with some words in it." }.take(LinkPreview.MAX_BODY)
        val p = LinkPreview(link, "T", "s", author = "A", body = body)
        val budget = LinkPreviewWire.imageBudget(p)
        assertTrue(budget in LinkPreview.MIN_IMAGE_BYTES..LinkPreview.MAX_IMAGE_BYTES)
        val sent = LinkPreviewWire.attach(text, p.copy(image = ByteArray(budget) { 1 }))
        assertEquals(budget, LinkPreviewWire.separate(sent).preview!!.image!!.size)
        assertTrue(olderAppAccepts(sent))
        assertEquals(LinkPreview.MAX_IMAGE_BYTES, LinkPreviewWire.imageBudget(LinkPreview(link, "T", "s")))
    }

    /** A long description in one paragraph still arrives whole on newer apps; older apps get their 300. */
    @Test fun aLongSingleParagraphArrivesWhole() {
        val long = "word ".repeat(200).trim()
        val sent = LinkPreviewWire.attach("see https://example.com/a",
            LinkPreviewFetcher.preview("https://example.com/a", LinkPreviewRules.Page(title = "T", summary = long), null))
        val p = LinkPreviewWire.separate(sent).preview!!
        assertEquals(long, p.body)
        assertTrue("older apps get their one line of 300", p.summary.length in 290..LinkPreview.MAX_SUMMARY)
        assertTrue(olderAppAccepts(sent))
        val short = LinkPreviewWire.attach("see https://example.com/a",
            LinkPreviewFetcher.preview("https://example.com/a", LinkPreviewRules.Page(title = "T", summary = "short"), null))
        assertFalse(trailer(short).first.has("b"))
    }

    // providers

    @Test fun xPageGivesAuthorAndText() {
        val html = """<html><head><meta property="og:title" content="Some One (@someone) on X"/>
            <meta property="og:description" content="Line one&#10;&#10;Line two"/>
            <meta property="og:image" content="https://pbs.twimg.com/amplify_video_thumb/1/img/a.jpg"/></head></html>"""
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.PAGE, html.toByteArray(), link, LinkPreviewProviders.Provider.X)
        assertEquals("Some One (@someone) on X", p.title)
        assertEquals("Line one Line two", p.summary)
        assertEquals("Some One (@someone)", p.author)
        assertEquals("", p.heading)
        assertEquals("Line one\n\nLine two", p.body)
        assertTrue(p.video)
    }

    @Test fun fxTwitterVideoAndFullText() {
        val json = """{"tweet":{"text":"Para one\nPara two","author":{"name":"N","screen_name":"h"},"media":{"videos":[{"thumbnail_url":"https://pbs.twimg.com/ext_tw_video_thumb/1/pu/img/x.jpg"}]}}}"""
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.FX_TWITTER, json.toByteArray(), "https://api.fxtwitter.com/h/status/1", LinkPreviewProviders.Provider.X)
        assertEquals("N (@h)", p.author)
        assertEquals("Para one\nPara two", p.body)
        assertEquals("Para one Para two", p.summary)
        assertTrue(p.video)
    }

    @Test fun xOEmbedKeepsLineBreaks() {
        val json = """{"author_name":"N","html":"<blockquote><p lang=\"en\">One<br>Two<br/>Three</p>&mdash; N</blockquote>"}"""
        val p = LinkPreviewProviders.parse(LinkPreviewProviders.Kind.X_OEMBED, json.toByteArray(), "https://publish.x.com/oembed", LinkPreviewProviders.Provider.X)
        assertEquals("One\nTwo\nThree", p.body)
        assertEquals("N", p.author)
    }

    @Test fun genericPageAuthorAndVideo() {
        val html = "<head><meta property=\"og:title\" content=\"A clip\"><meta property=\"og:type\" content=\"video.other\">" +
            "<meta name=\"author\" content=\"Jane Writer\"><meta property=\"og:description\" content=\"One.\nTwo.\"></head>"
        val p = LinkPreviewRules.page(html, "https://example.com/v")
        assertEquals("Jane Writer", p.author)
        assertTrue(p.video)
        assertEquals("One.\nTwo.", p.body)
        val html2 = """<head><meta property="article:author" content="https://example.com/jane"><meta name="twitter:creator" content="@jane"><meta property="og:title" content="T"></head>"""
        val q = LinkPreviewRules.page(html2, "https://example.com/a")
        assertEquals("@jane", q.author)
        assertFalse(q.video)
        assertNull(q.body)
    }

    @Test fun mergeAndFetcherCarryTheNewFields() {
        val m = LinkPreviewProviders.merge(LinkPreviewRules.Page(title = "T"),
            LinkPreviewRules.Page(author = "A", heading = "", body = "B", video = true))
        assertEquals("A", m.author); assertEquals("", m.heading); assertEquals("B", m.body); assertTrue(m.video)
        val p = LinkPreviewFetcher.preview(link, m.copy(summary = "S"), null)
        assertEquals("A", p.author); assertEquals("B", p.body); assertTrue(p.video)
        assertNull(LinkPreviewFetcher.preview(link, LinkPreviewRules.Page(title = "T"), null).author)
        assertNotNull(p.heading)
    }
}
