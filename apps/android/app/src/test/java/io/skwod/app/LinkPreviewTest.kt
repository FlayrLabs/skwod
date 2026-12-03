package io.skwod.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Build 54: sender-made link previews inside the encrypted message (same wire as Apple). */
class LinkPreviewTest {
    private val sample = LinkPreview("https://example.com/a?b=1", "Ein Titel — “quoted”", "Line one\nline two", "Example",
        byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 3))

    @Test fun roundTrip() {
        val text = "look https://example.com/a?b=1"
        val sent = LinkPreviewWire.attach(text, sample)
        val parsed = ChatTags.parse(sent)
        assertEquals(text, parsed.text)
        assertEquals(text, Mentions.visible(sent))
        val p = parsed.linkPreview!!
        assertEquals(sample.url, p.url); assertEquals(sample.title, p.title)
        assertEquals("Line one line two", p.summary); assertEquals("Example", p.site)
        assertArrayEquals(sample.image, p.image)
    }

    @Test fun withMentionsBothSurvive() {
        val text = "@sam see https://example.com/a?b=1"
        val sent = Mentions.encode(LinkPreviewWire.attach(text, sample), listOf(Mentions.Mention("u-sam", 0, 4)))
        val parsed = ChatTags.parse(sent)
        assertEquals(text, parsed.text)
        assertEquals(listOf("u-sam"), parsed.mentions.mentions.map { it.userId })
        assertEquals(sample.title, parsed.linkPreview?.title)
    }

    /** A 0.53 app reads with [Mentions.decode] (unchanged): only the last trailer counts. */
    @Test fun olderAppsShowTheTextNormally() {
        val text = "@sam look https://example.com/a?b=1"
        assertEquals(text, Mentions.decode(LinkPreviewWire.attach(text, sample)).text.trimEnd())
        val both = Mentions.encode(LinkPreviewWire.attach(text, sample), listOf(Mentions.Mention("u", 0, 4)))
        val old = Mentions.decode(both)
        assertEquals(1, old.mentions.size)
        assertTrue(old.text.startsWith("$text ⁣"))
        val rest = old.text.substring(text.length + 2).codePoints().toArray()
        assertTrue("only invisible tag characters after the text", rest.all { it in 0xE0020..0xE007E })
        // 0.53's link reading stops at the space: the address is the link alone.
        val link = Regex("https?://[^\\s<>\"]+").find(old.text)!!.value
        assertEquals("https://example.com/a?b=1", link)
    }

    @Test fun refusedPreviews() {
        assertEquals("no link", LinkPreviewWire.attach("no link", sample))
        assertEquals("http://example.com/a?b=1", LinkPreviewWire.attach("http://example.com/a?b=1", sample.copy(url = "http://example.com/a?b=1")))
        assertEquals(sample.url, LinkPreviewWire.attach(sample.url, sample.copy(title = " ", summary = "")))
        assertNull(ChatTags.parse(LinkPreviewWire.attach(sample.url, sample.copy(image = ByteArray(LinkPreview.MAX_IMAGE_BYTES + 1)))).linkPreview?.image)
    }

    @Test fun forgedTrailerForAnotherAddressIsNotShown() {
        val forged = LinkPreviewWire.attach("https://bank.example", LinkPreview("https://bank.example", "Bank"))
            .replace("https://bank.example ", "https://other.example ")
        val parsed = ChatTags.parse(forged)
        assertEquals("https://other.example", parsed.text)
        assertNull(parsed.linkPreview)
    }

    @Test fun firstLink() {
        assertEquals("https://a.example/x", LinkPreviewWire.firstLink("see https://a.example/x."))
        assertEquals("https://a.example/wiki/A_(b)", LinkPreviewWire.firstLink("(https://a.example/wiki/A_(b))"))
        assertNull(LinkPreviewWire.firstLink("http://a.example"))
    }

    @Test fun originIsTheRealHostNeverTheSiteName() {
        val p = LinkPreview("https://evil.example/login", "Sign in", site = "yourbank.com")
        val shown = ChatTags.parse(LinkPreviewWire.attach("https://evil.example/login", p)).linkPreview!!
        assertEquals("evil.example", LinkPreviewWire.originHost(shown.url))
    }

    @Test fun cardOnlyForAWholeLinkTokenInTheText() {
        val p = LinkPreview("https://bank.example", "Bank")
        assertNull(LinkPreviewWire.sanitized(p, "no link here"))
        assertNull(LinkPreviewWire.sanitized(p, "https://bank.example.evil.test/x"))
        assertNull(LinkPreviewWire.sanitized(p, "[https://bank.example](https://evil.test)"))
        assertTrue(LinkPreviewWire.sanitized(p, "see https://bank.example today") != null)
    }

    @Test fun titleLosesBidiAndControlCharacters() {
        val s = LinkPreviewWire.sanitized(LinkPreview("https://a.example/x", "invoice\u202Efdp.exe\u2066\u200F\u0007", "a\u200Bb"), "https://a.example/x")
        assertEquals("invoicefdp.exe", s?.title)
        assertEquals("ab", s?.summary)
    }

    @Test fun homographHostsGetNoCard() {
        assertNull(LinkPreviewWire.sanitized(LinkPreview("https://\u0430pple.com/", "Apple"), "https://\u0430pple.com/"))
        assertNull(LinkPreviewWire.originHost("https://\u0430pple.com/"))
        assertEquals("xn--pple-43d.com", LinkPreviewWire.originHost("https://xn--pple-43d.com/"))
    }

    @Test fun aPreviewNeverPushesTheMessageOverTheLimit() {
        val text = "a".repeat(140 * 1024) + " https://example.com/a?b=1"
        val big = LinkPreview("https://example.com/a?b=1", "T", image = ByteArray(LinkPreview.MAX_IMAGE_BYTES) { 1 })
        assertEquals(text, LinkPreviewWire.attach(text, big))
        assertTrue(LinkPreviewWire.attach("https://example.com/a?b=1", big) != "https://example.com/a?b=1")
    }

    @Test fun onlyPublicHttpsAddressesAreFetched() {
        for (ok in listOf("https://example.com/x", "https://8.8.8.8/", "https://[2606:4700::1]/"))
            assertTrue(ok, LinkPreviewRules.fetchable(ok))
        for (bad in listOf("http://example.com", "https://localhost/", "https://printer.local/", "https://router/",
                "https://10.0.0.1/", "https://127.0.0.1/", "https://169.254.169.254/latest", "https://192.168.1.1/",
                "https://172.20.0.1/", "https://100.64.1.1/", "https://192.0.0.8/", "https://198.18.0.1/", "https://224.0.0.1/",
                "https://240.0.0.1/", "https://user:pw@example.com/", "https://example.com:8443/", "https://nas.home.arpa/",
                "https://[::1]/", "https://[fe80::1%25en0]/"))
            assertFalse(bad, LinkPreviewRules.fetchable(bad))
    }

    @Test fun oddIpv4FormsAreRefused() {
        for (h in listOf("0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "127.1", "127.0.1", "2130706433", "017700000001",
                "08.8.8.8", "8.8.8.08", "1.2.3.4.5", "256.1.1.1", "8.8.8", "1.1.1.0x1"))
            assertFalse(h, LinkPreviewRules.hostAllowed(h))
        assertTrue(LinkPreviewRules.hostAllowed("8.8.8.8"))
        assertNull(LinkPreviewRules.ipv4("0177.0.0.1"))
    }

    @Test fun ipv6IsGlobalUnicastOnly() {
        for (h in listOf("::1", "[::1]", "::", "fe80::1", "fe80::1%en0", "fd00::1", "ff02::1", "::ffff:10.0.0.1",
                "::ffff:127.0.0.1", "::127.0.0.1", "2001::1", "2001:0:4136:e378::1", "2002:c0a8:0101::1", "2002:0808:0808::1",
                "64:ff9b::a00:1", "2001:db8::1", "1:2", ":::", "2606:4700::zz", "abc:def", "example.com:443"))
            assertFalse(h, LinkPreviewRules.hostAllowed(h))
        assertTrue(LinkPreviewRules.hostAllowed("2606:4700::1"))
        assertTrue(LinkPreviewRules.hostAllowed("::ffff:8.8.8.8"))
        assertTrue(LinkPreviewRules.hostAllowed("64:ff9b::808:808"))   // NAT64 of a public address
        assertTrue(LinkPreviewRules.hostAllowed("[2a00:1450::1]"))
    }

    @Test fun dnsRefusesLoopbackAndLocalNames() {
        for (h in listOf("localhost", "127.0.0.1", "printer.local")) {
            var refused = false
            try { LinkPreviewFetcher.PublicOnlyDns.lookup(h) } catch (_: java.net.UnknownHostException) { refused = true }
            assertTrue(h, refused)
        }
    }

    @Test fun openGraphIsRead() {
        val html = """
            <html><head><title>Fallback</title>
            <meta property="og:title" content="The &amp; Title">
            <meta content='A description' property='og:description'>
            <meta property="og:site_name" content="Site">
            <meta property="og:image" content="/img/card.jpg">
            </head><body><meta property="og:title" content="ignored"></body></html>
        """.trimIndent()
        val p = LinkPreviewRules.page(html, "https://example.com/post/1")
        assertEquals("The & Title", p.title); assertEquals("A description", p.summary)
        assertEquals("Site", p.site); assertEquals("https://example.com/img/card.jpg", p.image)
        val q = LinkPreviewRules.page("<head><title>  Plain\n &#8211; page </title><meta name=description content=Words>" +
            "<meta property=og:image content=\"http://example.com/x.jpg\"></head>", "https://example.com/")
        assertEquals("Plain – page", q.title); assertEquals("Words", q.summary); assertNull(q.image)
    }
}
