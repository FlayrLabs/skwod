package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Build 54: bare addresses are links, and the camera is asked for before it opens. */
class Build54Test {
    private fun links(s: String) = LinkPolicy.pieces(s).filterIsInstance<LinkPolicy.Piece.Link>()

    @Test fun bareAddressesAreLinks() {
        val pieces = LinkPolicy.pieces("see https://example.com/a?b=1 and www.example.org now")
        assertEquals(listOf(
            LinkPolicy.Piece.Text("see "),
            LinkPolicy.Piece.Link("https://example.com/a?b=1", "https://example.com/a?b=1", null),
            LinkPolicy.Piece.Text(" and "),
            // `www.` opens over https; the label already says where it goes.
            LinkPolicy.Piece.Link("www.example.org", "https://www.example.org", null),
            LinkPolicy.Piece.Text(" now"),
        ), pieces)
    }

    @Test fun sentencePunctuationIsNotPartOfTheAddress() {
        assertEquals(listOf("https://example.com/x"), links("Look: https://example.com/x.").map { it.url })
        assertEquals(listOf("https://example.com"), links("(https://example.com)").map { it.url })
        assertEquals(listOf("https://example.com/a"), links("is it https://example.com/a?").map { it.url })
        // A ")" the address opened stays.
        assertEquals(listOf("https://en.wikipedia.org/wiki/Rust_(language)"),
            links("https://en.wikipedia.org/wiki/Rust_(language), ok").map { it.url })
    }

    @Test fun onlyWebAddressesBecomeLinks() {
        assertTrue(links("javascript:alert(1) file:///etc/passwd skwod://join/x").isEmpty())
        assertTrue(links("mail sam@www.example.com").isEmpty())   // part of an address, not a link
        assertTrue(links("https:// and www.").isEmpty())
    }

    @Test fun markdownLinksStillShowTheirRealAddress() {
        val l = links("[skwod.io/reset](https://evil.example/x) and https://ok.example").map { it.url to it.shownTarget }
        assertEquals(listOf("https://evil.example/x" to "https://evil.example/x", "https://ok.example" to null), l)
    }

    @Test fun bareAddressReadsExactlyAsItOpens() {
        // Markdown would eat the underscores; a bare link's label is shown as written.
        assertEquals("go https://example.com/a_b_c ok", messageText("go https://example.com/a_b_c ok") {}.text)
        assertEquals(listOf("https://example.com/a_b_c"), links("go https://example.com/a_b_c ok").map { it.url })
    }

    @Test fun cameraIsAskedForBeforeItOpens() {
        assertEquals(CameraRule.Step.CAPTURE, CameraRule.decide(granted = true))
        assertEquals(CameraRule.Step.ASK, CameraRule.decide(granted = false))
    }
}
