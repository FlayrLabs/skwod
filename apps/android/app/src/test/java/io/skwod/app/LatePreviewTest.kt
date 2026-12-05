package io.skwod.app

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Owner's call (0.55.2): "if I send a message before the preview loads it never shows; it should
 * always show automatically". Send never waits; a preview still loading follows the sent message and
 * is put on it by an edit from the sender's device, not shown as "(edited)". Same rules as Apple's
 * `LatePreviewTests`.
 */
class LatePreviewTest {
    private val link = "https://example.com/a"
    private fun card(u: String) = LinkPreview(u, "Title", "Text")

    /** Pending → sent → attached. */
    @Test fun sendBeforeThePauseStillGetsThePreview() = runBlocking {
        val c = ComposerLinkPreview()
        val draft = "@sam see $link "
        c.typed(draft, enabled = true)
        assertEquals(link, c.pending)
        var fetches = 0
        val pending = c.pendingAtSend(draft, enabled = true) { fetches++; card(it) }
        assertNotNull("a typed link gets its preview after the send", pending)
        c.reset()   // what the composer does once the text has gone
        val preview = pending!!.result.await()!!
        assertEquals(1, fetches)
        val sent = Mentions.encode(draft, listOf(Mentions.Mention("u-sam", 0, 4)))
        val edited = LatePreviewRule.editedText(sent, pending.link, preview)!!
        val got = LinkPreviewWire.separate(edited).preview!!
        assertEquals("Title", got.title)
        assertTrue(got.late)
        assertEquals(listOf("u-sam"), Mentions.decode(LinkPreviewWire.separate(edited).rest).mentions.map { it.userId })
    }

    @Test fun nothingWithTheSettingOff() {
        val c = ComposerLinkPreview()
        c.typed("see $link ", enabled = false)
        assertNull(c.pendingAtSend("see $link ", enabled = false) { card(it) })
    }

    @Test fun nothingForADraftTheAppSetAQueryLinkOrARemovedCard() {
        val c = ComposerLinkPreview()
        c.draftChanged("kept $link ", enabled = true)
        assertNull("a draft the app set never fetches", c.pendingAtSend("kept $link ", enabled = true) { card(it) })
        val q = ComposerLinkPreview()
        q.typed("see https://example.com/reset?token=1 ", enabled = true)
        assertNull("a query link still needs Add preview", q.pendingAtSend("see https://example.com/reset?token=1 ", enabled = true) { card(it) })
        val d = ComposerLinkPreview()
        d.typed("see $link ", enabled = true)
        d.dismiss()
        assertNull(d.pendingAtSend("see $link ", enabled = true) { card(it) })
    }

    @Test fun notAttachedWhenTheLinkWasEditedAwayOrTwice() {
        val p = card(link)
        assertNull(LatePreviewRule.editedText("never mind", link, p))
        assertNull(LatePreviewRule.editedText("see https://example.com/ab", link, p))
        val once = LatePreviewRule.editedText("see $link", link, p)!!
        assertNull(LatePreviewRule.editedText(once, link, p))
        assertNull(LatePreviewRule.editedText("see $link", link, card("https://other.example/")))
    }

    // "(edited)", checked by the reader (security review: `late` alone proves nothing)

    private fun late(text: String, url: String = link, title: String = "T") =
        LinkPreviewWire.attach(text, LinkPreview(url, title, late = true))

    private fun k(id: String, skwod: String = "w1", scope: String = "channel:c1", author: String = "u-ann") =
        EditBaseline.Key(skwod, scope, author, id)

    @Test fun theSameIdInAnotherConversationOrSkwodIsNotItsBaseline() {
        val b = EditBaseline()
        LatePreviewRule.showsEdited(k("m1"), false, "see $link", b)
        assertTrue(LatePreviewRule.showsEdited(k("m1", scope = "dm:d1"), true, late("see $link"), b))
        assertTrue(LatePreviewRule.showsEdited(k("m1", skwod = "w2"), true, late("see $link"), b))
        assertFalse(LatePreviewRule.showsEdited(k("m1"), true, late("see $link"), b))
    }

    @Test fun anotherAuthorWithTheSameIdIsShownAsEdited() {
        val b = EditBaseline()
        LatePreviewRule.showsEdited(k("m1", author = "u-ann"), false, "see $link", b)
        assertTrue(LatePreviewRule.showsEdited(k("m1", author = "u-mallory"), true, late("see $link"), b))
    }

    @Test fun anHonestLatePreviewIsNotShownAsEdited() {
        val b = EditBaseline()
        val original = "see $link"
        assertFalse(LatePreviewRule.showsEdited(k("m1"), false, original, b))
        val edited = LatePreviewRule.editedText(original, link, card(link))!!
        assertFalse(LatePreviewRule.showsEdited(k("m1"), true, edited, b))
        assertFalse("and on every redraw", LatePreviewRule.showsEdited(k("m1"), true, edited, b))
    }

    @Test fun changedTextWithALateFlagIsShownAsEdited() {
        val b = EditBaseline()
        LatePreviewRule.showsEdited(k("m1"), false, "see $link", b)
        assertTrue(LatePreviewRule.showsEdited(k("m1"), true, late("I never said that $link"), b))
        LatePreviewRule.showsEdited(k("m2"), false, "see $link", b)
        assertTrue("one space more is a change", LatePreviewRule.showsEdited(k("m2"), true, late("see  $link"), b))
    }

    @Test fun aReplacedPreviewIsShownAsEdited() {
        val b = EditBaseline()
        LatePreviewRule.showsEdited(k("m1"), false, LinkPreviewWire.attach("see $link", LinkPreview(link, "Old")), b)
        assertTrue(LatePreviewRule.showsEdited(k("m1"), true, late("see $link", title = "New"), b))
        LatePreviewRule.showsEdited(k("m2"), false, "see $link", b)
        assertFalse(LatePreviewRule.showsEdited(k("m2"), true, late("see $link"), b))
        assertTrue("a second late update", LatePreviewRule.showsEdited(k("m2"), true, late("see $link", title = "Other"), b))
        assertFalse(LatePreviewRule.onlyAddedAPreview("see $link", late("see $link", "https://other.example/")))
    }

    @Test fun unknownPreviousVersionIsShownAsEdited() {
        val b = EditBaseline()
        assertTrue(LatePreviewRule.showsEdited(k("m1"), true, late("see $link"), b))
        assertFalse(LatePreviewRule.onlyAddedAPreview(null, late("see $link")))
        LatePreviewRule.showsEdited(k("m2"), false, "see $link", b)
        assertTrue(LatePreviewRule.showsEdited(k("m2"), true, "see $link fixed", b))
    }
}
