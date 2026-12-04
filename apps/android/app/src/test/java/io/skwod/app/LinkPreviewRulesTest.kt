package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Android maintainer's parts of link previews (the rest is LinkPreviewTest). */
class LinkPreviewRulesTest {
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
