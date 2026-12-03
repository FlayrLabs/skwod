package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SquidEmojiTest {
    @Test fun facesMapToTheirSquid() {
        assertEquals("joy", SquidEmoji.nameFor("😂"))
        assertEquals("rofl", SquidEmoji.nameFor("🤣"))
        assertEquals("blush", SquidEmoji.nameFor("☺️"))      // with and without the variation selector
        assertEquals("blush", SquidEmoji.nameFor("☺"))
        assertNull(SquidEmoji.nameFor("❤️"))                  // not a face: stays a blob
        assertNull(SquidEmoji.nameFor("👍"))
    }

    @Test fun facepalmInAnySkinToneOrGender() {
        for (e in listOf("🤦", "🤦‍♂️", "🤦🏽‍♀️", "🤦🏿")) assertEquals(e, "facepalm", SquidEmoji.nameFor(e))
    }

    @Test fun splitKeepsTextAndWholeEmoji() {
        val s = "lol 😂 ok 🤦🏽‍♀️!"
        val pieces = SquidEmoji.split(s)
        assertEquals(listOf(null, "joy", null, "facepalm", null), pieces.map { it.name })
        assertEquals("🤦🏽‍♀️", s.substring(pieces[3].start, pieces[3].end))
        assertEquals(s, pieces.joinToString("") { s.substring(it.start, it.end) })
    }

    @Test fun otherEmojiAreLeftWhole() {
        val s = "❤️‍🔥 👍🏽 hi"
        assertEquals(listOf<String?>(null), SquidEmoji.split(s).map { it.name })
        assertFalse(SquidEmoji.hasFace(s))
        assertTrue(SquidEmoji.hasFace("😭"))
    }

    @Test fun everyNameHasADrawing() {
        val dir = java.io.File("src/main/assets/${SquidEmoji.DIR}")
        for (n in SquidEmoji.names) assertTrue(n, java.io.File(dir, "$n.png").isFile)
    }

    @Test fun emojiChoice() {
        assertEquals(EmojiChoice.SQUID, EmojiChoice.of(blob = true, squid = true))
        assertEquals(EmojiChoice.BLOB, EmojiChoice.of(blob = true, squid = false))
        assertEquals(EmojiChoice.PHONE, EmojiChoice.of(blob = false, squid = true))
        assertTrue(EmojiChoice.SQUID.blobFont)
        assertFalse(EmojiChoice.PHONE.squidFaces)
    }
}
