package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SoundboardTest {
    private val now = 1_000_000L
    private fun play(who: String, at: Long = now, id: String = "horn") = SoundboardEvent(who, at, SoundboardMsg.Play(id))

    @Test fun wireRoundTrips() {
        for (m in listOf(SoundboardMsg.Play("boing"), SoundboardMsg.Listen(true), SoundboardMsg.Listen(false)))
            assertEquals(m, SoundboardMsg.fromJson(m.toJson()))
        assertNull(SoundboardMsg.fromJson("{\"seq\":1}"))
        assertNull(SoundboardMsg.fromJson("not json"))
    }

    @Test fun chessAndWhiteboardIgnoreSoundboardMessages() {
        // Same hidden lane as the games: their readers must not mistake a press for a move.
        for (m in listOf(SoundboardMsg.Play("horn"), SoundboardMsg.Listen(true))) {
            assertNull(ChessSnapshot.fromJson(m.toJson()))
            assertNull(WhiteboardEvent.fromJson(m.toJson()))
            assertFalse(m.toJson().contains("\"kind\""))
        }
    }

    @Test fun mutedShowsTheSpeakerButPlaysNothing() {
        val (book, sound) = SoundboardBook().take(play("tony"), me = "me", now = now, unmuted = false)
        assertNull(sound)
        assertEquals("tony", book.lastPlayBy)
        assertTrue(SpeakerRule.shown(now, book.lastPlayAt, unmuted = false))
        assertTrue(SpeakerRule.shaking(now + 100, book.lastPlayAt))
    }

    @Test fun unmutedPlaysTheSound() {
        val (_, sound) = SoundboardBook().take(play("tony", id = "quack"), "me", now, unmuted = true)
        assertEquals("quack", sound?.id)
    }

    @Test fun myOwnStaleAndUnknownPressesAreIgnored() {
        val b = SoundboardBook()
        assertEquals(b to null, b.take(play("me"), "me", now, true))
        assertEquals(b to null, b.take(play("tony", at = now - Soundboard.STALE_MS - 1), "me", now, true))
        assertEquals(b to null, b.take(play("tony", id = "nope"), "me", now, true))
    }

    @Test fun speakerLingersThenFadesThenGoes() {
        val t = now
        assertEquals(0.5f, SpeakerRule.alpha(t + Soundboard.SHOW_MS - 1, t, false), 0.001f)
        val mid = SpeakerRule.alpha(t + Soundboard.SHOW_MS + Soundboard.FADE_MS / 2, t, false)
        assertTrue(mid > 0f && mid < 0.5f)
        assertFalse(SpeakerRule.shown(t + Soundboard.SHOW_MS + Soundboard.FADE_MS, t, false))
        assertFalse(SpeakerRule.shown(now, 0, false))                    // nobody has pressed anything
    }

    @Test fun whileListeningTheSpeakerStaysSoItCanBeMuted() {
        assertTrue(SpeakerRule.shown(now + 10 * 60_000, now, unmuted = true))
        assertTrue(SpeakerRule.alpha(now + 10 * 60_000, now, unmuted = true) > 0f)
    }

    @Test fun listeningNeverOutlivesTheScreen() {
        assertTrue(SpeakerRule.keepListening(unmuted = true, onScreen = true))
        assertFalse(SpeakerRule.keepListening(unmuted = true, onScreen = false))   // left, locked, backgrounded
    }

    @Test fun thePresserSeesWhoListens() {
        var b = SoundboardBook()
        b = b.take(SoundboardEvent("tony", now, SoundboardMsg.Listen(true)), "me", now, false).first
        b = b.take(SoundboardEvent("aj", now, SoundboardMsg.Listen(true)), "me", now, false).first
        assertEquals(listOf("aj", "tony"), b.listeners(now))
        b = b.take(SoundboardEvent("aj", now + 1, SoundboardMsg.Listen(false)), "me", now, false).first
        assertEquals(listOf("tony"), b.listeners(now))
        assertEquals(emptyList<String>(), b.listeners(now + Soundboard.LISTEN_TTL_MS))   // went quiet: dropped
        assertEquals("Listening: AJ, Tony", SpeakerRule.listenersLine(listOf("AJ", "Tony")))
        assertNull(SpeakerRule.listenersLine(emptyList()))
    }

    @Test fun everySoundIdIsUnique() {
        assertEquals(Soundboard.pack.size, Soundboard.pack.map { it.id }.toSet().size)
    }
}
