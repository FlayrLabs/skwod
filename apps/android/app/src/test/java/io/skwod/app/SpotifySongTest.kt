package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SpotifySongTest {
    private fun t(title: String, artist: String = "Some Band") = MusicTrack(title, artist, "https://evil.example/x", null)
    @Test fun guestsLeaveTheTitleButVersionsStay() {
        assertEquals("Song", SpotifySong.title(t("Song (feat. X & Y)")))
        assertEquals("Song", SpotifySong.title(t("Song [ft. X]")))
        assertEquals("Song (Remix)", SpotifySong.title(t("Song (feat. X) (Remix)")))
        assertEquals("Without You", SpotifySong.title(t("Without You")))
        assertEquals("(feat. X)", SpotifySong.title(t("(feat. X)")))
    }
    @Test fun theCardsAddressIsNeverUsed() {
        for (u in listOf(SpotifySong.searchUri(t("A")), SpotifySong.webUrl(t("A")))) assertTrue(!u.contains("evil"))
        assertEquals("https://open.spotify.com/search/A%20Some%20Band", SpotifySong.webUrl(t("A")))
    }
    @Test fun aTitleCannotChangeTheAddress() {
        val u = SpotifySong.webUrl(t("a/../b?c#d\n&e", ""))
        assertEquals("https://open.spotify.com/search/a%2F..%2Fb%3Fc%23d%20%26e", u)
        assertTrue(SpotifySong.query(t("x".repeat(5000))).length < 420)
    }
    @Test fun theQuestionComesOnceAfterAJoin() {
        val p = SongPrompt.of(null)
        assertEquals(SongPrompt.NOT_YET, p)
        assertEquals(SongPrompt.DUE, p.joined())
        assertEquals(SongPrompt.ANSWERED, p.joined().answered().joined())
        assertEquals(SongPrompt.ANSWERED, p.answered().joined())
    }
    @Test fun nothingToFind() { assertEquals("", SpotifySong.query(t(" ", ""))) }
    @Test fun appleUnlessChosen() { assertEquals(SongApp.APPLE, SongApp.of(null)); assertEquals(SongApp.SPOTIFY, SongApp.of("SPOTIFY")) }
}
