package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Build 55: any contact's key change is on hold until THIS user decides — the banner, the rows,
 * the channel note and the notification say exactly this.
 */
class Build55KeyHoldTest {
    @Test fun theBannerShowsWhileHeldAndAQuietLineWhenTheKeyIsBlocked() {
        assertEquals("a further new key is asked about even with one blocked", IdentityHold.Banner.HELD, IdentityHold.banner(true, true, false))
        assertEquals(IdentityHold.Banner.KEY_BLOCKED, IdentityHold.banner(false, true, false))
        assertEquals(IdentityHold.Banner.NONE, IdentityHold.banner(false, false, false))
    }

    @Test fun theBannerCopy() {
        assertEquals("Sam's security key changed", IdentityHold.title("Sam"))
        assertEquals("Messages to and from Sam are on hold. This happens when they get a new phone, reinstall Skwod or reset their account — or if someone is trying to pose as them. Only accept if you've confirmed it with Sam another way (in person or a call).",
            IdentityHold.body("Sam"))
        assertEquals(listOf("Verify", "Accept new key", "Block this key"), listOf(IdentityHold.VERIFY, IdentityHold.ACCEPT, IdentityHold.BLOCK))
        assertEquals("Accept Sam's new key?", IdentityHold.acceptConfirmTitle("Sam"))
    }

    @Test fun heldRows() {
        assertEquals("On hold — waiting for you to accept Sam's new key", IdentityHold.heldOutgoing("Sam"))
        assertNull(IdentityHold.heldIncoming(0, "Sam"))
        assertEquals("1 message from Sam's new key — held until you accept", IdentityHold.heldIncoming(1, "Sam"))
        assertEquals("3 messages from Sam's new key — held until you accept", IdentityHold.heldIncoming(3, "Sam"))
        assertEquals("Sam's new key is on hold for you", IdentityHold.channelNote("Sam"))
    }

    @Test fun aNotificationNamesNoContentAndNeedsATrustedName() {
        assertEquals("Message held" to "Sam's security key changed", IdentityHold.notification("Sam"))
        assertNull(IdentityHold.notification(null))
        assertNull(IdentityHold.notification(" "))
    }

    @Test fun theIdentityChangedAlertMatchesTheBanner() {
        val started = SecurityNotices.alert("identity_changed", "u-sam", "", false, null, { "Sam" })!!
        assertEquals("Sam's security key changed", started.title)
        assertEquals(IdentityHold.body("Sam"), started.message)
        val refused = SecurityNotices.alert("identity_changed", "u-sam", "dev12345678", true, null, { "Sam" })!!
        assertTrue(refused.message.contains("refused it and nothing changed") && refused.message.endsWith(" You had verified Sam."))
    }

    /** A note's decision is for the key set it was DRAWN for; the core refuses a stale one. */
    @Test fun aChannelNoteDecidesForTheSetItWasDrawnFor() {
        val drawn = mapOf("u-sam" to "fp-at-render")
        assertEquals("fp-at-render", IdentityHold.shownFor("u-sam", drawn))
        assertNull("no note drawn: nothing to decide", IdentityHold.shownFor("u-kim", drawn))
    }

    /** The conversation banner keeps the key set it was first drawn for while it stays up. */
    @Test fun theBannerKeepsTheSetItWasDrawnForUntilTheCoreRefusesIt() {
        val drawn = IdentityHold.frozenShown("", "fp-1", true)
        assertEquals("fp-1", drawn)
        assertEquals("a background refresh does not swap it", "fp-1", IdentityHold.frozenShown(drawn, "fp-2", true))
        assertEquals("after the core refused, drawn again", "fp-2", IdentityHold.frozenShown("", "fp-2", true))
        assertEquals("", IdentityHold.frozenShown(drawn, "fp-2", false))
    }
}
