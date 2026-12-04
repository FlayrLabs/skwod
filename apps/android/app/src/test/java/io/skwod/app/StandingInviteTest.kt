package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The server's standing invite link, read and changed over the host's API. */
class StandingInviteTest {
    @Test fun requests() {
        assertEquals("GET" to "api/servers/s1/standing-invite", StandingInvite.request(StandingInvite.Action.GET, "s1"))
        assertEquals("POST" to "api/servers/s1/standing-invite/reset", StandingInvite.request(StandingInvite.Action.RESET, "s1"))
        assertEquals("DELETE" to "api/servers/s1/standing-invite", StandingInvite.request(StandingInvite.Action.TURN_OFF, "s1"))
    }

    @Test fun parsesTheHostsAnswer() {
        assertEquals(StandingInvite.State(true, "ABCD2345", 3, 10, false),
            StandingInvite.parse("""{"enabled":true,"code":"ABCD2345","expires_at":null,"waiting":3,"waiting_cap":10,"waiting_full":false}"""))
        assertEquals(StandingInvite.State(false, null, 0, 10, false),
            StandingInvite.parse("""{"enabled":false,"code":null,"waiting":0,"waiting_cap":10,"waiting_full":false}"""))
    }

    @Test fun refusesAnythingElse() {
        assertNull(StandingInvite.parse("""{"error":"forbidden"}"""))
        assertNull(StandingInvite.parse("not json"))
        assertNull(StandingInvite.parse(null))
        assertNull(StandingInvite.parse("""{"enabled":true,"code":null}"""))
        assertNull(StandingInvite.parse("""{"enabled":true,"code":"bad code!"}"""))
    }

    @Test fun waitingWords() {
        assertNull(StandingInvite.waiting(StandingInvite.State(true, "ABCD2345", 0, 10, false)))
        assertEquals("2 waiting to be let in", StandingInvite.waiting(StandingInvite.State(true, "ABCD2345", 2, 10, false)))
        assertTrue(StandingInvite.waiting(StandingInvite.State(true, "ABCD2345", 10, 10, true))!!.contains("nobody else can join"))
    }

    @Test fun signInErrorNamesWhoHasTheLink() {
        assertTrue(AccountFlow.problem(AccountFlow.CreateCheck.NO_INVITE_CODE)!!.contains("the owner or an admin"))
    }
}
