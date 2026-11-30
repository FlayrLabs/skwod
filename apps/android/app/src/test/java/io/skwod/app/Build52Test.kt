package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Build 52: the owner's setup link, reconnect waits in front, lookups that never answer. */
class Build52Test {
    // ---- the owner's one-time setup link ([OwnerSetupLink]) ----

    @Test fun theSetupCodeIsKnownByItsShape() {
        assertTrue(OwnerSetupLink.isSetupCode("SKWD-AB12-CD34"))
        assertTrue(OwnerSetupLink.isSetupCode(" skwd ab12 cd34 "))
        assertFalse(OwnerSetupLink.isSetupCode("AB12CD34"))
        assertFalse(OwnerSetupLink.isSetupCode("SKWDAB12"))
        assertFalse(OwnerSetupLink.isSetupCode(null))
    }

    @Test fun aSpentOwnerLinkSaysWhatItIs() {
        assertEquals(OwnerSetupLink.ALREADY_CLAIMED, InviteProblems.message(false, "claimed", "SKWD-AB12-CD34"))
        assertTrue(OwnerSetupLink.ALREADY_CLAIMED.contains("already been claimed"))
        // An older host only says "unknown": the shape is enough.
        assertEquals("This is the owner's one-time setup link, not an invite. Ask the host for an invite link.",
            InviteProblems.message(false, "unknown", "SKWD-AB12-CD34"))
        // A friend invite keeps the usual wording.
        assertTrue(InviteProblems.message(false, "unknown", "AB12CD34")!!.contains("doesn't know"))
        assertNull(InviteProblems.message(true, null, "SKWD-AB12-CD34"))
    }

    @Test fun aValidOwnerLinkIsLabelledNotRefused() {
        assertNotNull(OwnerSetupLink.validNote("SKWD-AB12-CD34"))
        assertTrue(OwnerSetupLink.validNote("SKWD-AB12-CD34")!!.contains("not an invite"))
        assertNull(OwnerSetupLink.validNote("AB12CD34"))
    }

    @Test fun aRefusedSignupWithTheSetupCodeSaysSo() {
        assertEquals(OwnerSetupLink.NOT_AN_INVITE, OwnerSetupLink.signupRefused("SKWD-AB12-CD34", "status 403: forbidden"))
        assertNull(OwnerSetupLink.signupRefused("AB12CD34", "status 403: forbidden"))
        assertNull(OwnerSetupLink.signupRefused("SKWD-AB12-CD34", "409 conflict"))
    }

    @Test fun theOwnersOwnJoinAfterSignupReportsNothing() {
        // The setup code made the owner; it is not an invite to any server.
        assertTrue(OwnerSetupLink.quietJoinFailure("SKWD-AB12-CD34"))
        assertFalse(OwnerSetupLink.quietJoinFailure("AB12CD34"))
    }

    // ---- reconnect waits in front ([ReconnectWait], [SessionHealthRule.due]) ----

    @Test fun theReconnectWaitIsShortInFront() {
        var wait = ReconnectWait.FIRST_MS
        assertEquals(5_000L, wait)
        repeat(10) { wait = ReconnectWait.next(wait, inFront = true) }
        assertEquals("in front: about 10 s at most", 10_000L, wait)
        repeat(10) { wait = ReconnectWait.next(wait, inFront = false) }
        assertEquals("background: the longer cap", 60_000L, wait)
        assertEquals("back in front: the short wait again", ReconnectWait.FIRST_MS, ReconnectWait.onFront(wait))
        assertEquals(1_000L, ReconnectWait.onFront(1_000L))
        var socket = 1_000L
        repeat(10) { socket = ReconnectWait.next(socket, inFront = true) }
        assertEquals(10_000L, socket)
    }

    @Test fun aReconnectingSessionIsProbedOnEveryTickInFront() {
        // Healthy: every 20 s. "Reconnecting…": every 5 s, so the core's ~10 s pacing decides.
        assertFalse(SessionHealthRule.due(0, 5_000, foreground = true, urgent = false))
        assertTrue(SessionHealthRule.due(0, 5_000, foreground = true, urgent = false, reconnecting = true))
        assertFalse(SessionHealthRule.due(0, 5_000, foreground = false, urgent = false, reconnecting = true))
        assertTrue(SessionHealthRule.due(0, 20_000, foreground = true, urgent = false))
    }

    // ---- directory lookups that never answer ([ContactTrust.lookupOverdue]) ----

    @Test fun anUnansweredLookupBecomesLoudAfterTwentySeconds() {
        assertEquals(20_000L, ContactTrust.LOOKUP_PATIENCE_MS)
        assertFalse(ContactTrust.lookupOverdue(1_000, 20_999, connected = true))
        assertTrue(ContactTrust.lookupOverdue(1_000, 21_000, connected = true))
        assertFalse("never asked", ContactTrust.lookupOverdue(null, 90_000, connected = true))
        assertFalse("offline: nobody could answer", ContactTrust.lookupOverdue(1_000, 90_000, connected = false))

        val book = emptyMap<String, Contact>()
        assertEquals(ContactTrust.Flag.UNCHECKED, ContactTrust.display("u-1", "sam", book).flag)
        assertEquals(ContactTrust.Flag.MISMATCH, ContactTrust.display("u-1", "sam", book, overdue = true).flag)
        assertEquals(ContactTrust.Flag.MISMATCH, ContactTrust.display("u-1", "sam", book, lookup = WaitingTrust.Lookup.Failed, overdue = true).flag)
        // A real answer, however late, wins.
        assertEquals(ContactTrust.Flag.NONE, ContactTrust.display("u-1", "sam", book, lookup = WaitingTrust.Lookup.Found("u-1"), overdue = true).flag)
        assertTrue(ContactTrust.display("u-1", "sam", book, overdue = true).warning!!.first.contains("no answer"))
    }

    // ---- after a replacement that failed ----

    @Test fun aFailedReplacementKeepsSayingReconnecting() {
        assertTrue(SessionHealthRule.failuresAfterReplacement(succeeded = false) > 0)
        assertEquals(0, SessionHealthRule.failuresAfterReplacement(succeeded = true))
        val next = SessionHealthRule.next(SessionHealthRule.failuresAfterReplacement(false), proxyOk = true, upstreamOk = false, urgent = false)
        assertEquals(SessionHealthRule.Outcome.REPLACE, next.second)
    }

    // ---- field-only record edits set the current record inside the lock ([RecordBox.patch]) ----

    private data class Rec(val id: String, val n: Int)

    @Test fun theCurrentRecordIsSetInsideTheLock() {
        val box = RecordBox<Rec>({ it.id }) { _, _ -> true }.also { it.load(listOf(Rec("w", 0))) }
        var inside = false
        var seen: Rec? = null
        val out = box.patch("w", then = { r -> inside = box.holdsLock(); seen = r }) { it.copy(n = it.n + 1) }
        assertTrue("set while the lock is held", inside)
        assertEquals(Rec("w", 1), seen)
        assertEquals(seen, out)
        // Refused or missing: nothing is handed over.
        seen = null
        assertNull(box.patch("w", only = { false }, then = { seen = it }) { it })
        assertNull(box.patch("x", then = { seen = it }) { it })
        assertNull(seen)
    }

    @Test fun concurrentEditsLeaveTheCurrentRecordOnTheNewest() {
        val box = RecordBox<Rec>({ it.id }) { _, _ -> true }.also { it.load(listOf(Rec("w", 0))) }
        var current: Rec? = null
        val threads = (1..8).map { Thread { repeat(200) { box.patch("w", then = { r -> current = r }) { it.copy(n = it.n + 1) } } } }
        threads.forEach { it.start() }; threads.forEach { it.join() }
        assertEquals(box.list.single(), current)
        assertEquals(1600, current!!.n)
    }

    // ---- sign-out rule: the bound token too ([SignOutRule.sameSession], [SessionEnd.tellsHost]) ----

    @Test fun aSignOutIsAboutTheSessionThatWasAsked() {
        assertTrue(SignOutRule.sameSession("t1", "t1"))
        assertFalse("the record moved on since the client was bound", SignOutRule.sameSession("t2", "t1"))
        assertFalse(SignOutRule.sameSession(null, "t1"))
        assertFalse(SignOutRule.sameSession("", ""))
        assertFalse(SignOutRule.mayEnd(true, true, SignOutRule.sameSession("t2", "t1")))
    }

    @Test fun theHostIsToldOnlyWhenNoOtherEntryHoldsThatSession() {
        assertTrue(SessionEnd.SIGN_OUT.tellsHost("t1", listOf("t2")))
        assertFalse(SessionEnd.SIGN_OUT.tellsHost("t1", listOf("t1")))
        assertFalse(SessionEnd.SIGN_OUT.tellsHost("", listOf("")))
        assertTrue(SessionEnd.SIGN_OUT.tellsHost("t1", listOf("")))
        assertFalse(SessionEnd.MOVED.tellsHost("t1", emptyList()))
    }
}
