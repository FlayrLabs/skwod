package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** One way in, invite errors, copy feedback and pairing by a pasted code. */
class AccountFlowTest {
    private val bad = "http status 401: {\"error\":\"unauthorized\"}"

    // ---- what "Continue" sends first ----

    @Test fun aKnownHostSignsIn() {
        assertEquals(AccountFlow.Request.SIGN_IN, AccountFlow.firstRequest(knownHost = true, hasInviteCode = true, hostConfirmed = false, chosenSignIn = false))
        assertEquals(AccountFlow.Request.SIGN_IN, AccountFlow.firstRequest(knownHost = true, hasInviteCode = false, hostConfirmed = false, chosenSignIn = false))
    }

    @Test fun aNewHostWithACodeSignsUpFirstAndSignsInOnlyAfterATap() {
        assertEquals(AccountFlow.Request.SIGN_UP, AccountFlow.firstRequest(knownHost = false, hasInviteCode = true, hostConfirmed = false, chosenSignIn = false))
        assertEquals(AccountFlow.Request.SIGN_UP, AccountFlow.firstRequest(knownHost = false, hasInviteCode = true, hostConfirmed = true, chosenSignIn = false))
        assertEquals(AccountFlow.Request.SIGN_IN, AccountFlow.firstRequest(knownHost = false, hasInviteCode = true, hostConfirmed = false, chosenSignIn = true))
    }

    @Test fun aNewHostWithoutACodeAsksFirstThenSignsIn() {
        assertEquals(AccountFlow.Request.CONFIRM_HOST, AccountFlow.firstRequest(knownHost = false, hasInviteCode = false, hostConfirmed = false, chosenSignIn = false))
        assertEquals(AccountFlow.Request.SIGN_IN, AccountFlow.firstRequest(knownHost = false, hasInviteCode = false, hostConfirmed = true, chosenSignIn = false))
    }

    @Test fun aPinMismatchSendsNothing() {
        assertFalse(AccountFlow.maySendPassword(AccountFlow.PinCheck.MISMATCH))
        assertTrue(AccountFlow.maySendPassword(AccountFlow.PinCheck.KEY_PROVEN))
        assertTrue(AccountFlow.maySendPassword(AccountFlow.PinCheck.UNPINNED))
    }

    @Test fun aRefusedInviteOnANewHostStillOffersSignIn() {
        assertTrue(AccountFlow.offersSignIn(null, inviteRefused = true))
        assertTrue(AccountFlow.offersSignIn("http status 409: taken", inviteRefused = false))
        assertTrue(AccountFlow.offersSignIn("http status 403: forbidden", inviteRefused = false))
        assertFalse(AccountFlow.offersSignIn("http status 429: slow down", inviteRefused = false))
        assertFalse(AccountFlow.offersSignIn(null, inviteRefused = false))
    }

    @Test fun taken() {
        assertTrue(AccountFlow.isTaken("http status 409: {\"error\":\"conflict\"}"))
        assertFalse(AccountFlow.isTaken("http status 403: forbidden"))
        assertEquals("ann is already taken on Book Club. If that's your account here, sign in instead.", AccountFlow.taken("Book Club", "ann"))
        assertEquals("New to this skwod? Choose a username and a new password for it — don't reuse a password from another skwod.", AccountFlow.newHere(null))
        assertEquals("Sign in to Book Club? Only continue if this link came from one of your own devices or someone you trust.", AccountFlow.confirmHost("Book Club"))
    }

    // ---- after "Continue" ----

    @Test fun signInOk() {
        assertEquals(AccountFlow.Outcome.SIGNED_IN, AccountFlow.afterSignIn(true, null, hasInviteCode = true))
        assertEquals(AccountFlow.Outcome.SIGNED_IN, AccountFlow.afterSignIn(true, null, hasInviteCode = false))
    }

    @Test fun badCredentialsWithAnInviteCodeOffersCreate() {
        assertEquals(AccountFlow.Outcome.OFFER_CREATE, AccountFlow.afterSignIn(false, bad, hasInviteCode = true))
    }

    @Test fun badCredentialsWithoutACodeExplains() {
        assertEquals(AccountFlow.Outcome.NEEDS_INVITE, AccountFlow.afterSignIn(false, bad, hasInviteCode = false))
    }

    @Test fun otherErrorsAreNotAnOffer() {
        for (e in listOf("http status 429: too many attempts", "http status 403: forbidden",
                "http status 403: {\"error\":\"unauthorized device\"}", "could not reach the host", null)) {
            assertEquals(e, AccountFlow.Outcome.FAILED, AccountFlow.afterSignIn(false, e, hasInviteCode = true))
        }
        assertTrue(AccountFlow.isBadCredentials("Unauthorized"))
    }

    // ---- create only after confirm ----

    @Test fun nothingIsCreatedWithoutTheConfirm() {
        assertEquals(AccountFlow.CreateCheck.NOT_CONFIRMED,
            AccountFlow.createCheck(false, "ABCD2345", "ann", "longenough", "longenough"))
    }

    @Test fun createAfterConfirmWithTheSamePasswordTwice() {
        assertEquals(AccountFlow.CreateCheck.OK, AccountFlow.createCheck(true, "ABCD2345", "ann", "longenough", "longenough"))
    }

    @Test fun createIsRefusedOtherwise() {
        assertEquals(AccountFlow.CreateCheck.NO_INVITE_CODE, AccountFlow.createCheck(true, null, "ann", "longenough", "longenough"))
        assertEquals(AccountFlow.CreateCheck.BAD_USERNAME, AccountFlow.createCheck(true, "ABCD2345", "Ann!", "longenough", "longenough"))
        assertEquals(AccountFlow.CreateCheck.TOO_SHORT, AccountFlow.createCheck(true, "ABCD2345", "ann", "short", "short"))
        assertEquals(AccountFlow.CreateCheck.MISMATCH, AccountFlow.createCheck(true, "ABCD2345", "ann", "longenough", "longenougj"))
        assertNull(AccountFlow.problem(AccountFlow.CreateCheck.OK))
        assertNull(AccountFlow.problem(AccountFlow.CreateCheck.NOT_CONFIRMED))
    }

    @Test fun signingInNeverNeedsTheCode() {
        assertTrue(AuthForm.canSubmit(createAccount = false, address = "https://chat.example.com", username = "ann", password = "x", code = null))
    }

    // ---- words ----

    @Test fun theCopy() {
        assertEquals("this skwod", AccountFlow.name("My Skwod"))
        assertEquals("No account with that username and password on Book Club. Create a new account “ann” here? Accounts don't carry over between skwods.",
            AccountFlow.offerCreate("Book Club", "ann"))
        assertEquals("Wrong username or password for this skwod. To create an account here you need an invite link from its owner or an admin.",
            AccountFlow.needsInvite(null))
    }

    // ---- invites ----

    @Test fun whoMayCreateInvites() {
        assertTrue(InviteRule.mayCreateInvites(isOwner = true, permissions = 0))
        assertTrue(InviteRule.mayCreateInvites(isOwner = false, permissions = 1024))
        assertTrue(InviteRule.mayCreateInvites(isOwner = false, permissions = 8192))
        assertFalse(InviteRule.mayCreateInvites(isOwner = false, permissions = 1 or 2 or 4))
    }

    @Test fun inviteErrorsSayWhy() {
        assertEquals(InviteRule.Failure.NO_PERMISSION, InviteRule.failure("http status 403: {\"error\":\"forbidden\"}"))
        assertEquals(InviteRule.Failure.NO_PERMISSION, InviteRule.failure("Forbidden"))
        assertEquals(InviteRule.Failure.OFFLINE, InviteRule.failure("network/engine error: could not reach the host"))
        assertEquals(InviteRule.Failure.OFFLINE, InviteRule.failure("operation timed out"))
        assertEquals(InviteRule.Failure.OTHER, InviteRule.failure("http status 500: boom"))
        assertEquals(InviteRule.Failure.OTHER, InviteRule.failure("http status 429: network busy"))
        assertEquals(InviteRule.Failure.OTHER, InviteRule.failure(null))
        assertEquals("Only members who can manage invites can create links here. Ask the host for one, or use Copy link to sign in on your own devices.",
            InviteRule.message("http status 403: forbidden"))
        assertEquals("Couldn't reach the host.", InviteRule.message("dns error"))
        assertEquals("Couldn't create the invite.", InviteRule.message("weird"))
    }

    @Test fun theSystemConfirmsCopiesFromAndroid13() {
        assertTrue(CopyFeedback.systemConfirms(33))
        assertFalse(CopyFeedback.systemConfirms(32))
    }

    // ---- pairing by a pasted code ----

    @Test fun aPastedPairingCodeIsRecognised() {
        assertTrue(PairingCopy.looksLikePairingCode("  skwod-pair:abc\n"))
        assertFalse(PairingCopy.looksLikePairingCode("https://skwod.io/join#abc"))
    }

    @Test fun everyoneCanCopyTheSkwodLink() {
        for (o in ServerMenu.Ownership.values()) assertTrue(ServerMenu.Item.COPY_LINK in ServerMenu.items(o))
    }

    @Test fun theSkwodLinkHasNoCode() {
        // The "Copy Skwod link" form signs in only: the code-less share link parses with no code.
        assertNull(InviteLink.parse("https://skwod.io/join#ybndrfg8ejkmcpqxot1uwisza345h769ybndrfg8ejkmcpqxot1u").joinCode)
    }
}
