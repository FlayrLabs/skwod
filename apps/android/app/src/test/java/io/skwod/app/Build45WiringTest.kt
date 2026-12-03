package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Build 45, second and third batches as the app wires them: wiped names, the hold banner, notices, realtime events. */
class Build45WiringTest {
    @Test fun erasingASkwodDeletesEverythingKeptUnderItsIdAndNothingOfAnother() {
        val secrets = HashMap<String, String>()
        for (id in listOf("ws-a", "ws-ab")) {
            for (n in LocalData.secretNames(id)) secrets[n] = "x"
            secrets["${LocalData.contactsName(id)}.unreadable.1700000000000"] = "x"
        }
        secrets["workspaces"] = "[]"
        val held = secrets.keys.toList()
        LocalData.forgetItems("ws-a", removeSecret = { secrets.remove(it) }, removeNotify = {}, secretNamesHeld = held)
        // The announced-messages ledger, the contact book, its roster and its side copies go too.
        assertFalse(secrets.containsKey("announced-ws-a"))
        assertFalse(secrets.containsKey("contacts-ws-a"))
        assertFalse(secrets.containsKey("roster-ws-a"))
        assertFalse(secrets.containsKey("contacts-ws-a.unreadable.1700000000000"))
        // A skwod whose id merely starts the same is untouched.
        assertEquals((LocalData.secretNames("ws-ab") + "contacts-ws-ab.unreadable.1700000000000" + "workspaces").toSet(), secrets.keys)
    }

    @Test fun aContactsRekeyedDeviceReReadsTheirDevicesLikeARemovedOne() {
        assertEquals(AccountEvents.Action.PeerDeviceRemoved("u-sam"), AccountEvents.action("device_rekeyed", false, "u-sam", "u-me"))
        assertEquals(AccountEvents.Action.PeerDeviceRemoved("u-sam"), AccountEvents.action("device_rekeyed", true, "u-sam", "u-me"))
        assertEquals(AccountEvents.Action.OwnAccount, AccountEvents.action("device_rekeyed", false, "u-me", "u-me"))
        assertEquals(AccountEvents.Action.OwnAccount, AccountEvents.action("device_rekeyed", true, "", "u-me"))
        assertEquals(AccountEvents.Action.None, AccountEvents.action("device_rekeyed", false, "", "u-me"))
    }

    @Test fun aDownloadedBackupIsSaidOncePerEvent() {
        val alert = SecurityNotices.alert("backup_fetched", "", "", false, null, { it })!!
        assertEquals("Your key backup was downloaded by a sign-in that is not one of your devices. If this was not you, change your password and save a new recovery key.", alert.message)
        assertFalse(BackupFetched.alreadySaid(null, 1000))
        assertTrue(BackupFetched.alreadySaid(1000, 1000))
        assertTrue(BackupFetched.alreadySaid(2000, 1000))
        assertFalse(BackupFetched.alreadySaid(1000, 2000))
        assertFalse(BackupFetched.alreadySaid(5000, 0))
    }

    @Test fun build45NoticesAreShownNotDropped() {
        for (kind in listOf("channel_remap_refused", "owner_change_refused", "backup_fetched", "identity_changed", "unverified_contact_device"))
            assertTrue(kind, SecurityNotices.alert(kind, "u-sam", "dev12345678", false, "s-1", { "sam" }) != null)
        // identity_changed may be a refused impersonation: nothing in it claims sends are held.
        val changed = SecurityNotices.alert("identity_changed", "u-sam", "dev12345678", true, null, { "sam" })!!
        assertFalse(changed.message.contains("will not send"))
        assertTrue(changed.message.contains("different security key"))
    }

    // ---- the hold banner ----

    @Test fun theBannerComesFromTheContactsStatusNotFromANotice() {
        // A refused impersonation: an identity_changed notice, but nothing is held — no banner.
        assertEquals(IdentityHold.Banner.NONE, IdentityHold.banner(sendsHeld = false, keyBlocked = false, heldSends = false))
        // Their key changed (verified or not, build 55): on hold.
        assertEquals(IdentityHold.Banner.HELD, IdentityHold.banner(true, false, false))
        // A send waiting on their key holds the conversation whatever the status says.
        assertEquals(IdentityHold.Banner.HELD, IdentityHold.banner(false, false, true))
        assertEquals("sam's security key changed", IdentityHold.title("sam"))
    }

    @Test fun whatFailedOnTheirKeysIsRetriedAndWhatIsHeldWaits() {
        // The core outbox's sentences for a send refused on the contact's keys (old and new).
        assertTrue(IdentityHold.isHeldFailure("Their safety number changed. Check it, then send again."))
        assertTrue(IdentityHold.isHeldFailure("Not sent: you blocked their new security key."))
        assertFalse(IdentityHold.isHeldFailure("That is too big to send."))
        val states = linkedMapOf<String, SendState>("m1" to SendState.Failed("l1", "Their safety number changed. Check it, then send again."),
            "m2" to SendState.Sending, "m3" to SendState.Failed("l3", "The server refused it (500)."), "m4" to SendState.Held("l4", "u-sam"))
        // Only what failed on their keys (a held send goes by itself; a 500 is the user's Retry).
        assertEquals(listOf("l1"), IdentityHold.toRetry(states))
        val view = OutboxPolicy.view(listOf(OutboxPolicy.Row("l1", "m1", "send", "failed", null), OutboxPolicy.Row("l2", "m2", "send", "held", null, "u-sam")))
        assertTrue(view.byMessage["m1"] is SendState.Failed)
        assertEquals(SendState.Held("l2", "u-sam"), view.byMessage["m2"])
    }
}
