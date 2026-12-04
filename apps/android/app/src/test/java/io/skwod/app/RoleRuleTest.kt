package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Role management only for the owner and members with Manage Roles or Administrator (as the host). */
class RoleRuleTest {
    @Test fun onlyOwnerManageRolesOrAdministrator() {
        assertTrue(RoleRule.mayManageRoles(isOwner = true, permissions = 0L))
        assertTrue(RoleRule.mayManageRoles(isOwner = false, permissions = 2L))
        assertTrue(RoleRule.mayManageRoles(isOwner = false, permissions = 8192L))
        // A plain member's defaults (send, read, attach, react, voice) and other moderator bits.
        assertFalse(RoleRule.mayManageRoles(isOwner = false, permissions = 64L or 128L or 256L or 512L or 2048L or 4096L))
        assertFalse(RoleRule.mayManageRoles(isOwner = false, permissions = 4L))
        assertFalse(RoleRule.mayManageRoles(isOwner = false, permissions = 1024L))
    }
}
