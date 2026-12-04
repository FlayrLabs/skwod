package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CrtDefaultTest {
    @Test fun offOnANewInstall() = assertFalse(CrtDefault.of(saved = false, existingInstall = false))
    @Test fun keptForSomeoneWhoHadItOn() = assertTrue(CrtDefault.of(saved = false, existingInstall = true))
}
