package io.skwod.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** An update outlives the screen it was started from: no screen runs the install in its own scope. */
class UpdateInstallScopeTest {
    @Test fun screensOnlyStartTheInstall() {
        val dir = listOf("src/main/java/io/skwod/app/ui", "app/src/main/java/io/skwod/app/ui").map(::File).first { it.isDirectory }
        val text = dir.listFiles()!!.filter { it.extension == "kt" }.joinToString("\n") { it.readText() }
        assertFalse(text.contains("Updater.install("))
        assertTrue(text.contains("Updater.startInstall("))
    }
}
