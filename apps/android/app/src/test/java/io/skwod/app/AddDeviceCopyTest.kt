package io.skwod.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** One "Add a device", no "link" for devices in what people read; the safety sentences stay. */
class AddDeviceCopyTest {
    private val every = listOf(
        AddDeviceCopy.TITLE, AddDeviceCopy.SCAN_INSTEAD, AddDeviceCopy.SHOW_QR_INSTEAD, AddDeviceCopy.NO_QR,
        AddDeviceCopy.SCAN_INTRO, AddDeviceCopy.ADD_BUTTON, AddDeviceCopy.ADDED, AddDeviceCopy.NOT_WAITING,
        AddDeviceCopy.NOT_A_CODE, AddDeviceCopy.WAITING, AddDeviceCopy.USE_OTHER_DEVICE,
        AddDeviceCopy.USE_OTHER_DEVICE_INSTEAD, AddDeviceCopy.NEW_DEVICE_INSTRUCTION, AddDeviceCopy.ALREADY_HAS_DEVICE,
        PairingCopy.PAIRING_OFF, PairingCopy.NOT_A_PAIRING_CODE, PairingCopy.NEVER_SEND, PairingCopy.COPY_HINT,
        DeviceRows.limitLine(5),
    )

    @Test fun noSentenceSaysLink() {
        for (s in every) assertFalse(s, s.contains("link", ignoreCase = true))
    }

    @Test fun everyPathNamesTheOneEntryPoint() {
        assertEquals("Add a device", AddDeviceCopy.TITLE)
        assertTrue(AddDeviceCopy.NEW_DEVICE_INSTRUCTION.contains("Profile → Devices → Add a device"))
        assertTrue(AddDeviceCopy.NEW_DEVICE_INSTRUCTION.contains(AddDeviceCopy.SCAN_INSTEAD))
        assertTrue(AddDeviceCopy.ALREADY_HAS_DEVICE.contains("Profile → Devices → Add a device"))
        assertEquals("Sign in on the new device with your username and password, then scan its code here.", AddDeviceCopy.NO_QR)
    }

    @Test fun safetySentencesStay() {
        assertTrue(AddDeviceCopy.SCAN_INTRO.contains("Only add a device you are holding: it will be able to read your new messages."))
        assertTrue(PairingCopy.NEVER_SEND.contains("Only continue if the new device is in your hand."))
    }
}
