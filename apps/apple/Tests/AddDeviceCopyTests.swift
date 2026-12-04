import XCTest

/// 0.55 hotfix: one "Add a device" on the device already on the account, and no "link" for
/// devices anywhere the person reads. Both ways in keep their safety sentences.
final class AddDeviceCopyTests: XCTestCase {
    private var everySentence: [String] {
        [AddDeviceCopy.title, AddDeviceCopy.scanInstead, AddDeviceCopy.showQRInstead, AddDeviceCopy.noQR, AddDeviceCopy.scanIntro,
         AddDeviceCopy.addButton, AddDeviceCopy.added, AddDeviceCopy.notWaiting, AddDeviceCopy.notACode,
         AddDeviceCopy.newDeviceTitle, AddDeviceCopy.newDeviceInstruction, AddDeviceCopy.useOtherDevice,
         AddDeviceCopy.useOtherDeviceInstead, AddDeviceCopy.alreadyHasDevice,
         AddDeviceCopy.requestTitle, AddDeviceCopy.requestMessage, AddDeviceCopy.requestNotificationTitle,
         PairingCopy.pairingOff, PairingCopy.notAPairingCode, PairingCopy.copyHint, PairingCopy.neverSend]
    }

    func testNoSentenceSaysLink() {
        for s in everySentence {
            XCTAssertNil(s.range(of: "link", options: .caseInsensitive), s)
        }
    }

    func testEveryPathNamesTheOneEntryPoint() {
        XCTAssertEqual(AddDeviceCopy.title, "Add a device")
        XCTAssertTrue(AddDeviceCopy.newDeviceInstruction.contains("Profile → Devices → Add a device"))
        XCTAssertTrue(AddDeviceCopy.newDeviceInstruction.contains(AddDeviceCopy.scanInstead))
        XCTAssertTrue(AddDeviceCopy.requestMessage.contains("asking to add a device to your account"))
        XCTAssertTrue(AddDeviceCopy.requestMessage.contains("Profile → Devices → Add a device"))
        XCTAssertTrue(AddDeviceCopy.alreadyHasDevice.contains("Profile → Devices → Add a device"))
        XCTAssertEqual(AddDeviceCopy.noQR, "Sign in on the new device with your username and password, then scan its code here.")
    }

    func testTheSafetySentencesStay() {
        XCTAssertTrue(AddDeviceCopy.scanIntro.contains("Only add a device you are holding"))
        XCTAssertTrue(AddDeviceCopy.scanIntro.contains("it will be able to read your new messages"))
        XCTAssertTrue(AddDeviceCopy.requestMessage.hasSuffix("If it isn't, change your password."))
        XCTAssertTrue(PairingCopy.neverSend.contains("Only continue if the new device is in your hand"))
        XCTAssertTrue(PairingCopy.joinDetail.contains("Continue only if you just scanned this on a device of yours"))
    }

    func testSecurityNoticesSayAdded() {
        for kind in ["device_linked", "new_device"] {
            let a = SecurityAlert.from(kind: kind, userId: "u1", deviceId: "d1", wasVerified: false, serverId: nil, name: { _ in "Sam" })
            XCTAssertNil(a?.title.range(of: "link", options: .caseInsensitive), kind)
            XCTAssertNil(a?.message.range(of: "link", options: .caseInsensitive), kind)
        }
    }
}
