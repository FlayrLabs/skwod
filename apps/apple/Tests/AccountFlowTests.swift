import XCTest

/// One way in: "Continue" signs in; a refused sign-in on an invite offers Create account, which
/// happens only after an explicit confirm (`AccountFlow`). Pairing by a pasted code (`PairingCopy`).
final class AccountFlowTests: XCTestCase {
    private let bad = #"Engine(detail: "http status 401: {\"error\":\"unauthorized\"}")"#

    // MARK: what "Continue" sends first

    func testAKnownHostSignsIn() {
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: true, hasInviteCode: true, hostConfirmed: false, chosenSignIn: false), .signIn)
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: true, hasInviteCode: false, hostConfirmed: false, chosenSignIn: false), .signIn)
    }

    func testANewHostWithACodeSignsUpFirstAndSignsInOnlyAfterATap() {
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: false, hasInviteCode: true, hostConfirmed: false, chosenSignIn: false), .signUp)
        // Even a host confirmed before: an invite to a new skwod makes an account, it doesn't try a password.
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: false, hasInviteCode: true, hostConfirmed: true, chosenSignIn: false), .signUp)
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: false, hasInviteCode: true, hostConfirmed: false, chosenSignIn: true), .signIn)
    }

    func testANewHostWithoutACodeAsksFirstThenSignsIn() {
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: false, hasInviteCode: false, hostConfirmed: false, chosenSignIn: false), .confirmHost)
        XCTAssertEqual(AccountFlow.firstRequest(knownHost: false, hasInviteCode: false, hostConfirmed: true, chosenSignIn: false), .signIn)
    }

    func testAPinMismatchSendsNothing() {
        XCTAssertFalse(AccountFlow.maySendPassword(.mismatch))
        XCTAssertTrue(AccountFlow.maySendPassword(.keyProven))
        XCTAssertTrue(AccountFlow.maySendPassword(.unpinned))
    }

    func testTaken() {
        XCTAssertTrue(AccountFlow.isTaken(#"Engine(detail: "http status 409: {\"error\":\"conflict\"}")"#))
        XCTAssertFalse(AccountFlow.isTaken("http status 403: forbidden"))
        XCTAssertEqual(AccountFlow.taken("Book Club", username: "ann"),
                       "ann is already taken on Book Club. If that's your account here, sign in instead.")
    }

    func testARefusedInviteOnANewHostStillOffersSignIn() {
        XCTAssertTrue(AccountFlow.offersSignIn(afterSignUpError: nil, inviteRefused: true))
        XCTAssertTrue(AccountFlow.offersSignIn(afterSignUpError: "http status 409: taken", inviteRefused: false))
        XCTAssertTrue(AccountFlow.offersSignIn(afterSignUpError: "http status 403: forbidden", inviteRefused: false))
        XCTAssertFalse(AccountFlow.offersSignIn(afterSignUpError: "http status 429: slow down", inviteRefused: false))
        XCTAssertFalse(AccountFlow.offersSignIn(afterSignUpError: nil, inviteRefused: false))
    }

    func testTheHostConfirmationIsRemembered() {
        let d = UserDefaults(suiteName: "skwod.test.hostconfirm.\(UUID().uuidString)")!
        XCTAssertFalse(HostConfirmStore.contains("skwod://join/abc", defaults: d))
        HostConfirmStore.add("skwod://join/abc", defaults: d)
        XCTAssertTrue(HostConfirmStore.contains("skwod://join/abc", defaults: d))
        XCTAssertFalse(HostConfirmStore.contains("skwod://join/abd", defaults: d))
    }

    func testTheHostConfirmationGoesWithTheSkwod() {
        let d = UserDefaults(suiteName: "skwod.test.hostconfirm.\(UUID().uuidString)")!
        HostConfirmStore.add("skwod://join/abc", defaults: d)
        HostConfirmStore.add("https://chat.example.com", defaults: d)
        // Erased / left: that skwod's entry goes (under either form of its address), others stay.
        HostConfirmStore.remove(HostConfirmStore.addresses(server: "skwod://join/abc", nodeId: "abc"), defaults: d)
        XCTAssertFalse(HostConfirmStore.contains("skwod://join/abc", defaults: d))
        XCTAssertTrue(HostConfirmStore.contains("https://chat.example.com", defaults: d))
        // Full reset: none.
        HostConfirmStore.add("skwod://join/xyz", defaults: d)
        HostConfirmStore.clearAll(defaults: d)
        XCTAssertFalse(HostConfirmStore.contains("https://chat.example.com", defaults: d))
        XCTAssertFalse(HostConfirmStore.contains("skwod://join/xyz", defaults: d))
    }

    // MARK: after "Continue"

    func testSignInOk() {
        XCTAssertEqual(AccountFlow.afterSignIn(succeeded: true, errorText: "", hasInviteCode: true), .signedIn)
        XCTAssertEqual(AccountFlow.afterSignIn(succeeded: true, errorText: "", hasInviteCode: false), .signedIn)
    }

    func testBadCredentialsWithAnInviteCodeOffersCreate() {
        XCTAssertEqual(AccountFlow.afterSignIn(succeeded: false, errorText: bad, hasInviteCode: true), .offerCreate)
    }

    func testBadCredentialsWithoutACodeExplains() {
        XCTAssertEqual(AccountFlow.afterSignIn(succeeded: false, errorText: bad, hasInviteCode: false), .needsInvite)
    }

    func testOtherErrorsAreNotAnOffer() {
        for e in ["http status 429: too many attempts", "http status 403: forbidden",
                  #"http status 403: {"error":"unauthorized device"}"#, "could not reach the host"] {
            XCTAssertEqual(AccountFlow.afterSignIn(succeeded: false, errorText: e, hasInviteCode: true), .failed, e)
        }
    }

    func testA401IsBadCredentials() {
        XCTAssertTrue(AccountFlow.isBadCredentials("network/engine error: http status 401: x"))
        XCTAssertTrue(AccountFlow.isBadCredentials(bad))
        XCTAssertTrue(AccountFlow.isBadCredentials("unauthorized"))
    }

    // MARK: create only after confirm

    func testNothingIsCreatedWithoutTheConfirm() {
        XCTAssertEqual(AccountFlow.createCheck(confirmed: false, inviteCode: "AB12CD34", username: "ann",
                                               password: "longenough", passwordAgain: "longenough"), .notConfirmed)
    }

    func testCreateAfterConfirmWithTheSamePasswordTwice() {
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: "AB12CD34", username: "ann",
                                               password: "longenough", passwordAgain: "longenough"), .ok)
    }

    func testCreateIsRefusedOtherwise() {
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: nil, username: "ann",
                                               password: "longenough", passwordAgain: "longenough"), .noInviteCode)
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: "", username: "ann",
                                               password: "longenough", passwordAgain: "longenough"), .noInviteCode)
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: "AB12CD34", username: "Ann!",
                                               password: "longenough", passwordAgain: "longenough"), .badUsername)
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: "AB12CD34", username: "ann",
                                               password: "short", passwordAgain: "short"), .tooShort)
        XCTAssertEqual(AccountFlow.createCheck(confirmed: true, inviteCode: "AB12CD34", username: "ann",
                                               password: "longenough", passwordAgain: "longenougj"), .mismatch)
        XCTAssertNotNil(AccountFlow.problem(.mismatch))
        XCTAssertNil(AccountFlow.problem(.ok))
        XCTAssertNil(AccountFlow.problem(.notConfirmed))
    }

    func testSigningInNeverSendsTheCode() {
        XCTAssertNil(LoginEntry.codeToSend("AB12CD34", mode: .logIn))
        XCTAssertEqual(LoginEntry.codeToSend("ab12 cd34", mode: .createAccount), "AB12CD34")
    }

    // MARK: words

    func testTheSkwodsNameOrThisSkwod() {
        XCTAssertEqual(AccountFlow.name("Book Club"), "Book Club")
        XCTAssertEqual(AccountFlow.name(nil), "this skwod")
        XCTAssertEqual(AccountFlow.name("My Skwod"), "this skwod")
    }

    func testTheNewHostCopy() {
        XCTAssertEqual(AccountFlow.newHere(nil),
                       "New to this skwod? Choose a username and a new password for it — don't reuse a password from another skwod.")
        XCTAssertEqual(AccountFlow.confirmHost("Book Club"),
                       "Sign in to Book Club? Only continue if this link came from one of your own devices or someone you trust.")
    }

    func testTheCopy() {
        XCTAssertEqual(AccountFlow.offerCreate("Book Club", username: "ann"),
                       "No account with that username and password on Book Club. Create a new account “ann” here? Accounts don't carry over between skwods.")
        XCTAssertEqual(AccountFlow.needsInvite(nil),
                       "Wrong username or password for this skwod. To create an account here you need an invite link from its owner or an admin.")
    }

    // MARK: pairing by a pasted code

    func testAPastedPairingCodeIsRecognised() {
        XCTAssertEqual(PairingCopy.neverSend, "Never send this code to anyone. Only continue if the new device is in your hand.")
        XCTAssertTrue(PairingCopy.looksLikePairingCode("  skwod-pair:abc\n"))
        XCTAssertFalse(PairingCopy.looksLikePairingCode("https://skwod.io/join#abc"))
    }

    func testPairingOffSaysSoAndPointsToSignIn() {
        let core = "protocol error: this Skwod's host hasn't turned on adding devices by QR"
        XCTAssertEqual(PairingCopy.failure(detail: core), PairingCopy.pairingOff)
        XCTAssertTrue(PairingCopy.pairingOff.hasPrefix("Adding a device by code is turned off on this skwod."))
    }
}
