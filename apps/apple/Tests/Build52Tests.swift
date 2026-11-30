import XCTest

/// Build 52: the owner's setup link, reconnect waits in front, directory lookups that never
/// answer, and the connection strip.
final class Build52Tests: XCTestCase {

    // MARK: owner setup link

    func testOwnerSetupCodeIsRecognisedByItsShape() {
        XCTAssertTrue(OwnerSetupLink.isSetupCode("SKWD-AB12-CD34"))
        XCTAssertTrue(OwnerSetupLink.isSetupCode(" skwd ab12 cd34\n"))
        // Friend invites are eight characters with no prefix.
        XCTAssertFalse(OwnerSetupLink.isSetupCode("AB12CD34"))
        XCTAssertFalse(OwnerSetupLink.isSetupCode("SKWDAB12"))
        XCTAssertFalse(OwnerSetupLink.isSetupCode(nil))
        XCTAssertFalse(OwnerSetupLink.isSetupCode(""))
    }

    func testSpentOwnerLinkSaysWhatItIs() {
        // The host says it was claimed (build 52 hosts).
        XCTAssertEqual(OwnerSetupLink.problem(reason: "claimed", code: "SKWD-AB12-CD34"), OwnerSetupLink.alreadyClaimed)
        XCTAssertTrue(OwnerSetupLink.alreadyClaimed.contains("already been claimed"))
        // An older host only says "unknown": the shape is enough.
        XCTAssertEqual(OwnerSetupLink.problem(reason: "unknown", code: "SKWD-AB12-CD34"), OwnerSetupLink.notAnInvite)
        XCTAssertEqual(OwnerSetupLink.notAnInvite,
                       "This is the owner's one-time setup link, not an invite. Ask the host for an invite link.")
        // A friend invite keeps the usual wording.
        XCTAssertNil(OwnerSetupLink.problem(reason: "unknown", code: "AB12CD34"))
        XCTAssertNil(OwnerSetupLink.problem(reason: "expired", code: "AB12CD34"))
    }

    func testValidOwnerLinkIsLabelledNotRefused() {
        XCTAssertNotNil(OwnerSetupLink.validNote(code: "SKWD-AB12-CD34"))
        XCTAssertTrue(OwnerSetupLink.validNote(code: "SKWD-AB12-CD34")!.contains("not an invite"))
        XCTAssertNil(OwnerSetupLink.validNote(code: "AB12CD34"))
    }

    func testRefusedSignupWithASetupCodeSaysSo() {
        XCTAssertEqual(OwnerSetupLink.signupRefused(code: "SKWD-AB12-CD34", errorText: "status 403: forbidden"), OwnerSetupLink.notAnInvite)
        XCTAssertNil(OwnerSetupLink.signupRefused(code: "AB12CD34", errorText: "status 403: forbidden"))
        XCTAssertNil(OwnerSetupLink.signupRefused(code: "SKWD-AB12-CD34", errorText: "username taken"))
    }

    // MARK: reconnect waits (ReconnectWait, SessionHealthRule.probeDue)

    func testReconnectWaitIsShortInFront() {
        var wait = ReconnectWait.first
        XCTAssertEqual(wait, 5)
        for _ in 0..<10 { wait = ReconnectWait.next(after: wait, inFront: true) }
        XCTAssertEqual(wait, 10, "in front: about 10 s at most")
        for _ in 0..<10 { wait = ReconnectWait.next(after: wait, inFront: false) }
        XCTAssertEqual(wait, 60, "background: the longer cap")
        XCTAssertEqual(ReconnectWait.onFront(wait), ReconnectWait.first, "back in front: the short wait again")
        XCTAssertEqual(ReconnectWait.onFront(1), 1, "never longer than it was")
        // The socket's own backoff starts at 1 s and has the same caps.
        var socket: TimeInterval = 1
        for _ in 0..<10 { socket = ReconnectWait.next(after: socket, inFront: true) }
        XCTAssertEqual(socket, 10)
    }

    func testAReconnectingSessionIsProbedEveryTickInFront() {
        // Healthy, in front: every 20 s (each tick is 5 s).
        XCTAssertEqual((0..<20).filter { SessionHealthRule.probeDue(tick: $0, reconnecting: false, inFront: true) }, [2, 6, 10, 14, 18])
        // "Reconnecting…" in front: every 5 s, so the core's 10 s pacing is what decides.
        XCTAssertEqual((0..<4).filter { SessionHealthRule.probeDue(tick: $0, reconnecting: true, inFront: true) }, [0, 1, 2, 3])
    }

    func testAnUnfocusedMacProbesOnceAMinute() {
        XCTAssertEqual(SessionHealthRule.unfocusedInterval, 60)
        XCTAssertEqual((0..<36).filter { SessionHealthRule.probeDue(tick: $0, reconnecting: false, inFront: false) }, [2, 14, 26])
        XCTAssertEqual((0..<36).filter { SessionHealthRule.probeDue(tick: $0, reconnecting: true, inFront: false) }, [2, 14, 26])
    }

    // MARK: directory lookups that never answer (ContactTrust.lookupOverdue)

    func testAnUnansweredLookupBecomesLoudAfterTwentySeconds() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(ContactTrust.lookupPatience, 20)
        XCTAssertFalse(ContactTrust.lookupOverdue(askedSince: t0, now: t0.addingTimeInterval(19), connected: true))
        XCTAssertTrue(ContactTrust.lookupOverdue(askedSince: t0, now: t0.addingTimeInterval(20), connected: true))
        XCTAssertFalse(ContactTrust.lookupOverdue(askedSince: nil, now: t0.addingTimeInterval(60), connected: true), "never asked")
        XCTAssertFalse(ContactTrust.lookupOverdue(askedSince: t0, now: t0.addingTimeInterval(60), connected: false),
                       "offline: nobody could answer, so it stays unconfirmed")

        let quiet = ContactTrust.display(userId: "u-1", claimedName: "sam", book: [:], lookup: nil)
        XCTAssertEqual(quiet.badge, .unconfirmed)
        let loud = ContactTrust.display(userId: "u-1", claimedName: "sam", book: [:], lookup: nil, overdue: true)
        XCTAssertEqual(loud.badge, .mismatch)
        XCTAssertTrue(ContactTrust.isFlagged(loud.badge))
        XCTAssertTrue(ContactTrust.explanation(.mismatch)!.contains("no answer"))
        // A real answer, however late, wins.
        XCTAssertEqual(ContactTrust.display(userId: "u-1", claimedName: "sam", book: [:], lookup: true, overdue: true).badge, .unverified)
    }

    // MARK: the connection strip (ConnectionStripLayout)

    func testTheStripsRetryIsATouchTarget() {
        XCTAssertGreaterThanOrEqual(ConnectionStripLayout.retryTarget, 44)
    }

    func testTheStripTakesItsPlaceAboveTheListAndTheNewMessagesBar() {
        // Hidden: nothing reserved.
        XCTAssertEqual(ConnectionStripLayout.reserved(measured: 70, showing: false), 0)
        // Up: what it measures (its top gap included)…
        XCTAssertEqual(ConnectionStripLayout.reserved(measured: 70, showing: true), 70)
        // …and never less than its Retry target, even before it was measured.
        XCTAssertEqual(ConnectionStripLayout.reserved(measured: 0, showing: true), ConnectionStripLayout.topGap + 44)
        // The new-messages bar sits under it.
        XCTAssertEqual(ConnectionStripLayout.barTop(reserved: 0), 8)
        XCTAssertEqual(ConnectionStripLayout.barTop(reserved: 70), 78)
    }

    // MARK: after a replacement that failed (SessionHealthRule.failuresAfterReplacement)

    func testAFailedReplacementKeepsSayingReconnecting() {
        // Carried failures > 0 is what keeps the indicator on "Reconnecting…" instead of the
        // dead connection's remembered path ("Connected directly").
        XCTAssertGreaterThan(SessionHealthRule.failuresAfterReplacement(succeeded: false), 0)
        XCTAssertEqual(SessionHealthRule.failuresAfterReplacement(succeeded: true), 0)
        // …and the next failed probe replaces again at once.
        let next = SessionHealthRule.next(failures: SessionHealthRule.failuresAfterReplacement(succeeded: false),
                                          proxyOK: true, upstreamOK: false, urgent: false)
        XCTAssertEqual(next.outcome, .replace)
    }

    // MARK: sign-out rule: the bound token too (SignOutRule.sameSession, SessionEnd.tellsHost)

    func testASignOutIsAboutTheSessionThatWasAsked() {
        XCTAssertTrue(SignOutRule.sameSession(liveToken: "t1", boundToken: "t1"))
        // The record moved on (rotated, signed in again) since the client was bound: not that session.
        XCTAssertFalse(SignOutRule.sameSession(liveToken: "t2", boundToken: "t1"))
        XCTAssertFalse(SignOutRule.sameSession(liveToken: nil, boundToken: "t1"), "no live record")
        XCTAssertFalse(SignOutRule.sameSession(liveToken: "", boundToken: ""), "nothing was bound")
        XCTAssertFalse(SignOutRule.mayEnd(confirmed: true, sameBind: true,
                                          sameRecord: SignOutRule.sameSession(liveToken: "t2", boundToken: "t1")))
    }

    func testTheHostIsToldOnlyWhenNoOtherEntryHoldsThatSession() {
        XCTAssertTrue(SessionEnd.tellsHost(.signOut, token: "t1", others: ["t2"]))
        XCTAssertFalse(SessionEnd.tellsHost(.signOut, token: "t1", others: ["t1"]))
        XCTAssertFalse(SessionEnd.tellsHost(.signOut, token: "", others: [""]))
        XCTAssertTrue(SessionEnd.tellsHost(.signOut, token: "t1", others: [""]), "a signed-out entry holds nothing")
        XCTAssertFalse(SessionEnd.tellsHost(.moved, token: "t1", others: []))
    }

    // MARK: interleaving: a rotation cancelled while the host is asked (RotationFlow)

    /// Cancelled while the host is being asked: the answer is stored all the same (it is what
    /// must reach the Keychain), and the cancellation is still there for the caller to see —
    /// the same rule as Android's `aCancelledRotationIsStillStored`.
    @MainActor
    func testACancelledRotationIsStillStored() async {
        var token = "t1"
        var answer: CheckedContinuation<String, Never>?
        let task = Task { @MainActor () -> (stored: String?, cancelled: Bool) in
            let out = await RotationFlow<String>(
                storeKey: { "k" },
                ask: { _ in ("u", await withCheckedContinuation { answer = $0 }, 0) },
                stillStored: { true },
                persist: { token = $0.token; return $0.token }).run()
            if case .rotated(let r) = out { return (r, Task.isCancelled) }
            return (nil, Task.isCancelled)
        }
        while answer == nil { await Task.yield() }
        task.cancel()
        answer?.resume(returning: "t2")
        let result = await task.value
        XCTAssertEqual(result.stored, "t2")
        XCTAssertEqual(token, "t2", "stored although the caller was cancelled")
        XCTAssertTrue(result.cancelled, "the cancellation is not swallowed")
    }

    /// Cancelled, and the host's answer is lost: nothing is stored, the key stays for a repeat
    /// (answered the same token by a build 52 host).
    @MainActor
    func testACancelledRotationWithALostAnswerKeepsTheKey() async {
        var key: String? = nil, token = "t1"
        let flow = RotationFlow<String>(storeKey: { key = key ?? "k"; return key }, ask: { _ in nil },
                                        stillStored: { true }, persist: { token = $0.token; key = nil; return $0.token })
        let task = Task { @MainActor in await flow.run() }
        task.cancel()
        if case .again = await task.value {} else { XCTFail("asked again later") }
        XCTAssertEqual(token, "t1"); XCTAssertEqual(key, "k")
    }
}
