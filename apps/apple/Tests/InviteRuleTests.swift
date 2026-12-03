import XCTest

/// "Invite people": who may create invites, and what a failed one says (`InviteRule`).
final class InviteRuleTests: XCTestCase {
    func testWhoMayCreateInvites() {
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: true, permissions: 0))
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: false, permissions: 1024))
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: false, permissions: 8192))
        XCTAssertFalse(InviteRule.mayCreateInvites(isOwner: false, permissions: 1 | 2 | 4))
    }

    func testNoPermission() {
        XCTAssertEqual(InviteRule.failure(#"Engine(detail: "http status 403: {\"error\":\"forbidden\"}")"#), .noPermission)
        XCTAssertEqual(InviteRule.failure("forbidden"), .noPermission)
        XCTAssertEqual(InviteRule.message("http status 403: forbidden"),
                       "Only members who can manage invites can create links here. Ask the host for one, or use Copy link to sign in on your own devices.")
    }

    func testOffline() {
        XCTAssertEqual(InviteRule.failure("network/engine error: could not reach the host"), .offline)
        XCTAssertEqual(InviteRule.failure("Engine(detail: \"error sending request: operation timed out\")"), .offline)
        XCTAssertEqual(InviteRule.message("connection refused: connect"), "Couldn't reach the host.")
    }

    func testAnythingElse() {
        XCTAssertEqual(InviteRule.failure("http status 500: boom"), .other)
        // A status decides over words in the body.
        XCTAssertEqual(InviteRule.failure("http status 429: network busy"), .other)
        XCTAssertEqual(InviteRule.message("weird"), "Couldn't create the invite.")
    }
}
