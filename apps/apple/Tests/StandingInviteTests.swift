import XCTest

/// 0.55 hotfix: the server's standing invite link, read and changed over the host's API.
final class StandingInviteTests: XCTestCase {
    func testRequests() {
        XCTAssertTrue(StandingInvite.request(.get, serverId: "s1") == ("GET", "api/servers/s1/standing-invite"))
        XCTAssertTrue(StandingInvite.request(.reset, serverId: "s1") == ("POST", "api/servers/s1/standing-invite/reset"))
        XCTAssertTrue(StandingInvite.request(.turnOff, serverId: "s1") == ("DELETE", "api/servers/s1/standing-invite"))
    }

    func testParsesTheHostsAnswer() {
        let on = Data(#"{"enabled":true,"code":"ABCD2345","expires_at":null,"max_uses":null,"requires_approval":true,"waiting":3,"waiting_cap":10,"waiting_full":false}"#.utf8)
        XCTAssertEqual(StandingInvite.parse(on), .init(enabled: true, code: "ABCD2345", waiting: 3, cap: 10, full: false))
        let off = Data(#"{"enabled":false,"code":null,"waiting":0,"waiting_cap":10,"waiting_full":false}"#.utf8)
        XCTAssertEqual(StandingInvite.parse(off), .init(enabled: false, code: nil, waiting: 0, cap: 10, full: false))
    }

    func testRefusesAnythingElse() {
        XCTAssertNil(StandingInvite.parse(Data(#"{"error":"forbidden"}"#.utf8)))
        XCTAssertNil(StandingInvite.parse(Data("not json".utf8)))
        // On, but no usable code: never shown as a link.
        XCTAssertNil(StandingInvite.parse(Data(#"{"enabled":true,"code":null}"#.utf8)))
        XCTAssertNil(StandingInvite.parse(Data(#"{"enabled":true,"code":"bad code!"}"#.utf8)))
    }

    func testWaitingWords() {
        XCTAssertNil(StandingInvite.waiting(.init(enabled: true, code: "ABCD2345", waiting: 0, cap: 10, full: false)))
        XCTAssertEqual(StandingInvite.waiting(.init(enabled: true, code: "ABCD2345", waiting: 2, cap: 10, full: false)), "2 waiting to be let in")
        XCTAssertTrue(StandingInvite.waiting(.init(enabled: true, code: "ABCD2345", waiting: 10, cap: 10, full: true))!.contains("nobody else can join"))
    }

    func testOnlyInviteManagersSeeIt() {
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: true, permissions: 0))
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: false, permissions: 1024))
        XCTAssertTrue(InviteRule.mayCreateInvites(isOwner: false, permissions: 8192))
        XCTAssertFalse(InviteRule.mayCreateInvites(isOwner: false, permissions: 2 | 4))
    }

    func testAStandingCodeIsAnOrdinaryCode() {
        // An ordinary 8-character invite code: links carrying one are the links every app reads.
        XCTAssertTrue(StandingInvite.isCode("ABCD2345"))
        XCTAssertFalse(StandingInvite.isCode(""))
        XCTAssertFalse(StandingInvite.isCode("ab cd"))
    }
}
