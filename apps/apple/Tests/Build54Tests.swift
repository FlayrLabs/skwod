import XCTest
import SwiftUI
import UniformTypeIdentifiers

/// Build 54: the photo library opens at once and offers videos where files can be sent, the
/// camera never opens black, links read as links, and @mentions are bold without costing the
/// message its links.
final class Build54Tests: XCTestCase {

    // MARK: picked media

    func testPickedPhotoGoesAsAPhoto() {
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.heic], moviesAllowed: true), .image)
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.jpeg], moviesAllowed: false), .image)
        // A Live Photo lists its still and its movie: it goes as the still.
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.livePhoto, .heic, .quickTimeMovie], moviesAllowed: true), .image)
    }

    func testPickedVideoGoesAsAFileOnlyWhereFilesCanBeSent() {
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.quickTimeMovie], moviesAllowed: true), .movie)
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.mpeg4Movie], moviesAllowed: true), .movie)
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.quickTimeMovie], moviesAllowed: false), .unsupported)
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [.pdf], moviesAllowed: true), .unsupported)
        XCTAssertEqual(PickedMediaRoute.route(contentTypes: [], moviesAllowed: true), .unsupported)
    }

    // MARK: camera

    func testCameraOpensOnlyWhenAllowed() {
        XCTAssertEqual(CameraGate.decide(.authorized), .present)
        XCTAssertEqual(CameraGate.decide(.notDetermined), .ask)
        // Turned off: an explanation, never a black viewfinder.
        XCTAssertEqual(CameraGate.decide(.denied), .refused)
        XCTAssertEqual(CameraGate.decide(.restricted), .refused)
    }

    // MARK: links

    private func linkRuns(_ s: AttributedString) -> [(text: String, url: URL)] {
        s.runs.compactMap { run in run.link.map { (String(s[run.range].characters), $0) } }
    }

    func testBareAddressIsABlueUnderlinedLink() {
        let text = LinkSafety.attributed("see https://example.com/a and www.example.org")
        let links = linkRuns(text)
        XCTAssertEqual(links.map(\.text), ["https://example.com/a", "www.example.org"])
        for run in text.runs where run.link != nil {
            XCTAssertEqual(run.foregroundColor, LinkSafety.linkColor)
            XCTAssertEqual(run.underlineStyle, .single)
        }
        // An address with underscores reads exactly as it opens.
        XCTAssertEqual(linkRuns(LinkSafety.attributed("go https://example.com/a_b_c ok")).map(\.text), ["https://example.com/a_b_c"])
        // The words around it are not links and keep the row's colour.
        for run in text.runs where run.link == nil { XCTAssertNil(run.foregroundColor) }
    }

    func testLinkThatHidesItsAddressStillShowsIt() {
        let text = LinkSafety.attributed("[skwod.io/reset](https://evil.example/x)")
        XCTAssertEqual(String(text.characters), "skwod.io/reset (https://evil.example/x)")
    }

    func testUnopenableSchemeIsPlainText() {
        XCTAssertTrue(linkRuns(LinkSafety.attributed("[tap](file:///etc/passwd)")).isEmpty)
    }

    // MARK: mentions

    func testMentionIsBoldAndLinksAroundItSurvive() {
        let visible = "hey @sam look at https://example.com now"
        let m = MentionPayload.Mention(userId: "u-sam", start: 4, length: 4)
        let out = MentionLayout.compose(visible: visible, mentions: [m], text: LinkSafety.attributed) { m in
            MentionLayout.token(label: "Sam", userId: m.userId, scheme: "skwod-mention")
        }
        XCTAssertEqual(String(out.characters), "hey @Sam look at https://example.com now")
        let links = linkRuns(out)
        XCTAssertEqual(links.map(\.text), ["@Sam", "https://example.com"])
        XCTAssertEqual(links.first?.url.scheme, "skwod-mention")
        let mention = out.runs.first { $0.link?.scheme == "skwod-mention" }
        XCTAssertEqual(mention?.inlinePresentationIntent, .stronglyEmphasized)
        // The web link next to the mention is still a (blue) link.
        let web = out.runs.first { $0.link?.scheme == "https" }
        XCTAssertEqual(web?.foregroundColor, LinkSafety.linkColor)
    }

    func testMentionRangeThatDoesNotMatchTheTextIsIgnored() {
        // A range that does not start at "@" is not a mention: the text is rendered as written.
        let visible = "hello there"
        let bogus = MentionPayload.Mention(userId: "u-x", start: 2, length: 3)
        let out = MentionLayout.compose(visible: visible, mentions: [bogus], text: LinkSafety.attributed) { _ in
            AttributedString("@X")
        }
        XCTAssertEqual(String(out.characters), "hello there")
    }

    func testSelfMentionStillReadsYouWithoutALocalName() {
        // By design (build 49): a mention of me is never shown under a name the server supplied.
        let other: (String) -> ContactTrust.Display = { _ in ContactTrust.Display(text: "x", badge: .none) }
        XCTAssertEqual(ContactTrust.mentionDisplay(userId: "me", me: "me", myName: nil, other: other).text, "you")
    }

    func testMentionNoticeNamesTheAuthorNotYou() {
        XCTAssertEqual(MentionNotice.title(sender: "Sam", place: "#general"), "Sam mentioned you in #general")
        XCTAssertEqual(MentionNotice.title(sender: "Sam", place: nil), "Sam mentioned you")
        XCTAssertEqual(MentionNotice.title(sender: nil, place: "#general"), "You were mentioned in #general")
    }
}
