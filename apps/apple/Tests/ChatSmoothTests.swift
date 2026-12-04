import XCTest

/// Scrolling and typing stay smooth while a conversation is live (0.55).
///
/// Measured with the DEBUG harness (`PerfChatHarness`, `SKWOD_SCREEN=perfchat`): what made the
/// list skip was not the rows themselves but how often the whole conversation was drawn again
/// while the reader scrolled. These tests keep each cause out of the source.
final class ChatSmoothTests: XCTestCase {
    private func source(_ name: String) throws -> String {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources")
        return try String(contentsOf: sources.appendingPathComponent(name), encoding: .utf8)
    }

    /// The code lines of `struct <name>` up to the next top-level declaration (comments dropped).
    private func body(of name: String, in file: String) throws -> [String] {
        let lines = try source(file).components(separatedBy: "\n")
        guard let start = lines.firstIndex(where: { $0.hasPrefix("struct \(name)") || $0.hasPrefix("private struct \(name)") || $0.hasPrefix("final class \(name)") }) else {
            XCTFail("\(name) not found in \(file)"); return []
        }
        let rest = lines[(start + 1)...]
        let end = rest.firstIndex(where: { !$0.isEmpty && !$0.hasPrefix(" ") && !$0.hasPrefix("}") && !$0.hasPrefix("#") }) ?? lines.endIndex
        return lines[start..<end].filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
    }

    /// The connection watch re-reads the latency every 5 s; forwarding every write redrew every
    /// view observing the app (the open conversation, its rows, the sidebar, the menu bar) —
    /// 8-26 ms of main thread each time, mid-scroll. Only a change of state is forwarded now,
    /// and the pill follows the latency on its own.
    func testAConnectionProbeRedrawsOnlyThePill() throws {
        let app = try source("SkwodApp.swift")
        XCTAssertFalse(app.contains("P2PManager.shared.objectWillChange"),
                       "every latency probe would redraw the whole app")
        XCTAssertTrue(app.contains("P2PManager.shared.$quality") && app.contains("withoutLatency") && app.contains(".removeDuplicates()"),
                      "the app follows the connection's state, not its latency")
        let pill = try body(of: "ConnectionPill", in: "P2P.swift")
        XCTAssertTrue(pill.contains { $0.contains("@ObservedObject private var p2p = P2PManager.shared") },
                      "the pill's detail shows the latency: it observes P2PManager itself")
        let p2p = try source("P2P.swift")
        XCTAssertTrue(p2p.contains("case .direct: return .direct(rttMs: 0)") && p2p.contains("case .relayed: return .relayed(rttMs: 0)"),
                      "`withoutLatency` keeps the state and drops only the round-trip time")
    }

    /// A presence event redraws the header's "● N online", not the channel view: its body
    /// builds the conversation's MessageExtras (a sorted mention list through the contact book)
    /// and re-runs the rows on screen (17-23 ms a presence event).
    func testPresenceRedrawsTheHeaderNotTheChannel() throws {
        let channel = try source("ChatsView.swift")
        guard let start = channel.range(of: "struct SpaceChannelView"), let end = channel.range(of: "struct MembersColumn") else {
            return XCTFail("SpaceChannelView moved: update this test")
        }
        let view = channel[start.lowerBound..<end.lowerBound]
        XCTAssertFalse(view.contains("app.realtime.$presence"), "SpaceChannelView follows presence: every event redraws the conversation")
        XCTAssertTrue(view.contains("onlineCount: { onlineCount }"), "the count is asked for by the header")
        let header = try body(of: "ChatHeader", in: "ChatComponents.swift")
        XCTAssertTrue(try source("ChatComponents.swift").contains("content.onReceive(app.realtime.$presence)"), "the header follows presence for the count")
        XCTAssertTrue(header.contains { $0.contains(".modifier(FollowsPresence(active: onlineCount != nil") })
    }

    /// The contact book's shapes give exactly the answers of the full comparison: the same
    /// look-alikes flagged, the same names shown, for contacts, roster members and strangers.
    func testNameShapesAnswerAsTheFullComparisonDoes() {
        let book = ["u-merhan": Contact(name: "merhan", level: .known), "u-vera": Contact(name: "vera", level: .verified),
                    "u-sam": Contact(name: "sam", level: .unverified), "u-empty": Contact(name: "", level: .known),
                    "u-rn": Contact(name: "rnia", level: .known)]
        let roster = ["u-jordan": "jordan", "u-ann": "ann", "u-blank": "", "u-sam": "sam", "u-zoe": "zo\u{0435}"]
        let shapes = NameShapes(book: book, roster: roster)
        let names = ["merhan", "m\u{0435}rhan", "mer\u{200B}han", "MERHAN", "vera", "VERA", "vvera", "sam", "jordan",
                     "j\u{043E}rdan", "ann", "anne", "", " ", "mia", "rnia", "zoe", "zo\u{0435}", "\u{FF5A}\u{FF4F}\u{FF45}", "stranger"]
        let ids = ["u-merhan", "u-vera", "u-sam", "u-jordan", "u-ann", "u-zoe", "u-rn", "u-empty", "u-blank", "u-ghost"]
        for id in ids {
            for name in names {
                XCTAssertEqual(ContactTrust.collides(userId: id, name: name, shapes: shapes),
                               ContactTrust.collides(userId: id, name: name, book: book, roster: roster), "\(id) / \(name)")
                for lookup in [nil, true, false] as [Bool?] {
                    XCTAssertEqual(ContactTrust.display(userId: id, claimedName: name, book: book, roster: roster, lookup: lookup, shapes: shapes),
                                   ContactTrust.display(userId: id, claimedName: name, book: book, roster: roster, lookup: lookup), "\(id) / \(name)")
                }
            }
        }
    }

    /// A catch-up names every row (the header and the spoken name, the reply previews): with
    /// the shapes kept, each name costs one shape, not one per contact and roster member. Timed
    /// against the full comparison on the same names (a relative bound: machines differ).
    func testNamingACatchUpIsCheapWithTheShapesKept() {
        var roster: [String: String] = [:]
        for i in 0..<200 { roster["u\(i)"] = "member\(i)" }
        var book: [String: Contact] = [:]
        for i in 0..<50 { book["c\(i)"] = Contact(name: "friend\(i)", level: .known) }
        let shapes = NameShapes(book: book, roster: roster)
        func time(_ body: () -> Void) -> TimeInterval { let t = Date(); body(); return Date().timeIntervalSince(t) }
        let kept = time { for i in 0..<300 { _ = ContactTrust.display(userId: "u\(i % 200)", claimedName: "member\(i % 200)", book: book, roster: roster, shapes: shapes) } }
        let full = time { for i in 0..<300 { _ = ContactTrust.display(userId: "u\(i % 200)", claimedName: "member\(i % 200)", book: book, roster: roster) } }
        print("naming 300 rows: \(Int(kept * 1000)) ms with the shapes kept, \(Int(full * 1000)) ms comparing every name")
        XCTAssertLessThan(kept * 4, full, "the kept shapes should make naming a row far cheaper")
    }

    /// The same answers over many made-up names: Latin letters mixed with the characters a
    /// look-alike is made of (Cyrillic and Greek twins, digits for letters, "rn" for "m",
    /// invisible and full-width characters), against a book and a roster made the same way.
    func testNameShapesAgreeOnLookAlikesAtRandom() {
        let parts = ["a", "e", "o", "m", "n", "r", "s", "v", "w", "l", "i", "1", "0", "rn", "vv", "_",
                     "\u{0430}", "\u{0435}", "\u{043E}", "\u{0441}", "\u{0456}", "\u{03BF}", "\u{200B}", "\u{FF41}", "E", "M"]
        var seed: UInt64 = 0x5EED
        func next(_ n: Int) -> Int { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return Int((seed >> 33) % UInt64(n)) }
        func name() -> String { (0..<(1 + next(5))).map { _ in parts[next(parts.count)] }.joined() }
        for _ in 0..<40 {
            var book: [String: Contact] = [:]
            for i in 0..<6 { book["b\(i)"] = Contact(name: name(), level: [TrustLevel.unverified, .known, .verified][next(3)]) }
            var roster: [String: String] = [:]
            for i in 0..<6 { roster["r\(i)"] = name() }
            if next(2) == 0 { roster["b0"] = book["b0"]?.name }
            let shapes = NameShapes(book: book, roster: roster)
            for _ in 0..<25 {
                let id = ["b0", "b1", "r0", "r1", "x\(next(3))"][next(5)]
                let n = next(4) == 0 ? (roster.values.randomElement() ?? name()) : name()
                XCTAssertEqual(ContactTrust.collides(userId: id, name: n, shapes: shapes),
                               ContactTrust.collides(userId: id, name: n, book: book, roster: roster), "\(id) / \(n)")
                XCTAssertEqual(ContactTrust.display(userId: id, claimedName: n, book: book, roster: roster, lookup: true, shapes: shapes),
                               ContactTrust.display(userId: id, claimedName: n, book: book, roster: roster, lookup: true), "\(id) / \(n)")
            }
        }
    }

    /// The contact book hands its kept shapes to every display it makes, and forgets them when
    /// the book or the roster changes.
    func testTheContactBookKeepsItsShapesUntilTheNamesChange() throws {
        let book = try source("Contacts.swift")
        XCTAssertTrue(book.contains("var entries: [String: Contact] = [:] { didSet { shapesKept = nil } }"))
        XCTAssertTrue(book.contains("var roster: [String: String] = [:] { didSet { shapesKept = nil } }"))
        XCTAssertEqual(book.components(separatedBy: "shapes: shapes)").count - 1, 2, "display and authorLabel pass the shapes")
    }
}
