import XCTest

/// The chat stays responsive while typing (next build after 0.54).
///
/// Measured with the DEBUG harness (`PerfChatHarness`, `SKWOD_SCREEN=perfchat`, 500 messages,
/// iOS simulator): 0.54 re-evaluated all 500 message rows and the conversation view on every
/// keystroke (67 ms of main thread each) and on every catch-up (480 ms). Two shapes caused it,
/// and these tests keep them out of the source; the last one bounds what the composer itself does
/// per keystroke.
final class ChatTypingPerfTests: XCTestCase {
    private func source(_ name: String) throws -> String {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources")
        return try String(contentsOf: sources.appendingPathComponent(name), encoding: .utf8)
    }

    /// The code lines of `struct <name>` up to the next top-level declaration (comments dropped).
    private func body(of name: String, in file: String) throws -> [String] {
        let lines = try source(file).components(separatedBy: "\n")
        guard let start = lines.firstIndex(where: { $0.hasPrefix("struct \(name)") || $0.hasPrefix("private struct \(name)") }) else {
            XCTFail("struct \(name) not found in \(file)"); return []
        }
        let rest = lines[(start + 1)...]
        let end = rest.firstIndex(where: { !$0.isEmpty && !$0.hasPrefix(" ") && !$0.hasPrefix("}") && !$0.hasPrefix("#") }) ?? lines.endIndex
        return lines[start..<end].filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
    }

    /// A keystroke redraws the composer only: neither the chat surface (whose body holds the
    /// message list) nor the conversation views that own the draft read it in their bodies.
    func testNoViewAboveTheComposerReadsTheDraft() throws {
        let surface = try body(of: "ChatSurface", in: "ChatComponents.swift")
        XCTAssertFalse(surface.isEmpty)
        // Only the declaration and the binding handed to the composer area mention it.
        let reads = surface.filter { line in
            line.range(of: #"(?<![\$\w.])draft\b(?!\s*:)"#, options: .regularExpression) != nil
                && !line.contains("@Binding var draft")
        }
        XCTAssertEqual(reads, [], "ChatSurface reads the draft: every keystroke would redraw the message list")

        for (file, view) in [("ChatsView.swift", "SpaceChannelView"), ("DMsView.swift", "DMConversationView"), ("GroupDMs.swift", "GroupConversationView")] {
            let text = try source(file)
            XCTAssertFalse(text.contains(".onChange(of: draft)"), "\(file): `.onChange(of: draft)` makes \(view)'s body read the draft — use `onDraftChange`")
            XCTAssertTrue(text.contains(".onDraftChange($draft)"), "\(file): the draft is kept through `onDraftChange`")
        }
    }

    /// Each message is ONE view in the lazy list. An element that yields a varying number of
    /// views (the unread divider beside the row) makes the LazyVStack evaluate every row to count
    /// them.
    func testEachMessageIsOneViewInTheLazyList() throws {
        let lines = try source("ChatComponents.swift").components(separatedBy: "\n")
        guard let i = lines.firstIndex(where: { $0.contains("ForEach(Array(messages.enumerated())") }) else {
            return XCTFail("the message ForEach moved: update this test")
        }
        let next = lines[(i + 1)...].first { !$0.trimmingCharacters(in: .whitespaces).isEmpty }?.trimmingCharacters(in: .whitespaces) ?? ""
        XCTAssertTrue(next.hasPrefix("VStack("), "the ForEach element must be one container view, not `\(next)`")
    }

    /// What the composer works out per keystroke (the "@" query and its matches among 100
    /// members, keeping the draft's mentions, the first link for the preview chip), over a
    /// realistic typing run: well under a frame per keystroke.
    func testComposerWorkPerKeystrokeIsSmall() {
        let members: [MentionCandidate] = (0..<100).map { (userId: "u\($0)", name: "Member \($0)", username: "member\($0)") }
        let names = Dictionary(uniqueKeysWithValues: members.map { ($0.userId, MentionAutocomplete.tokenSource(name: $0.name, username: $0.username)) })
        let text = String(repeating: "hey @mem see https://example.com/some/path?x=1 and bring snacks ok ", count: 3)
        var payload = MentionPayload()
        payload.mentions = [.init(userId: "u1", start: 4, length: 4)]
        var draft = ""
        let start = Date()
        for ch in text {
            draft.append(ch)
            if let q = MentionAutocomplete.activeQuery(in: draft) { _ = MentionAutocomplete.matches(q.query, in: members) }
            payload = MentionAutocomplete.reconcile(payload, draft: draft, names: names)
            _ = LinkPreviewWire.firstLink(in: draft)
        }
        let perKey = Date().timeIntervalSince(start) * 1000 / Double(text.count)
        XCTAssertLessThan(perKey, 2, "composer logic took \(perKey) ms per keystroke")
    }
}
