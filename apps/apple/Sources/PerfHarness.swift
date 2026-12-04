#if DEBUG
import SwiftUI
import ImageIO
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// DEBUG only: how much of the chat a keystroke (and a catch-up) makes SwiftUI draw again.
/// Counters bumped from the bodies that matter, read by the harness below.
@MainActor
enum PerfProbe {
    enum Site: String, CaseIterable { case parent, surface, composer, row, avatar, media }
    static var counts: [Site: Int] = [:]
    static func hit(_ site: Site) { counts[site, default: 0] += 1 }
    static func snapshot() -> [Site: Int] { counts }
    static var lastMapMs: Double = 0
}

/// DEBUG only (`SKWOD_SCREEN=perfchat`): a parent shaped like `SpaceChannelView` — it observes
/// the app (`@EnvironmentObject`), owns the draft as `@State`, keeps it on every change, follows
/// live presence, builds `MessageExtras` (closures, a sorted mention list of ~100 members through
/// the contact book) and maps raw rows the way `refresh` does — around the real `ChatSurface`,
/// with 500 messages: text, mentions, replies, reactions, pictures, videos and link previews.
/// The driver (`PerfDriver`) types into the real composer, scrolls the real list frame by frame,
/// and fires what a live conversation does meanwhile (the app's own changes, presence, typing,
/// arrivals); it writes `perf.json` to `SKWOD_PERF_OUT` (or Documents).
struct PerfChatHarness: View {
    @EnvironmentObject private var app: AppState
    // (Built once: a `@State` initial value is evaluated again each time the view is re-created,
    // and the debug screen above it is re-created on every change of the app.)
    @State private var raw: [Message] = PerfChatHarness.initialRows
    @State private var messages: [ChatMessage] = []
    @State private var draft = ""
    @State private var kept: [String: String] = [:]
    @State private var memberNames: [String: String] = PerfChatHarness.initialMembers
    @State private var reactions: [String: [ReactionPill]] = [:]

    var body: some View {
        let _ = PerfProbe.hit(.parent)
        ChatSurface(
            title: "#general", subtitle: "Perf", messages: messages, draft: $draft,
            sending: false, sendError: nil, placeholder: "Message #general",
            onSend: { _ in draft = ""; return true }, canSend: { true },
            onLoadOlder: {}, loadingOlder: false, reachedStart: false, uploading: false,
            onSendFile: { _ in }, onSendMusic: { _ in }, onSendImage: { _ in },
            onBack: {}, onReact: { _, _ in }, onReply: { _ in }, onEdit: { m in draft = m.body },
            onDelete: { _ in }, onForward: { _ in }, onSystemAction: { _ in },
            conversationId: "perf-channel", onlineCount: { onlineCount },
            headerActions: { AnyView(EmptyView()) })
        .onDraftChange($draft) { now in kept["perf"] = now }
        .environment(\.messageExtras, MessageExtras(
            onReport: { _ in }, onBlock: { _ in }, onRetry: { _ in }, onDiscard: { _ in },
            me: app.session?.userId,
            mentionLabel: { app.contacts.display($0, claimedName: memberNames[$0]).label(for: .mentionChip) },
            mentionBadge: { app.contacts.display($0, claimedName: memberNames[$0]) },
            authorBadge: { app.contacts.display($0, claimedName: memberNames[$0]).badge },
            everyoneAllowed: { _ in false },
            mentionable: memberNames.map { (userId: $0.key, name: app.contacts.display($0.key, claimedName: $0.value).label(for: .mentionPicker), username: $0.value) }
                .sorted { $0.name.lowercased() < $1.name.lowercased() },
            typingFrom: memberNames,
            keyHeld: { _ in false }, onKeyNote: { _ in }))
        .task {
            AppState.perfApp = app
            // As `ChatModel` does from each server's member list: the roster every name on screen
            // is checked against (look-alikes), with a contact book that knows some of them.
            app.contacts.setRoster(serverId: "perf-server", members: memberNames)
            for i in stride(from: 1, to: 100, by: 3) { app.contacts.note("u\(i)", name: "member\(i)", level: .known) }
            messages = map(raw)
            await PerfDriver.run(harness: { await sync() }, arrive: { arrive($0) }, members: Array(memberNames.keys))
        }
    }

    /// As `SpaceChannelView.onlineCount`: the members the socket says are not offline.
    private var onlineCount: Int? {
        PresenceRoster.onlineCount(Array(memberNames.keys), me: app.session?.userId, live: true) { app.realtime.status(userId: $0) }
    }

    /// What `refresh()` does on the main actor after a fetch: new reactions, map every row.
    private func sync() async {
        reactions["m499"] = [ReactionPill(emoji: "👍", count: Int.random(in: 1...9), mine: false, reactors: ["u3"])]
        let t0 = CACurrentMediaTime()
        let mapped = map(raw)
        PerfProbe.lastMapMs = (CACurrentMediaTime() - t0) * 1000
        messages = mapped
    }

    /// A new message at the bottom (from someone else, or mine).
    private func arrive(_ mine: Bool) {
        let n = raw.count
        raw.append(Message(messageId: "new\(n)", scope: "channel:perf-channel", authorId: mine ? "u0" : "u7",
                           content: "just arrived \(n)", createdAt: Int64(Date().timeIntervalSince1970 * 1000),
                           isEdited: false, isPinned: false, replyToId: nil, isDeleted: false))
        messages = map(raw)
    }

    private func map(_ rows: [Message]) -> [ChatMessage] {
        rows.map { m in
            let content = m.content ?? ""
            let parsed = ChatTags.parse(content)
            let mine = m.authorId == "u0"
            // As `SpaceChannelView.map`: the header name and the spoken name through the contact book.
            let header = mine ? "you" : app.contacts.display(m.authorId ?? "", claimedName: memberNames[m.authorId ?? ""]).label(for: .messageHeader)
            _ = app.contacts.authorLabel(m.authorId, claimedName: memberNames[m.authorId ?? ""])
            let n = Int(m.messageId.dropFirst()) ?? -1
            return ChatMessage(id: m.messageId, author: header,
                               authorId: m.authorId, body: parsed.text, mine: mine,
                               reactionPills: reactions[m.messageId] ?? Self.pills(n), createdAt: m.createdAt,
                               attachment: parsed.attachment ?? Self.attachment(n), music: parsed.music,
                               replyToId: n > 0 && n % 11 == 0 ? "m\(n - 1)" : nil,
                               replyPreview: n > 0 && n % 11 == 0 ? "member\((n - 1) % 100): an earlier message" : nil,
                               mentions: ChatTags.mentions(content), linkPreview: ChatTags.linkPreview(content) ?? Self.preview(n))
        }
    }

    @MainActor static let initialRows = rows(Int(E2E.env("SKWOD_PERF_N") ?? "") ?? 500)
    @MainActor static let initialMembers = members(100)

    static func members(_ n: Int) -> [String: String] {
        Dictionary(uniqueKeysWithValues: (0..<n).map { ("u\($0)", "member\($0)") })
    }

    // MARK: What a busy channel holds

    /// Reactions on every sixth message (two pills, people in each).
    static func pills(_ n: Int) -> [ReactionPill] {
        guard n >= 0, n % 6 == 0 else { return [] }
        return [ReactionPill(emoji: "😂", count: 3, mine: n % 12 == 0, reactors: ["u1", "u2", "u3"]),
                ReactionPill(emoji: "🔥", count: 1, mine: false, reactors: ["u4"])]
    }

    /// A picture on every ninth message, a video on every 23rd (thumbnails as sent: small JPEGs).
    /// Kept per message, as `ChatTags.parse` keeps what it parsed per body: a catch-up hands the
    /// list the same values (the same storage) for a message that did not change.
    private static var attachments: [Int: ChatAttachment?] = [:]
    private static var previews: [Int: LinkPreview?] = [:]

    static func attachment(_ n: Int) -> ChatAttachment? {
        if let kept = attachments[n] { return kept }
        let made = makeAttachment(n)
        attachments[n] = made
        return made
    }

    static func preview(_ n: Int) -> LinkPreview? {
        if let kept = previews[n] { return kept }
        let made = makePreview(n)
        previews[n] = made
        return made
    }

    private static func makeAttachment(_ n: Int) -> ChatAttachment? {
        guard n > 0 else { return nil }
        if n % 23 == 0 {
            return ChatAttachment(name: "clip\(n).mp4", mime: "video/mp4", size: 4_000_000, kind: .video,
                                  blobId: "perf-video-\(n)", keyB64: "AAAA", thumbB64: thumb(n, 320, 180))
        }
        if n % 9 == 0 {
            return ChatAttachment(name: "photo\(n).jpg", mime: "image/jpeg", size: 900_000, kind: .image,
                                  blobId: "perf-image-\(n)", keyB64: "AAAA", thumbB64: thumb(n, 240, 180))
        }
        return nil
    }

    /// The sender's link preview (with its small picture) on every fifth message that has a link.
    private static func makePreview(_ n: Int) -> LinkPreview? {
        guard n >= 0, n % 5 == 1 else { return nil }
        return LinkPreview(url: "https://example.com/some/long/path?x=1", title: "An example page \(n)",
                           summary: "A summary of the page, two lines at most, as the sender's device made it.",
                           site: "Example", image: Data(base64Encoded: thumb(n, 120, 120)))
    }

    private static var thumbs: [String: String] = [:]
    /// A small JPEG (different per message, as real pictures are), base64 as it travels.
    static func thumb(_ n: Int, _ w: Int, _ h: Int) -> String {
        let key = "\(n)-\(w)x\(h)"
        if let hit = thumbs[key] { return hit }
        let cs = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: cs,
                                  bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return "" }
        let hue = CGFloat(n % 17) / 17
        ctx.setFillColor(CGColor(red: hue, green: 1 - hue, blue: 0.5, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
        for k in 0..<12 {
            ctx.setFillColor(CGColor(red: CGFloat(k) / 12, green: hue, blue: 1 - CGFloat(k) / 12, alpha: 1))
            ctx.fillEllipse(in: CGRect(x: (k * 37 + n) % w, y: (k * 23 + n * 3) % h, width: 30, height: 30))
        }
        guard let img = ctx.makeImage() else { return "" }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return "" }
        CGImageDestinationAddImage(dest, img, [kCGImageDestinationLossyCompressionQuality: 0.6] as CFDictionary)
        CGImageDestinationFinalize(dest)
        let b64 = (out as Data).base64EncodedString()
        thumbs[key] = b64
        return b64
    }

    static func rows(_ n: Int) -> [Message] {
        let start = Int64(Date().timeIntervalSince1970 * 1000) - Int64(n) * 90_000
        let lines = ["sounds good, see you at **eight**", "did anyone see https://example.com/some/long/path?x=1 yet?",
                     "lol 😂", "I'll bring the `snacks` and the *good* chairs", "ok",
                     "so here is the longer version of what I meant earlier: we meet at the place by the river, then walk over together, and whoever is late buys the first round. Bring a jacket, it gets cold after nine and the terrace has no heaters."]
        return (0..<n).map { i in
            var text = lines[i % lines.count] + " #\(i)"
            if i % 7 == 0 {
                var p = MentionPayload()
                let visible = "@member\(i % 100) " + text
                p.mentions = [.init(userId: "u\(i % 100)", start: 0, length: "@member\(i % 100)".utf16.count)]
                text = MentionCodec.encode(visible, p)
            }
            return Message(messageId: "m\(i)", scope: "channel:perf-channel", authorId: "u\(i % 4 == 0 ? 0 : i % 100)",
                           content: text, createdAt: start + Int64(i) * 90_000, isEdited: false, isPinned: false,
                           replyToId: nil, isDeleted: false)
        }
    }
}

// MARK: - The driver

/// Frame times while something drives the list: from the display link's own timestamps. A frame
/// is late when it came more than half a frame after it was due; the hitch time is how late.
@MainActor
final class FrameClock: NSObject {
    private(set) var deltas: [Double] = []
    private(set) var expected: Double = 1.0 / 60
    private var last: CFTimeInterval = 0
    private var onFrame: (() -> Void)?
    private var link: CADisplayLink?

    func start(in view: AnyObject, onFrame: @escaping () -> Void) {
        self.onFrame = onFrame
        deltas = []; last = 0
        #if os(iOS)
        let l = CADisplayLink(target: self, selector: #selector(tick(_:)))
        #else
        let l = (view as! NSView).displayLink(target: self, selector: #selector(tick(_:)))
        #endif
        l.add(to: .main, forMode: .common)
        link = l
    }

    func stop() { link?.invalidate(); link = nil; onFrame = nil }

    @objc private func tick(_ l: CADisplayLink) {
        let d = l.targetTimestamp - l.timestamp
        if d > 0.001 { expected = d }
        if last > 0 { deltas.append(l.timestamp - last) }
        last = l.timestamp
        onFrame?()
    }

    var summary: [String: Any] {
        guard !deltas.isEmpty else { return [:] }
        let ms = deltas.map { $0 * 1000 }.sorted()
        let exp = expected * 1000
        let late = ms.filter { $0 > exp * 1.5 }
        let hitch = late.reduce(0) { $0 + ($1 - exp) }
        let dropped = ms.reduce(0) { $0 + max(0, Int(($1 / exp).rounded()) - 1) }
        let seconds = ms.reduce(0, +) / 1000
        func r(_ v: Double) -> Double { (v * 100).rounded() / 100 }
        return ["frames": ms.count, "expected_ms": r(exp), "late_frames": late.count, "dropped_frames": dropped,
                "hitch_ms": r(hitch), "hitch_ms_per_s": r(hitch / max(seconds, 0.001)),
                "median_ms": r(ms[ms.count / 2]), "p95_ms": r(ms[min(ms.count - 1, Int(Double(ms.count) * 0.95))]),
                "worst_ms": r(ms.last!)]
    }
}

/// The platform pieces the driver needs: the window, the composer, the list's scroll view.
@MainActor
enum PerfPlatform {
    #if os(iOS)
    typealias Window = UIWindow
    typealias Scroller = UIScrollView
    static func window() -> UIWindow? { E2E.composerField?.window }
    static func layout(_ w: UIWindow) { w.layoutIfNeeded() }
    static func focusComposer() -> Bool { E2E.composerField?.becomeFirstResponder() ?? false }
    static func type(_ s: String) { E2E.composerField?.insertText(s) }
    static func draftLength() -> Int { E2E.composerField?.text.count ?? 0 }
    static func backspace() { E2E.composerField?.deleteBackward() }
    static func scroller(in w: UIWindow) -> UIScrollView? { biggest(w, UIScrollView.self) }
    static func offset(_ s: UIScrollView) -> CGFloat { s.contentOffset.y }
    static func maxOffset(_ s: UIScrollView) -> CGFloat { s.contentSize.height + s.adjustedContentInset.bottom - s.bounds.height }
    static func setOffset(_ s: UIScrollView, _ y: CGFloat) { s.setContentOffset(CGPoint(x: 0, y: y), animated: false) }
    static func linkHost(_ w: UIWindow) -> AnyObject { w }
    private static func biggest<T: UIView>(_ v: UIView, _ t: T.Type) -> T? {
        var best: T?
        func walk(_ v: UIView) {
            if let s = v as? T, !(s is UITextView), s.bounds.height > (best?.bounds.height ?? 0) { best = s }
            v.subviews.forEach(walk)
        }
        walk(v)
        return best
    }
    #else
    typealias Window = NSWindow
    typealias Scroller = NSScrollView
    static func window() -> NSWindow? { NSApp.windows.first { $0.isVisible && $0.contentView != nil } }
    static func layout(_ w: NSWindow) {
        w.contentView?.layoutSubtreeIfNeeded()
        w.contentView?.displayIfNeeded()
    }
    static func focusComposer() -> Bool {
        guard let w = window(), let field = find(w.contentView, NSTextView.self) ?? find(w.contentView, NSTextField.self) else { return false }
        return w.makeFirstResponder(field)
    }
    static func type(_ s: String) {
        guard let tv = window()?.firstResponder as? NSTextView else { return }
        tv.insertText(s, replacementRange: tv.selectedRange())
    }
    static func draftLength() -> Int { (window()?.firstResponder as? NSTextView)?.string.count ?? 0 }
    static func backspace() { (window()?.firstResponder as? NSTextView)?.deleteBackward(nil) }
    static func scroller(in w: NSWindow) -> NSScrollView? {
        var best: NSScrollView?
        func walk(_ v: NSView) {
            if let s = v as? NSScrollView, !(s.documentView is NSTextView),
               s.frame.height > (best?.frame.height ?? 0) { best = s }
            v.subviews.forEach(walk)
        }
        if let c = w.contentView { walk(c) }
        return best
    }
    static func offset(_ s: NSScrollView) -> CGFloat { s.contentView.bounds.origin.y }
    static func maxOffset(_ s: NSScrollView) -> CGFloat {
        (s.documentView?.frame.height ?? 0) + s.contentInsets.bottom - s.contentView.bounds.height
    }
    static func setOffset(_ s: NSScrollView, _ y: CGFloat) {
        s.contentView.scroll(to: NSPoint(x: s.contentView.bounds.origin.x, y: y))
        s.reflectScrolledClipView(s.contentView)
    }
    /// Moves the list by `dy` points the way a trackpad does: a continuous scroll-wheel event
    /// handed to the scroll view (its own scrolling path, not a jump of the clip view).
    static func wheel(_ s: NSScrollView, _ dy: CGFloat) -> Bool {
        guard let cg = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1, wheel1: Int32(dy), wheel2: 0, wheel3: 0) else { return false }
        cg.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
        guard let e = NSEvent(cgEvent: cg) else { return false }
        s.scrollWheel(with: e)
        return true
    }
    static func linkHost(_ w: NSWindow) -> AnyObject { w.contentView! }
    private static func find<T: NSView>(_ v: NSView?, _ t: T.Type) -> T? {
        guard let v else { return nil }
        if let hit = v as? T, (hit as? NSTextView)?.isEditable ?? (hit as? NSTextField)?.isEditable ?? false { return hit }
        for s in v.subviews { if let hit = find(s, t) { return hit } }
        return nil
    }
    #endif
}

/// Types into the real composer one character at a time; per keystroke, the main-thread time to
/// take the character and lay the window out again, and what SwiftUI re-evaluated. Then the same
/// for a catch-up, a presence change, a typing indicator and a change anywhere in the app (what
/// `AppState.objectWillChange` sends for a connection probe, an avatar, a contact). Then it
/// scrolls the real list up and back down frame by frame, quiet and with all of that going on,
/// and counts late frames.
@MainActor
enum PerfDriver {
    static func run(harness sync: () async -> Void, arrive: @escaping (Bool) -> Void, members: [String]) async {
        try? await Task.sleep(for: .seconds(3))
        guard let window = PerfPlatform.window() else { note("no window"); return }
        note("focus composer: \(PerfPlatform.focusComposer())")
        try? await Task.sleep(for: .seconds(2))
        PerfPlatform.layout(window)
        let app = AppState.perfApp
        // `SKWOD_PERF_LOOP=scroll|typing|sync|appchange`: only that, over and over for ~20 s (for a sampling
        // profiler to watch), then quit.
        if let loop = E2E.env("SKWOD_PERF_LOOP") {
            let until = CACurrentMediaTime() + 20
            if loop == "scroll", let scroller = PerfPlatform.scroller(in: window) {
                while CACurrentMediaTime() < until { _ = await scroll(scroller, window: window, step: 14, busy: nil) }
            } else if loop == "typing" {
                _ = PerfPlatform.focusComposer()
                let line = Array("see you at the place by the river at eight ok")
                var i = 0
                while CACurrentMediaTime() < until {
                    if i < line.count { PerfPlatform.type(String(line[i])) } else { PerfPlatform.backspace() }
                    i = (i + 1) % (line.count * 2)
                    try? await Task.sleep(for: .milliseconds(40))
                }
            } else if loop == "sync" {
                while CACurrentMediaTime() < until { await sync(); try? await Task.sleep(for: .milliseconds(30)) }
            } else if loop == "appchange" {
                while CACurrentMediaTime() < until { app?.objectWillChange.send(); try? await Task.sleep(for: .milliseconds(30)) }
            }
            note("loop done")
            exit(0)
        }
        let text = E2E.env("SKWOD_PERF_TEXT") ?? "hey @mem see https://example.com/a and bring snacks ok"
        let atBottomBeforeTyping = E2E.visibleChat["at_bottom"] as? Bool
        var keys: [[String: Any]] = []
        for ch in text {
            let before = PerfProbe.snapshot()
            let t0 = CACurrentMediaTime()
            PerfPlatform.type(String(ch))
            let t1 = CACurrentMediaTime()
            PerfPlatform.layout(window)
            var e = entry((CACurrentMediaTime() - t0) * 1000, before)
            e["insert_ms"] = ((t1 - t0) * 100_000).rounded() / 100
            e["at_bottom"] = E2E.visibleChat["at_bottom"] as? Bool as Any
            keys.append(e)
            try? await Task.sleep(for: .milliseconds(80))
        }
        // A run whose keystrokes went nowhere measured nothing (checked by whoever reads this).
        let typedLength = PerfPlatform.draftLength()
        var syncs: [[String: Any]] = []
        for _ in 0..<5 {
            let before = PerfProbe.snapshot()
            let t0 = CACurrentMediaTime()
            await sync()
            PerfPlatform.layout(window)
            var e = entry((CACurrentMediaTime() - t0) * 1000, before)
            e["map_ms"] = (PerfProbe.lastMapMs * 100).rounded() / 100
            syncs.append(e)
            try? await Task.sleep(for: .milliseconds(200))
        }
        func events(_ n: Int, hops: Bool = false, _ fire: () -> Void) async -> [[String: Any]] {
            var out: [[String: Any]] = []
            for _ in 0..<n {
                let before = PerfProbe.snapshot()
                let t0 = CACurrentMediaTime()
                fire()
                // (A typing event reaches the center through a main-actor hop: let it land.)
                if hops { await Task.yield(); await Task.yield() }
                PerfPlatform.layout(window)
                out.append(entry((CACurrentMediaTime() - t0) * 1000, before))
                try? await Task.sleep(for: .milliseconds(200))
            }
            return out
        }
        var presenceN = 0
        let presence: () -> Void = { presenceN += 1; app?.realtime.seedPresence(Dictionary(uniqueKeysWithValues: members.prefix(40).enumerated().map { ($1, ($0 + presenceN) % 3 == 0 ? "offline" : "online") }), askedAt: Date().timeIntervalSince1970) }
        let typingEvent: () -> Void = { app?.realtime.onTyping?("channel:perf-channel", members.randomElement() ?? "u3") }
        let appChange: () -> Void = { app?.objectWillChange.send() }
        // What the connection watch does every 5 s while a p2p skwod is connected.
        let probe: () -> Void = { P2PManager.shared.perfProbe(key: app?.current?.id ?? "perf") }
        let ticks = await events(5, presence)
        let typings = await events(5, hops: true, typingEvent)
        let appTicks = await events(5, appChange)
        let probes = await events(5, probe)

        note("typed \(typedLength) of \(text.count)")
        // Where the list is: still at the newest after typing.
        let atBottomAfterTyping = E2E.visibleChat["at_bottom"] as? Bool

        // Scrolling: up through the history and back, quiet, then with a live conversation's
        // traffic going on (presence and typing every second, the app's own change every 2 s —
        // a connection probe is every 5 s, avatars and contacts come in bursts).
        var scrolls: [String: Any] = [:]
        let found = PerfPlatform.scroller(in: window)
        note("scroller: \(found.map { "\(type(of: $0)) offset \(PerfPlatform.offset($0)) max \(PerfPlatform.maxOffset($0))" } ?? "none")")
        if let scroller = found {
            scrolls["idle"] = await scroll(scroller, window: window, step: 0, busy: nil)
            scrolls["quiet"] = await scroll(scroller, window: window, step: 14, busy: nil)
            scrolls["fling"] = await scroll(scroller, window: window, step: 60, busy: nil)
            var k = 0
            scrolls["busy"] = await scroll(scroller, window: window, step: 14, busy: {
                k += 1
                if k % 60 == 0 { presence() }
                if k % 60 == 30 { typingEvent() }
                if k % 120 == 15 { appChange() }
                if k % 120 == 75 { probe() }
            })
            scrolls["at_bottom_after"] = E2E.visibleChat["at_bottom"] as? Bool as Any
        }

        var arrivals: [[String: Any]] = []
        for mine in [false, false, true] {
            arrive(mine)
            try? await Task.sleep(for: .milliseconds(1500))
            arrivals.append(["mine": mine, "at_bottom": E2E.visibleChat["at_bottom"] as? Bool ?? false,
                             "last": E2E.visibleChat["last"] as? String ?? "", "count": E2E.visibleChat["count"] as? Int ?? 0])
        }
        // A reader scrolled up into the history is not moved by an arrival (nor by presence or
        // an app change): where the list is before and after, in points. Up the way a finger
        // goes (a jump lands among rows the lazy list has only estimated, and its end moves).
        var scrolledUp: [String: Any] = [:]
        if let s = found {
            for _ in 0..<180 {
                PerfPlatform.setOffset(s, max(0, PerfPlatform.offset(s) - 14))
                try? await Task.sleep(for: .milliseconds(16))
            }
            try? await Task.sleep(for: .milliseconds(800))
            let before = PerfPlatform.offset(s)
            arrive(false)
            presence()
            appChange()
            try? await Task.sleep(for: .milliseconds(1500))
            scrolledUp = ["moved_pt": Double(PerfPlatform.offset(s) - before).rounded(),
                          "at_bottom": E2E.visibleChat["at_bottom"] as? Bool as Any]
            PerfPlatform.setOffset(s, PerfPlatform.maxOffset(s))
        }
        #if os(iOS)
        let platform = "ios"
        #else
        let platform = "macos"
        #endif
        let out: [String: Any] = ["platform": platform, "draft_length": typedLength, "typed_length": text.count, "keystrokes": summary(keys), "sync": summary(syncs),
                                  "presence": summary(ticks), "typing": summary(typings), "app_change": summary(appTicks), "probe": summary(probes),
                                  "scroll": scrolls,
                                  "at_bottom_before_typing": atBottomBeforeTyping as Any, "at_bottom_after_typing": atBottomAfterTyping as Any, "arrivals": arrivals, "arrival_scrolled_up": scrolledUp, "keys": keys]
        if let data = try? JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys]) {
            // `SKWOD_PERF_OUT`: not `SKWOD_E2E_OUT`, whose window pictures (every 3 s on the Mac)
            // would be measured as hitches.
            let dir = E2E.env("SKWOD_PERF_OUT").map { URL(fileURLWithPath: $0, isDirectory: true) } ?? E2E.outDir
            try? data.write(to: dir.appendingPathComponent("perf.json"))
        }
        if E2E.env("SKWOD_PERF_QUIT") != nil { exit(0) }
    }

    /// What the run got to, for a run that writes no results (`perf-notes.txt` beside them).
    private static func note(_ line: String) {
        let dir = E2E.env("SKWOD_PERF_OUT").map { URL(fileURLWithPath: $0, isDirectory: true) } ?? E2E.outDir
        let url = dir.appendingPathComponent("perf-notes.txt")
        let old = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        try? (old + line + "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    /// Up through ~6 screens of history at a steady finger speed, then back down to the newest.
    private static func scroll(_ s: PerfPlatform.Scroller, window: PerfPlatform.Window, step: CGFloat, busy: (() -> Void)?) async -> [String: Any] {
        PerfPlatform.setOffset(s, PerfPlatform.maxOffset(s))
        try? await Task.sleep(for: .milliseconds(500))
        let clock = FrameClock()
        let before = PerfProbe.snapshot()
        var frames = 0
        let start = PerfPlatform.offset(s)
        var lowest = start
        // The same distance at any speed: ~3400 pt up (about six screens), then back.
        // (Step 0: the list stands still for as many frames: what the machine itself drops.)
        let travel = step > 0 ? Int(3400 / step) : 240
        var finished = false
        let wheel = E2E.env("SKWOD_PERF_WHEEL") == "1"
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            @MainActor func finish() { guard !finished else { return }; finished = true; clock.stop(); done.resume() }
            clock.start(in: PerfPlatform.linkHost(window)) {
                frames += 1
                let y = PerfPlatform.offset(s)
                lowest = min(lowest, y)
                if frames <= travel * 2 && step == 0 { return }
                #if os(macOS)
                // (`SKWOD_PERF_WHEEL=1`: as a trackpad scrolls, through the scroll view itself.)
                if wheel {
                    if frames <= travel { _ = PerfPlatform.wheel(s, step) }
                    else if frames <= travel * 2 { _ = PerfPlatform.wheel(s, -step) }
                    else { finish(); return }
                    busy?()
                    return
                }
                #endif
                if frames <= travel { PerfPlatform.setOffset(s, max(0, y - step)) }
                else if frames <= travel * 2 { PerfPlatform.setOffset(s, min(PerfPlatform.maxOffset(s), y + step)) }
                else { finish(); return }
                busy?()
            }
            // A display link stops while its window is not on screen (covered, another Space):
            // the pass ends instead of waiting for ever, and says so.
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(20))
                if !finished { note("scroll \(step) stalled after \(frames) frames"); finish() }
            }
        }
        note("scroll \(step): \(frames) frames")
        var out = clock.summary
        out["stalled"] = frames <= travel * 2
        // A run that did not move the list measured nothing (checked by whoever reads this).
        out["travelled_pt"] = Double(start - lowest).rounded()
        let now = PerfProbe.snapshot()
        for site in PerfProbe.Site.allCases { out["\(site.rawValue)_bodies"] = (now[site] ?? 0) - (before[site] ?? 0) }
        PerfPlatform.setOffset(s, PerfPlatform.maxOffset(s))
        try? await Task.sleep(for: .milliseconds(800))
        return out
    }

    private static func entry(_ ms: Double, _ before: [PerfProbe.Site: Int]) -> [String: Any] {
        var e: [String: Any] = ["ms": (ms * 100).rounded() / 100]
        let now = PerfProbe.snapshot()
        for s in PerfProbe.Site.allCases { e[s.rawValue] = (now[s] ?? 0) - (before[s] ?? 0) }
        return e
    }

    private static func summary(_ list: [[String: Any]]) -> [String: Any] {
        let ms = list.compactMap { $0["ms"] as? Double }.sorted()
        guard !ms.isEmpty else { return [:] }
        let ins = list.compactMap { $0["insert_ms"] as? Double }.sorted()
        var s: [String: Any] = ["n": ms.count, "median_ms": ms[ms.count / 2], "max_ms": ms.last!,
                                "mean_ms": (ms.reduce(0, +) / Double(ms.count) * 100).rounded() / 100]
        if !ins.isEmpty { s["insert_median_ms"] = ins[ins.count / 2] }
        let maps = list.compactMap { $0["map_ms"] as? Double }.sorted()
        if !maps.isEmpty { s["map_median_ms"] = maps[maps.count / 2] }
        for site in PerfProbe.Site.allCases {
            let total = list.compactMap { $0[site.rawValue] as? Int }.reduce(0, +)
            s["\(site.rawValue)_per_event"] = Double(total) / Double(list.count)
        }
        return s
    }
}

extension AppState {
    /// DEBUG (the perf harness): the app, for the driver's events.
    @MainActor static weak var perfApp: AppState?
}
#endif
