import SwiftUI
import Combine
import UserNotifications
#if os(macOS)
import AppKit
#endif

/// Next version: what is new, per conversation, in the skwod on screen — for the rail, the
/// channel and DM rows, the DM total, the feed, the story rings and the dock badge. The rules are
/// `UnreadCounts.swift`; this only feeds them from the encrypted cache (`history_page`: no
/// network) and the read markers (`ReadMarkerStore`).
///
/// One conversation is counted again when something changed in it (`.skwodChannelChanged`,
/// `.skwodDMChanged`, a read marker moved) — never every conversation on every event. Only the
/// skwod that is bound has a client to read from: another skwod's rail tile carries no count.
@MainActor
final class UnreadCenter: ObservableObject {
    static let shared = UnreadCenter()

    /// scope (`channel:<id>` / `dm:<id>`) → unread messages, in `workspaceId`.
    @Published private(set) var unread: [String: Int] = [:]
    /// Feed channel id → its posts and stories (from the cache).
    @Published private(set) var feedItems: [String: [FeedUnread.Item]] = [:]
    /// What the user has seen of the feed (this device, this skwod).
    @Published private(set) var feedSeen = FeedUnread.Seen()
    private(set) var workspaceId: String?
    private var feedSeenLoaded = false

    private weak var app: AppState?
    private var observers: [NSObjectProtocol] = []
    private var cancellables: Set<AnyCancellable> = []
    private var pending: Set<String> = []
    private var flush: Task<Void, Never>?

    private init() {}

    func bind(_ app: AppState) {
        guard self.app == nil else { return }
        self.app = app
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: .skwodChannelChanged, object: nil, queue: .main) { [weak self] note in
                guard let id = note.object as? String else { return }
                MainActor.assumeIsolated { self?.changed("channel:\(id)") }
            },
            center.addObserver(forName: .skwodDMChanged, object: nil, queue: .main) { [weak self] note in
                guard let id = note.object as? String else { return }
                MainActor.assumeIsolated { self?.changed("dm:\(id)") }
            },
            center.addObserver(forName: .skwodBlocksChanged, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.recountKnown() }
            },
        ]
        // Mentions and mutes change what the rows and the dock say without anything new arriving.
        MentionBadges.shared.$counts.sink { [weak self] _ in DispatchQueue.main.async { self?.updateDock() } }.store(in: &cancellables)
        MuteCenter.shared.$revision.sink { [weak self] _ in DispatchQueue.main.async { self?.updateDock() } }.store(in: &cancellables)
        // While the app stays in front for a long time, what was read still reaches the other
        // devices now and then (`ReadsSyncRule.idleGap`).
        Task { [weak app] in
            while !Task.isCancelled {
                // Jittered, so a hand-off's timing says nothing about what the user just did.
                try? await Task.sleep(for: .seconds(4 * 60 + Int.random(in: 0...120)))
                guard let app else { return }
                #if os(macOS)
                // The Mac never sends on a focus change (`MacFocus`): only here, the shorter gap
                // once the app is behind (the user finished reading), the longer one while in front.
                await ReadsSync.flush(app, trigger: app.realtime.appActive ? .whileOpen : .leftApp)
                #else
                if app.realtime.appActive { await ReadsSync.flush(app, trigger: .whileOpen) }
                #endif
            }
        }
    }

    // MARK: What the views read

    func badge(_ scope: String) -> ConversationBadge {
        let wid = workspaceId ?? ""
        return ConversationBadge(unread: unread[scope] ?? 0,
                                 mentions: MentionBadges.shared.count(scope, workspaceId: wid),
                                 muted: MuteCenter.shared.isMuted(workspaceId: wid, scope: scope))
    }

    func server(channelIds: [String]) -> (dot: Bool, mentions: Int) {
        UnreadTotals.server(channelIds.map { badge("channel:\($0)") })
    }

    /// Every direct and group conversation of the skwod on screen.
    var directTotal: Int {
        guard let chat = app?.chatModel else { return 0 }
        return UnreadTotals.direct(directScopes(chat).map(badge))
    }

    /// Posts by others the user has not seen in the feed.
    var newPosts: Int {
        FeedUnread.newPosts(feedItems.values.flatMap { $0 }, seen: feedSeen, baseline: baseline())
    }

    /// Stories by others, still live, not opened on this device.
    var unseenStories: Set<String> {
        FeedUnread.unseenStories(feedItems.values.flatMap { $0 }, seen: feedSeen, now: Self.nowMs)
    }

    // MARK: Changes

    /// The chat model's lists changed (or a skwod was switched to): count what is not counted yet,
    /// forget what left.
    func listsChanged() {
        guard let app, let chat = app.chatModel, let wid = app.bound?.workspaceId, chat.spacesWorkspaceId == wid else { return }
        if wid != workspaceId { reset(to: wid) }
        let scopes = Set(allScopes(chat))
        let gone = Set(unread.keys).subtracting(scopes)
        if !gone.isEmpty { for s in gone { unread[s] = nil } }
        let feed = Set(chat.feedChannels.values)
        for id in Set(feedItems.keys).subtracting(feed) { feedItems[id] = nil }
        for s in scopes where unread[s] == nil { pending.insert(s) }
        for id in feed where feedItems[id] == nil { pending.insert("channel:\(id)") }
        schedule()
    }

    /// Something changed in `scope`: count it again (a burst is one count).
    func changed(_ scope: String) {
        pending.insert(scope)
        schedule()
    }

    /// The read marker of `conversationId` moved (read here, or on another device).
    func markerMoved(_ conversationId: String) {
        guard let chat = app?.chatModel else { return }
        if chat.spaces.contains(where: { $0.channelId == conversationId }) || chat.feedChannels.values.contains(conversationId) {
            changed("channel:\(conversationId)")
        } else {
            changed("dm:\(conversationId)")
        }
    }

    private func recountKnown() {
        pending.formUnion(unread.keys)
        pending.formUnion(feedItems.keys.map { "channel:\($0)" })
        schedule()
    }

    private func reset(to wid: String) {
        workspaceId = wid
        unread = [:]
        feedItems = [:]
        feedSeen = FeedUnread.Seen()
        feedSeenLoaded = false
        pending = []
    }

    private func schedule() {
        guard flush == nil else { return }
        flush = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(250))
            guard let self else { return }
            while !self.pending.isEmpty {
                let batch = self.pending
                self.pending = []
                for scope in batch { await self.count(scope) }
            }
            self.flush = nil
            self.updateDock()
        }
    }

    private static var nowMs: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// Where counting starts for the skwod on screen (`UnreadCount.baselineKey`).
    private func baseline() -> Int64 {
        guard let wid = workspaceId, !wid.isEmpty else { return Self.nowMs }
        let key = UnreadCount.baselineKey(workspaceId: wid)
        if let known = UserDefaults.standard.object(forKey: key) as? NSNumber { return known.int64Value }
        let now = Self.nowMs
        UserDefaults.standard.set(NSNumber(value: now), forKey: key)
        return now
    }

    private func count(_ scope: String) async {
        guard let app, let bound = app.bound, bound.cacheOpen, let me = app.session?.userId, let chat = app.chatModel,
              let ticket = app.bindTicket() else { return }
        let wid = bound.workspaceId
        if wid != workspaceId { reset(to: wid) }
        let client = bound.client
        let isChannel = scope.hasPrefix("channel:")
        let id = String(scope.drop(while: { $0 != ":" }).dropFirst())
        guard !id.isEmpty else { return }
        let feed = isChannel && chat.feedChannels.values.contains(id)
        if feed {
            await loadFeedSeen(ticket: ticket)
        } else {
            await app.reads.load(id)
        }
        let rows = await client.historyPage(scope: scope, beforeMs: Int64.max, limit: 150)
        guard app.holds(ticket), workspaceId == wid else { return }
        let blocked = BlockList.shared.ids
        if feed {
            let items = rows.compactMap { m -> FeedUnread.Item? in
                guard let text = m.content, !m.isDeleted, !m.isUndecryptable, !blocked.contains(m.authorId ?? "") else { return nil }
                let story = text.hasPrefix(STORY_TAG)
                guard story || text.hasPrefix("\u{2}skwod/feed|") else { return nil }
                return FeedUnread.Item(id: m.messageId, createdAt: m.createdAt, mine: m.authorId == me || m.authorId == "__me__", story: story)
            }
            if feedItems[id] != items { feedItems[id] = items }
            return
        }
        let shown = rows.map { m -> UnreadRow in
            let text = m.content ?? ""
            let chatRow = !m.isDeleted && !m.isUndecryptable && !text.isEmpty && !blocked.contains(m.authorId ?? "")
                && !FeedTags.isHiddenFromChat(text) && messageNotifies(text: text)
            return UnreadRow(id: m.messageId, createdAt: m.createdAt, mine: m.authorId == me || m.authorId == "__me__",
                             system: m.isSystem, chat: chatRow)
        }
        var n = UnreadCount.count(shown, marker: app.reads.marker(id), baseline: baseline())
        // The conversation in front of the reader is being read as it arrives.
        if app.realtime.isOnScreen(scope) { n = 0 }
        if unread[scope] != n { unread[scope] = n }
    }

    // MARK: The feed's seen-state (encrypted cache, this device only)

    private func loadFeedSeen(ticket: BindTicket) async {
        guard !feedSeenLoaded, let app, let bound = app.bound, bound.cacheOpen else { return }
        let key = FeedUnread.storageKey(workspaceId: ticket.workspaceId)
        let json = try? await bound.client.kvRead(key: key)
        guard app.holds(ticket), workspaceId == ticket.workspaceId else { return }
        if let data = json?.data(using: .utf8), let seen = try? JSONDecoder().decode(FeedUnread.Seen.self, from: data) {
            feedSeen = FeedUnread.pruned(seen, now: Self.nowMs)
        }
        feedSeenLoaded = true
    }

    private func storeFeedSeen(_ next: FeedUnread.Seen) {
        guard next != feedSeen, let app, let bound = app.bound, bound.cacheOpen, bound.workspaceId == workspaceId else { return }
        feedSeen = next
        let key = FeedUnread.storageKey(workspaceId: bound.workspaceId)
        guard let data = try? JSONEncoder().encode(next), let json = String(data: data, encoding: .utf8) else { return }
        let client = bound.client
        Task { try? await client.kvWrite(key: key, value: json) }
    }

    /// The feed is on screen: its posts are seen.
    func feedLookedAt() {
        withFeedSeen { FeedUnread.lookedAtPosts($0, items: self.feedItems.values.flatMap { $0 }) }
    }

    /// A story was opened.
    func storyOpened(id: String, createdAt: Int64) {
        withFeedSeen { FeedUnread.opened($0, story: id, createdAt: createdAt, now: Self.nowMs) }
    }

    /// Change the seen-state only once what is stored has been read: an empty default written
    /// over it would make every story and post new again.
    private func withFeedSeen(_ change: @escaping (FeedUnread.Seen) -> FeedUnread.Seen) {
        guard let app, let ticket = app.bindTicket() else { return }
        if ticket.workspaceId != workspaceId { reset(to: ticket.workspaceId) }
        if feedSeenLoaded { storeFeedSeen(change(feedSeen)); return }
        Task {
            await loadFeedSeen(ticket: ticket)
            guard feedSeenLoaded, app.holds(ticket) else { return }
            storeFeedSeen(change(feedSeen))
        }
    }

    // MARK: Read on another device

    /// A sibling's read markers moved these conversations forward: recount them, and what this
    /// device still shows about them that is now read (delivered notifications, mention badges)
    /// goes — once the count says nothing is left.
    func readElsewhere(_ conversationIds: [String]) {
        guard let chat = app?.chatModel else { return }
        let scopes = conversationIds.map { id in
            chat.spaces.contains(where: { $0.channelId == id }) ? "channel:\(id)" : "dm:\(id)"
        }
        Task {
            for scope in scopes { await count(scope) }
            guard let app, let wid = workspaceId else { return }
            for scope in scopes where (unread[scope] ?? 0) == 0 {
                MentionBadges.clear(topic: scope, workspaceId: wid)
                app.realtime.clearDelivered(topic: scope)
            }
            updateDock()
        }
    }

    // MARK: The dock badge (macOS)

    private func directScopes(_ chat: ChatModel) -> [String] {
        chat.dms.map { "dm:\($0.conversationId)" } + chat.groups.map { "dm:\($0.conversationId)" }
    }

    private func allScopes(_ chat: ChatModel) -> [String] {
        chat.spaces.filter { !$0.channelId.isEmpty && $0.channelId != "demo" }.map { "channel:\($0.channelId)" } + directScopes(chat)
    }

    /// The dock shows the unread direct messages and mentions of the skwod on screen; nothing
    /// when signed out.
    func updateDock() {
        #if os(macOS)
        var total = 0
        if let app, app.session != nil, let chat = app.chatModel, let wid = workspaceId, chat.spacesWorkspaceId == wid {
            total = UnreadTotals.dock(direct: directScopes(chat).map(badge),
                                      channels: chat.spaces.map { badge("channel:\($0.channelId)") },
                                      skwodMuted: MuteCenter.shared.holds(workspaceId: wid, key: MuteList.skwod))
        }
        let label = UnreadCount.label(total)
        if NSApp.dockTile.badgeLabel != label { NSApp.dockTile.badgeLabel = label }
        #endif
    }

    /// Signed out, or the skwod's data deleted: nothing of it is shown any more.
    func clear() {
        reset(to: "")
        workspaceId = nil
        #if os(macOS)
        NSApp.dockTile.badgeLabel = nil
        #endif
    }
}

/// Next version: this device's read markers, handed to the account's other devices (`reads.v1`,
/// `ReadsSyncRule` for when) and taken from them (`SiblingSync.drain`). Bound to the skwod each
/// marker was read in: a marker of one skwod is never sent from, or merged into, another.
@MainActor
enum ReadsSync {
    /// Markers moved here since the last hand-off, by skwod.
    private static var dirty: [String: [String: ReadMarker]] = [:]
    private static var lastSentAt: [String: TimeInterval] = [:]
    private static var sending = false

    static var enabled: Bool {
        get { UserDefaults.standard.object(forKey: ReadsSyncRule.settingKey) as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: ReadsSyncRule.settingKey) }
    }

    /// The reader moved a marker here (not one merged from a sibling: no echo).
    static func noteRead(workspaceId: String, conversationId: String, marker: ReadMarker) {
        guard !workspaceId.isEmpty else { return }
        dirty[workspaceId, default: [:]][conversationId] = marker
    }

    static func forget(workspaceId: String) {
        dirty[workspaceId] = nil
        lastSentAt[workspaceId] = nil
    }

    /// Hand the markers over if `ReadsSyncRule` says it is time.
    static func flush(_ app: AppState, trigger: ReadsSyncRule.Trigger) async {
        guard !sending, let client = app.client, let ticket = app.bindTicket() else { return }
        let wid = ticket.workspaceId
        let markers = dirty[wid] ?? [:]
        let now = Date().timeIntervalSince1970
        guard ReadsSyncRule.shouldSend(enabled: enabled, changed: !markers.isEmpty, siblings: true,
                                       lastSentAt: lastSentAt[wid], now: now, trigger: trigger),
              let body = ReadsWire.encode(markers) else { return }
        sending = true
        defer { sending = false }
        lastSentAt[wid] = now
        do {
            _ = try await client.shareWithSiblings(kind: ReadsWire.kind, body: body)
            guard app.holds(ticket) else { return }
            // What moved again while this was on its way stays for the next hand-off.
            dirty[wid] = (dirty[wid] ?? [:]).filter { markers[$0.key] != $0.value }
        } catch {
            // Refused (the budget, no connection): kept for the next occasion.
        }
    }

    /// A sibling's `reads.v1`: merged forward into this skwod's markers.
    static func merge(_ app: AppState, body: Data) async {
        let incoming = ReadsWire.decode(body, now: Int64(Date().timeIntervalSince1970 * 1000))
        guard !incoming.isEmpty else { return }
        let moved = await app.reads.mergeFromSibling(incoming)
        if !moved.isEmpty { UnreadCenter.shared.readElsewhere(moved) }
    }
}

#if os(macOS)
/// The Mac's "in front": the app is active and one of its main windows is up (not closed, not
/// minimized, not fully hidden behind others). `Realtime.appActive` follows it — what decides
/// whether a message in the open conversation notifies — instead of the scene phase, which a
/// closed window no longer reports (its view, and the observer on it, are gone), and which is an
/// aggregate over every scene (the menu-bar extra's among them).
@MainActor
final class MacFocus {
    static let shared = MacFocus()
    private var observers: [NSObjectProtocol] = []
    private weak var app: AppState?

    func bind(_ app: AppState) {
        guard self.app == nil else { return }
        self.app = app
        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            NSApplication.didBecomeActiveNotification, NSApplication.didResignActiveNotification,
            NSApplication.didHideNotification, NSApplication.didUnhideNotification,
            NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification,
            NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
            NSWindow.willCloseNotification, NSWindow.didChangeOcclusionStateNotification,
        ]
        observers = names.map { name in
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                let closing = note.name == NSWindow.willCloseNotification ? note.object as? NSWindow : nil
                let left = note.name == NSApplication.didResignActiveNotification
                MainActor.assumeIsolated { self?.update(closing: closing, leftApp: left) }
            }
        }
        update(closing: nil, leftApp: false)
    }

    /// A main window of the app is visible (not the menu-bar extra, a panel or an alert).
    static func windowVisible(excluding closing: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { w in
            w !== closing && w.isVisible && !w.isMiniaturized && w.canBecomeMain && w.frame.width > 300
                && w.occlusionState.contains(.visible)
        }
    }

    private func update(closing: NSWindow?, leftApp: Bool) {
        guard let app else { return }
        let inFront = AppFocus.inFront(appActive: NSApp.isActive, windowVisible: Self.windowVisible(excluding: closing))
        if app.realtime.appActive != inFront {
            app.realtime.appActive = inFront
            // Back in front with a conversation open: what Notification Center holds about it is read.
            if inFront {
                app.reads.cameToFront(focusedTopic: app.realtime.focusedTopic)
                if let topic = app.realtime.focusedTopic {
                    app.realtime.clearDelivered(topic: topic)
                    UnreadCenter.shared.changed(topic)
                }
            }
        }
        if inFront { NotificationPermission.askIfNeeded(app) }
        // (Read markers are NOT handed over here: on the Mac the host does not otherwise see focus
        // change — presence and the socket ignore it — so a send at this moment would tell it.
        // They go on a jittered timer instead: `UnreadCenter.bind`.)
    }

    /// A clicked notification must open the conversation even with every window closed (the app
    /// keeps running in the menu bar): bring a main window back first.
    static func ensureMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        if let hidden = NSApp.windows.first(where: { $0.canBecomeMain && $0.frame.width > 300 && ($0.isMiniaturized || !$0.isVisible) }),
           !windowVisible() {
            if hidden.isMiniaturized { hidden.deminiaturize(nil) }
            hidden.makeKeyAndOrderFront(nil)
        }
        if !windowVisible() {
            // (SwiftUI's WindowGroup answers the standard "new window" action.)
            if !NSApp.sendAction(Selector(("newWindowForTab:")), to: nil, from: nil) {
                NSApp.sendAction(Selector(("newWindow:")), to: nil, from: nil)
            }
        }
    }
}
#endif

/// Asking for permission to notify: once, after sign-in, with the app in front
/// (`NotificationAsk`). iOS asks with push registration (`PushManager`).
@MainActor
enum NotificationPermission {
    private static var asking = false

    static func askIfNeeded(_ app: AppState) {
        #if os(macOS)
        guard !asking, app.session != nil else { return }
        asking = true
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let status: NotificationAsk.Status = switch settings.authorizationStatus {
            case .notDetermined: .notDetermined
            case .denied: .denied
            default: .allowed
            }
            Task { @MainActor in
                defer { asking = false }
                guard NotificationAsk.shouldAsk(status: status, signedIn: app.session != nil, inFront: app.realtime.appActive) else { return }
                _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge])
            }
        }
        #endif
    }
}
