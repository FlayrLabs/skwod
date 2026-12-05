import SwiftUI

/// Why a send failed, as a sentence. An attachment the server refused (quota, disk, no space)
/// and a message the core refused (too big) come with their own sentence; everything else is
/// the connection.
func sendFailureText(_ error: Error) -> String {
    if let a = error as? AttachmentError, let text = a.errorDescription { return text }
    if case CoreError.Invalid(let detail) = error, !detail.isEmpty {
        return detail.prefix(1).uppercased() + detail.dropFirst()
    }
    return coreErrorText(error, fallback: "Couldn't send — check your connection and try again.")
}

/// The shared chat surface used by both channels and DMs: a header, a scrolling
/// message list with sender grouping (avatar + name + time on the first of a run, tight follow-ups),
/// and a composer. All content is end-to-end encrypted; this is purely presentation.
struct ChatSurface: View {
    let title: String            // "#general" or a person's name
    let subtitle: String?        // e.g. "end-to-end encrypted"
    let messages: [ChatMessage]
    @Binding var draft: String
    var sending: Bool
    /// Why the last send failed, in a sentence for the user (nil = it didn't).
    var sendError: String?
    var placeholder: String
    /// The text goes out (true), or stays in the composer (false).
    var onSend: (String) -> Bool
    /// Asked before anything is taken from the composer: can it be handed over right now? (It says so
    /// if not.)
    var canSend: () -> Bool = { true }
    /// "Load older": shown at the top of the list while there is more history to page in.
    var onLoadOlder: (() -> Void)? = nil
    var loadingOlder: Bool = false
    var reachedStart: Bool = false
    /// Attachment hooks (nil hides the affordances): a picked file / song to send E2EE.
    var uploading: Bool = false
    var onSendFile: ((URL) -> Void)? = nil
    var onSendMusic: ((MusicTrack) -> Void)? = nil
    var onSendImage: ((Data) -> Void)? = nil
    /// Back chevron (rendered on iOS only) — slides back to the channel list.
    var onBack: (() -> Void)? = nil
    /// Long-press / right-click message actions (nil hides them — e.g. demo previews).
    var onReact: ((ChatMessage, String) -> Void)? = nil
    var onReply: ((ChatMessage) -> Void)? = nil
    var onEdit: ((ChatMessage) -> Void)? = nil
    var onDelete: ((ChatMessage) -> Void)? = nil
    var onForward: ((ChatMessage) -> Void)? = nil
    /// The button on a system row was pressed (e.g. "Review" on a held member, "View safety
    /// number" on a changed contact). Nil hides those buttons.
    var onSystemAction: ((ChatMessage) -> Void)? = nil
    /// A notice pinned above the composer (e.g. "sending is paused — safety number changed").
    var notice: AnyView? = nil
    /// A reply/edit banner shown above the composer, with a way to cancel it.
    var composingBanner: (text: String, isEdit: Bool)? = nil
    var onCancelCompose: (() -> Void)? = nil
    /// The conversation's stable id (channel id, DM or group conversation id). What is staged
    /// in the composer belongs to it, and only to it.
    var conversationId: String = ""
    /// "● N online" beside the title (nil hides it — DMs, previews). Asked for by the header,
    /// which follows live presence on its own: a presence event redraws the header, not the
    /// conversation (the owner's body, the rows) around it.
    var onlineCount: (() -> Int?)? = nil
    /// Build 51: how the last catch-up of this conversation went ("Reconnecting…", or
    /// "Couldn't load new messages · Retry" once the retries ran out) — never a silent stale list.
    var syncStatus: FetchRetryRule.Status = .ok
    /// Build 52: room the connection strip takes at the top (`ConnectionBanner.reserved`).
    var stripReserved: CGFloat = 0
    var onRetrySync: (() -> Void)? = nil
    /// Build 51: pull-to-refresh on iPhone (nil: none).
    var onPullToRefresh: (() async -> Void)? = nil
    /// What sits between the header and the message list (the iPhone's chess board), given the
    /// height it and the list share — that height already leaves out the header and the composer
    /// (lifted onto the keyboard), so it shrinks while the keyboard is up. Nil when nothing is
    /// shown now; a nil closure keeps the surface as it always was.
    var topAccessory: ((CGFloat) -> AnyView?)? = nil
    /// Optional trailing header actions (e.g. invite, verify).
    @ViewBuilder var headerActions: () -> AnyView
    /// Pasted / dropped files and images waiting to go with the next send.
    @State private var staged: [StagedAttachment] = []
    @State private var dropTargeted = false
    @State private var intakeError: String?
    /// The conversation on screen right now (read by paste / drop results that finish later).
    @State private var activeConversation = ""
    @Environment(\.typingCenter) private var typing
    @Environment(\.messageExtras) private var surfaceExtras
    /// The reader is at the newest message (new ones are followed; read markers advance).
    @State private var atBottom = true
    /// The conversation the list was last put in its opening position for.
    @State private var positionedFor: String?
    /// Unread, as it stood when the conversation opened (frozen: the divider stays where the new
    /// messages began while they are read, until the conversation is left).
    @State private var unreadAtOpen: UnreadAtOpen?
    /// "Mark as read" was pressed on the bar.
    @State private var barDismissed = false
    /// The newest row the reader had in view at the bottom (the jump pill counts what came after).
    @State private var lastSeenId: String?
    /// The user just sent something: the list goes to the bottom when it shows up.
    @State private var justSent = false
    /// The read marker and the moment this conversation was opened (`UnreadRule.atOpen`).
    @State private var markerAtOpen: ReadMarker?
    @State private var openedAt: Int64 = 0
    /// The list is animating down to the newest row on its own (not the reader scrolling).
    @State private var followingDown = false
    /// Build 51: where the list is; `scrollTo(edge: .bottom)` reaches the true end.
    @State private var scrollPosition = ScrollPosition(edge: .bottom)
    /// The height the top accessory and the message list share (measured; see `topAccessory`).
    @State private var sharedHeight: CGFloat = 0
    @Environment(ReadMarkerStore.self) private var reads: ReadMarkerStore?
    @Environment(\.chatOnScreen) private var onScreen
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
    /// The global maxY of this surface (the keyboard lift measures against it).
    @State private var surfaceBottom: CGFloat = 0
    #endif

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.surface)
        #endif
        VStack(spacing: 0) {
            ChatHeader(title: title, subtitle: subtitle, onlineCount: onlineCount, onBack: onBack, actions: headerActions)
            Divider().overlay(.white.opacity(0.08))
            // The list, then everything under it (notice, suggestions, typing, banner, composer),
            // stacked: rows never show through under the composer or by the home indicator (the
            // design as it was). The composer is pinned to the bottom of this surface and, on iOS,
            // lifted onto the keyboard by `keyboardLift` (measured, see `KeyboardFrame`).
            // The account's text size, font and spacing (`TextLook`): the list and the composer.
            messageRegion.modifier(ChatTextLook(sizes: false))
            bottomBar.modifier(ChatTextLook())
        }
        .background(ChatBackground())
        #if os(iOS)
        // Where this surface ends on screen, for the keyboard lift (see `KeyboardFrame`).
        .onGeometryChange(for: CGFloat.self) { $0.frame(in: .global).maxY } action: { surfaceBottom = $0 }
        #endif
        // What waits in the composer belongs to THIS conversation: switching conversation
        // (the same surface, new content) never carries it along.
        .onAppear { activeConversation = conversationId }
        // (What the draft drives — typing, mentions, the link chip — is `ChatComposerArea`'s: this
        // body never reads the draft, so a keystroke does not redraw the list.)
        .onChange(of: conversationId) { _, now in
            staged = []; intakeError = nil
            activeConversation = now
        }
        // Only this conversation's people show as typing in it.
        .onChange(of: TypingAudience(conversationId: conversationId, names: surfaceExtras.typingFrom), initial: true) { _, audience in
            typing?.setAudience(audience)
        }
        // Drop files or images (a Finder drag, the screenshot thumbnail, a picture from another
        // app, iPad drag and drop) anywhere on the chat: they wait in the composer like "Attach".
        .onDrop(of: ComposerIntake.dropTypes, isTargeted: $dropTargeted) { providers in
            guard acceptsAttachments else { return false }
            // Tagged with the conversation it was dropped on: a load that finishes after a
            // switch is discarded, never staged in the next conversation.
            let startedFor = conversationId
            return ComposerIntake.load(providers) { take([$0], startedFor: startedFor) }
        }
        .overlay {
            if dropTargeted && acceptsAttachments {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(Color.skAccent, style: StrokeStyle(lineWidth: 2, dash: [8, 6]))
                    .background(Color.skAccent.opacity(0.06))
                    .overlay(Label("Drop to attach", systemImage: "paperclip").font(.skHeadline).foregroundStyle(.white))
                    .padding(8)
                    .allowsHitTesting(false)
            }
        }
    }

    /// The composer and what sits right above it. On iOS it rides on top of the keyboard: lifted by
    /// exactly the part of this surface the keyboard covers.
    private var bottomBar: some View {
        ChatComposerArea(draft: $draft, sending: sending, sendError: intakeError ?? sendError,
                         placeholder: placeholder, onSend: onSend, canSend: canSend,
                         uploading: uploading, onSendFile: onSendFile, onSendMusic: onSendMusic,
                         onSendImage: onSendImage, staged: $staged, notice: notice,
                         composingBanner: composingBanner, onCancelCompose: onCancelCompose,
                         conversationId: conversationId,
                         onIntake: { [conversationId] in take($0, startedFor: conversationId) },
                         onSent: {
                             justSent = true
                             scrollToBottomRequest &+= 1
                         })
        #if os(iOS)
        .keyboardLift(containerBottom: surfaceBottom)
        #endif
    }

    private var acceptsAttachments: Bool { onSendFile != nil || onSendImage != nil }

    @State private var scrollToBottomRequest = 0

    /// Add what came in to the waiting list, or say why it couldn't be.
    private func take(_ results: [Result<StagedAttachment, ComposerIntake.Problem>], startedFor: String) {
        guard acceptsAttachments, StagingRule.belongs(startedFor: startedFor, current: activeConversation) else { return }
        intakeError = nil
        for r in results {
            switch r {
            case .success(let item):
                if staged.count < ComposerIntake.maxStaged { staged.append(item) }
                #if DEBUG
                E2E.stagedCount = staged.count
                #endif
            case .failure(let p):
                intakeError = ComposerIntake.sentence(p)
            }
        }
    }

    /// The message list, and above it the top accessory when there is one.
    @ViewBuilder private var messageRegion: some View {
        if let topAccessory {
            // The connection strip is drawn over the top of the page: while it is up, the
            // accessory starts below it (and the list, under the accessory, reserves nothing).
            let accessory = sharedHeight > 0 ? topAccessory(max(0, sharedHeight - stripReserved)) : nil
            VStack(spacing: 0) {
                if let accessory {
                    accessory
                        .appTextLook()
                        .padding(.top, stripReserved)
                        .transition(.move(edge: .top).combined(with: .opacity))
                }
                messageList(strip: accessory == nil ? stripReserved : 0, followsResize: accessory != nil)
            }
            .animation(.snappy(duration: 0.25), value: accessory == nil)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { sharedHeight = $0 }
        } else {
            messageList(strip: stripReserved)
        }
    }

    /// - Parameter followsResize: a top accessory is shown: when the list's height changes under
    ///   the reader (the accessory came, went or resized), a reader at the newest message stays
    ///   there.
    private func messageList(strip stripReserved: CGFloat, followsResize: Bool = false) -> some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if messages.isEmpty {
                        emptyState
                    } else {
                        if let onLoadOlder {
                            olderControl(onLoadOlder)
                        }
                        // ONE view per message (the divider rides inside it): a ForEach whose
                        // element yields a varying number of views (the `if` divider beside the
                        // row) makes the lazy stack evaluate EVERY row to count them — all 500
                        // rows on each keystroke, sync and presence tick (measured: 67 ms a
                        // keystroke, 480 ms a catch-up; `PerfChatHarness`).
                        ForEach(Array(messages.enumerated()), id: \.element.id) { i, m in
                            VStack(alignment: .leading, spacing: 0) {
                                if m.id == unreadAtOpen?.firstId { NewMessagesDivider() }
                                if let system = m.system {
                                    // A security / membership event: a line of its own, never a bubble.
                                    SystemRowView(row: system, text: m.body, createdAt: m.createdAt,
                                                  onAction: onSystemAction.map { act in { act(m) } })
                                        .id(m.id)
                                } else {
                                    MessageRow(message: m, grouped: isGrouped(i),
                                               onReact: onReact, onReply: onReply, onEdit: onEdit,
                                               onDelete: onDelete, onForward: onForward)
                                        .id(m.id)
                                }
                            }
                        }
                    }
                }
                .padding(.vertical, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            // Build 51: a conversation opens at its newest message, at the bottom.
            .defaultScrollAnchor(.bottom, for: .initialOffset)
            .scrollPosition($scrollPosition)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { old, new in
                guard followsResize, abs(old - new) > 0.5 else { return }
                keepNewestInView(proxy)
            }
            // The accessory came or went (the list grows back when it goes).
            .onChange(of: followsResize) { _, _ in keepNewestInView(proxy) }
            .confirmingLinks()
            #if os(iOS)
            .modifier(PullToRefresh(action: onPullToRefresh))
            // Two fingers make the conversation's text bigger or smaller (kept across launches).
            .modifier(ChatTextPinch(atBottom: atBottom, scrollToBottom: {
                guard !messages.isEmpty else { return }
                followDown(); scrollPosition.scrollTo(edge: .bottom)
            }))
            #endif
            #if os(iOS)
            // The keyboard goes away the usual ways: drag the list down, or tap the list. The tap
            // is simultaneous, so links, pictures, reactions and the long press still get theirs.
            .scrollDismissesKeyboard(.interactively)
            .simultaneousGesture(TapGesture().onEnded {
                UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
            })
            #endif
            // Is the reader at the newest message? (Within a short distance of the end, with the
            // composer inset counted: the list ends where the composer starts.)
            // Build 51: only the reader leaves the bottom. Rows arriving, the window or the safe
            // area changing (back from the background) move the END, not the offset — the reader
            // is still "at the bottom" then, and the next arrival follows them down
            // (`ChatScrollRule.stillAtBottom`).
            .onScrollGeometryChange(for: ScrollEdge.self) { geo in
                ScrollEdge(offset: geo.contentOffset.y,
                           end: geo.contentSize.height + geo.contentInsets.bottom - geo.containerSize.height)
            } action: { old, new in
                // Our own scroll down to the newest row is under way: it ends at the bottom.
                if followingDown {
                    if new.offset >= new.end - 60 { followingDown = false }
                    atBottom = true
                    return
                }
                atBottom = ChatScrollRule.stillAtBottom(was: atBottom, offsetMoved: abs(new.offset - old.offset) > 1,
                                                        nowAtEnd: new.offset >= new.end - 60)
                noteReadIfAtBottom()
                reportVisible()
            }
            // While the bar is up, the list's content starts below it: the "NEW" divider (and
            // the first unread row) are never under the bar.
            .contentMargins(.top, (barState == nil ? 0 : 56) + stripReserved, for: .scrollContent)
            // The bar above the list ("N new messages since …") and the jump pill below it.
            .overlay(alignment: .top) {
                VStack(spacing: 6) {
                    if let bar = barState {
                        NewMessagesBar(text: bar, onJump: {
                            // Up to where the new messages began (the list opened at the newest).
                            if let id = unreadAtOpen?.firstId { withAnimation { proxy.scrollTo(id, anchor: UnitPoint(x: 0.5, y: 0.14)) } }
                            barDismissed = true
                        }, onMarkRead: markAllRead)
                        .transition(.move(edge: .top).combined(with: .opacity))
                    }
                    if syncStatus != .ok {
                        SyncStatusChip(status: syncStatus, onRetry: onRetrySync)
                            .transition(.opacity)
                    }
                }
                // Under the connection strip while it is up (build 52).
                .padding(.horizontal, 12).padding(.top, ConnectionStripLayout.barTop(reserved: stripReserved))
            }
            .overlay(alignment: .bottomTrailing) {
                if newBelow > 0 {
                    JumpToNewPill(count: newBelow) {
                        if !messages.isEmpty { followDown(); withAnimation { scrollPosition.scrollTo(edge: .bottom) } }
                    }
                    .padding(.trailing, 14).padding(.bottom, 10)
                    .transition(.scale.combined(with: .opacity))
                }
            }
            .animation(.snappy(duration: 0.2), value: barState)
            .animation(.snappy(duration: 0.2), value: syncStatus)
            .animation(.snappy(duration: 0.2), value: newBelow)
            // A conversation opens at its first unread message (or its newest) — once per
            // conversation, when its messages and its read marker are there (both arrive after the
            // surface appears).
            .task(id: conversationId) {
                await reads?.load(conversationId)
                positionIfNeeded(proxy)
            }
            .onChange(of: conversationId) { _, _ in
                positionedFor = nil; unreadAtOpen = nil; barDismissed = false; lastSeenId = nil
                positionIfNeeded(proxy)
            }
            .onChange(of: messages.isEmpty) { _, _ in positionIfNeeded(proxy) }
            // Follow the conversation when something NEW arrives at the bottom and the reader is
            // there (or sent it) — not when older pages are added at the top, and not while they
            // are reading further up (the pill says what came in below instead).
            .onChange(of: messages.last?.id) { _, _ in
                guard positionedFor == conversationId, let last = messages.last else { positionIfNeeded(proxy); return }
                refreshUnreadAtOpen()
                switch ChatScrollRule.onArrival(atBottom: atBottom, newestIsMine: last.mine, justSent: justSent,
                                                newFromOthers: UnreadRule.newBelow(unreadItems, lastSeenId: lastSeenId)) {
                case .follow:
                    justSent = false
                    followDown()
                    withAnimation { scrollPosition.scrollTo(edge: .bottom) }
                    lastSeenId = last.id
                    atBottom = true
                    noteReadIfAtBottom()
                case .pill, .nothing:
                    break   // reading history: the "↓ N new" pill says what came in
                }
                reportVisible()
            }
            .onChange(of: messages.count) { _, _ in refreshUnreadAtOpen(); reportVisible() }
            .onChange(of: scrollToBottomRequest) { _, _ in
                guard let last = messages.last else { return }
                followDown()
                withAnimation { scrollPosition.scrollTo(edge: .bottom) }
            }
            // Back in front of the reader (the drawer slid to the chat, the app came back): what is
            // on screen at the bottom counts as read now.
            // On iPhone the chat stays mounted behind the channel list: leaving it is leaving the
            // conversation (the next look opens it afresh, at what is unread by then).
            .onChange(of: onScreen) { _, now in
                if now { positionIfNeeded(proxy); noteReadIfAtBottom() }
                else { positionedFor = nil; unreadAtOpen = nil; barDismissed = false; markerAtOpen = nil }
            }
            .onChange(of: scenePhase) { _, _ in noteReadIfAtBottom() }
            #if os(iOS)
            // The keyboard came up (or went away) while the reader was at the newest message:
            // keep it in view, right above the composer.
            .onChange(of: KeyboardFrame.shared.frame) { _, _ in
                guard atBottom, let last = messages.last else { return }
                _ = last
                DispatchQueue.main.async { withAnimation(KeyboardFrame.shared.animation) { scrollPosition.scrollTo(edge: .bottom) } }
            }
            #endif
        }
    }

    private var unreadItems: [UnreadItem] { messages.map(\.unreadItem) }

    /// The list changed height under a reader at the newest message: keep it in view. By row:
    /// the scroll position may already read "bottom", and setting it to the same value moves
    /// nothing. Once now, and once the accessory's own animation has settled.
    private func keepNewestInView(_ proxy: ScrollViewProxy) {
        guard atBottom, let last = messages.last else { return }
        followDown()
        Task { @MainActor in
            for wait in [0.0, 0.35] {
                try? await Task.sleep(for: .seconds(wait))
                guard atBottom else { return }
                proxy.scrollTo(last.id, anchor: .bottom)
            }
        }
    }

    /// Put a newly opened conversation at its first unread message, or at its newest one (once its
    /// rows and its read marker are there). What was unread is frozen for the divider and the bar.
    private func positionIfNeeded(_ proxy: ScrollViewProxy) {
        guard positionedFor != conversationId, onScreen, let last = messages.last,
              reads?.isLoaded(conversationId) ?? true else { return }
        positionedFor = conversationId
        markerAtOpen = reads?.marker(conversationId)
        openedAt = Int64(Date().timeIntervalSince1970 * 1000)
        unreadAtOpen = nil
        refreshUnreadAtOpen()
        // Build 51: always at the newest message (`ChatScrollRule`); the bar jumps up to the
        // first unread, and the "New" divider marks it.
        // Arrivals after this moment are what the jump pill counts (the bar covers the rest).
        lastSeenId = last.id
        atBottom = true
        // After this layout pass: the lazy rows must exist before the list can scroll to one.
        DispatchQueue.main.async {
            // The END of the content, not a row: a lazy stack only estimates the heights of rows
            // it has not laid out, and scrolling to the last row's id could stop short of it.
            followDown()
            scrollPosition.scrollTo(edge: .bottom)
            atBottom = true
            noteReadIfAtBottom()
            reportVisible()
        }
    }

    /// What was unread at open, again: rows a catch-up brought in that were written before the
    /// conversation opened join the bar and the divider (it only grows; used or dismissed, it stays down).
    private func refreshUnreadAtOpen() {
        guard positionedFor == conversationId, !barDismissed else { return }
        let items = unreadItems
        guard let open = UnreadRule.atOpen(items, markerAtOpen: markerAtOpen, openedAt: openedAt),
              open.count > (unreadAtOpen?.count ?? 0) else { return }
        unreadAtOpen = UnreadAtOpen(firstId: items[open.first].id, count: open.count,
                                    since: Date(timeIntervalSince1970: Double(items[open.first].createdAt) / 1000))
    }

    /// At the newest message, in front of the reader, in an active app: read up to it.
    private func noteReadIfAtBottom() {
        guard atBottom, positionedFor == conversationId, let last = messages.last else { return }
        lastSeenId = last.id
        guard onScreen, scenePhase == .active else { return }
        reads?.markRead(conversationId, upTo: last.unreadItem)
    }

    private func markAllRead() {
        barDismissed = true
        if let last = messages.last { reads?.markRead(conversationId, upTo: last.unreadItem) }
    }

    /// The bar's text while what was unread at open is still worth jumping to (nil hides it).
    /// Opening at the newest message reads it all, so the bar stands on what was unread AT
    /// OPEN until it is used, dismissed, or the conversation is left.
    private var barState: String? {
        guard let open = unreadAtOpen, !barDismissed else { return nil }
        return UnreadRule.barText(count: open.count, since: open.since)
    }

    /// Our own animated scroll to the newest row: it counts as "at the bottom" while it runs
    /// (at most a second — never longer than the animation could take).
    private func followDown() {
        followingDown = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1))
            followingDown = false
        }
    }

    /// DEBUG: what this surface shows, for the end-to-end checks (`E2E.visibleChat`).
    private func reportVisible() {
        #if DEBUG
        guard onScreen else { return }
        E2E.visibleChat = ["conversation": conversationId, "count": messages.count,
                           "last": String((messages.last?.body ?? "").prefix(80)), "at_bottom": atBottom,
                           "bar": barState ?? "", "status": "\(syncStatus)", "at": Int(Date().timeIntervalSince1970)]
        #endif
    }

    /// New messages from others below the reader while they are scrolled up.
    private var newBelow: Int {
        guard !atBottom else { return 0 }
        return UnreadRule.newBelow(unreadItems, lastSeenId: lastSeenId)
    }

    /// The top of the list: a way to page further back, or a line saying this is the start.
    @ViewBuilder private func olderControl(_ load: @escaping () -> Void) -> some View {
        HStack {
            Spacer()
            if reachedStart {
                Text("This is the start of \(title)").font(.skCaption).foregroundStyle(.white.opacity(0.35))
            } else if loadingOlder {
                ProgressView().controlSize(.small)
            } else {
                Button(action: load) {
                    Label("Load older messages", systemImage: "arrow.up.circle")
                        .font(.skCaption.weight(.semibold)).foregroundStyle(.skAccent)
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.white.opacity(0.06), in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("chat.loadOlder")
            }
            Spacer()
        }
        .padding(.bottom, 8)
    }

    /// A follow-up from the same author within 5 minutes hides the avatar/name (message grouping).
    private func isGrouped(_ i: Int) -> Bool {
        guard i > 0 else { return false }
        let prev = messages[i - 1], cur = messages[i]
        return prev.system == nil && cur.system == nil && prev.author == cur.author && abs(cur.createdAt - prev.createdAt) < 5 * 60 * 1000
    }

    private var emptyState: some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: "lock.circle.fill").font(.system(size: 40)).foregroundStyle(.skAccent.opacity(0.6))
            Text("This is the beginning of \(title)").font(.skTitle3.weight(.bold)).foregroundStyle(.white)
            Text("Messages here are end-to-end encrypted — only members can read them.")
                .font(.skSubhead).foregroundStyle(.white.opacity(0.5))
        }
        .padding(.horizontal, 20).padding(.top, 24)
    }
}

/// A security or membership event inside a conversation: "Sam joined (approved by you)", "Sam
/// added a device", "the server lists someone nobody approved". Centred, quiet for routine events
/// and amber for ones that need a decision, with an optional action.
struct SystemRowView: View {
    let row: SystemRow
    let text: String
    let createdAt: Int64
    var onAction: (() -> Void)? = nil

    private var tint: Color { row.warning ? .orange : .white.opacity(0.55) }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: row.icon).font(.system(size: 11, weight: .semibold)).foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 4) {
                Text(text).font(.skFootnote).foregroundStyle(.white.opacity(row.warning ? 0.9 : 0.6))
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    if createdAt > 0 {
                        Text(Date(timeIntervalSince1970: Double(createdAt) / 1000).formatted(date: .abbreviated, time: .shortened))
                            .font(.system(size: 10)).foregroundStyle(.white.opacity(0.3))
                    }
                    if let label = row.actionLabel, let onAction {
                        Button(label, action: onAction)
                            .font(.system(size: 11, weight: .semibold)).buttonStyle(.plain)
                            .foregroundStyle(row.warning ? .orange : .skAccent)
                    }
                }
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background((row.warning ? Color.orange.opacity(0.10) : .white.opacity(0.04)),
                    in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
            .strokeBorder(row.warning ? .orange.opacity(0.35) : .white.opacity(0.07), lineWidth: 1))
        .frame(maxWidth: 520)
        .frame(maxWidth: .infinity, alignment: .center)
        .padding(.horizontal, 16).padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }
}

/// "See who reacted" was asked for, opening on `emoji`'s tab (nil: All).
private struct ReactorsRequest: Identifiable {
    let id = UUID()
    let emoji: String?
}

/// One message row. First-in-run shows avatar + name + timestamp; grouped follow-ups are tight and
/// show the time only on hover.
private struct MessageRow: View {
    let message: ChatMessage
    let grouped: Bool
    var onReact: ((ChatMessage, String) -> Void)? = nil
    var onReply: ((ChatMessage) -> Void)? = nil
    var onEdit: ((ChatMessage) -> Void)? = nil
    var onDelete: ((ChatMessage) -> Void)? = nil
    var onForward: ((ChatMessage) -> Void)? = nil
    @Environment(\.messageExtras) private var extras
    @Environment(\.chatTextScale) private var textScale
    /// The full text in a sheet where any part of it can be selected ("Select Text…").
    @State private var selecting = false
    /// A mention in this message was tapped: that person's card.
    @State private var profileFor: String?
    /// "See who reacted" is open, on the tab it was asked for.
    @State private var reactorsFor: ReactorsRequest?
    @Environment(\.openURL) private var confirmedOpenURL
    #if os(macOS)
    /// A long press on the Mac opens the same actions as a right-click.
    @State private var longPressMenu = false
    /// "Add Reaction…" from the right-click menu: the quick row / full picker in a popover.
    @State private var reactionPopover = false
    #else
    /// The long-press action sheet (iOS).
    @State private var actionSheet = false
    /// The emoji picker from the reaction row's "+" (iOS).
    @State private var reactionPicker = false
    /// A reaction pill was held (iOS): its release must not also toggle the reaction, and the
    /// row's own long press must not open the action sheet over the list.
    @State private var pillHeld = false
    /// The row is being held (iOS): a pressed highlight until the sheet opens or the finger lifts.
    @State private var pressed = false
    @State private var holding = false
    #endif

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.row)
        #endif
        // Hover lives in `HoverRow`, so moving the pointer over a row re-renders only its
        // highlight — not the row (markdown, images, the menu) as it used to on every hover.
        HoverRow(hoverTime: grouped ? shortTime : nil) { row }
            // A message that mentions me stands out.
            .background(mentionsMe ? Color.skAccent.opacity(0.10) : .clear)
            .overlay(alignment: .leading) {
                if mentionsMe { Rectangle().fill(Color.skAccent).frame(width: 2) }
            }
            .popover(isPresented: Binding(get: { profileFor != nil }, set: { if !$0 { profileFor = nil } })) {
                if let uid = profileFor {
                    MentionProfileCard(userId: uid, label: extras.mentionLabel?(uid) ?? "Unknown contact",
                                       badge: extras.mentionBadge?(uid).badge ?? .none)
                }
            }
            #if os(iOS)
            // iPhone / iPad: a long press opens the message's action sheet (reactions first, then
            // what can be done with it) — one thumb-sized place for everything.
            .background(pressed ? Color.white.opacity(0.07) : .clear)
            .onLongPressGesture(minimumDuration: 0.4, perform: {
                if !message.isDeleted && hasActions && !pillHeld { actionSheet = true }
            }, onPressingChanged: { down in
                // A finger resting on the row lights it (not a finger passing by in a scroll).
                holding = down
                guard down, !message.isDeleted, hasActions else { pressed = false; return }
                Task { try? await Task.sleep(for: .milliseconds(110)); if holding { pressed = true } }
            })
            .onChange(of: actionSheet) { _, open in if !open { pressed = false } }
            .onChange(of: reactorsFor == nil) { _, closed in if closed { pillHeld = false } }
            .sensoryFeedback(.impact(weight: .medium), trigger: actionSheet) { _, now in now }
            .emojiPickerSheet(isPresented: $reactionPicker) { e in onReact?(message, e) }
            .sheet(isPresented: $actionSheet) {
                MessageActionSheet(message: message, onReact: onReact, onReply: onReply, onEdit: onEdit,
                                   onDelete: onDelete, onForward: onForward,
                                   onReport: extras.onReport, onBlock: extras.onBlock,
                                   onSelectText: { selecting = true },
                                   onShowReactions: { showReactors(nil) })
            }
            #else
            .contextMenu { if !message.isDeleted { menuItems(react: true) } }
            #endif
            #if os(macOS)
            .onLongPressGesture(minimumDuration: 0.5) { if !message.isDeleted { longPressMenu = true } }
            .popover(isPresented: $longPressMenu, arrowEdge: .top) {
                // The reactions as a row on top (a menu would stack them in a column).
                MessageActionsPopover(mine: reactedWith, onReact: onReact == nil ? nil : { e in onReact?(message, e) }) {
                    menuItems(react: false)
                }
            }
            .popover(isPresented: $reactionPopover, arrowEdge: .top) {
                ReactionPickerPopover(mine: reactedWith) { onReact?(message, $0) }
            }
            #endif
            .sheet(isPresented: $selecting) {
                DismissableSheet { SelectableTextSheet(text: message.body) }
            }
            .sheet(item: $reactorsFor) { request in
                // Re-read from `message` on every redraw of this row: the list follows the pills.
                DismissableSheet {
                    ReactorsSheet(pills: message.reactionPills, me: extras.me, initial: request.emoji,
                                  name: reactorName, badge: { extras.mentionBadge?($0).badge ?? .none })
                }
                #if os(iOS)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
                #endif
            }
    }

    /// Open "who reacted", on `emoji`'s tab (nil: All).
    private func showReactors(_ emoji: String?) {
        reactorsFor = ReactorsRequest(emoji: emoji)
    }

    /// A reactor's name: the contact book's label, as a mention of them shows it.
    private func reactorName(_ userId: String) -> String {
        extras.mentionLabel?(userId) ?? "Unknown contact"
    }

    /// Who reacted with this pill's emoji, in a line (the Mac's tooltip).
    private func reactorSummary(_ pill: ReactionPill) -> String {
        let tabs = ReactorRules.tabs([pill], me: extras.me, blocked: BlockList.shared.ids, name: reactorName)
        guard let tab = tabs.first(where: { $0.emoji == pill.emoji }) else { return "" }
        return ReactorRules.summary(tab, name: reactorName)
    }

    private var row: some View {
        HStack(alignment: .top, spacing: 12) {
            if grouped {
                // Reserve the avatar gutter (the time shows there on hover: `HoverRow`).
                Color.clear.frame(width: 40, height: 1)
            } else {
                // A tap shows the picture large (as on Android).
                TappableAvatar(key: message.authorId.map(AvatarStore.userKey), name: message.author, size: 40)
            }

            VStack(alignment: .leading, spacing: 2) {
                if let preview = message.replyPreview {
                    // The quoted-reply line above the message.
                    HStack(spacing: 4) {
                        Image(systemName: "arrowshape.turn.up.left.fill").font(.system(size: 9)).foregroundStyle(.white.opacity(0.35))
                        Text(preview).font(.skFootnote).foregroundStyle(.white.opacity(0.45)).lineLimit(1)
                    }
                }
                if !grouped {
                    HStack(spacing: 8) {
                        Text(message.mine ? "You" : message.author)
                            .font(.skChatName(textScale)).foregroundStyle(.white)
                        // The plain name above; its trust as a small badge (build 49).
                        if !message.mine, let id = message.authorId, let badge = extras.authorBadge?(id), badge != .none {
                            TrustBadgeButton(userId: id, name: message.author, badge: badge)
                        }
                        Text(fullTime).font(.skCaption).foregroundStyle(.white.opacity(0.4))
                    }
                    // Build 55: this member's new key is on hold for me (channels and groups).
                    if !message.mine, let id = message.authorId, extras.keyHeld?(id) == true {
                        KeyHoldNote(name: message.author) { extras.onKeyNote?(id) }
                    }
                }
                messageBody
                if message.isEdited && !message.isDeleted {
                    Text("(edited)").font(.skMicro).foregroundStyle(.white.opacity(0.3))
                }
                if let state = message.sendState, !message.isDeleted {
                    SendStateLine(state: state, onRetry: extras.onRetry, onDiscard: extras.onDiscard)
                }
                if !message.reactionPills.isEmpty {
                    HStack(spacing: 5) {
                        ForEach(message.reactionPills) { r in
                            Button {
                                #if os(iOS)
                                if pillHeld { pillHeld = false; return }
                                #endif
                                onReact?(message, r.emoji)
                            } label: {
                                HStack(spacing: 3) {
                                    Text(r.emoji).font(.skCaption)
                                    if r.count > 1 { Text("\(r.count)").font(.skMicro).foregroundStyle(.white.opacity(0.7)) }
                                }
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background((r.mine ? Color.skAccent.opacity(0.28) : .white.opacity(0.08)), in: Capsule())
                                .overlay(Capsule().strokeBorder(r.mine ? .skAccent.opacity(0.6) : .white.opacity(0.12), lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            #if os(macOS)
                            // Hover: who reacted with it.
                            .help(r.reactors.isEmpty ? "" : reactorSummary(r))
                            #else
                            // Hold a pill: who reacted with it (before the row's own hold opens its menu).
                            .simultaneousGesture(LongPressGesture(minimumDuration: 0.3).onEnded { _ in
                                guard !r.reactors.isEmpty else { return }
                                pillHeld = true
                                showReactors(r.emoji)
                            })
                            #endif
                            .accessibilityAction(named: "See who reacted") { showReactors(r.emoji) }
                        }
                        #if os(iOS)
                        // Add another reaction: the full picker (iPhone/iPad).
                        if onReact != nil {
                            Button { reactionPicker = true } label: {
                                Image(systemName: "face.smiling").font(.skCaption)
                                    .padding(.horizontal, 8).padding(.vertical, 3)
                                    .background(.white.opacity(0.08), in: Capsule())
                                    .overlay(Capsule().strokeBorder(.white.opacity(0.12), lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Add a reaction")
                        }
                        #endif
                    }.padding(.top, 3)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.top, grouped ? 1 : 10)
        .padding(.bottom, 1)
    }

    /// Is there anything to do with this message (previews pass no actions)?
    private var hasActions: Bool {
        onReact != nil || onReply != nil || onForward != nil || !message.body.isEmpty
    }

    /// Did I react to this message with `emoji`?
    private func reactedWith(_ emoji: String) -> Bool {
        message.reactionPills.contains { $0.emoji == emoji && $0.mine }
    }

    /// Long-press / right-click actions. React first, then copy/reply/forward, then
    /// edit/delete for your own messages. `react`: include the reaction entry (the long-press
    /// popover shows the reactions as its own row instead).
    @ViewBuilder private func menuItems(react: Bool) -> some View {
        if react, onReact != nil {
            #if os(macOS)
            // A Mac menu lays a group of emoji out as a column: open them as a row instead.
            Button { reactionPopover = true } label: { Label("Add Reaction…", systemImage: "face.smiling") }
            #else
            ControlGroup {
                ForEach(quickReactions, id: \.self) { e in
                    Button(e) { onReact?(message, e) }
                }
            }
            #endif
        }
        if message.reactionPills.contains(where: { !$0.reactors.isEmpty }) {
            Button { showReactors(nil) } label: { Label("See Reactions", systemImage: "face.smiling") }
        }
        if !message.body.isEmpty {
            Button { Clipboard.copy(message.body) } label: { Label("Copy Text", systemImage: "doc.on.doc") }
            Button { selecting = true } label: { Label("Select Text…", systemImage: "selection.pin.in.out") }
        }
        if onReply != nil {
            Button { onReply?(message) } label: { Label("Reply", systemImage: "arrowshape.turn.up.left") }
        }
        if onForward != nil {
            Button { onForward?(message) } label: { Label("Forward", systemImage: "arrowshape.turn.up.right") }
        }
        if message.mine {
            if onEdit != nil, message.attachment == nil, message.music == nil {
                Button { onEdit?(message) } label: { Label("Edit", systemImage: "pencil") }
            }
            if onDelete != nil {
                Button(role: .destructive) { onDelete?(message) } label: { Label("Delete", systemImage: "trash") }
            }
        } else if message.authorId != nil {
            // Someone else's message: report it (optionally with what it says) or block them.
            if extras.onReport != nil || extras.onBlock != nil { Divider() }
            if let onReport = extras.onReport {
                Button(role: .destructive) { onReport(message) } label: { Label("Report…", systemImage: "exclamationmark.bubble") }
            }
            if let onBlock = extras.onBlock {
                Button(role: .destructive) { onBlock(message) } label: { Label("Block \(message.authorSpoken ?? message.author)…", systemImage: "hand.raised") }
            }
        }
    }

    /// Message content: attachments render as media bubbles (image/video/audio/file), shared songs
    /// as a playable MusicCard; short all-emoji messages render large; everything
    /// else renders with inline markdown (bold/italic/`code`/links), links tinted with the accent.
    @ViewBuilder private var messageBody: some View {
        if message.isDeleted {
            Text("message deleted").font(.skChatBody(textScale)).italic().foregroundStyle(.white.opacity(0.35))
        } else if let attachment = message.attachment {
            // Still uploading (the descriptor names a placeholder, not a blob): progress, not a
            // download button.
            if StreamedUpload.uploadId(forPlaceholder: attachment.blobId) != nil {
                UploadingAttachmentView(attachment: attachment).appTextLook()
            } else {
                AttachmentView(attachment: attachment).appTextLook()
            }
            if !message.body.isEmpty {
                Text(MessageText.attributed(message.body)).font(.skChatBody(textScale)).foregroundStyle(.white.opacity(0.92))
                    .tint(LinkSafety.linkColor)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else if let track = message.music {
            MusicCard(track: track).frame(maxWidth: 380).appTextLook()
        } else if isEmojiOnly(message.body) {
            Text(message.body).font(.system(size: 44))
                .fixedSize(horizontal: false, vertical: true)
        } else {
            // No per-row `.textSelection`: on the Mac every selectable row is a text view of its
            // own whose click-tracking hit-tests the whole text on the main thread (the build-44
            // hang: 1.4 s in NSTextSelectionNavigation), and on iOS it takes the long press the
            // message menu needs. "Copy Text" and "Select Text…" are in that menu instead.
            Text(renderedBody).font(.skChatBody(textScale)).foregroundStyle(.white.opacity(0.92))
                .tint(LinkSafety.linkColor)
                .fixedSize(horizontal: false, vertical: true)
                .environment(\.openURL, OpenURLAction { url in
                    if let uid = MentionRender.userId(from: url) { profileFor = uid; return .handled }
                    confirmedOpenURL(url)   // every other link still goes through its confirmation
                    return .handled
                })
            // Build 54: the sender's preview of a link in it (drawn from the message alone).
            if let p = message.linkPreview { LinkPreviewCard(preview: p).appTextLook().padding(.top, 4) }
        }
    }

    private var mentionsMe: Bool {
        !message.mine && MentionRule.mentionsMe(message.mentions, me: extras.me ?? "",
                                                senderMayMentionEveryone: extras.everyoneAllowed?(message.authorId) ?? false,
                                                replyToMine: false)
    }

    private var renderedBody: AttributedString {
        guard !message.mentions.isEmpty, let label = extras.mentionLabel else { return MessageText.attributed(message.body) }
        return MentionRender.apply(visible: message.body, payload: message.mentions, text: MessageText.attributed, label: label,
                                   everyoneAllowed: extras.everyoneAllowed?(message.authorId) ?? false,
                                   trust: { extras.mentionBadge?($0) })
    }

    /// True for a short message that is only emoji (+ whitespace) — rendered oversized.
    private func isEmojiOnly(_ s: String) -> Bool {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, t.count <= 8 else { return false }
        return t.unicodeScalars.allSatisfy {
            $0.properties.isEmojiPresentation || $0.properties.isEmojiModifier
                || $0.value == 0x200D || $0 == " "
        }
    }

    private var date: Date { Date(timeIntervalSince1970: Double(message.createdAt) / 1000) }
    private var shortTime: String { date.formatted(date: .omitted, time: .shortened) }
    private var fullTime: String {
        message.createdAt == 0 ? "now" : date.formatted(date: .omitted, time: .shortened)
    }
}

/// The channel/DM header bar: `# title` + subtitle, with trailing actions (and a back chevron on
/// iOS).
private struct ChatHeader<Actions: View>: View {
    let title: String
    let subtitle: String?
    /// "● N online" (see `ChatSurface.onlineCount`): read again on every live presence event.
    var onlineCount: (() -> Int?)? = nil
    var onBack: (() -> Void)? = nil
    @ViewBuilder let actions: () -> Actions
    /// Bumped on every live presence event while a count is shown (Realtime is nested state).
    @State private var presenceTick = 0

    var body: some View {
        let _ = presenceTick
        HStack(spacing: 8) {
            #if os(iOS)
            if let onBack {
                Button(action: onBack) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 17, weight: .semibold)).foregroundStyle(.white.opacity(0.85))
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            #endif
            // Channels render as a muted `#` glyph beside the bold name.
            if title.hasPrefix("#") {
                Image(systemName: "number")
                    .font(.system(size: 15, weight: .medium)).foregroundStyle(.white.opacity(0.45))
                Text(title.dropFirst()).font(.skHeadline).foregroundStyle(.white)
                    .lineLimit(1).layoutPriority(2)
            } else {
                Text(title).font(.skHeadline).foregroundStyle(.white)
                    .lineLimit(1).layoutPriority(2)
            }
            if let subtitle {
                Text("·").foregroundStyle(.white.opacity(0.3))
                Text(subtitle).font(.skFootnote).foregroundStyle(.white.opacity(0.45)).lineLimit(1)
            }
            if let onlineCount = onlineCount?() {
                // Kept whole: the server name truncates first.
                HStack(spacing: 4) {
                    Circle().fill(Color.green).frame(width: 7, height: 7)
                    Text("\(onlineCount) online").font(.skFootnote).foregroundStyle(.white.opacity(0.55))
                }
                .fixedSize()
                .layoutPriority(1)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("chat.online")
            }
            Spacer(minLength: 4)
            actions()
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(height: 48)
        .background(.ultraThinMaterial)
        .modifier(FollowsPresence(active: onlineCount != nil, tick: $presenceTick))
    }
}

/// Bumps `tick` on every live presence event — only where `active` (a header showing a count;
/// DMs and previews follow nothing). The publisher handed to `onReceive` must stay the same
/// one: a new one each redraw is subscribed again, and its first value redraws again.
private struct FollowsPresence: ViewModifier {
    let active: Bool
    @Binding var tick: Int
    @EnvironmentObject private var app: AppState

    func body(content: Content) -> some View {
        if active {
            content.onReceive(app.realtime.$presence) { _ in tick &+= 1 }
        } else {
            content
        }
    }
}

/// The message composer: a rounded glass field with attach (file/music) and send affordances.
struct ChatComposer: View {
    @Binding var draft: String
    let sending: Bool
    let sendError: String?
    let placeholder: String
    let onSend: () -> Void
    var canSend: () -> Bool = { true }
    var uploading: Bool = false
    var onSendFile: ((URL) -> Void)? = nil
    var onSendMusic: ((MusicTrack) -> Void)? = nil
    var onSendImage: ((Data) -> Void)? = nil
    @Binding var staged: [StagedAttachment]
    var mentionKey: (KeyEquivalent) -> Bool = { _ in false }
    var onIntake: ([Result<StagedAttachment, ComposerIntake.Problem>]) -> Void = { _ in }
    @State private var showEmoji = false
    @FocusState private var fieldFocused: Bool
    /// The account's text size on the Mac (`TextLook`; iPhone and iPad move Dynamic Type).
    @Environment(\.chatTextScale) private var textScale
    #if os(macOS)
    @State private var pasteMonitor = ComposerPasteMonitor()
    #endif
    @State private var showFilePicker = false
    @State private var showMusicPicker = false
    @State private var showCamera = false
    /// A photo from the camera or library, in the editor before it is sent (iOS).
    @State private var pendingPhoto: PendingPhoto?
    @State private var showLibrary = false
    /// What went wrong reading a picked photo or video (the send itself reports in `sendError`).
    @State private var pickError: String?
    @State private var preparingPick = false

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.composer)
        #endif
        VStack(spacing: 4) {
            if let sendError = sendError ?? pickError {
                Text(sendError)
                    .font(.skCaption).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 4)
                    .accessibilityIdentifier("chat.sendError")
            }
            if uploading || preparingPick {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text(preparingPick && !uploading ? "Preparing…" : "Encrypting and uploading…").font(.skCaption).foregroundStyle(.white.opacity(0.55))
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 4)
            }
            StagedAttachmentsTray(staged: $staged)
            #if os(iOS)
            // Mobile: the + sits OUTSIDE the field in its own circle; the field is a capsule.
            HStack(spacing: 10) {
                attachButton
                    .frame(width: 40, height: 40)
                    .background(.ultraThinMaterial, in: Circle())
                    .overlay(Circle().strokeBorder(.white.opacity(0.08), lineWidth: 1))
                HStack(spacing: 10) {
                    field
                    sendButton
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).strokeBorder(.white.opacity(0.08), lineWidth: 1))
            }
            #else
            // Desktop: the + lives inside the field, with the emoji affordance trailing.
            HStack(spacing: 10) {
                attachButton
                field
                // The picker is anchored to THIS button (the system character palette opened at
                // the text caret, i.e. the left of the bar).
                Button { showEmoji.toggle() } label: {
                    Image(systemName: "face.smiling")
                        .font(.system(size: 20)).foregroundStyle(.white.opacity(0.45))
                }
                .buttonStyle(.plain).help("Emoji")
                .accessibilityIdentifier("composer.emoji")
                .popover(isPresented: $showEmoji, arrowEdge: .top) {
                    EmojiPickerPopover { e in draft += e }
                }
                sendButton
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.white.opacity(0.08), lineWidth: 1))
            #endif
        }
        .padding(12)
        #if os(macOS)
        // ⌘V with files or an image on the clipboard attaches them (text pastes as always).
        .onAppear {
            pasteMonitor.start(isFocused: { fieldFocused && (onSendFile != nil || onSendImage != nil) },
                               deliver: { onIntake($0) })
        }
        .onDisappear { pasteMonitor.stop() }
        #endif
        .fileImporter(isPresented: $showFilePicker, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { onSendFile?(url) }
        }
        .sheet(isPresented: $showMusicPicker) {
            MusicSearchSheet { onSendMusic?($0) }
        }
        #if os(iOS)
        // A photo taken or picked opens in the editor first (filters, crop, rotate — build 55);
        // Send there sends it, through the same strip as before.
        .cameraCapture(isPresented: $showCamera) { data in pendingPhoto = PendingPhoto(data: data) }
        // The system picker itself, at once: photos, and videos wherever files can be sent.
        .libraryPicker(isPresented: $showLibrary, preparing: $preparingPick, onImage: { data in pickError = nil; pendingPhoto = PendingPhoto(data: data) },
                       onMovie: onSendFile.map { send in { url in pickError = nil; send(url) } },
                       onFailure: { pickError = $0 })
        .photoEditorCover(item: $pendingPhoto) { photo in
            PhotoEditorView(original: photo.data, doneTitle: "Send", onDone: { edited in
                pendingPhoto = nil
                onSendImage?(edited)
            }, onCancel: { pendingPhoto = nil })
        }
        #endif
    }

    @ViewBuilder private var attachButton: some View {
        if onSendFile != nil || onSendMusic != nil || onSendImage != nil {
            Menu {
                #if os(iOS)
                if onSendImage != nil {
                    if CameraAccess.available {
                        Button { showCamera = true } label: { Label("Take Photo", systemImage: "camera") }
                    }
                    Button { showLibrary = true } label: {
                        Label(onSendFile != nil ? "Photos & Videos" : "Photo Library", systemImage: "photo.on.rectangle")
                    }
                    // The text field ignores pasted images; this takes them. (Reading the
                    // clipboard asks the user's permission the first time.)
                    if UIPasteboard.general.hasImages {
                        Button { onIntake(ComposerIntake.fromPasteboard()) } label: { Label("Paste Image", systemImage: "doc.on.clipboard") }
                    }
                }
                #endif
                if onSendFile != nil {
                    Button { showFilePicker = true } label: { Label("Upload a file", systemImage: "doc.badge.arrow.up") }
                }
                if onSendMusic != nil {
                    Button { showMusicPicker = true } label: { Label("Share a song", systemImage: "music.note") }
                }
            } label: {
                Image(systemName: "plus").font(.system(size: 19, weight: .semibold)).foregroundStyle(.white.opacity(0.6))
                    .contentShape(Rectangle())
            }
            .menuStyle(.button).menuIndicator(.hidden).buttonStyle(.plain).fixedSize()
            .disabled(uploading)
            .help("Attach")
        } else {
            Image(systemName: "plus").font(.system(size: 19, weight: .semibold)).foregroundStyle(.white.opacity(0.35))
        }
    }

    @ViewBuilder private var field: some View {
        #if os(iOS)
        // A UITextView underneath, so the system Paste (edit menu, ⌘V) takes pictures and files.
        ComposerTextView(text: $draft, placeholder: placeholder,
                         onPasteItems: { providers in
                             _ = ComposerIntake.load(providers) { onIntake([$0]) }
                         })
            .overlay(alignment: .topLeading) {
                if draft.isEmpty {
                    Text(placeholder).foregroundStyle(.white.opacity(0.4)).allowsHitTesting(false)
                }
            }
        #else
        TextField(placeholder, text: $draft, axis: .vertical)
            .textFieldStyle(.plain).foregroundStyle(.white).lineLimit(1...6)
            // The app's own type unless the account chose another size.
            .transformEnvironment(\.font) { if textScale != 1 { $0 = .system(size: NSFont.systemFontSize * textScale) } }
            .focused($fieldFocused)
            .onKeyPress(keys: [.upArrow, .downArrow, .tab, .return]) { press in
                mentionKey(press.key) ? .handled : .ignored
            }
            .onSubmit(send)
        #endif
    }

    private var hasText: Bool { !draft.trimmingCharacters(in: .whitespaces).isEmpty }

    /// Text (if any) goes as before; each waiting attachment goes exactly as "Attach" sends it.
    private func send() {
        guard !sending, hasText || !staged.isEmpty, canSend() else { return }
        if hasText { onSend() }
        let items = staged
        staged = []
        for item in items {
            switch item.payload {
            case .image(let data):
                if let onSendImage { onSendImage(data) }
            case .file(let url):
                onSendFile?(url)
            }
        }
    }

    private var sendButton: some View {
        Button(action: send) {
            Image(systemName: sending ? "hourglass" : "arrow.up.circle.fill")
                .font(.system(size: 24))
                .foregroundStyle(!hasText && staged.isEmpty ? .white.opacity(0.25) : .skAccent)
        }
        .buttonStyle(.plain)
        .disabled(sending || (!hasText && staged.isEmpty))
        .accessibilityLabel("Send")
        .accessibilityIdentifier("composer.send")
    }
}

/// The banner above the composer while replying to or editing a message — shows the target and a
/// cancel (×) to back out.
struct ComposeBanner: View {
    let text: String
    let isEdit: Bool
    let onCancel: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: isEdit ? "pencil" : "arrowshape.turn.up.left.fill")
                .font(.system(size: 12)).foregroundStyle(.skAccent)
            Text(isEdit ? "Editing message" : text)
                .font(.skCaption).foregroundStyle(.white.opacity(0.7)).lineLimit(1)
            Spacer(minLength: 0)
            Button(action: onCancel) {
                Image(systemName: "xmark.circle.fill").font(.system(size: 15)).foregroundStyle(.white.opacity(0.5))
            }.buttonStyle(.plain)
        }
        .padding(.horizontal, 16).padding(.vertical, 8)
        .background(.ultraThinMaterial)
    }
}

/// Deep chat-pane background: the mesh glow under a faint frosted layer.
private struct ChatBackground: View {
    var body: some View {
        // The chat is the LIGHTEST step: two lifts above the chrome (sidebar is one). Still a
        // translucent wash — the backdrop's glow reads through it.
        Rectangle().fill(.white.opacity(0.085))
            .ignoresSafeArea()
    }
}

/// A standalone preview of the chat surface with mock messages, so the design can be reviewed
/// without a live server (SKWOD_SCREEN=chatpreview).
struct ChatSurfacePreview: View {
    @State private var draft = ""
    /// Messages that "arrive" while the preview is open (`SKWOD_PREVIEW_ARRIVE=<s>`).
    @State private var arrived: [ChatMessage] = []
    private let now = Int64(Date().timeIntervalSince1970 * 1000)
    var body: some View {
        ChatSurface(
            title: "#general",
            subtitle: "Weekend Crew",
            messages: sample + arrived,
            draft: $draft,
            sending: false,
            sendError: nil,
            placeholder: "Message #general",
            onSend: { _ in true },
            topAccessory: chessPreview,
            headerActions: { AnyView(Image(systemName: "person.badge.plus").foregroundStyle(.white.opacity(0.7))) }
        )
        #if os(macOS)
        .frame(minWidth: 700, minHeight: 600)
        #endif
        #if DEBUG
        .task {
            guard let delay = E2E.env("SKWOD_PREVIEW_ARRIVE").flatMap(Double.init) else { return }
            for i in 1...3 {
                try? await Task.sleep(for: .seconds(i == 1 ? delay : 1))
                arrived.append(.init(id: "a\(i)", author: "robin", body: "just arrived \(i)", mine: false,
                                     createdAt: Int64(Date().timeIntervalSince1970 * 1000)))
            }
        }
        #endif
    }
    /// The iPhone's board above the chat, on the local board (`SKWOD_PREVIEW_CHESS=1`).
    private var chessPreview: ((CGFloat) -> AnyView?)? {
        #if DEBUG
        guard E2E.env("SKWOD_PREVIEW_CHESS") == "1" else { return nil }
        let s = ChessHub.shared.local
        return { shared in AnyView(ChessSplitPanel(session: s, shared: shared) {}) }
        #else
        return nil
        #endif
    }
    private var sample: [ChatMessage] {
        filler + [
            .init(id: "1", author: "robin", body: "hey! just joined 🦑", mine: false, createdAt: now - 600_000),
            .init(id: "2", author: "robin", body: "this place is **end-to-end** encrypted right?", mine: false, createdAt: now - 590_000),
            .init(id: "3", author: "you", body: "yep — the server only ever sees `ciphertext`", mine: true, createdAt: now - 500_000),
            .init(id: "4", author: "you", body: "even *I* can't read your DMs from the host box", mine: true, createdAt: now - 495_000),
            .init(id: "5", author: "sam", body: "🎉", mine: false, createdAt: now - 200_000),
            .init(id: "6", author: "sam", body: "nice. what's the safety number thing?", mine: false, reactionPills: [ReactionPill(emoji: "🔒", count: 1, mine: false), ReactionPill(emoji: "👍", count: 2, mine: true)], createdAt: now - 190_000),
            .init(id: "7", author: "you", body: "tap the shield in a DM — compare the 60 digits with the person to be sure no one's in the middle", mine: true, createdAt: now - 60_000),
        ]
    }
    /// Earlier history for screenshots of a long conversation (`SKWOD_PREVIEW_MESSAGES=<n>`).
    private var filler: [ChatMessage] {
        #if DEBUG
        let n = Int(E2E.env("SKWOD_PREVIEW_MESSAGES") ?? "") ?? 0
        let names = ["robin", "sam", "you"]
        return (0..<n).map { i in
            let who = names[i % names.count]
            return .init(id: "f\(i)", author: who, body: "earlier message \(i + 1)", mine: who == "you",
                         createdAt: now - 3_600_000 + Int64(i) * 60_000)
        }
        #else
        return []
        #endif
    }
}

/// A row's hover highlight (and, for a grouped follow-up, its time in the avatar gutter), with
/// its own state: hovering re-renders this wrapper, not the row inside it.
private struct HoverRow<Content: View>: View {
    var hoverTime: String?
    @ViewBuilder let content: Content
    @State private var hovering = false

    var body: some View {
        content
            .overlay(alignment: .topLeading) {
                if hovering, let hoverTime {
                    Text(hoverTime)
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.white.opacity(0.35))
                        .frame(width: 40, alignment: .trailing)
                        .padding(.leading, 16).padding(.top, 3)
                        .allowsHitTesting(false)
                }
            }
            .background(hovering ? Color.white.opacity(0.04) : .clear)
            .onHover { hovering = $0 }
    }
}

/// Rendered message text, kept: parsing markdown and checking links is not free, and a list
/// re-renders rows often. Keyed by the body (bounded; evicted under memory pressure).
enum MessageText {
    private static let cache: NSCache<NSString, Box> = {
        let c = NSCache<NSString, Box>()
        c.countLimit = 2000
        return c
    }()
    private final class Box { let value: AttributedString; init(_ v: AttributedString) { value = v } }

    static func attributed(_ body: String) -> AttributedString {
        // Very long bodies are still rendered in full; only the cache key is the body itself.
        let key = body as NSString
        if let hit = cache.object(forKey: key) { return hit.value }
        let value = LinkSafety.attributed(body)
        cache.setObject(Box(value), forKey: key)
        return value
    }
}

/// The message actions as a small popover (a long press on the Mac; right-click shows the same
/// items as a context menu).
private struct MessageActionsPopover<Items: View>: View {
    /// The message's reactions, as a row above the items ("+" swaps in the full grid). nil: none.
    var mine: (String) -> Bool = { _ in false }
    var onReact: ((String) -> Void)? = nil
    @ViewBuilder let items: Items
    @Environment(\.dismiss) private var dismiss
    @State private var fullPicker = false
    var body: some View {
        if fullPicker, let onReact {
            EmojiPickerView(onPick: onReact).frame(width: 360, height: 380)
        } else {
            VStack(alignment: .leading, spacing: 0) {
                if let onReact {
                    QuickReactionRow(mine: mine, onPick: { onReact($0); dismiss() }, onMore: { fullPicker = true })
                        .padding(.horizontal, 6).padding(.top, 6)
                }
                actions
            }
        }
    }

    private var actions: some View {
        VStack(alignment: .leading, spacing: 1) { items }
            // Each item highlights under the pointer and while clicked (build 55).
            .buttonStyle(.skMenuItem)
            .labelStyle(.titleAndIcon)
            .font(.skBody)
            .padding(6)
            .frame(minWidth: 200, alignment: .leading)
            .simultaneousGesture(TapGesture().onEnded { dismiss() })
    }
}

/// The whole message, selectable, for copying any part of it.
private struct SelectableTextSheet: View {
    let text: String
    var body: some View {
        ScrollView {
            Text(text).font(.skBody).foregroundStyle(.white)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(20)
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 240)
        #endif
    }
}

/// What was unread when a conversation opened (frozen while it stays open).
struct UnreadAtOpen: Equatable {
    var firstId: String
    var count: Int
    var since: Date
}

/// The line above the first message that was new when the conversation opened.
/// Build 51: "Reconnecting…" while a failed catch-up is being retried, "Couldn't load new
/// messages · Retry" once the retries ran out. Small, above the list; never covers a message row
/// for long and never replaces the list.
/// Where the list is scrolled to, and where its end is (`onScrollGeometryChange`).
private struct ScrollEdge: Equatable {
    let offset: CGFloat
    let end: CGFloat
}

private struct SyncStatusChip: View {
    let status: FetchRetryRule.Status
    let onRetry: (() -> Void)?

    var body: some View {
        HStack(spacing: 8) {
            if status == .retrying {
                ProgressView().controlSize(.mini)
                Text("Reconnecting…")
            } else {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                Text("Couldn't load new messages")
                if let onRetry {
                    Button("Retry", action: onRetry).buttonStyle(.plain).foregroundStyle(Color.skAccent)
                        .fontWeight(.semibold).accessibilityIdentifier("chat.retry")
                }
            }
        }
        .font(.skCaption)
        .foregroundStyle(.white.opacity(0.85))
        .padding(.horizontal, 12).padding(.vertical, 6)
        .background(.ultraThinMaterial, in: Capsule())
        .accessibilityIdentifier("chat.syncStatus")
    }
}

#if os(iOS)
/// Pull-to-refresh, only where the screen gave an action.
private struct PullToRefresh: ViewModifier {
    let action: (() async -> Void)?
    func body(content: Content) -> some View {
        if let action { content.refreshable { await action() } } else { content }
    }
}
#endif

private struct NewMessagesDivider: View {
    var body: some View {
        HStack(spacing: 8) {
            Rectangle().fill(Color.red.opacity(0.75)).frame(height: 1)
            Text("NEW")
                .font(.system(size: 10, weight: .heavy)).foregroundStyle(.white)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(Color.red.opacity(0.85), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
        }
        .padding(.leading, 16).padding(.trailing, 12).padding(.vertical, 6)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("New messages")
        .accessibilityIdentifier("chat.newDivider")
    }
}

/// "3 new messages since 4:12 PM" across the top of the list: tap to jump to the first of them,
/// or mark them read.
private struct NewMessagesBar: View {
    let text: String
    let onJump: () -> Void
    let onMarkRead: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Button(action: onJump) {
                HStack(spacing: 6) {
                    Image(systemName: "arrow.up").font(.system(size: 11, weight: .bold))
                    Text(text).font(.skSubhead.weight(.semibold)).lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("chat.newBar")
            Button("Mark as read", action: onMarkRead)
                .font(.system(size: 13, weight: .bold))
                .buttonStyle(.plain)
                .accessibilityIdentifier("chat.markRead")
        }
        .foregroundStyle(.black)
        .padding(.horizontal, 14).padding(.vertical, 9)
        .background(Color.skAccent, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .shadow(color: .black.opacity(0.25), radius: 8, y: 3)
    }
}

/// "↓ 2 new" while the reader is scrolled up and messages arrive below.
private struct JumpToNewPill: View {
    let count: Int
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            HStack(spacing: 5) {
                Image(systemName: "arrow.down").font(.system(size: 12, weight: .bold))
                Text("\(count) new").font(.skSubhead.weight(.semibold))
            }
            .foregroundStyle(.black)
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(Color.skAccent, in: Capsule())
            .shadow(color: .black.opacity(0.3), radius: 6, y: 2)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(count) new \(count == 1 ? "message" : "messages") below")
        .accessibilityIdentifier("chat.jumpNew")
    }
}

#if os(iOS)
/// The long-press sheet for one message (iOS): the message itself, a row of quick reactions, then
/// its actions — the same ones the Mac's right-click menu lists, and only the ones that apply.
/// Delete asks first.
private struct MessageActionSheet: View {
    let message: ChatMessage
    var onReact: ((ChatMessage, String) -> Void)?
    var onReply: ((ChatMessage) -> Void)?
    var onEdit: ((ChatMessage) -> Void)?
    var onDelete: ((ChatMessage) -> Void)?
    var onForward: ((ChatMessage) -> Void)?
    var onReport: ((ChatMessage) -> Void)?
    var onBlock: ((ChatMessage) -> Void)?
    var onSelectText: () -> Void
    /// "See who reacted" (shown only when the message has reactions).
    var onShowReactions: () -> Void = {}
    @Environment(\.dismiss) private var dismiss
    @State private var confirmDelete = false
    @State private var showPicker = false

    var body: some View {
        VStack(spacing: 16) {
            // Which message this is about.
            VStack(alignment: .leading, spacing: 4) {
                Text(message.mine ? "You" : (message.authorSpoken ?? message.author))
                    .font(.system(size: 13, weight: .semibold)).foregroundStyle(.white.opacity(0.6))
                Text(previewText)
                    .font(.system(size: 15)).foregroundStyle(.white.opacity(0.9))
                    .lineLimit(3)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

            if onReact != nil {
                HStack(spacing: 0) {
                    ForEach(quickReactions.prefix(6), id: \.self) { e in
                        Button { run { onReact?(message, e) } } label: {
                            Text(e).font(.system(size: 28))
                                .frame(maxWidth: .infinity, minHeight: 48)
                                .background(isMine(e) ? Color.skAccent.opacity(0.28) : .white.opacity(0.07), in: Circle())
                        }
                        .buttonStyle(SkRowButtonStyle(cornerRadius: 24))
                        .accessibilityLabel("React \(e)")
                        .padding(.horizontal, 3)
                    }
                    // Any other emoji: the full picker.
                    Button { showPicker = true } label: {
                        Image(systemName: "plus").font(.system(size: 18, weight: .semibold)).foregroundStyle(.white.opacity(0.8))
                            .frame(maxWidth: .infinity, minHeight: 48)
                            .background(.white.opacity(0.07), in: Circle())
                    }
                    .buttonStyle(SkRowButtonStyle(cornerRadius: 24))
                    .accessibilityLabel("More reactions")
                    .accessibilityIdentifier("messageActions.moreReactions")
                    .padding(.horizontal, 3)
                }
                .accessibilityIdentifier("messageActions.reactions")
            }

            VStack(spacing: 0) {
                if message.reactionPills.contains(where: { !$0.reactors.isEmpty }) {
                    row("See Reactions", "face.smiling") { onShowReactions() }
                }
                if let onReply { row("Reply", "arrowshape.turn.up.left") { onReply(message) } }
                if let onForward { row("Forward", "arrowshape.turn.up.right") { onForward(message) } }
                if !message.body.isEmpty {
                    row("Copy Text", "doc.on.doc") { Clipboard.copy(message.body) }
                    row("Select Text…", "selection.pin.in.out") { onSelectText() }
                }
                if message.mine {
                    if let onEdit, message.attachment == nil, message.music == nil {
                        row("Edit", "pencil") { onEdit(message) }
                    }
                    if onDelete != nil {
                        row("Delete", "trash", destructive: true, closes: false) { confirmDelete = true }
                    }
                } else if message.authorId != nil {
                    if let onReport { row("Report…", "exclamationmark.bubble", destructive: true) { onReport(message) } }
                    if let onBlock { row("Block \(message.authorSpoken ?? message.author)…", "hand.raised", destructive: true) { onBlock(message) } }
                }
            }
            .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16).padding(.top, 22)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .emojiPickerSheet(isPresented: $showPicker) { e in run { onReact?(message, e) } }
        .confirmationDialog("Delete this message?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete for everyone", role: .destructive) { run { onDelete?(message) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("It's removed from the conversation for everyone in it.")
        }
    }

    private var previewText: String {
        if !message.body.isEmpty { return message.body }
        if message.attachment != nil { return "Attachment" }
        if message.music != nil { return "Song" }
        return ""
    }

    private func isMine(_ emoji: String) -> Bool {
        message.reactionPills.contains { $0.emoji == emoji && $0.mine }
    }

    /// Close the sheet, then act once it is gone (a reply or edit lands in the composer behind
    /// it; another sheet — Select Text, Forward, Report — can only open after this one closed).
    private func run(_ action: @escaping () -> Void) {
        dismiss()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: action)
    }

    private func row(_ title: String, _ icon: String, destructive: Bool = false, closes: Bool = true,
                     _ action: @escaping () -> Void) -> some View {
        Button { closes ? run(action) : action() } label: {
            HStack(spacing: 12) {
                Image(systemName: icon).frame(width: 22)
                Text(title)
                Spacer()
            }
            .font(.skBody)
            .foregroundStyle(destructive ? Color.red : .white)
            .padding(.horizontal, 14).frame(minHeight: 48)
            .contentShape(Rectangle())
        }
        // A clear pressed state on every row (build 55).
        .buttonStyle(SkRowButtonStyle(cornerRadius: 12, destructive: destructive))
        .accessibilityIdentifier("messageActions.\(title)")
    }
}
#endif
