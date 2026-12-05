import SwiftUI

struct NewDMSheet: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @Environment(\.dismiss) private var dismiss
    @State private var username = ""
    @State private var busy = false
    @State private var error = ""

    var body: some View {
        ZStack {
            SkwodBackground()
            VStack(spacing: 18) {
                Text("New chat").font(.skTitle.bold()).foregroundStyle(.white)
                HStack {
                    Image(systemName: "at").foregroundStyle(.skAccent)
                    TextField("username", text: $username).textFieldStyle(.plain).foregroundStyle(.white)
                        #if os(iOS)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        #endif
                }
                .padding(14).glassEffect(.regular.interactive(), in: .capsule)
                if !error.isEmpty {
                    Text(error).font(.skCaption).foregroundStyle(.red).multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button { Task { await start() } } label: {
                    HStack { if busy { ProgressView().controlSize(.small) }; Text("Start encrypted chat") }
                        .frame(maxWidth: .infinity).padding(.vertical, 4)
                }
                .controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                .disabled(busy || username.isEmpty)
                Button("Cancel") { dismiss() }.buttonStyle(.glass)
            }
            .padding(28).frame(maxWidth: 380)
        }
        .presentationDetents([.medium])
    }

    private func start() async {
        busy = true; error = ""
        // Asked, and stored, in the workspace that is current NOW (`ChatModel.openDM`). A
        // refusal is said here — the sheet stays up — instead of closing as if it had worked.
        let outcome = await chat.openDM(username: username.lowercased())
        busy = false
        if let problem = outcome.problem { error = problem } else { dismiss() }
    }
}

/// A real end-to-end encrypted 1:1 chat, backed by the Rust core + server.
struct DMChatView: View {
    let convo: DMConversation
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @Environment(\.dismiss) private var dismiss
    @State private var messages: [ChatMessage] = []
    @State private var draft = ""
    @State private var sending = false
    /// The skwod this conversation belongs to: what is sent here goes through its cache, or nowhere.
    @State private var home: String?
    @State private var sendError: String?
    @State private var uploading = false
    @State private var olderRows: [Message] = []
    @State private var latestRows: [Message] = []
    @State private var loadingOlder = false
    @State private var reachedStart = false
    @State private var showVerify = false
    /// Build 51: what `messages` were loaded for; failed catch-ups in a row and the pending retry.
    @State private var loadedConversation: String?
    @State private var fetchFailures = 0
    @State private var retryTask: Task<Void, Never>?
    @ObservedObject private var blocks = BlockList.shared
    @State private var blocking: ReportTarget?
    @State private var reporting: ReportTarget?
    /// Queued sends of this conversation, by message id (`Outbox`).
    @State private var sendStates: [String: SendState] = [:]
    @State private var reactionsByMessage: [String: [ReactionPill]] = [:]
    @State private var replyingTo: ChatMessage?
    @State private var editing: ChatMessage?
    private var isBlocked: Bool { blocks.ids.contains(convo.peerUserId) }
    /// Where this contact's keys stand (`IdentityHold`, build 55): messages with them on hold
    /// until the user accepts or verifies their new key, or the new key blocked.
    @State private var hold: IdentityHold = .none
    private var sendsHeld: Bool { hold == .onHold }
    /// Messages from their new key held until the user accepts (`ContactStatus.heldIncoming`).
    @State private var heldIncoming: UInt32 = 0
    /// "Accept new key" asks once.
    @State private var confirmAccept = false
    /// Whether I have verified this contact's account (shield in the header).
    @State private var verified = false
    @State private var accepting = false
    /// The device set the hold banner was drawn for (`ContactStatus.acceptFingerprint`): what
    /// "Continue" accepts, and nothing listed after it (audit L2).
    @State private var acceptShown = ""

    var body: some View {
        ChatSurface(
            title: shown.text,
            subtitle: shown.badge == .verified ? "verified · end-to-end encrypted"
                : (shown.badge == .none ? "end-to-end encrypted" : "name not verified · end-to-end encrypted"),
            messages: messages,
            draft: $draft,
            sending: sending,
            sendError: sendError,
            placeholder: "Message \(shown.text)",
            onSend: { send($0) },
            canSend: ready,
            onLoadOlder: latestRows.count >= 200 || !olderRows.isEmpty ? { Task { await loadOlder() } } : nil,
            loadingOlder: loadingOlder,
            reachedStart: reachedStart,
            uploading: uploading,
            // A DM attachment carries its own download token: a sealed DM leaves no row on the
            // server that access to the file could hang on.
            onSendFile: { url in sendAttachment(.file(url)) },
            onSendMusic: { track in sendMusic(track) },
            onSendImage: { data in sendAttachment(.image(data)) },
            // Back works from both contexts: clears the drawer selection (no-op when pushed) and
            // pops the navigation stack (no-op in the drawer).
            onBack: { chat.reveal.send(false); dismiss() },
            // The same menu a channel message has: react, reply, edit and delete (for
            // everyone) — sealed to every device of both people, like the message itself.
            onReact: { msg, emoji in toggleReaction(msg, emoji) },
            onReply: { msg in editing = nil; replyingTo = msg },
            onEdit: { msg in replyingTo = nil; editing = msg; draft = msg.body },
            onDelete: { msg in deleteMessage(msg) },
            // "View safety number" on a system row about this contact's devices.
            onSystemAction: { _ in showVerify = true },
            notice: hold == .onHold ? AnyView(heldBanner) : hold == .keyBlocked ? AnyView(blockedNote) : (shown.badge == .none || shown.badge == .verified ? nil : AnyView(unverifiedBanner)),
            composingBanner: composingBanner,
            onCancelCompose: { if editing != nil { draft = "" }; replyingTo = nil; editing = nil },
            conversationId: convo.conversationId,
            syncStatus: FetchRetryRule.status(failures: fetchFailures, stripShowing: ConnectionBanner.shows(app)),
            stripReserved: ConnectionBanner.reserved(app),
            onRetrySync: { fetchFailures = 0; Task { await refresh() } },
            onPullToRefresh: { await refresh() },
            headerActions: {
                AnyView(
                    HStack(spacing: 10) {
                        Button { showVerify = true } label: {
                            // Verified: the quiet outlined shield (never green — green is "online").
                            Image(systemName: sendsHeld ? "exclamationmark.shield.fill" : (verified ? "checkmark.shield" : "shield.lefthalf.filled"))
                                .foregroundStyle(sendsHeld ? Color.orange : .white.opacity(0.7))
                        }.buttonStyle(.plain)
                            .help(sendsHeld ? "Safety number changed" : (verified ? "Verified — view safety number" : "View safety number"))
                            .accessibilityLabel(verified ? "Safety number, verified" : "Safety number")
                        // User-safety actions for this peer: block (server-enforced, symmetric)
                        // and report to the instance operator (E2EE-preserving, see safety.rs).
                        Menu {
                            SafetyMenuItems(userId: convo.peerUserId, name: convo.name, serverId: nil, blocking: $blocking, reporting: $reporting)
                        } label: {
                            Image(systemName: "ellipsis.circle").foregroundStyle(.white.opacity(0.7))
                        }
                        .menuStyle(.button).buttonStyle(.plain).fixedSize()
                    }
                )
            }
        )
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .navigationTitle(shown.text)
        #endif
        .sheet(isPresented: $showVerify) {
            SafetyNumberView(peerName: shown.text, peerUserId: convo.peerUserId,
                             onAccepted: { Task { if let c = app.client { await retryHeldSends(c) }; await refreshStatus() } })
        }
        // Verified (or accepted) on the safety-number screen: what was held goes out now.
        .onChange(of: showVerify) { _, open in if !open { Task { if let c = app.client { await retryHeldSends(c) }; await refreshStatus() } } }
        .safetyActions(blocking: $blocking, reporting: $reporting)
        .confirmationDialog(IdentityHold.acceptConfirmTitle(name: shown.text), isPresented: $confirmAccept, titleVisibility: .visible) {
            Button(IdentityHold.acceptLabel) { Task { await acceptAndSend() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(IdentityHold.acceptConfirmMessage(name: shown.text))
        }
        .environment(\.messageExtras, MessageExtras(
            onReport: { msg in reporting = ReportTarget(userId: convo.peerUserId, name: convo.name, messageText: msg.body.isEmpty ? nil : msg.body, serverId: nil) },
            onBlock: { _ in blocking = ReportTarget(userId: convo.peerUserId, name: convo.name) },
            onRetry: { Outbox.retry(app, localId: $0) },
            onDiscard: { Outbox.discard(app, localId: $0) },
            // Build 46: "@" suggests the peer here too (no @everyone in a direct conversation);
            // mentions render with the contact book's label and open the person's card.
            me: app.session?.userId,
            mentionLabel: { uid in uid == convo.peerUserId ? shown.text
                : ContactTrust.mentionDisplay(userId: uid, me: app.session?.userId, myName: nil) { app.contacts.display($0, claimedName: nil) }.label(for: .mentionChip) },
            mentionBadge: { uid in ContactTrust.mentionDisplay(userId: uid, me: app.session?.userId, myName: nil) {
                app.contacts.display($0, claimedName: $0 == convo.peerUserId ? convo.name : nil) } },
            everyoneAllowed: { _ in false },
            mentionable: BlockList.shared.contains(convo.peerUserId) || convo.peerUserId.isEmpty
                ? [] : [(userId: convo.peerUserId, name: shown.text, username: convo.name)],
            typingFrom: convo.peerUserId.isEmpty ? [:] : [convo.peerUserId: convo.name]))
        // Build 51: keyed on the client too (`ConversationLoadKey`): a view opened before the
        // client was up, or kept across a re-bind, reloads from the client that is up now.
        .task(id: ConversationLoadKey(id: convo.conversationId, clientTurn: app.clientTurn)) { await load() }
        .onAppear {
            guard home == nil else { return }
            home = chat.spacesWorkspaceId
            if let draftKey { draft = chat.draft(for: draftKey) }
        }
        // Observed in a child: this body never reads the draft (`onDraftChange`).
        .onDraftChange($draft) { now in if editing == nil, let draftKey { chat.keepDraft(now, for: draftKey) } }
        .onChange(of: app.clientTurn) { _, _ in if sendError == Compose.opening { sendError = nil } }
        .onReceive(NotificationCenter.default.publisher(for: .skwodCatchUp)) { _ in Task { await refresh() } }
        // Queued / delivered / failed, or a block: redraw from the cache.
        .onReceive(NotificationCenter.default.publisher(for: .skwodOutboxChanged)) { _ in Task { await reloadFromCache() } }
        // Live: a DM for this conversation was just filed into the cache (`AppState.syncMailbox`
        // runs when the relay says the mailbox has something) → show it. No polling.
        .onReceive(NotificationCenter.default.publisher(for: .skwodDMChanged)) { note in
            if note.object as? String == convo.conversationId { Task { await reloadFromCache() } }
        }
        .onReceive(NotificationCenter.default.publisher(for: .skwodLiveConnected)) { _ in Task { await refresh() } }
        // Their held keys changed while the banner was up: draw it again for what is held now
        // (the fingerprint it was drawn for would be refused anyway).
        .onReceive(NotificationCenter.default.publisher(for: .skwodIdentityChanged)) { note in
            guard note.object as? String == convo.peerUserId else { return }
            acceptShown = ""
            Task { await refreshStatus() }
        }
        #if DEBUG
        .onReceive(NotificationCenter.default.publisher(for: .skwodE2EShowSafety)) { _ in showVerify = true }
        #endif
    }

    /// The peer's name as this device may show it (`ContactTrust`).
    private var shown: ContactTrust.Display { app.contacts.display(convo.peerUserId, claimedName: convo.name) }

    /// Shown above the composer while the peer's name is only the server's claim — or looks
    /// like someone the user knows but is a different account. "Accept" is the explicit action
    /// that makes them a known contact under that name; verifying the safety number does more.
    private var unverifiedBanner: some View {
        let strong = shown.badge == .impersonation
        return VStack(alignment: .leading, spacing: 8) {
            Label(strong ? "Possible impersonation" : "Skwod can't confirm who this is",
                  systemImage: strong ? "exclamationmark.octagon.fill" : "person.crop.circle.badge.questionmark")
                .font(.skSubhead.weight(.semibold)).foregroundStyle(strong ? .red : .orange)
            Text(strong
                 ? "The server gives this account a name that looks like someone you know — or one with characters no Skwod name has — and it is a DIFFERENT account. Don't trust it because of the name."
                 : "This conversation's name comes from the server, not from the person. Check with them another way — or compare safety numbers — before trusting it.")
                .font(.skCaption).foregroundStyle(.white.opacity(0.75)).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button { showVerify = true } label: { Label("View safety number", systemImage: "shield.lefthalf.filled") }
                    .buttonStyle(DecisionButtonStyle(primary: true))
                // Offered for a name that is merely unverified/unconfirmed; never while the
                // strong warning stands (`ContactBook.accept` refuses that too).
                if ContactTrust.mayAccept(shown: shown, name: convo.name) {
                    Button("I know them — accept") { app.contacts.accept(convo.peerUserId, name: convo.name) }
                        .buttonStyle(DecisionButtonStyle())
                }
            }
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background((strong ? Color.red : .orange).opacity(0.10))
        .accessibilityIdentifier("dm.unverified")
    }

    /// Build 55: shown above the composer while messages with this contact are on hold (their
    /// security key changed and this user has not accepted it). What happened, what it means,
    /// and the ways forward: Verify (the safety number), Accept new key (asks once), or — quieter
    /// — Block this key. Everything their new key sent is ONE row here, never its content.
    private var heldBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(IdentityHold.title(name: shown.text), systemImage: "exclamationmark.shield.fill")
                .font(.skSubhead.weight(.semibold)).foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("dm.keyChanged")
            Text(IdentityHold.body(name: shown.text))
                .font(.skCaption).foregroundStyle(.white.opacity(0.75)).fixedSize(horizontal: false, vertical: true)
            if let line = IdentityHold.heldIncoming(count: heldIncoming, name: shown.text) {
                Label(line, systemImage: "tray.and.arrow.down")
                    .font(.skCaption).foregroundStyle(.white.opacity(0.6))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("dm.heldIncoming")
            }
            HStack(spacing: 10) {
                Button { showVerify = true } label: { Label(IdentityHold.verifyLabel, systemImage: "shield.lefthalf.filled") }
                    .buttonStyle(DecisionButtonStyle(primary: true))
                Button(IdentityHold.acceptLabel) { confirmAccept = true }
                    .buttonStyle(DecisionButtonStyle()).disabled(accepting)
                    .accessibilityIdentifier("dm.acceptKey")
                if accepting { ProgressView().controlSize(.small) }
            }
            Button(IdentityHold.blockLabel) { Task { await blockKey() } }
                .buttonStyle(.plain).font(.skCaption.weight(.semibold)).foregroundStyle(.white.opacity(0.55))
                .disabled(accepting)
                .accessibilityIdentifier("dm.blockKey")
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.10))
        .overlay(Rectangle().fill(.orange.opacity(0.35)).frame(height: 1), alignment: .top)
    }

    /// The new key was blocked here: one quiet line, with Undo.
    private var blockedNote: some View {
        HStack(spacing: 10) {
            Image(systemName: "hand.raised").foregroundStyle(.white.opacity(0.6))
            Text(IdentityHold.blockedNote(name: shown.text))
                .font(.skCaption).foregroundStyle(.white.opacity(0.7)).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button(IdentityHold.unblockLabel) {
                Task {
                    await app.client?.unblockIdentityChange(userId: convo.peerUserId)
                    await refreshStatus()
                }
            }
            .buttonStyle(.plain).font(.skCaption.weight(.semibold)).foregroundStyle(Color.skAccent)
        }
        .padding(.horizontal, 12).padding(.vertical, 8).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.white.opacity(0.04))
    }

    /// "Block this key": what their new key sent is discarded and later messages from it are
    /// dropped; the core is told exactly the set the banner showed.
    private func blockKey() async {
        guard let client = Outbox.client(of: home, app) else { sendError = Compose.opening; return }
        accepting = true
        defer { accepting = false }
        do {
            try await client.rejectIdentityChange(userId: convo.peerUserId, shown: acceptShown)
        } catch CoreError.IdentityChanged {
            acceptShown = ""
            await refreshStatus()
            sendError = "Their devices changed again while you were deciding. Check the banner and decide again."
            return
        } catch {
            sendError = "Couldn't block the new key — check your connection."
            return
        }
        await reloadFromCache()
        await refreshStatus()
    }

    /// Continue without verifying: accept the devices listed now (the contact becomes
    /// unverified), deliver the messages that were held, then send whatever was waiting in the
    /// composer.
    private func acceptAndSend() async {
        guard let client = Outbox.client(of: home, app) else { sendError = Compose.opening; return }
        accepting = true
        defer { accepting = false }
        do {
            try await client.acceptIdentityChange(userId: convo.peerUserId, deviceId: "", shown: acceptShown)
        } catch CoreError.IdentityChanged {
            // The server listed something else since the banner was drawn: nothing was
            // accepted. Show the banner for what is listed now; the user decides again.
            acceptShown = ""
            await refreshStatus()
            sendError = "Their devices changed again while you were deciding. Check the banner and decide again."
            return
        } catch {
            sendError = "Couldn't accept the new key — check your connection."
            return
        }
        // (The core already sent what was on hold; this picks up sends a build ≤ 54 failed.)
        await retryHeldSends(client)
        await reloadFromCache()
        await refreshStatus()
    }

    /// The contact's keys were accepted (here or on the safety-number screen): what failed
    /// because of them is queued again and delivered now — marked "Sending…" until it is.
    private func retryHeldSends(_ client: SkwodClient) async {
        // Only once the core sends to them again — a retry while still held fails the same way.
        let status = await client.contactStatus(userId: convo.peerUserId)
        guard !status.sendsHeld else { return }
        let queued = await Outbox.states(client, scope: scope)
        var retried = false
        for case .failed(let localId, let reason) in queued.byMessage.values where IdentityHold.isIdentityFailure(reason) {
            await client.retrySend(localId: localId)
            retried = true
        }
        // Held sends go out by themselves on the next flush; failed ones were just queued again.
        _ = retried
        await Outbox.flush(app)
        await loadOverlays(client)
        messages = map(allRows)
    }

    private func refreshStatus() async {
        guard let client = app.client else { return }
        let status = await client.contactStatus(userId: convo.peerUserId)
        // This workspace's answer is only for this workspace's contact book.
        guard app.client === client else { return }
        hold = IdentityHold.decide(sendsHeld: status.sendsHeld, keyBlocked: status.keyBlocked, heldSends: heldSends)
        heldIncoming = status.heldIncoming
        // The key set the banner is drawn for is captured ONCE, when the hold is first shown, and
        // kept while it stays up: a background refresh never swaps what Accept / Block decide
        // for. Only the core's "it changed" (IdentityChanged) — with a visible message — or the
        // hold ending lets it be read again (`IdentityHold.frozenShown`).
        acceptShown = IdentityHold.frozenShown(current: acceptShown, read: status.acceptFingerprint, held: status.sendsHeld)
        verified = status.verified
        // Verifying the safety number is what makes a contact VERIFIED (and losing it, not).
        // A read of the core's state: it may only demote (raising is the safety-number screen's).
        app.contacts.noteStatusRead(convo.peerUserId, verified: status.verified)
    }

    private var scope: String { "dm:\(convo.conversationId)" }
    private var draftKey: String? { home.map { Compose.directKey(workspaceId: $0, conversationId: convo.conversationId) } }

    /// A queued send of this conversation waits for the user's decision on the contact's key.
    private var heldSends: Bool {
        sendStates.values.contains { if case .held = $0 { return true } else { return false } }
    }

    /// Seed instantly from the local encrypted cache (works offline), then sync once. After
    /// that the view follows live events; the loop is only the slow safety net behind them.
    private func load() async {
        // No client yet: this runs again when one is up (keyed on `clientTurn`).
        guard app.client != nil else { return }
        if loadedConversation != convo.conversationId { olderRows = []; reachedStart = false; loadedConversation = convo.conversationId }
        fetchFailures = 0
        await reloadFromCache()
        while !Task.isCancelled {
            await Outbox.flush(app)
            await refresh()
            try? await Task.sleep(for: LiveSync.safetyInterval)
        }
    }

    private func reloadFromCache() async {
        guard let client = app.client else { return }
        latestRows = await client.history(scope: scope)
        await loadOverlays(client)
        messages = map(allRows)
    }

    /// Reactions and queued-send states of this conversation (both local).
    private func loadOverlays(_ client: SkwodClient) async {
        let me = app.session?.userId ?? ""
        // Only this account's and the bound peer's: a third account's sealed reaction to a
        // message here is not shown as if the peer had reacted.
        let reactions = await client.dmReactions(conversationId: convo.conversationId)
            .filter { ContactTrust.reactionCounts(from: $0.userId, me: me, participants: [convo.peerUserId]) }
        reactionsByMessage = SpaceChannelView.pills(reactions, me: me)
        let queued = await Outbox.states(client, scope: scope, nameOf: { _ in shown.text })
        sendStates = queued.byMessage
        if let problem = queued.problem { sendError = problem }
    }

    private var allRows: [Message] {
        let recent = Set(latestRows.map(\.messageId))
        return olderRows.filter { !recent.contains($0.messageId) } + latestRows
    }

    /// "Load older": the previous page of this conversation from the local cache. (A DM is
    /// delivered once, to this device's mailbox; there is no server copy to page through.)
    private func loadOlder() async {
        guard let client = app.client, !loadingOlder, !reachedStart, let oldest = allRows.first?.createdAt else { return }
        loadingOlder = true
        defer { loadingOlder = false }
        let page = await client.historyPage(scope: scope, beforeMs: oldest, limit: 100)
        if page.isEmpty { reachedStart = true; return }
        olderRows = page + olderRows
        messages = map(allRows)
    }

    private func map(_ rows: [Message]) -> [ChatMessage] {
        // What a reply may quote: ONLY messages this conversation shows — written by me or by
        // the one peer it is bound to. A row some other account got filed under this
        // conversation id (it is not rendered, see below) must not surface through a reply
        // preview either, under the peer's name.
        let me = app.session?.userId
        let quotable = DMReplySources.quotable(rows.filter { !$0.isSystem && !$0.isUndecryptable }.map { ($0.messageId, $0.authorId, $0.isDeleted, $0.content ?? "") },
                                               me: me, peer: convo.peerUserId)
        let bodyById = quotable.mapValues { q in (author: q.mine ? "you" : shown.text, text: ChatTags.parse(q.content).text) }
        return rows.compactMap { m in
            // This conversation is bound to ONE peer account. A row some other account sent
            // under this conversation id (a server pairing the wrong people) is not shown here
            // as if the peer had written it — that sender has an entry of its own.
            if !m.isSystem, let author = m.authorId, author != "__me__", author != app.session?.userId,
               author != convo.peerUserId { return nil }
            // A security notice about this contact, kept in the conversation itself.
            if m.isSystem {
                return SecurityAlert.systemMessage(m, name: { id in
                    id == convo.peerUserId ? shown.text : "A member (\(id.prefix(6))…)"
                })
            }
            if m.isUndecryptable {
                return SecurityAlert.placeholderMessage(m, name: { _ in shown.text })
            }
            let mine = m.authorId == "__me__" || (m.authorId != nil && m.authorId == app.session?.userId)
            let parsed = ChatTags.parse(m.content ?? "")
            // A DM has two participants: my rows use my userId, the rest are the peer.
            let authorId = mine ? app.session?.userId : convo.peerUserId
            let replyPreview = m.replyToId.flatMap { bodyById[$0] }.map { "\($0.author): \($0.text.prefix(60))" }
            return ChatMessage(id: m.messageId, author: mine ? "you" : shown.text, authorId: authorId, body: parsed.text,
                               mine: mine, reactionPills: reactionsByMessage[m.messageId] ?? [], createdAt: m.createdAt,
                               attachment: parsed.attachment, music: parsed.music,
                               replyToId: m.replyToId, replyPreview: replyPreview,
                               isEdited: LatePreviewRule.showsEdited(key: EditBaseline.Key(skwod: home ?? "", scope: m.scope, author: m.authorId ?? "", id: m.messageId),
                                                                 isEdited: m.isEdited, content: (m.content ?? "")), isDeleted: m.isDeleted,
                               sendState: mine ? sendStates[m.messageId] : nil, mentions: ChatTags.mentions(m.content ?? ""),
                               linkPreview: ChatTags.linkPreview(m.content ?? ""))
        }
    }

    private var composingBanner: (text: String, isEdit: Bool)? {
        if editing != nil { return ("Editing message", true) }
        if let r = replyingTo { return ("Replying to \(r.mine ? "yourself" : r.author)", false) }
        return nil
    }

    /// Who a message of this conversation is sealed to.
    private var peers: [String] { [convo.peerUserId] }

    /// Can something be handed over right now? Only to the cache of the skwod this conversation is
    /// in; while that is being opened nothing is taken from the composer, and it says so.
    private func ready() -> Bool {
        if Outbox.client(of: home, app) == nil { sendError = Compose.opening; return false }
        if sendError == Compose.opening { sendError = nil }
        return true
    }

    /// Send, reply or edit. Everything about it is settled here, at the tap (`SendOrder`): what comes
    /// after — another conversation, another skwod — changes nothing about where it goes. Nothing
    /// waits for the network: it is queued in the core (shown at once as "Sending…").
    private func send(_ written: String) -> Bool {
        let (replyTarget, editTarget, key) = (replyingTo, editing, draftKey)
        let taken = Compose.take(text: written, home: home, bound: app.bound.flatMap { $0.cacheOpen ? $0.workspaceId : nil },
                                 place: .direct(conversationId: convo.conversationId, peers: peers), replyTo: replyTarget?.id, editing: editTarget?.id)
        guard case .send(let order) = taken, let client = Outbox.client(of: home, app) else {
            if taken != .nothing { sendError = Compose.opening }
            return false
        }
        draft = ""; sendError = nil; replyingTo = nil; editing = nil
        Task {
            do {
                try await Outbox.queue(order, through: client, app: app)
                // Writing in a conversation is the user taking it: it now claims its id.
                if order.editing == nil, chat.spacesWorkspaceId == order.workspaceId { chat.claimDM(convo) }
                Outbox.kick(app, composed: true)
            } catch {
                // Could not even be queued (too long, the outbox is full, the cache was just taken):
                // the text goes back to this conversation's composer.
                draft = Compose.givenBack(order.text, to: draft)
                replyingTo = replyTarget; editing = editTarget
                if editTarget == nil, let key { chat.keepDraft(Compose.givenBack(order.text, to: chat.draft(for: key)), for: key) }
                sendError = sendFailureText(error)
            }
        }
        return true
    }

    private func sendMusic(_ track: MusicTrack) {
        guard ready(), let client = Outbox.client(of: home, app), let home else { return }
        let order: SendOrder
        do { order = SendOrder(workspaceId: home, place: .direct(conversationId: convo.conversationId, peers: peers), text: try AttachmentService.musicBody(track).body) }
        catch { sendError = sendFailureText(error); return }
        Task {
            do {
                try await Outbox.queue(order, through: client)
                // Writing in a conversation is the user taking it: it now claims its id.
                if chat.spacesWorkspaceId == order.workspaceId { chat.claimDM(convo) }
                Outbox.kick(app, composed: true)
            } catch { sendError = sendFailureText(error) }
        }
    }

    /// A file or photo: encrypted file-to-file, queued, uploaded in resumable chunks by the outbox
    /// (`StreamedUpload`). In a channel the server links the blob to the message when the queued send
    /// goes out, which is what lets members download it.
    private func sendAttachment(_ source: StreamedUpload.Source) {
        guard ready(), let client = Outbox.client(of: home, app), let home else { return }
        let target = StreamedUpload.Target.dm(conversationId: convo.conversationId, peers: peers)
        uploading = true; sendError = nil
        Task {
            do { try await StreamedUpload.queue(source, to: target, through: client, workspace: home, app: app) }
            catch { sendError = sendFailureText(error) }
            uploading = false
        }
    }

    private func toggleReaction(_ msg: ChatMessage, _ emoji: String) {
        guard ready(), let client = Outbox.client(of: home, app) else { return }
        let mineAlready = msg.reactionPills.first(where: { $0.emoji == emoji })?.mine ?? false
        let (conversationId, peers) = (convo.conversationId, peers)
        Task { do {
            try await client.queueDmReaction(conversationId: conversationId, peerUserIds: peers, messageId: msg.id, emoji: emoji, remove: mineAlready)
            Outbox.kick(app)
        } catch { sendError = sendFailureText(error) } }
    }

    private func deleteMessage(_ msg: ChatMessage) {
        guard ready(), let client = Outbox.client(of: home, app) else { return }
        let (conversationId, peers) = (convo.conversationId, peers)
        Task { do {
            try await client.queueDmDelete(conversationId: conversationId, peerUserIds: peers, messageId: msg.id)
            Outbox.kick(app)
        } catch { sendError = sendFailureText(error) } }
    }

    private func refresh() async {
        guard let client = app.client, let me = app.session?.userId else { return }
        let conversationId = convo.conversationId
        if let hist = try? await client.fetchDm(conversationId: convo.conversationId, userId: convo.peerUserId, deviceId: convo.peerDeviceId, myUserId: me) {
            guard conversationId == convo.conversationId else { return }
            fetchFailures = 0; retryTask?.cancel(); retryTask = nil
            latestRows = hist
            await loadOverlays(client)
            // A send the core refused because this contact's keys changed holds the
            // conversation (`refreshStatus` below decides the banner with it).
            messages = map(allRows)
        } else if conversationId == convo.conversationId {
            // Never a silent stale list: say so, and retry with backoff (`FetchRetryRule`).
            fetchFailures += 1
            retryTask?.cancel()
            if let wait = FetchRetryRule.delay(afterFailure: fetchFailures) {
                retryTask = Task {
                    try? await Task.sleep(for: .seconds(wait))
                    guard !Task.isCancelled, conversationId == convo.conversationId else { return }
                    await refresh()
                }
            }
        }
        // Syncing the mailbox may have brought DMs for OTHER conversations too.
        await app.drainDmEvents()
        await refreshStatus()
    }
}

/// Which rows of a DM conversation a reply preview may quote. Pure, so it is checked by
/// `selfcheck` (`E2EHooks`).
enum DMReplySources {
    /// Is a row by `authorId` one this conversation shows as a message — mine, or the bound peer's?
    static func isParticipant(_ authorId: String?, me: String?, peer: String) -> Bool {
        guard let authorId else { return false }
        return authorId == "__me__" || authorId == peer || (me != nil && authorId == me)
    }

    /// message id → (mine, content) for every live message of mine or the peer's. Rows by
    /// anyone else (a third account filed under this conversation id, system rows) are left out.
    static func quotable(_ rows: [(id: String, authorId: String?, deleted: Bool, content: String)],
                         me: String?, peer: String) -> [String: (mine: Bool, content: String)] {
        var out: [String: (mine: Bool, content: String)] = [:]
        for r in rows where !r.deleted && isParticipant(r.authorId, me: me, peer: peer) {
            out[r.id] = (r.authorId != peer || r.authorId == me, r.content)
        }
        return out
    }
}
