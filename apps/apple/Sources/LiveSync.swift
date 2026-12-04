import Foundation

/// What the live connection reports, turned into refreshes and notifications — instead of every
/// screen polling the server every second or two.
///
/// The relay tells the app THAT something happened, never what: an event carries ciphertext and
/// routing ids only, and the server does not know (and is not told) whether a channel message is
/// chat, a like, a comment, an avatar or a game move. So nothing is concluded from an event
/// except "look": the app fetches, the core decrypts, and only then does this code decide what
/// to show and whether to notify.
extension Notification.Name {
    /// Something changed in a channel (new message, edit, delete, reaction, cleared). `object`
    /// is the channel id. Screens showing that channel — chat, the feed, a game — refresh.
    static let skwodChannelChanged = Notification.Name("skwod.live.channelChanged")
    /// A direct message was filed into the local cache. `object` is the conversation id.
    static let skwodDMChanged = Notification.Name("skwod.live.dmChanged")
    /// The live socket came (back) up: events may have been missed, so every open screen
    /// catches up once.
    static let skwodLiveConnected = Notification.Name("skwod.live.connected")
    /// Build 51: catch up NOW (`AppState.catchUp`) — the open conversation first; the app
    /// then syncs the mailbox and every other joined channel.
    static let skwodCatchUp = Notification.Name("skwod.live.catchUp")
    /// A server's membership or channel list changed. `object` is the server id.
    static let skwodServerChanged = Notification.Name("skwod.live.serverChanged")
    /// The core said a contact's held key set changed (`identity_changed`; build 54 review, L2:
    /// also when a held key is quietly replaced). `object` is the user id. An open conversation
    /// with them redraws its hold banner for the new set: the one drawn before is void.
    static let skwodIdentityChanged = Notification.Name("skwod.live.identityChanged")
}

/// Screens refresh on live events; this is how often they also look on their own, in case an
/// event was lost. Deliberately slow.
enum LiveSync {
    static let safetyInterval: Duration = .seconds(45)

}

@MainActor
extension AppState {
    // MARK: Events

    /// One event from the live connection (everything except presence).
    func realtimeEvent(topic: String, event: String, payload: [String: Any]) {
        guard let me = current?.userId, !me.isEmpty else { return }
        #if DEBUG
        E2E.sawEvent(event)
        #endif
        if topic.hasPrefix("channel:") {
            let channelId = String(topic.dropFirst("channel:".count))
            switch ChannelEventRule.action(for: event) {
            case .refreshAndConsiderNotifying:
                NotificationCenter.default.post(name: .skwodChannelChanged, object: channelId)
                // Our own message, or the chat on screen (which is refreshing right now): no
                // notification to consider. Otherwise fetch it and see what it is.
                // Nor anything from someone this account blocked (the core would not show it).
                let author = payload["author_id"] as? String
                if author != me, !BlockList.shared.contains(author), !realtime.isOnScreen(topic), let messageId = payload["message_id"] as? String {
                    considerNotifying(channelId: channelId, messageId: messageId)
                }
            case .refresh:
                // Edits, deletes, reactions — and `channel_cleared`. The event is the server's
                // word and nothing in it is signed by a member with the right to clear, so it
                // is never an order to delete this device's decrypted history: the app does NOT
                // pass it to the core's purge (`channelCleared`). The open view looks again;
                // whether a clear is honoured is the core's decision on a clear it can verify.
                NotificationCenter.default.post(name: .skwodChannelChanged, object: channelId)
            case .ignore:
                break
            }
        } else if topic == "user:\(me)" {
            let serverId = payload["server_id"] as? String ?? ""
            switch event {
            case "sealed":
                // Something is in our sealed mailbox: a DM, a key hand-off, a provision request.
                Task { await syncMailbox() }
            case "device_added":
                // A device joined this account: pick up its announcement and show the notice.
                Task { await syncMailbox(); await accountChanged() }
            case "link_request":
                linkRequested()
                Task { await accountChanged() }
            case "device_removed":
                // One of OUR devices left the account (perhaps this one), or — the same event on
                // our own topic — a contact removed one of theirs.
                let who = payload["user_id"] as? String ?? me
                if who == me {
                    let removed = payload["device_id"] as? String
                    Task { await ownDeviceRemoved(deviceId: removed) }
                } else {
                    Task { await contactDeviceRemoved(userId: who) }
                }
            case "device_rekeyed" where (payload["user_id"] as? String).map { !$0.isEmpty && $0 != me } ?? false:
                // A contact's device was restored onto another install (its generation rose):
                // re-read their devices, so what that device held of ours is rotated on the
                // next maintenance / send (the core's side of server M-3).
                let who = payload["user_id"] as? String ?? ""
                Task { await contactDeviceRemoved(userId: who) }
            case "backup_fetched":
                // The server says the account's key backup was downloaded by a session that is
                // not one of its devices. Nothing in it can be checked; it is shown and kept.
                let at = (payload["at"] as? NSNumber)?.int64Value ?? Int64(Date().timeIntervalSince1970 * 1000)
                Task { await backupFetched(atMs: at) }
            case "device_recovery_multiple":
                // More than one install is waiting to restore the same device (server L1).
                let at = (payload["at"] as? NSNumber)?.int64Value ?? Int64(Date().timeIntervalSince1970 * 1000)
                Task { await recoveryMultiple(atMs: at); await accountChanged() }
            case "device_recovery_requested", "device_rekeyed", "account_restored", "recovery_key_changed",
                 "backup_updated", "sessions_revoked":
                // Nudges only: re-read the account's devices and show what the core concluded
                // (a restore to approve, a new install, a changed recovery key…).
                Task { await accountChanged(); if event == "sessions_revoked" { await checkSession() } }
            case "join_request", "invite_full":
                // (`invite_full`: an invite has as many people waiting as it may — the same
                // screen shows it, on the invite, with what to do.)
                joinRequested(serverId: serverId)
            case "server_deleted", "revoke":
                // A server was deleted, or this account was removed from it. Nothing in the
                // event is trusted beyond "look again": the server list decides what goes.
                Task { await chatModel?.refreshServerList() }
            case "join_approved":
                Task { await chatModel?.joinDecided(serverId: serverId, approved: true) }
            case "join_denied":
                Task { await chatModel?.joinDecided(serverId: serverId, approved: false) }
            case "ring":
                guard !serverId.isEmpty else { return }
                // A muted conversation does not silence calls; a muted skwod does.
                guard MuteCenter.shared.callsRing(workspaceId: current?.id ?? "") else { return }
                CallCoordinator.shared.ringReceived(
                    serverId: serverId, channelId: payload["channel_id"] as? String ?? "",
                    from: payload["from"] as? String ?? "", ringId: payload["ring_id"] as? String ?? "",
                    expiresAt: (payload["expires_at"] as? NSNumber)?.int64Value ?? 0)
            case "ring_cancel":
                CallCoordinator.shared.ringCancelled(channelId: payload["channel_id"] as? String ?? "",
                                                     ringId: payload["ring_id"] as? String)
            default:
                break
            }
        } else if topic.hasPrefix("server:") {
            let serverId = String(topic.dropFirst("server:".count))
            switch event {
            case "device_removed", "device_rekeyed":
                // A member removed one of their devices, or one was restored onto another
                // install: re-read theirs, so that device coming back later is told apart from
                // one that erased itself, and what a re-keyed device held of ours is rotated.
                let who = payload["user_id"] as? String ?? ""
                if who == me { Task { await accountChanged() } } else if !who.isEmpty { Task { await contactDeviceRemoved(userId: who) } }
            case "voice_state":
                // Who is in this server's voice room: the whole roster of one room.
                var next = voiceRoster
                if next.apply(topic: topic, payload: payload) { voiceRoster = next }
            case "member_joined", "member_approved", "member_removed", "channels_changed":
                NotificationCenter.default.post(name: .skwodServerChanged, object: serverId)
                Task {
                    await waiting.refresh(serverId: serverId)
                    await chatModel?.syncServerChannels()
                }
            default:
                break
            }
        } else if topic.hasPrefix("dm:"), event == "message" {
            Task { await syncMailbox() }
        }
    }

    /// The socket came up — at launch and after every reconnect. Whatever happened while there
    /// was none produced no event here, so catch up once and let open screens do the same.
    func realtimeConnected() {
        NotificationCenter.default.post(name: .skwodLiveConnected, object: nil)
        socketCameUpSinceSweep = true
        catchUp()
        // The rosters come again with the subscriptions; nothing from before the gap is kept.
        voiceRoster.reset()
        Task {
            // Blocks first (a block made on another device hides its subject here before
            // anything is drawn), then whatever was queued while there was no connection.
            await BlockList.shared.refresh(self)
            await syncMailbox()
            await Outbox.flush(self)
            _ = await client?.resumeUploads()
            if let pending = await client?.pendingUploads(), !pending.isEmpty { UploadProgressStore.shared.watch(self) }
            await Outbox.flush(self)
            await chatModel?.refreshDMList()
            await chatModel?.refreshGroups()
            await accountChanged()
            await chatModel?.resumePendingJoin()
        }
    }

    // MARK: Catch-up (build 51)

    /// Bring every conversation up to date: the open one first (its screen refreshes on
    /// `.skwodCatchUp`), then the mailbox (direct and group messages), then every other joined
    /// channel. Asked for on become-active, wake, network back and every (re)connect; those
    /// arrive together, so they are coalesced (`CatchUpGate`). Each step is the core's
    /// cursor-based catch-up — cheap when nothing is new — and it stops at the first failure
    /// rather than wait out a timeout per channel on a dead connection.
    func catchUp() {
        switch catchUpGate.request(now: Date()) {
        case .queued: return
        case .start: Task { await runCatchUp(after: 0) }
        case .startAfter(let wait): Task { await runCatchUp(after: wait) }
        }
    }

    private func runCatchUp(after wait: TimeInterval) async {
        if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
        repeat {
            catchUpGate.started(now: Date())
            await catchUpOnce()
        } while catchUpGate.finished()
    }

    private func catchUpOnce() async {
        guard client != nil, session != nil else { return }
        #if DEBUG
        E2E.sawCatchUp()
        #endif
        NotificationCenter.default.post(name: .skwodCatchUp, object: nil)
        await syncMailbox()
        chatModel?.recoverIfNeeded()
        guard connection.isUsable, let chatModel, let me = session?.userId, let asked = bindTicket() else { return }
        // Not every channel on every window focus (`CatchUpGate.sweepDue`).
        guard CatchUpGate.sweepDue(lastSweep: lastChannelSweep, now: Date(), socketCameUpSince: socketCameUpSinceSweep) else { return }
        lastChannelSweep = Date()
        socketCameUpSinceSweep = false
        let open: String? = { if case .space(let s) = chatModel.selection { return s.channelId } else { return nil } }()
        var channels = chatModel.spaces.map(\.channelId).filter { !$0.isEmpty && $0 != "demo" && $0 != open }
        channels.append(contentsOf: chatModel.feedChannels.values.filter { !channels.contains($0) && $0 != open })
        for channelId in channels.prefix(40) {
            guard holds(asked), let client else { return }
            guard let rows = try? await client.fetchChannelMessages(channelId: channelId, myUserId: me) else { return }
            guard holds(asked) else { return }
            await drainDmEvents()
            prefetchSynced(rows, channelId: channelId, ticket: asked)
            NotificationCenter.default.post(name: .skwodChannelChanged, object: channelId)
        }
    }

    /// Pictures in channel messages that just synced in the skwod `ticket` names (never a feed
    /// channel's): someone else's real chat (`AttachmentPrefetchRule`). A blocked author's are
    /// fetched the same way and dropped unread, so the downloads do not reveal the block list.
    func prefetchSynced(_ rows: [Message], channelId: String, ticket: BindTicket) {
        guard holds(ticket), let me = session?.userId, chatModel?.feedChannels.values.contains(channelId) != true else { return }
        let bodies = rows.compactMap { m -> (content: String?, createdAt: Int64, discard: Bool)? in
            switch AttachmentPrefetchRule.action(authorId: m.authorId, me: me, isSystem: m.isSystem, isUndecryptable: m.isUndecryptable,
                                                 isDeleted: m.isDeleted, blocked: { BlockList.shared.contains($0) }) {
            case .skip: return nil
            case .fetch: return (m.content, m.createdAt, false)
            case .fetchAndDiscard: return (m.content, m.createdAt, true)
            }
        }
        AttachmentPrefetch.shared.synced(bodies, ticket: ticket, app: self)
    }

    // MARK: Mailbox (direct messages, keys)

    /// Sync the sealed mailbox now: file the DMs it brought, act on control traffic (key
    /// hand-offs, provision requests), surface security notices. Coalesced — a burst of `sealed`
    /// events makes one pass, then one more.
    func syncMailbox() async {
        guard client != nil else { return }
        if mailboxBusy { mailboxAgain = true; return }
        mailboxBusy = true
        defer { mailboxBusy = false }
        repeat {
            mailboxAgain = false
            guard let client, let me = session?.userId else { return }
            // What the server answers belongs to the workspace that is current NOW (`StoreTicket`).
            let ticket = chatModel?.ticket()
            do {
                handle(try await client.syncDms(), ticket)
            } catch {
                // Removed, superseded, a restore still waiting — or the network, or the server
                // no longer knows this session.
                if await routeIfDeviceError(error) { return }
                await checkSession()
                return
            }
            _ = try? await client.processControlInbox(myUserId: me)
            await drainDmEvents()
            await announceHeldArrivals()
            await surfaceSecurityNotices()
            // Reports sealed to this account (the skwod's owner) arrive with the mailbox.
            await refreshReports()
            await chatModel?.mailboxSynced()
        } while mailboxAgain
    }

    /// DMs that some other core call drained from the mailbox on its way (a channel fetch, the
    /// control inbox…). No network. Call after those.
    func drainDmEvents() async {
        guard let client else { return }
        let ticket = chatModel?.ticket()
        handle(await client.takeDmEvents(), ticket)
    }

    /// File each new DM under its conversation in the sidebar, tell the open DM view, and notify
    /// — unless it is a copy of something this account sent from another device, or that
    /// conversation is on screen.
    ///
    /// `ticket` was taken BEFORE the client was asked. The whole batch is dropped unless the
    /// same workspace, client and store are still current — a server that held its answer
    /// while the user switched workspaces gets nothing filed or announced in the other one —
    /// and every event is decided in the captured store, re-checked after each suspension.
    private func handle(_ events: [DmEvent], _ ticket: StoreTicket?) {
        guard !events.isEmpty, let chatModel, let ticket, chatModel.holds(ticket) else { return }
        // Listings started after this point are new enough to decide about these events.
        let mark = ticket.store.listingMark()
        Task {
            for e in events {
                guard chatModel.holds(ticket) else { return }
                // Decided from what THIS device holds. A group's event updates the GROUP — it
                // never makes a 1:1 conversation with whoever sent it; an ignored group shows
                // nothing; and until both stores are read nothing is filed at all.
                let name: String?
                switch await chatModel.decide(conversationId: e.conversationId, senderId: e.peerUserId, fromSelf: e.fromSelf, isGroup: e.isGroup, since: mark, in: ticket) {
                case .drop:
                    // Nothing may be shown: the stores are not read, an ignored group, a
                    // conversation that could not be asked about, a direct conversation the
                    // store would not list for this sender — or someone who is not in the
                    // group as THIS device holds it (a ghost the server added, say): nothing
                    // is redrawn, nothing notifies, and the thread never shows their rows.
                    continue
                case .group(let held):
                    name = chatModel.title(of: held)
                case .invitation:
                    // A group this device has not accepted: say that there is an invitation,
                    // once, and nothing of what was written in it.
                    NotificationCenter.default.post(name: .skwodDMChanged, object: e.conversationId)
                    if e.kind == "message", !e.fromSelf, notified.insert("invite-\(e.conversationId)").inserted, !BlockList.shared.contains(e.peerUserId) {
                        realtime.notify(title: "Group invitation", body: "You were added to a group. Open Skwod to see who is in it.",
                                        privacy: .fixed, thread: "dm:\(e.conversationId)", id: "invite-\(e.conversationId)")
                    }
                    continue
                case .direct(let claimed, let isNew):
                    name = await chatModel.spokenName(of: e.peerUserId, claimedName: claimed, isNew: isNew)
                    guard chatModel.holds(ticket) else { return }
                }
                NotificationCenter.default.post(name: .skwodDMChanged, object: e.conversationId)
                #if DEBUG
                E2E.sawDm(e, name: name)
                #endif
                // An edit, a delete or a reaction redraws the conversation; only a new message notifies.
                guard e.kind == "message" else { continue }
                // Nothing from someone this account blocked ever notifies. (The core drops what
                // a blocked account sends; this is the same rule where the banner is made, for
                // a group conversation the blocked person is also in and for a block that has
                // not reached the core's list yet.)
                let blocked = BlockList.shared.contains(e.peerUserId)
                // Its picture (if any) is fetched now, at sync time — not when it is looked at;
                // only someone else's, in the skwod it synced in. A blocked sender's is fetched
                // too and dropped unread (`AttachmentPrefetchRule.Action.fetchAndDiscard`): the
                // host must not learn the block list from which pictures are not downloaded.
                if !e.fromSelf, chatModel.holds(ticket), let bind = BindTicket(workspaceId: ticket.workspaceId, turn: ticket.turn) {
                    AttachmentPrefetch.shared.synced([(e.text, e.createdAt, blocked)], ticket: bind, app: self)
                }
                guard !blocked else { continue }
                guard !e.fromSelf, messageNotifies(text: e.text), notified.insert(e.messageId).inserted else { continue }
                // One notification per message across both processes: not again if the
                // notification extension already announced it (a push wake that raced this),
                // and the extension will not announce what is shown or notified here.
                let ledger = bound?.workspaceId ?? ""
                guard NotificationState.markAnnounced([e.messageId], workspaceId: ledger).count == 1 else { continue }
                let topic = "dm:\(e.conversationId)"
                let alert = incomingAlert(topic: topic)
                if alert.inAppSound { SoundPlayer.play(.received) }
                guard alert.banner else { continue }
                realtime.notify(title: name ?? "Direct message", body: AlertText.body(e.text, previews: NotificationState.showPreviews), privacy: .personal, thread: topic,
                                sound: alert.bannerSound, target: NotificationTarget(workspaceId: ledger, scope: topic))
            }
        }
    }

    /// What a message that passed every content rule (someone else's, not blocked, real chat,
    /// claimed in the announced ledger) does here: `MessageAlert` — nothing for the chat on
    /// screen or under Do Not Disturb, the app's own sound with a silent banner in front,
    /// a banner with sound otherwise.
    func incomingAlert(topic: String, mentionsMe: Bool = false) -> MessageAlert.Outcome {
        let wid = bound?.workspaceId ?? current?.id ?? ""
        // A mention of me always alerts — through a muted conversation or server — unless the
        // whole skwod is muted (`MentionAlertRule`; a blocked sender never gets this far).
        let muted = !MentionAlertRule.alerts(
            mentionsMe: mentionsMe,
            conversationMuted: MuteCenter.shared.isMuted(workspaceId: wid, scope: topic),
            serverMuted: false,
            skwodMuted: MuteCenter.shared.holds(workspaceId: wid, key: MuteList.skwod),
            senderBlocked: false)
        let outcome = MessageAlert.received(.init(
            muted: muted,
            doNotDisturb: myStatus == "dnd",
            appActive: realtime.appActive,
            onScreen: realtime.isOnScreen(topic),
            soundOn: SoundSettings.received,
            lastSoundAt: SoundPlayer.lastReceivedAt,
            now: Date().timeIntervalSince1970))
        #if DEBUG
        E2E.sawAlert(topic: topic, muted: muted, outcome: outcome, mention: mentionsMe)
        #endif
        return outcome
    }

    /// Build 55 parity (next version): messages held because a contact's security key changed
    /// make the running app say so too — not only the iPhone's notification extension, which
    /// the Mac does not have. Never their content (`AlertText.held`): a name this device trusts
    /// for that person (the same labels the extension reads), or no banner at all.
    func announceHeldArrivals() async {
        guard let client, let wid = bound?.workspaceId else { return }
        let arrived = await client.takeHeldArrivals()
        guard !arrived.isEmpty, bound?.workspaceId == wid else { return }
        let names = NotificationState.names(workspaceId: wid)
        let skwodMuted = MuteCenter.shared.holds(workspaceId: wid, key: MuteList.skwod)
        for uid in Set(arrived) {
            guard let line = AlertText.held(name: MentionNotice.senderName(authorId: uid, names: names),
                                            blocked: BlockList.shared.contains(uid), skwodMuted: skwodMuted) else { continue }
            let alert = incomingAlert(topic: "held:\(uid)")
            guard alert.banner else { continue }
            realtime.notify(title: line.title, body: line.body, privacy: .personal, thread: "held:\(uid)", id: "held-\(uid)", sound: alert.bannerSound)
        }
    }

    // MARK: Channel notifications

    /// A `message` event named a message from someone else in a channel that is not on screen.
    /// Fetch what arrived, decrypt it, and notify only if it is real chat: likes, comments,
    /// avatars, game moves, address and system traffic never notify, and neither does a message
    /// this device cannot read. A burst of events is one fetch and one notification.
    func considerNotifying(channelId: String, messageId: String) {
        notifyQueue[channelId, default: []].insert(messageId)
        guard notifyRunning.insert(channelId).inserted else { return }
        Task {
            defer { notifyRunning.remove(channelId) }
            // A beat, so a burst lands in one pass.
            try? await Task.sleep(for: .milliseconds(300))
            while let ids = notifyQueue.removeValue(forKey: channelId), !ids.isEmpty {
                let asked = bound
                guard let client, let me = session?.userId,
                      let rows = try? await client.fetchChannelMessages(channelId: channelId, myUserId: me) else { return }
                // Fetched for the workspace that was active when it was asked: not announced
                // (under another workspace's names) after a switch.
                guard let asked, bound?.workspaceId == asked.workspaceId, bound?.turn == asked.turn else { return }
                if let bind = BindTicket(workspaceId: asked.workspaceId, turn: asked.turn) {
                    prefetchSynced(rows.filter { ids.contains($0.messageId) }, channelId: channelId, ticket: bind)
                }
                await drainDmEvents()
                await announceHeldArrivals()
                let serverId = chatModel?.spaces.first(where: { $0.channelId == channelId })?.serverId
                avatars.ingest(rows, authority: await avatars.authority(serverId: serverId))
                let fresh = rows.filter { m in
                    ids.contains(m.messageId) && !m.isDeleted
                        && m.authorId != me && m.authorId != "__me__" && !m.isSystem && !m.isUndecryptable
                        && !BlockList.shared.contains(m.authorId)
                        && !(m.content ?? "").isEmpty && messageNotifies(text: m.content ?? "")
                        && !notified.contains(m.messageId)
                }
                #if DEBUG
                E2E.sawChannelFetch(channelId: channelId, announced: ids.count, notifying: fresh.count)
                #endif
                // (See the direct-message path: one notification per message across the app
                // and the notification extension.)
                for m in fresh { notified.insert(m.messageId) }
                let claimed = Set(NotificationState.markAnnounced(fresh.map(\.messageId), workspaceId: asked.workspaceId))
                let unannounced = fresh.filter { claimed.contains($0.messageId) }
                guard let newest = unannounced.last else { continue }
                let topic = "channel:\(channelId)"
                // Mentions of me (inside the decrypted text), @everyone from the pinned owner or
                // an admin (`EveryoneRule`), and replies to my messages.
                let mine = Set(rows.filter { $0.authorId == me || $0.authorId == "__me__" }.map(\.messageId))
                let mentioning = unannounced.filter { m in
                    MentionRule.mentionsMe(ChatTags.mentions(m.content ?? ""), me: me,
                                           senderMayMentionEveryone: serverId.map { chatModel?.everyoneHonoured(m.authorId, in: $0) ?? false } ?? false,
                                           replyToMine: MentionNotice.replyToMine(m.replyToId, mine: mine))
                }
                if !mentioning.isEmpty, !realtime.isOnScreen(topic) {
                    MentionBadges.add(ids: mentioning.map(\.messageId), topic: topic, workspaceId: asked.workspaceId)
                }
                let alert = incomingAlert(topic: topic, mentionsMe: !mentioning.isEmpty)
                if !alert.banner { continue }
                if let mention = mentioning.last {
                    let place = realtime.chatNames[channelId].map { "#\($0)" } ?? "a channel"
                    let who = contacts.authorLabel(mention.authorId, claimedName: nil)
                    realtime.notify(title: MentionAlertRule.title(sender: who, place: place, previews: NotificationState.showPreviews),
                                    body: AlertText.body(mention.content ?? "", previews: NotificationState.showPreviews), privacy: .personal,
                                    thread: topic, id: "mention-\(channelId)", sound: true,
                                    target: NotificationTarget(workspaceId: asked.workspaceId, scope: topic))
                    continue
                }
                // A post in a server's feed is announced as that, and not at all while the feed
                // is what the user is looking at.
                let feedOf = chatModel?.feedChannels.first(where: { $0.value == channelId })?.key
                if feedOf != nil, realtime.appActive, chatModel?.selection == .feed { continue }
                if alert.inAppSound { SoundPlayer.play(.received) }
                let feedTitle = feedOf.flatMap { id in chatModel?.spaces.first(where: { $0.serverId == id })?.name }.map { "\($0) · Feed" }
                let title = realtime.chatNames[channelId].map { "#\($0)" } ?? feedTitle ?? "Skwod"
                let body = unannounced.count > 1 && NotificationState.showPreviews
                    ? "\(unannounced.count) new messages" : AlertText.body(newest.content ?? "", previews: NotificationState.showPreviews)
                // One notification per channel: a later one replaces it rather than stacking.
                realtime.notify(title: title, body: body, privacy: .personal, thread: topic, id: "msg-\(channelId)",
                                sound: alert.bannerSound, target: NotificationTarget(workspaceId: asked.workspaceId, scope: topic))
            }
        }
    }

    // MARK: Account events

    /// Another device asked to be linked to this account.
    private func linkRequested() {
        linkRequests += 1
        enqueueNotice(SecurityAlert(
            title: "A device wants to join your account",
            message: "Someone signed in to your account on a new device and is asking to be linked. If that is you, open Profile → Encryption → Devices → Link a device and enter the code shown on the new device. If it isn't, change your password."))
        if !appActive {
            realtime.notify(title: "Link a device?", body: "A new device is asking to join your account.",
                            privacy: .fixed, thread: "account", id: "link-request")
        }
    }

    /// Someone asked to join a server this account can approve people for: refresh the "Waiting
    /// to join" list (which drives the badge on the members button) and tell the user — they
    /// are the only one who can let the newcomer in.
    private func joinRequested(serverId: String) {
        guard !serverId.isEmpty else { return }
        Task {
            await waiting.refresh(serverId: serverId)
            let people = waiting.waiting(in: serverId)
            let server = chatModel?.spaces.first(where: { $0.serverId == serverId })?.name ?? "your server"
            let body: String
            if people.count == 1, people[0].trust == .ok {
                // Named as this device may name them: "(unverified)" unless the user knows them.
                let who = contacts.display(people[0].userId, claimedName: people[0].username).spoken
                body = "\(who) is waiting to join \(server)."
            } else if people.count > 1 {
                body = "\(people.count) people are waiting to join \(server)."
            } else {
                // The name has not checked out (yet): never put an unverified name in a banner.
                body = "Someone is waiting to join \(server)."
            }
            #if DEBUG
            E2E.sawJoinRequest(serverId: serverId, waiting: people.count)
            #endif
            realtime.notify(title: "Waiting to join", body: body + " Open Members to let them in.",
                            privacy: .personal, thread: "join:\(serverId)", id: "join-\(serverId)")
        }
    }
}
