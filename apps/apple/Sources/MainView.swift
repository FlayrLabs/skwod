import SwiftUI

/// The authenticated shell — a native split view (sidebar · chat · members), the familiar
/// three-column chat layout. Selecting a channel or DM in the sidebar drives the chat detail pane.
/// On iPhone the columns collapse into a drill-down; on Mac all three show side by side.
struct MainView: View {
    @EnvironmentObject private var app: AppState
    @StateObject private var chat = ChatModel()
    #if os(macOS)
    @ObservedObject private var host = HostManager.shared
    #endif

    var body: some View {
        #if os(macOS)
        // Layout: the native titlebar as the full-width top strip (workspace name centered,
        // via .navigationTitle), then server rail | channels sidebar | chat. The sidebar+chat form a
        // rounded "sheet" inset against the darker chrome, and the user panel floats bottom-left
        // spanning the rail + sidebar.
        HStack(spacing: 0) {
            ServerRailView(chat: chat)
            // One content sheet against the chrome, rounded only at its top-leading corner.
            HStack(spacing: 0) {
                SidebarView()
                    .environmentObject(chat)
                    .frame(width: 252)
                DetailPane()
                    .environmentObject(chat)
                    .frame(maxWidth: .infinity)
            }
            .clipShape(UnevenRoundedRectangle(topLeadingRadius: 10, style: .continuous))
        }
        // The glowing glass backdrop spans the whole window, with a dark chrome veil over it: the
        // titlebar + rail strip is the DARKEST layer (the chrome), and the sidebar/chat panes
        // step lighter on top of it — translucent washes, so the glass reads through every step.
        .background {
            ZStack {
                SkwodBackground()
                Color.black.opacity(0.28)
            }
            .ignoresSafeArea()
        }
        .overlay(alignment: .bottomLeading) {
            // The foot of the sidebar: the voice panel while in a call, over the user panel.
            VStack(alignment: .leading, spacing: 0) {
                VoicePanelHost(style: .full)
                    .frame(width: 72 + 252 - 16)
                    .padding(.horizontal, 8)
                UserPanel()
            }
            .environmentObject(chat)
        }
        .navigationTitle(app.current?.displayName ?? "Skwod")
        .toolbar {
            // Titlebar: back/forward beside the traffic lights, workspace icon + name centered.
            ToolbarItemGroup(placement: .navigation) {
                Button { chat.goBack() } label: { Image(systemName: "arrow.left") }
                    .disabled(!chat.canGoBack).help("Back")
                Button { chat.goForward() } label: { Image(systemName: "arrow.right") }
                    .disabled(!chat.canGoForward).help("Forward")
            }
            .sharedBackgroundVisibility(.hidden)
            ToolbarItem(placement: .principal) {
                HStack(spacing: 7) {
                    SkwodLogoTile(size: 18)
                    Text(app.current?.displayName ?? "Skwod")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Color(white: 0.92))
                    ConnectionPill()
                }
            }
            .sharedBackgroundVisibility(.hidden)
        }
        .toolbarBackground(.hidden, for: .windowToolbar)
        .frame(minWidth: 940, minHeight: 640)
        .overlay(alignment: .top) {
            VStack(spacing: 6) {
                UpdateBanner()
                HostNewerBanner()
                JoinStatusBanner(chat: chat)
            }
        }
        // Someone is calling: banner + ring sound, in this window only (never a notification).
        .overlay(alignment: .top) { IncomingCallBanner().animation(.snappy, value: app.incomingCall) }
        // A chess game that ended while its board was minimized: the result, over the window.
        .overlay { ChessCelebrationLayer() }
        // The full call view; closing it minimizes to the voice panel (the call goes on).
        .sheet(isPresented: $app.callViewShown) {
            CallScreen().environmentObject(chat).environmentObject(app)
        }
        .modifier(VoiceMoveConfirmation())
        .task { await setup() }
        .task(id: app.pendingJoinTick) { await runPendingJoin() }
        .onChange(of: app.current?.id) { _, _ in Task { await chat.loadIfNeeded(); await UploadLimitSync.refresh(app, force: true) } }
        // The host's limit is asked once the skwod is REACHABLE (its base URL is empty while a
        // switch is still dialing, and nothing is asked of anyone then).
        .onChange(of: app.serverURL) { _, base in if !base.isEmpty { Task { await UploadLimitSync.refresh(app, force: true) } } }
        .onChange(of: chat.selection) { old, _ in chat.recordNavigation(from: old) }
        .tint(.skAccent)
        // Right after "Start server" (and from the menu bar): the invite to send friends.
        .sheet(isPresented: $host.showInvitePanel) {
            DismissableSheet { HostInvitePanel().environmentObject(chat).environmentObject(app) }
        }
        #else
        // iPhone: NO tab bar. The channel page carries the server
        // rail and the floating you-bar; the chat page is full-screen (rail slides away with it).
        // DMs live behind the skwod rail icon, the Feed behind its rail icon, You behind the you-bar.
        DrawerPager()
            .environmentObject(chat)
            .tint(.skAccent)
            // A chess game that ended while its board was minimized: the result, over the screen.
            .overlay { ChessCelebrationLayer() }
            .overlay(alignment: .top) {
                VStack(spacing: 6) {
                    UpdateBanner()
                    HostNewerBanner()
                    JoinStatusBanner(chat: chat)
                    // Below the screen's header: it stays up for a whole outage, and the way back
                    // (and the title) must not be under it.
                    ConnectionBanner().padding(.top, ConnectionBanner.headerHeight)
                }
            }
            .task { await setup() }
            .task(id: app.pendingJoinTick) { await runPendingJoin() }
            .onChange(of: app.current?.id) { _, _ in Task { await chat.loadIfNeeded(); await UploadLimitSync.refresh(app, force: true) } }
            .onChange(of: app.serverURL) { _, base in if !base.isEmpty { Task { await UploadLimitSync.refresh(app, force: true) } } }
            // A call push woke the app and several skwods say they are ringing: the user says
            // which call this is. The app never picks one for them.
            .confirmationDialog("Who's calling?", isPresented: Binding(get: { !app.ringChoices.isEmpty }, set: { if !$0 { app.ringChoices = [] } }),
                                titleVisibility: .visible) {
                ForEach(app.ringChoices) { choice in
                    Button(choice.skwod) { Task { await CallCoordinator.shared.chose(choice) } }
                }
                Button("None of these", role: .cancel) { CallCoordinator.shared.decline() }
            } message: {
                Text("More than one of your Skwods reports an incoming call. Pick the one you expect.")
            }
            // The full call view (the voice bar, or answering on the system call screen). Closing
            // it minimizes to the voice bar: the call goes on.
            .sheet(isPresented: $app.callViewShown) {
                CallScreen().environmentObject(chat).environmentObject(app)
            }
            .modifier(VoiceMoveConfirmation())
        #endif
    }

    /// Join a server with the invite code carried over from sign-up — or from an invite opened
    /// while already a member of that skwod. Clears the code first, so it runs at most once.
    private func runPendingJoin() async {
        guard let code = app.pendingJoinCode else { return }
        app.pendingJoinCode = nil
        for _ in 0..<60 where !app.clientIsOnline {
            try? await Task.sleep(for: .milliseconds(250))
        }
        _ = await chat.joinByCode(code, afterSignup: true)
    }

    /// A join that was started earlier and never finished — the app was closed between sign-up
    /// and joining, or before the host let us in. The code was kept; carry on from where it was.
    private func resumeJoin() async {
        for _ in 0..<60 where !app.clientIsOnline {
            try? await Task.sleep(for: .milliseconds(250))
        }
        await chat.resumePendingJoin()
    }

    private func setup() async {
        chat.bind(app)
        await chat.loadIfNeeded(openLastChannel: true)   // launch → land on your last channel
        Task { await UploadLimitSync.refresh(app, force: true) }   // the host's per-file limit
        #if DEBUG
        let driver = Task { await E2E.drive(app: app, chat: chat) }
        defer { driver.cancel() }
        #endif
        // Fresh sign-up: run the actual server join with the invite code the user signed up with —
        // membership, host-provisioned keys, and channel discovery all hang off this. The E2EE
        // client is still attaching in the background right after sign-in, so wait for it first
        // (the silent race here is exactly what left joiners with an empty sidebar).
        await runPendingJoin()
        await resumeJoin()
        // (A returning member's servers: `ChatModel.recoverIfNeeded`, once the lists are read.)
        // Keep discovering channels the host adds to our servers after we joined.
        // Screenshot/demo aid: seed a space so the drawer has a channel to show. The short wait lets
        // the mock workspace's loadIfNeeded settle first (it resets the lists on activate).
        // SKWOD_DEMO_SPACE=1 → list page; =chat → start on the chat page.
        if let demo = ProcessInfo.processInfo.environment["SKWOD_DEMO_SPACE"] {
            try? await Task.sleep(for: .milliseconds(400))
            let s = RealSpace(name: "Weekend Crew", channelName: "general", serverId: "demo",
                              channelId: "demo", inviteCode: "", spaceKeyHex: "")
            chat.spaces = [s]
            #if DEBUG
            chat.setDemo(dms: [
                DMConversation(name: "bailey", peerUserId: "u1", peerDeviceId: "d1", conversationId: "c1"),
                DMConversation(name: "cove", peerUserId: "u2", peerDeviceId: "d2", conversationId: "c2"),
                DMConversation(name: "río", peerUserId: "u3", peerDeviceId: "d3", conversationId: "c3"),
            ])
            #endif
            if demo == "home" { chat.showHome() }
            else { chat.selection = demo == "chat" ? .space(s) : nil }
            return
        }
        // Periodic channel discovery, LAST so it owns the rest of setup()'s task lifetime — SwiftUI
        // cancels the enclosing `.task` on view teardown / workspace switch, so this loop stops with
        // it (a detached Task here would leak and spin forever after sign-out).
        // The server announces channel and membership changes (`channels_changed`,
        // `member_joined` → `AppState.realtimeEvent`), so this is only the slow safety net.
        while !Task.isCancelled {
            await chat.syncServerChannels()
            try? await Task.sleep(for: .seconds(60))
        }
    }
}

#if os(macOS)
/// The floating bottom-left user panel, spanning the rail + sidebar: avatar with presence
/// dot, username + Online, then mic / deafen / settings. Mic + deafen are local toggles (voice
/// isn't wired yet) so the affordances are in place without pretending to transmit.
private struct UserPanel: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showProfile = false
    @State private var myName = "You"
    @AppStorage("skwod.myStatus") private var myStatus = "online"
    @AppStorage("skwod.micMuted") private var micMuted = false
    @AppStorage("skwod.deafened") private var deafened = false

    var body: some View {
        HStack(spacing: 4) {
            Menu {
                StatusMenuItems(current: $myStatus)
                Divider()
                Button { showProfile = true } label: { Label("Profile", systemImage: "person.crop.circle") }
            } label: {
                HStack(spacing: 9) {
                    ZStack(alignment: .bottomTrailing) {
                        AvatarImage(key: (app.session?.userId).map(AvatarStore.userKey), name: myName, size: 32)
                        Circle().fill(PresenceStyle.color(myStatus))
                            .frame(width: 10, height: 10)
                            .overlay(Circle().strokeBorder(.black.opacity(0.7), lineWidth: 2))
                            .offset(x: 1, y: 1)
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text(myName).font(.skSubhead.weight(.semibold)).foregroundStyle(Color(white: 0.95))
                            .lineLimit(1)
                        Text(PresenceStyle.label(myStatus)).font(.skMicro).foregroundStyle(Color(white: 0.55))
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .menuStyle(.button).menuIndicator(.hidden).buttonStyle(.plain)
            PanelIcon(system: micMuted ? "mic.slash.fill" : "mic.fill", active: micMuted,
                      help: micMuted ? "Unmute" : "Mute") { micMuted.toggle() }
            PanelIcon(system: "headphones", active: deafened,
                      help: deafened ? "Undeafen" : "Deafen") { deafened.toggle() }
            PanelIcon(system: "gearshape.fill", active: false, help: "Settings") { showProfile = true }
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .onChange(of: myStatus) { _, _ in Task { await app.heartbeatPresence() } }
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .background(Color.black.opacity(0.35), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.white.opacity(0.07), lineWidth: 1))
        .shadow(color: .black.opacity(0.35), radius: 8, y: 2)
        .frame(width: 72 + 252 - 16)   // span the rail + sidebar, inset by the margins
        .padding(8)
        .sheet(isPresented: $showProfile) { DismissableSheet { ProfileView() } }
        .task(id: chat.spaces.map(\.serverId)) { await loadMyName() }
    }

    /// Resolve my public username from the member list of any space I'm in.
    private func loadMyName() async {
        guard let client = app.client, let me = app.session?.userId else { return }
        for sid in Set(chat.spaces.map(\.serverId)) where !sid.isEmpty {
            if let members = try? await client.listMembers(serverId: sid),
               let mine = members.first(where: { $0.userId == me }) {
                myName = mine.username
                return
            }
        }
    }
}

/// One hoverable icon button in the user panel; `active` renders red (muted/deafened state).
private struct PanelIcon: View {
    let system: String
    let active: Bool
    let help: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: system)
                .font(.system(size: 14))
                .foregroundStyle(active ? Color(red: 0.95, green: 0.35, blue: 0.35) : Color(white: hovering ? 0.9 : 0.62))
                .frame(width: 30, height: 30)
                .background(hovering ? Color.white.opacity(0.07) : .clear, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(help)
    }
}
#endif

/// Where an unfinished join stands: waiting for the host, setting up keys (and why that is
/// slow), declined, or failed. Shown over the shell until the channels appear — a join used to
/// be invisible between "request sent" and the sidebar filling in.
struct JoinStatusBanner: View {
    @ObservedObject var chat: ChatModel

    var body: some View {
        if let status = chat.joinStatus {
            HStack(alignment: .top, spacing: 10) {
                switch status {
                case .waitingForApproval, .settingUp:
                    ProgressView().controlSize(.small).tint(.white).padding(.top, 2)
                case .denied, .failed:
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(title(status)).font(.skSubhead.weight(.semibold)).foregroundStyle(.white)
                    Text(detail(status)).font(.skCaption).foregroundStyle(.white.opacity(0.7))
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                Button(dismissLabel(status)) {
                    switch status {
                    case .waitingForApproval, .settingUp: chat.dismissJoinStatus(forget: true)
                    case .denied, .failed: chat.dismissJoinStatus(forget: false)
                    }
                }
                .font(.system(size: 11.5, weight: .semibold)).buttonStyle(.plain).foregroundStyle(.skAccent)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.white.opacity(0.12), lineWidth: 1))
            .frame(maxWidth: 520)
            .padding(.horizontal, 12).padding(.top, 6)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("join.status")
        }
    }

    private func title(_ s: ChatModel.JoinStatus) -> String {
        switch s {
        case .waitingForApproval: return "Waiting for the host to let you in"
        case .settingUp: return "You're in — setting up your channels"
        case .denied: return "The host declined your request"
        case .failed: return "Couldn't join"
        }
    }

    private func detail(_ s: ChatModel.JoinStatus) -> String {
        switch s {
        case .waitingForApproval:
            return "Your request was sent. The channels appear here as soon as they approve it — no need to restart."
        case .settingUp(let problem):
            return problem ?? "Fetching this server's encryption keys from a member who is online."
        case .denied:
            return "Ask them for a new invite if you think that was a mistake."
        case .failed(let why):
            return why
        }
    }

    private func dismissLabel(_ s: ChatModel.JoinStatus) -> String {
        switch s {
        case .waitingForApproval, .settingUp: return "Stop waiting"
        case .denied, .failed: return "OK"
        }
    }
}

/// The chat detail pane: shows the selected space channel or DM, or a friendly empty state.
private struct DetailPane: View {
    @EnvironmentObject private var chat: ChatModel

    var body: some View {
        Group {
            switch chat.selection {
            case .home: DMHomeView()
            case .feed: FeedView().environmentObject(chat)
            case .space(let s): SpaceChannelView(space: s).id(chat.conversationKey(s))
            case .dm(let d): DMChatView(convo: d).id(chat.directKey(d.conversationId))
            case .group(let g): GroupChatView(group: g).id(chat.directKey(g.conversationId))
            case .none:
                // Home → DMs; the overview → every server's channels as boxes.
                if chat.homeMode { DMHomeView() }
                else if chat.overview || chat.place == .noServers { ChannelBoxesView() }
                else { LandingPane() }
            }
        }
    }
}

/// The skwod overview's main pane: the selected server's channels as clickable boxes (or every
/// server's, grouped, when "All channels" is chosen). Clicking a box opens that channel's chat.
private struct ChannelBoxesView: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showCreate = false

    private var groups: [ServerGroup] {
        chat.railServerId == nil ? chat.serverGroups : chat.serverGroups.filter { $0.serverId == chat.railServerId }
    }

    var body: some View {
        ZStack {
            DetailGlass()
            if chat.serverGroups.isEmpty {
                emptyState
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        ForEach(groups) { g in
                            VStack(alignment: .leading, spacing: 12) {
                                Text(g.name).font(.skTitle3.bold()).foregroundStyle(.white)
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 14)], alignment: .leading, spacing: 14) {
                                    ForEach(g.channels) { s in
                                        Button { chat.openChannel(s) } label: {
                                            UnreadReader(scope: "channel:\(s.channelId)") { b in ChannelBox(name: s.channelName, badge: b) }
                                        }
                                            .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                    }
                    .padding(28).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .sheet(isPresented: $showCreate) { CreateSpaceSheet { chat.addSpace($0) } }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Image(systemName: "square.grid.2x2").font(.system(size: 42)).foregroundStyle(.white.opacity(0.5))
            let state = chat.serversState
            Text(state.title).font(.skTitle.bold()).foregroundStyle(.white).multilineTextAlignment(.center)
            Text(state == .none ? "Create your first server to add channels your friends can join." : state.detail)
                .font(.skSubhead).foregroundStyle(.white.opacity(0.6)).multilineTextAlignment(.center)
            if state == .none, app.canCreateServers {
                Button { showCreate = true } label: {
                    Label("Create a server", systemImage: "plus").padding(.horizontal, 8).padding(.vertical, 2)
                }
                .controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
            }
        }
        .padding(40).frame(maxWidth: 360)
    }
}

/// What an empty server list says, and why (`ServerRecovery.State`).
struct ServersEmptyNote: View {
    @EnvironmentObject private var app: AppState
    @ObservedObject var chat: ChatModel
    var centered = false
    /// "Restore from key backup": a way round waiting for someone to come online, no more.
    let restore: () -> Void

    var body: some View {
        let state = chat.serversState
        VStack(alignment: centered ? .center : .leading, spacing: 6) {
            HStack(spacing: 8) {
                if state == .loading || state == .waitingForKeys { ProgressView().controlSize(.small) }
                Text(state.title).fixedSize(horizontal: false, vertical: true)
            }
            if !state.detail.isEmpty { Text(state.detail).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true) }
            if state == .failed { Button("Retry") { chat.recoverMemberships() }.controlSize(.small) }
            if state == .waitingForKeys { Button("Restore from key backup", action: restore).buttonStyle(.plain).underline() }
        }
        .font(.skCaption).foregroundStyle(.secondary).multilineTextAlignment(centered ? .center : .leading)
        .padding(.horizontal, 12).padding(.vertical, 6)
        .accessibilityIdentifier("servers.empty")
    }
}

/// A single channel card in the overview grid.
private struct ChannelBox: View {
    let name: String
    /// Next version: what is new in it.
    var badge: ConversationBadge = .none
    @State private var hovering = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "number").font(.system(size: 14, weight: .semibold)).foregroundStyle(.white.opacity(0.55))
                Text(name).font(.skBody.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                Spacer(minLength: 0)
                if badge.mentions > 0 { MentionBadgeView(count: badge.mentions) } else if badge.highlighted { UnreadDot(size: 6) }
            }
            Spacer(minLength: 0)
            Text(badge.highlighted && badge.unread > 0 ? "\(UnreadCount.label(badge.unread) ?? "") new" : "Open channel")
                .font(.skCaption).foregroundStyle(.skAccent)
        }
        .padding(14).frame(height: 92, alignment: .topLeading).frame(maxWidth: .infinity, alignment: .leading)
        .background(.white.opacity(hovering ? 0.09 : 0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(.white.opacity(0.08)))
        .onHover { hovering = $0 }
    }
}

/// The DMs / Friends home behind the skwod rail icon: a warm landing that lists your direct
/// conversations and lets you start a new one. DMs are per-server identities (each workspace is a
/// separate self-hosted server), so this shows the active workspace's conversations.
private struct DMHomeView: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showNewDM = false
    @State private var showNewGroup = false
    @State private var people: [MemberInfo] = []
    @State private var opening: String?
    /// Bumped on live presence events so the people strip's dots recompute (Realtime is nested).
    @State private var presenceTick = 0

    var body: some View {
        ZStack {
            let _ = presenceTick
            DetailGlass()
            VStack(alignment: .leading, spacing: 0) {
                header
                Divider().overlay(.white.opacity(0.08))
                ScrollView {
                    if !people.isEmpty { peopleStrip }
                    if chat.dms.isEmpty && chat.groups.isEmpty && chat.pendingGroups.isEmpty && !chat.hasConversationNotices {
                        emptyState
                    } else {
                        LazyVStack(spacing: 6) {
                            GroupInvitations()
                            ForEach(chat.groups) { g in
                                Button { chat.selection = .group(g) } label: { GroupRow(group: g) }
                                    .buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                                    .muteMenu(scope: "dm:\(g.conversationId)")
                            }
                            ForEach(chat.dms) { dm in
                                Button { chat.selection = .dm(dm) } label: { DMHomeRow(dm: dm) }
                                    .buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                                    .muteMenu(scope: "dm:\(dm.conversationId)")
                            }
                        }
                        .padding(16)
                    }
                }
            }
        }
        .task { await loadPeople() }
        .onReceive(app.realtime.$presence) { _ in presenceTick &+= 1 }
        .sheet(isPresented: $showNewDM) { DismissableSheet { NewDMSheet() } }
        .sheet(isPresented: $showNewGroup) { NewGroupSheet { await chat.startGroupReportingProblem(with: $0) } }
    }

    /// A horizontal strip of people you share a space with — tap to open (or start) a DM. Mirrors the
    /// reference app's member avatars above the conversation list.
    private var peopleStrip: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("People").font(.skCaption.weight(.semibold)).textCase(.uppercase)
                .foregroundStyle(.secondary).padding(.horizontal, 16).padding(.top, 12)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 16) {
                    ForEach(people, id: \.userId) { m in
                        Button { Task { await openDM(with: m) } } label: {
                            VStack(spacing: 6) {
                                ZStack(alignment: .bottomTrailing) {
                                    AvatarImage(key: AvatarStore.userKey(m.userId), name: app.contacts.display(m.userId, claimedName: m.username).text, size: 54)
                                    if opening == m.userId {
                                        Circle().fill(.black.opacity(0.4)).frame(width: 54, height: 54)
                                        ProgressView().tint(.white)
                                    }
                                    Circle().fill(PresenceStyle.color(app.realtime.dot(userId: m.userId)))
                                        .frame(width: 14, height: 14)
                                        .overlay(Circle().strokeBorder(.black.opacity(0.7), lineWidth: 2))
                                        .offset(x: -1, y: -1)
                                }
                                // The name as the contact book allows it, with its marker — not
                                // whatever the server's member list says.
                                let shown = app.contacts.display(m.userId, claimedName: m.username)
                                Text(shown.text).font(.skCaption).foregroundStyle(.white.opacity(0.7)).lineLimit(1)
                                TrustBadge(badge: shown.badge, compact: true)
                            }
                            .frame(width: 74)
                        }.buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 16)
            }
        }
    }

    /// Gather the members of every space you're in (deduped, excluding yourself).
    private func loadPeople() async {
        guard let client = app.client else { return }
        let me = app.session?.userId
        let serverIds = Set(chat.spaces.map(\.serverId)).filter { !$0.isEmpty }
        var byId: [String: MemberInfo] = [:]
        for sid in serverIds {
            if let members = try? await client.listMembers(serverId: sid) {
                for m in members where m.userId != me { byId[m.userId] = m }
            }
        }
        people = byId.values.sorted { $0.username < $1.username }
    }

    /// Open (or create) a DM with a person, resolving their device via a username lookup.
    private func openDM(with m: MemberInfo) async {
        guard app.client != nil, opening == nil else { return }
        opening = m.userId
        defer { opening = nil }
        // If we already have this conversation, just select it.
        // Matched by ACCOUNT, never by name — and an existing conversation is only shown:
        // tapping someone in the strip must not make them a trusted contact.
        if let existing = chat.dms.first(where: { $0.peerUserId == m.userId }) {
            chat.selection = .dm(existing); return
        }
        // Asked and stored in the workspace that is current now; a refusal is said in the
        // list (`ConversationNotices`) — a lookup that simply fails stays quiet, as before.
        let outcome = await chat.openDM(username: m.username, expecting: m.userId)
        if outcome == .refused || outcome == .ignoredGroup { chat.conversationProblem = outcome.problem }
    }

    private var header: some View {
        HStack {
            Image(systemName: "bubble.left.and.text.bubble.right.fill").font(.skTitle3).foregroundStyle(.skAccent)
            Text("Direct Messages").font(.skTitle3.weight(.bold)).foregroundStyle(.white)
            Spacer()
            Button { showNewGroup = true } label: {
                Image(systemName: "person.3.fill").font(.system(size: 14, weight: .semibold))
            }.buttonStyle(.glass).tint(.skAccent).help("New group").accessibilityLabel("New group")
            Button { showNewDM = true } label: {
                Image(systemName: "square.and.pencil").font(.system(size: 16, weight: .semibold))
            }.buttonStyle(.glass).tint(.skAccent).help("New message")
        }
        .padding(.horizontal, 20).padding(.vertical, 14)
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "person.2.circle").font(.system(size: 56)).foregroundStyle(.white.opacity(0.25))
            Text("No conversations yet").font(.skTitle3.weight(.semibold)).foregroundStyle(.white.opacity(0.7))
            Text("Start an end-to-end encrypted DM with anyone on this server.")
                .font(.skSubhead).foregroundStyle(.white.opacity(0.45)).multilineTextAlignment(.center)
            Button { showNewDM = true } label: {
                Label("Start a message", systemImage: "square.and.pencil").padding(.horizontal, 6).padding(.vertical, 2)
            }.controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black).padding(.top, 4)
            Spacer()
        }
        .frame(maxWidth: .infinity).padding(40)
    }
}

/// A single conversation row in the DM home: avatar, name, and an encrypted hint.
private struct DMHomeRow: View {
    let dm: DMConversation
    @EnvironmentObject private var app: AppState
    @State private var presenceTick = 0

    var body: some View {
        let status = app.realtime.dot(userId: dm.peerUserId)
        // The name as this device may show it: plain for a known contact, marked otherwise.
        let shown = app.contacts.display(dm.peerUserId, claimedName: dm.name)
        HStack(spacing: 12) {
            ZStack(alignment: .bottomTrailing) {
                AvatarImage(key: AvatarStore.userKey(dm.peerUserId), name: shown.text, size: 40)
                Circle().fill(PresenceStyle.color(status)).frame(width: 12, height: 12)
                    .overlay(Circle().strokeBorder(.black.opacity(0.7), lineWidth: 2))
                    .offset(x: 1, y: 1)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(shown.text).font(.skBody.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                    TrustBadge(badge: shown.badge, compact: true, surface: .dmRow)
                }
                Text(["offline", "unknown"].contains(status) ? "end-to-end encrypted" : PresenceStyle.label(status))
                    .font(.skCaption)
                    .foregroundStyle(["offline", "unknown"].contains(status) ? .white.opacity(0.4) : PresenceStyle.color(status).opacity(0.9))
            }
            Spacer(minLength: 4)
            ConversationMarks(scope: "dm:\(dm.conversationId)")
            Image(systemName: "chevron.right").font(.skCaption).foregroundStyle(.white.opacity(0.25))
        }
        .padding(.horizontal, 12).padding(.vertical, 10)
        .background(.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .onReceive(app.realtime.$presence) { _ in presenceTick &+= 1 }
    }
}

/// The chat area while no channel is open (`Landing.Place`).
private struct LandingPane: View {
    @EnvironmentObject private var chat: ChatModel
    @State private var newChannelTarget: ServerRef?

    var body: some View {
        ZStack {
            DetailGlass()
            VStack(spacing: 14) {
                switch chat.place {
                case .empty(let id):
                    let mayCreate = chat.channelCreators.contains(id)
                    notice("No channel to open", mayCreate ? "Create a text channel to start the conversation."
                                                           : "There is no text channel here that you can read.")
                    if mayCreate {
                        button("Create channel") { newChannelTarget = ServerRef(serverId: id, name: chat.serverGroups.first { $0.serverId == id }?.name ?? "Server") }
                    }
                case .noServers:
                    let state = chat.serversState
                    notice(state.title, state == .none ? "Join one with an invite code from a friend who hosts a Skwod." : state.detail)
                case .closed:
                    let draft = chat.closedDraft ?? ""
                    notice(chat.closedDraft == nil ? "No channel is open" : "This channel isn't available any more", draft.isEmpty ? "" : "You were writing:")
                    if !draft.isEmpty { Text(draft).font(.skSubhead).foregroundStyle(.white.opacity(0.7)).textSelection(.enabled) }
                    if !chat.spaces.isEmpty { button("Open a channel") { chat.openAnother() } }
                case .open, .loading, .channel:
                    ProgressView().controlSize(.small).tint(.white)
                    Text("Loading channels…").font(.skSubhead).foregroundStyle(.white.opacity(0.4))
                }
            }
            .padding(40)
        }
        .task(id: chat.place) { chat.land() }   // what was asked for arrived
        .sheet(item: $newChannelTarget) { srv in NewChannelSheet(server: srv, chat: chat) }
    }

    @ViewBuilder private func notice(_ title: String, _ detail: String) -> some View {
        Image(systemName: "bubble.left.and.bubble.right")
            .font(.system(size: 54)).foregroundStyle(.white.opacity(0.25))
        Text(title).font(.skTitle3.weight(.semibold)).foregroundStyle(.white.opacity(0.7))
        Text(detail).font(.skSubhead).foregroundStyle(.white.opacity(0.4)).multilineTextAlignment(.center)
    }

    private func button(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action).controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
    }
}

#if os(iOS)
/// The reference app's signature horizontal drawer: page 0 is the channel/DM list, page 1 is the
/// chat. Selecting a channel slides to the chat; swiping right reveals the list again. Uses native
/// paging so the gesture feels like the RN app's `pagingEnabled` ScrollView.
/// Dismiss the software keyboard (iOS) by resigning first responder app-wide. No-op on macOS.
private func dismissKeyboard() {
    #if os(iOS)
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    #endif
}

private struct DrawerPager: View {
    @EnvironmentObject private var chat: ChatModel
    @Environment(\.horizontalSizeClass) private var sizeClass
    /// The page currently under the viewport — bound to the scroll so a swipe (not just a tap)
    /// updates it. Selecting a channel drives it to `.chat`. Selection is left intact on swipe-back
    /// so the chat stays loaded behind the list. The rail + you-bar belong to the LIST page only —
    /// the chat page is full-screen.
    @State private var page: DrawerPage? = .list
    /// The last page the pager came to rest on (`page` is nil between pages).
    @State private var settled: DrawerPage = .list

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 0) {
                ZStack(alignment: .bottom) {
                    HStack(spacing: 0) {
                        ServerRailView(chat: chat)
                        DrawerList()
                    }
                    VStack(spacing: 0) {
                        // In a call: the voice panel (iPad) or bar (iPhone) over the you-bar.
                        if sizeClass == .regular {
                            VoicePanelHost(style: .full).padding(.horizontal, 10).padding(.bottom, 6)
                        } else {
                            VoicePanelHost(style: .bar)
                        }
                        MobileYouBar()
                    }
                }
                .containerRelativeFrame(.horizontal).id(DrawerPage.list)
                // Each page is the scroll view's own width; the height is whatever the system
                // gives the pager (no screen-sized frames: the keyboard lift in `ChatSurface`
                // measures the page as it really is).
                DrawerChat()
                    // In a call: the voice bar at the top of the chat page (the call goes on while chatting).
                    .safeAreaInset(edge: .top, spacing: 0) { VoicePanelHost(style: .bar) }
                    .containerRelativeFrame(.horizontal).id(DrawerPage.chat)
            }
            .scrollTargetLayout()
        }
        .scrollTargetBehavior(.paging)
        .scrollPosition(id: $page)
        // Everything the user opens, not only a change: tapping the conversation that is already selected
        // (after swiping back to the list) must slide to it again.
        .onReceive(chat.reveal) { toChat in
            withAnimation(.snappy(duration: 0.28)) { page = toChat ? .chat : .list }
        }
        #if DEBUG
        // Screenshots of the chat page inside the real pager (no server needed).
        .task { if E2E.env("SKWOD_SCREEN") == "drawerchat" { try? await Task.sleep(for: .milliseconds(600)); page = .chat } }
        #endif
        // Both pages stay mounted for the paging swipe, so the chat's composer field can keep
        // the keyboard up behind the channel list. Whenever the visible page isn't the chat,
        // resign first responder — the keyboard only belongs to the open conversation.
        .onChange(of: page) { _, p in
            // Only a settled page that isn't the chat. (`nil` is "between pages" — a relayout,
            // e.g. the keyboard appearing, must never take the keyboard away again.)
            if let p { settled = p; chat.chatPageVisible = p == .chat }
            if let p, p != .chat { dismissKeyboard() }
        }
        // A rotation (or an iPad window resize) changes the page width and leaves the pager
        // between two pages: put the page that was showing back under the viewport.
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { _ in
            let showing = settled
            var t = Transaction(); t.disablesAnimations = true
            withTransaction(t) { page = nil }
            DispatchQueue.main.async { withTransaction(t) { page = showing } }
        }
        // Only the page in front marks messages read (the chat stays mounted behind the list),
        // and only it counts as "on screen" for alerts and mention badges.
        .environment(\.chatOnScreen, settled == .chat)
        .onAppear { chat.chatPageVisible = settled == .chat }
        .onDisappear { chat.chatPageVisible = true }
        #if DEBUG
        // Proving the keyboard lift: take the keyboard safe area away from the pager entirely
        // (what a scroll view that keeps it to itself does), so only `KeyboardFrame` can lift the
        // composer (`SKWOD_E2E_NO_KEYBOARD_SAFE_AREA=1`).
        .ignoresSafeArea(E2E.env("SKWOD_E2E_NO_KEYBOARD_SAFE_AREA") == "1" ? .keyboard : [], edges: .bottom)
        #endif
        // One shared glass backdrop under both pages, with the dark chrome veil over it — the same
        // three contrast steps as macOS (rail bare on chrome, drawer +1 lift, chat lightest).
        .background {
            ZStack {
                SkwodBackground()
                Color.black.opacity(0.28)
            }
            .ignoresSafeArea()
        }
    }
}

/// The floating user pill at the bottom of the channel page: your avatar with the
/// presence dot, name + Online, and a bell — tap anywhere to open your profile/settings.
private struct MobileYouBar: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showProfile = false
    @State private var myName = "You"

    @AppStorage("skwod.myStatus") private var myStatus = "online"

    var body: some View {
        Menu {
            StatusMenuItems(current: $myStatus)
            Divider()
            Button { showProfile = true } label: { Label("Profile", systemImage: "person.crop.circle") }
        } label: {
            HStack(spacing: 10) {
                ZStack(alignment: .bottomTrailing) {
                    AvatarImage(key: (app.session?.userId).map(AvatarStore.userKey), name: myName, size: 36)
                    Circle().fill(PresenceStyle.color(myStatus)).frame(width: 11, height: 11)
                        .overlay(Circle().strokeBorder(.black.opacity(0.7), lineWidth: 2))
                        .offset(x: 1, y: 1)
                }
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 4) {
                        Text(myName).font(.skBody.weight(.semibold)).foregroundStyle(.white)
                        Image(systemName: "chevron.down").font(.system(size: 10, weight: .bold)).foregroundStyle(.white.opacity(0.5))
                    }
                    Text(PresenceStyle.label(myStatus)).font(.skMicro).foregroundStyle(.white.opacity(0.5))
                }
                Spacer()
                // How we're connected, at a glance (green = direct, yellow = via a relay, red =
                // host offline). The full explanation is in Profile → Privacy.
                HStack(spacing: 5) {
                    Circle().fill(app.connection.color).frame(width: 8, height: 8)
                    Text(app.connection.title).font(.skMicro).foregroundStyle(.white.opacity(0.6)).lineLimit(1)
                }
                .accessibilityElement(children: .combine)
                Image(systemName: "bell").font(.system(size: 17)).foregroundStyle(.white.opacity(0.75))
                    .frame(width: 38, height: 38)
                    .background(.white.opacity(0.07), in: Circle())
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(.white.opacity(0.08), lineWidth: 1))
            .padding(.horizontal, 10).padding(.bottom, 4)
        }
        .menuStyle(.button).menuIndicator(.hidden).buttonStyle(.plain)
        .onChange(of: myStatus) { _, _ in Task { await app.heartbeatPresence() } }
        .sheet(isPresented: $showProfile) { DismissableSheet { ProfileView() } }
        .task(id: chat.spaces.map(\.serverId)) { await loadMyName() }
    }

    private func loadMyName() async {
        guard let client = app.client, let me = app.session?.userId else { return }
        for sid in Set(chat.spaces.map(\.serverId)) where !sid.isEmpty {
            if let members = try? await client.listMembers(serverId: sid),
               let mine = members.first(where: { $0.userId == me }) {
                myName = mine.username
                return
            }
        }
    }
}

private enum DrawerPage: Hashable { case list, chat }

/// Page 1 of the drawer: the selected chat/DM/home, or an empty prompt. No NavigationStack, so the
/// chat surface's own header shows (no double bar); back is the horizontal swipe.
private struct DrawerChat: View {
    @EnvironmentObject private var chat: ChatModel
    var body: some View {
        #if DEBUG
        if E2E.env("SKWOD_SCREEN") == "drawerchat" { ChatSurfacePreview() } else { selected }
        #else
        selected
        #endif
    }

    @ViewBuilder private var selected: some View {
        switch chat.selection {
        case .home: DMHomeView().environmentObject(chat)
        case .feed: FeedView().environmentObject(chat)
        case .space(let s): SpaceChannelView(space: s).id(chat.conversationKey(s))
        case .dm(let d): DMChatView(convo: d).id(chat.directKey(d.conversationId))
        case .group(let g): GroupChatView(group: g).id(chat.directKey(g.conversationId))
        case .none:
            if chat.homeMode { DMHomeView() } else { LandingPane() }
        }
    }
}

/// Page 0 of the drawer: the workspace's channels — server-name dropdown with
/// an invite affordance, then a collapsible TEXT CHANNELS category. DMs live behind the home rail
/// icon and the Messages tab, not in the server list. Mobile is JOIN-only: hosting (and therefore
/// creating spaces) is a Mac capability, so the only affordances here are invite + join-with-code.
private struct DrawerList: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showJoin = false
    @State private var showRestoreBackup = false
    @State private var showInvite = false
    @State private var showSkwodSettings = false
    @State private var showCreate = false
    @State private var query = ""
    @State private var newChannelTarget: ServerRef?
    @State private var rolesTarget: ServerRef?
    @State private var renameTarget: ServerRef?
    @State private var renameText = ""
    @State private var renameProblem: String?
    @Environment(\.horizontalSizeClass) private var sizeClass
    /// Room under the list for the voice panel (iPad) or bar (iPhone) while in a call.
    private var voiceClearance: CGFloat {
        guard app.activeCall != nil else { return 0 }
        return sizeClass == .regular ? VoicePanelHost.fullHeight + 6 : VoicePanelHost.barHeight + 8
    }

    var body: some View {
        Group {
            if chat.homeMode {
                // Home (skwod icon) → your Direct Messages.
                DMHomeView()
            } else {
                channelList
            }
        }
        .sheet(isPresented: $showJoin) { JoinSpaceSheet(chat: chat) }
        .sheet(isPresented: $showRestoreBackup) { RestoreWithKeySheet() }
        .sheet(isPresented: $showInvite) {
            if let s = inviteSpace { DismissableSheet { SecureJoinView(space: s) } }
        }
        .sheet(isPresented: $showSkwodSettings) { DismissableSheet { ServerSettingsSheet() } }
        .sheet(isPresented: $showCreate) { CreateSpaceSheet { chat.addSpace($0) } }
        .sheet(item: $newChannelTarget) { srv in NewChannelSheet(server: srv, chat: chat) }
        .sheet(item: $rolesTarget) { srv in DismissableSheet { RolesSheet(server: srv, canManage: chat.mayManageRoles(in: srv.serverId)) } }
        .alert("Couldn't rename the server", isPresented: Binding(get: { renameProblem != nil }, set: { if !$0 { renameProblem = nil } })) {
            Button("OK", role: .cancel) { renameProblem = nil }
        } message: { Text(renameProblem ?? "") }
    }

    /// The space to invite people into: the selected one, else the first.
    private var inviteSpace: RealSpace? {
        if case .space(let s) = chat.selection { return s }
        return chat.spaces.first
    }

    private var channelList: some View {
        ZStack {
            SidebarGlass()
            VStack(spacing: 0) {
                // Header: a back-to-servers chevron when inside a server, then a
                // "Name ›" dropdown (server name in a server, skwod name in the overview). Pinned
                // above the scroll on the same frosted glass as the panel — no separate color band.
                HStack(spacing: 8) {
                    if chat.inChannelsMode {
                        Button { chat.showServers() } label: {
                            Image(systemName: "chevron.left").font(.system(size: 16, weight: .bold))
                                .foregroundStyle(.white.opacity(0.85))
                        }.buttonStyle(.plain)
                    }
                    Menu {
                        if inviteSpace != nil {
                            Button { showInvite = true } label: { Label("Invite people", systemImage: "person.badge.plus") }
                        }
                        Button { showSkwodSettings = true } label: { Label("Skwod settings", systemImage: "gearshape") }
                        if let sp = inviteSpace {
                            // Id, name and role from ONE server: the one on screen.
                            if chat.inChannelsMode, let srv = chat.currentServer, chat.role(in: srv.serverId) != .member {
                                Button { renameText = srv.name; renameTarget = ServerRef(serverId: srv.serverId, name: srv.name) } label: {
                                    Label("Rename server…", systemImage: "pencil")
                                }
                            }
                            if chat.mayManageRoles(in: sp.serverId) {
                                Button { rolesTarget = ServerRef(serverId: sp.serverId, name: sp.name) } label: {
                                    Label("Manage permissions", systemImage: "checkmark.shield")
                                }
                            }
                        }
                        Divider()
                        if app.canCreateServers {
                            Button { showCreate = true } label: { Label("Create a server", systemImage: "plus") }
                        }
                        Button { showJoin = true } label: { Label("Join with a code", systemImage: "ticket") }
                    } label: {
                        HStack(spacing: 7) {
                            Text(chat.inChannelsMode ? (chat.currentServer?.name ?? app.current?.displayName ?? "Skwod")
                                                     : (app.current?.displayName ?? "Skwod"))
                                .font(.skTitle.bold()).foregroundStyle(.white).lineLimit(1)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 14, weight: .semibold)).foregroundStyle(.white.opacity(0.5))
                        }
                    }
                    // (On the menu, not the list: one alert per view — the list has its own.)
                    .modifier(ServerRenameAlert(target: $renameTarget, text: $renameText, chat: chat) { renameProblem = $0 })
                    Spacer()
                }
                .padding(.horizontal, 12).padding(.top, 8).padding(.bottom, 8)
                // Build 52: the connection strip's place, so it covers none of the list.
                Color.clear.frame(height: ConnectionBanner.reserved(app))

                ScrollView {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 10) {
                        HStack(spacing: 7) {
                            Image(systemName: "magnifyingglass").foregroundStyle(.white.opacity(0.5))
                            TextField("Search", text: $query)
                                .textFieldStyle(.plain).foregroundStyle(.white)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                        }
                        .padding(.horizontal, 12).padding(.vertical, 9)
                        .background(.white.opacity(0.07), in: Capsule())
                        Button { showInvite = true } label: {
                            Image(systemName: "person.badge.plus")
                                .font(.system(size: 15, weight: .semibold)).foregroundStyle(.white.opacity(0.8))
                                .frame(width: 38, height: 38)
                                .background(.white.opacity(0.07), in: Circle())
                        }
                        .disabled(inviteSpace == nil)
                    }
                    .padding(.horizontal, 12).padding(.top, 10).padding(.bottom, 14)

                    // skwod → servers → channels. Overview lists the servers; tapping one drills into
                    // its channels (mobile uses a list, not the desktop boxes grid).
                    if chat.spaces.isEmpty {
                        if chat.provisioning {
                            HStack(spacing: 8) {
                                ProgressView().controlSize(.small).tint(.white)
                                Text("Setting up your channels…").font(.skCaption).foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 12).padding(.vertical, 10)
                            // Waiting on another member to come online — a passphrase backup skips that.
                            Button { showRestoreBackup = true } label: {
                                Label("Restore from key backup", systemImage: "key.horizontal.fill").font(.skCaption)
                            }
                            .buttonStyle(.plain).foregroundStyle(.secondary)
                            .padding(.horizontal, 12).padding(.vertical, 2)
                        } else {
                            VStack(spacing: 12) {
                                Image(systemName: "person.3.fill").font(.system(size: 36)).foregroundStyle(.white.opacity(0.4))
                                ServersEmptyNote(chat: chat, centered: true) { showRestoreBackup = true }
                                // Not in any server: a clear call-to-action, not a buried "+".
                                if chat.serversState == .none {
                                    Button { showJoin = true } label: {
                                        Label("Join with a code", systemImage: "ticket").padding(.horizontal, 6).padding(.vertical, 2)
                                    }
                                    .buttonStyle(.glassProminent).tint(.white).foregroundStyle(.black)
                                }
                            }
                            .frame(maxWidth: .infinity).padding(.horizontal, 16).padding(.vertical, 24)
                        }
                    } else if chat.inChannelsMode, let group = chat.currentServer {
                        // Inside a server: its channels.
                        HStack {
                            Text(group.name).font(.skSubhead).foregroundStyle(.white.opacity(0.55))
                            Spacer()
                            Button { newChannelTarget = ServerRef(serverId: group.serverId, name: group.name) } label: {
                                Image(systemName: "plus").font(.system(size: 15, weight: .semibold)).foregroundStyle(.white.opacity(0.55))
                            }
                        }
                        .padding(.horizontal, 12).padding(.top, 4).padding(.bottom, 6)
                        ForEach(filteredChannels(group)) { s in
                            Button { chat.openChannel(s) } label: {
                                UnreadReader(scope: "channel:\(s.channelId)") { b in
                                    ChannelCard(name: s.channelName, selected: chat.highlightedChannelId == s.channelId,
                                                unread: b.highlighted, mentions: b.mentions,
                                                muteKey: "channel:\(s.channelId)")
                                }
                            }.buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                            .contextMenu {
                                MuteMenuItems(key: "channel:\(s.channelId)")
                                Button { showInvite = true } label: { Label("Invite people", systemImage: "person.badge.plus") }
                                Button(role: .destructive) { chat.removeSpace(s) } label: {
                                    Label("Remove from list", systemImage: "eye.slash")
                                }
                            }
                        }
                        // The server's voice room, and who is in it (build 47).
                        if query.trimmingCharacters(in: .whitespaces).isEmpty {
                            MobileVoiceSection(serverId: group.serverId)
                        }
                    } else {
                        // Skwod overview: the list of servers. Tapping one opens its channels.
                        HStack {
                            Text("Servers").font(.skSubhead).foregroundStyle(.white.opacity(0.55))
                            Spacer()
                        }
                        .padding(.horizontal, 12).padding(.top, 4).padding(.bottom, 6)
                        ForEach(chat.serverGroups) { g in
                            Button { chat.openServer(g) } label: {
                                ServerCard(name: g.name, channels: g.channels.count,
                                           inVoice: app.voiceRoster.count(serverId: g.serverId, hidden: BlockList.shared.ids),
                                           channelIds: g.channels.map(\.channelId))
                            }.buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                        }
                    }
                }
                // Clearance for the floating you-bar (and the voice panel / bar over it in a call).
                .padding(.horizontal, 8).padding(.bottom, 90 + voiceClearance)
                }
            }
        }
    }

    /// The search pill filters channels across every server.
    private func filteredChannels(_ group: ServerGroup) -> [RealSpace] {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return group.channels }
        return group.channels.filter { $0.channelName.localizedCaseInsensitiveContains(q) }
    }
}

/// Mobile channel row: a rounded card with the muted `#` and the channel name.
private struct ChannelCard: View {
    let name: String
    let selected: Bool
    /// Next version: something new in it — bold, white, a dot (mentions keep their "@ n").
    var unread = false
    /// Its unseen mentions: the red "@ n" at the end of the row, as on the Mac.
    var mentions = 0
    /// Its mute key: the muted bell after the marks.
    var muteKey: String? = nil

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "number")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(selected ? .white : .white.opacity(0.5))
            Text(name)
                .font(.skBody.weight(selected || unread ? .semibold : .regular))
                .foregroundStyle(selected || unread ? .white : .white.opacity(0.8))
                .lineLimit(1)
            Spacer(minLength: 4)
            HStack(spacing: 6) {
                if mentions > 0 { MentionBadgeView(count: mentions) } else if unread && !selected { UnreadDot() }
                if let muteKey { MutedMark(key: muteKey, trailing: 0) }
            }
            .fixedSize()
        }
        .padding(.horizontal, 14).padding(.vertical, 13)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(selected ? Color.white.opacity(0.11) : Color.white.opacity(0.045))
        )
        .padding(.horizontal, 4).padding(.vertical, 2)
        .contentShape(Rectangle())
    }
}

/// Mobile: the server's voice room as a card like the channels', with who is in it beneath
/// (folded away, the count stays on the card). Tapping the card joins the call.
private struct MobileVoiceSection: View {
    @EnvironmentObject private var app: AppState
    let serverId: String
    @State private var folded = false
    @State private var checking = false
    @State private var note: String?

    var body: some View {
        let inVoice = app.voiceRoster.participants(serverId: serverId, hidden: BlockList.shared.ids)
        VStack(alignment: .leading, spacing: 0) {
            Text("Voice").font(.skSubhead).foregroundStyle(.white.opacity(0.55))
                .padding(.horizontal, 12).padding(.top, 14).padding(.bottom, 6)
            HStack(spacing: 0) {
                Button { Task { await join() } } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "speaker.wave.2.fill").font(.system(size: 15, weight: .medium))
                            .foregroundStyle(.white.opacity(inVoice.isEmpty ? 0.5 : 0.9))
                        Text("General").font(.skBody).foregroundStyle(.white.opacity(0.8)).lineLimit(1)
                        Spacer()
                        if checking { ProgressView().controlSize(.small) }
                    }
                    .padding(.leading, 14).padding(.trailing, inVoice.isEmpty ? 14 : 4).padding(.vertical, 13)
                    .contentShape(Rectangle())
                }
                .buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                if !inVoice.isEmpty {
                    // Beside the join button, not inside it: folding never starts a call.
                    Button { folded.toggle() } label: {
                        HStack(spacing: 4) {
                            if folded {
                                Image(systemName: "person.2.fill").font(.system(size: 11))
                                Text("\(inVoice.count)").font(.skSubhead.weight(.semibold)).monospacedDigit()
                            }
                            Image(systemName: folded ? "chevron.right" : "chevron.down").font(.system(size: 11, weight: .bold))
                        }
                        .foregroundStyle(.white.opacity(0.55)).padding(.horizontal, 12).padding(.vertical, 13).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(VoiceRoster.countLabel(inVoice.count) ?? "")
                }
            }
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.white.opacity(0.045)))
            .padding(.horizontal, 4).padding(.vertical, 2)
            if !folded {
                ForEach(inVoice) { p in
                    VoiceParticipantRow(participant: p, serverId: serverId).padding(.vertical, 2)
                }
            }
        }
        .alert("Voice & video", isPresented: Binding(get: { note != nil }, set: { if !$0 { note = nil } })) {
            Button("OK", role: .cancel) { note = nil }
        } message: { Text(note ?? "") }
    }

    /// The same route as the Mac sidebar's voice row: set up → the call; otherwise a note.
    private func join() async {
        guard let client = app.client, let asked = app.bindTicket(), !checking else { return }
        checking = true
        defer { checking = false }
        let cfg: VoiceConfig
        do { cfg = try await client.voiceConfig() } catch { note = VoiceFailure(error).message; return }
        guard app.holds(asked) else { return }   // (another skwod meanwhile)
        switch VoiceGate.decide(configured: cfg.configured, status: cfg.status, bundled: cfg.bundled, owner: false) {
        case .join: app.joinVoice(serverId: serverId)
        case .setUp: note = VoiceGate.notSetUp
        case .say(let text): note = text
        }
    }
}

/// A server row in the mobile skwod overview: monogram + name + channel count. Tapping it opens the
/// server's channels.
private struct ServerCard: View {
    let name: String
    let channels: Int
    /// People in the server's voice room right now.
    var inVoice: Int = 0
    /// Next version: its channels, for the "new" mark.
    var channelIds: [String] = []

    var body: some View {
        HStack(spacing: 12) {
            Text(name.prefix(1).uppercased()).font(.skBody.weight(.bold)).foregroundStyle(.white)
                .frame(width: 36, height: 36)
                .background(Color.seeded(name).gradient, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            VStack(alignment: .leading, spacing: 1) {
                Text(name).font(.skBody.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                Text("\(channels) channel\(channels == 1 ? "" : "s")").font(.skCaption).foregroundStyle(.white.opacity(0.5))
            }
            Spacer()
            if inVoice > 0 {
                HStack(spacing: 3) {
                    Image(systemName: "speaker.wave.2.fill").font(.system(size: 11))
                    Text("\(inVoice)").font(.skSubhead.weight(.semibold)).monospacedDigit()
                }
                .foregroundStyle(Color.green.opacity(0.85))
                .accessibilityLabel(VoiceRoster.countLabel(inVoice) ?? "")
            }
            if !channelIds.isEmpty { ServerUnreadMark(channelIds: channelIds) }
            Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(.white.opacity(0.35))
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.white.opacity(0.045)))
        .padding(.horizontal, 4).padding(.vertical, 2)
        .contentShape(Rectangle())
    }
}

/// The Messages tab: your DM conversations, pushing into the E2EE chat.
private struct DMListPage: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @State private var showNewDM = false
    @State private var showNewGroup = false

    var body: some View {
        ZStack {
            DetailGlass()
            ScrollView {
                LazyVStack(spacing: 6) {
                    GroupInvitations()
                    ForEach(chat.groups) { g in
                        NavigationLink {
                            GroupChatView(group: g).id(chat.directKey(g.conversationId)).toolbar(.hidden, for: .navigationBar)
                        } label: { GroupRow(group: g) }
                            .buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                            .muteMenu(scope: "dm:\(g.conversationId)")
                    }
                    if chat.dms.isEmpty && chat.groups.isEmpty {
                        Text("No conversations yet — start an encrypted DM.")
                            .font(.skSubhead).foregroundStyle(.white.opacity(0.5)).padding(.top, 48)
                    } else {
                        ForEach(chat.dms) { dm in
                            // The chat brings its own header (with back), so the
                            // system navigation bar stays hidden on the pushed screen.
                            NavigationLink {
                                DMChatView(convo: dm).id(chat.directKey(dm.conversationId)).toolbar(.hidden, for: .navigationBar)
                            } label: { DMHomeRow(dm: dm) }
                                .buttonStyle(SkRowButtonStyle(cornerRadius: 12))
                                .muteMenu(scope: "dm:\(dm.conversationId)")
                        }
                    }
                }
                .padding(16)
            }
        }
        .navigationTitle("Messages")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { showNewDM = true } label: { Image(systemName: "square.and.pencil") }
            }
            ToolbarItem(placement: .primaryAction) {
                Button { showNewGroup = true } label: { Image(systemName: "person.3.fill") }
                    .accessibilityLabel("New group")
            }
        }
        .sheet(isPresented: $showNewDM) { NewDMSheet() }
        .sheet(isPresented: $showNewGroup) { NewGroupSheet { await chat.startGroupReportingProblem(with: $0) } }
    }
}
#endif

/// A screen scaffold kept for the non-split views (host wizard, secure-join, etc.) that still push
/// their own navigation stack + large title. `detail: true` for screens hosted in the shell's main
/// pane (e.g. the Feed) — they get the light detail lift instead of a second dark backdrop.
struct SkwodScreen<Content: View>: View {
    let title: String
    var detail = false
    @ViewBuilder var content: Content
    var body: some View {
        NavigationStack {
            ZStack {
                if detail { AnyView(DetailGlass()) } else { AnyView(SkwodBackground()) }
                content
            }
            .navigationTitle(title)
            #if os(iOS)
            .toolbarBackground(.hidden, for: .navigationBar)
            #endif
        }
    }
}


/// Presence palette + labels shared by the user panels and status menus.
enum PresenceStyle {
    /// Green = available, yellow = away, red = Do Not Disturb only; grey = offline, or not known
    /// now (the dot is always shown).
    static func color(_ status: String) -> Color {
        switch status {
        case "online": return .green
        case "idle": return .yellow
        case "dnd": return .red
        default: return .gray
        }
    }
    static func label(_ status: String) -> String {
        switch status {
        case "online": return "Online"
        case "idle": return "Idle"
        case "dnd": return "Do Not Disturb"
        default: return "Invisible"
        }
    }
}

/// The four presence statuses as menu picks.
struct StatusMenuItems: View {
    @Binding var current: String
    var body: some View {
        ForEach(["online", "idle", "dnd", "offline"], id: \.self) { s in
            Button {
                current = s
            } label: {
                Label(PresenceStyle.label(s), systemImage: current == s ? "checkmark.circle.fill" : "circle.fill")
            }
        }
    }
}
